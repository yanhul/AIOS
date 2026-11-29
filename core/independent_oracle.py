"""Independent completion oracle (F7) and orchestration of the F6 signing boundary.

Process identities (see docs/SECURITY_L5_F3_F4_F6_F7.md, "F7 independent oracle"):

* orchestrator: trusted runner code (runner UID). Prepares read-only trees,
  generates the run nonce and session key, launches the oracle and the signer.
  Never imports candidate code.
* oracle: separate ``python -I`` process (runner UID), trusted code only. It
  owns the run state, launches one sandboxed worker per trusted base test,
  observes each worker's termination and exit status, and emits one
  HMAC-authenticated result bound to the run nonce.
* worker: UID 65534 in fresh PID + network + mount(proc) namespaces with
  ``--kill-child`` and ``no_new_privs``. Executes candidate code. Its trees are
  read-only and runner-owned; it can write only its private HOME/TMPDIR. When
  the worker's PID-namespace init exits, the kernel kills every descendant, so
  detached children cannot outlive it or write later.
* signer: separate UID (default 61002), separate process. Holds the Ed25519
  key (0600, owned by the signer UID). Accepts only the oracle's authenticated
  result and recomputes repository/commit/tree/config/patch/inventory facts
  from trusted inputs (git objects, proposal files).

What the oracle can and cannot establish
---------------------------------------
It independently establishes: which tests ran (the trusted base inventory, one
worker per node id, chosen by the oracle), that every worker terminated, its
exit status, timeouts/signals, and the structural validity of the per-test
report channel. It CANNOT independently establish that a test passed: the
pass/fail verdict is computed by pytest inside the worker interpreter, which
executes candidate code and can rewrite that verdict (A1/A5). Results are
therefore labelled ``verdict_provenance = CANDIDATE_INTERPRETER`` and the
verifier refuses PASS for them. FAIL / UNKNOWN from this oracle are sound
(a candidate gains nothing by forging a failure).

Black-box mode (``run_blackbox_oracle``, F7 remediation) removes that limit for
contract tests: the worker only relays one observation per oracle-chosen input
and the expected outcome is evaluated here, in this interpreter, from contracts
read out of git objects (see ``core/blackbox_contract.py``). Its results carry
``verdict_provenance = INDEPENDENT_OF_CANDIDATE``. White-box pytest tests stay
UNKNOWN in that mode.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Mapping, Sequence

from .mutation import canonical_json
from . import blackbox_contract as bc
from . import trusted_test_evidence as tte

WORKER_UID = 65534
DEFAULT_SIGNER_UID = 61002
ORACLE_RESULT_SCHEMA = "aios.independent-oracle-result/v1"
ENVELOPE_TYPE = "AIOS_ORACLE_RESULT_HMAC_SHA256"
REPORTER_MODULE = "aios_oracle_worker_reporter"
WORKER_BOOTSTRAP = "aios_oracle_worker_bootstrap.py"
ORACLE_ISOLATION = tte.ORACLE_ISOLATION_REQUIRED  # oracle is a separate process from all candidate code
MAX_CHANNEL_BYTES = 4 * 1024 * 1024

# Runs inside the worker (candidate-controlled interpreter): only a structured
# report channel. Nothing it emits is trusted beyond structure.
REPORTER_SOURCE = '''"""AIOS worker report channel (runner-owned)."""
import json as _j, os as _o, sys as _s
_FD = None
_NONCE = _s.stdin.readline().strip()
try:
    _s.stdin.close()
except Exception:
    pass
_SEQ = [0]


def _emit(rec):
    rec = dict(rec)
    rec["nonce"] = _NONCE
    rec["seq"] = _SEQ[0]
    _SEQ[0] += 1
    _o.write(_FD, (_j.dumps(rec, sort_keys=True) + "\\n").encode("utf-8"))


def pytest_configure(config):
    _emit({"event": "start"})


def pytest_collection_finish(session):
    _emit({"event": "collected", "nodeids": [i.nodeid for i in session.items]})


def pytest_runtest_logreport(report):
    _emit({"event": "report", "nodeid": report.nodeid, "when": report.when, "outcome": report.outcome})


def pytest_sessionfinish(session, exitstatus):
    _emit({"event": "finish", "exitstatus": int(exitstatus)})
'''

WORKER_BOOTSTRAP_SOURCE = '''"""AIOS worker bootstrap (runner-owned; python -I)."""
import os, sys
_ARGS = sys.argv[1:]
_SEP = _ARGS.index("--")
_TREE, _PYTEST_ARGS = _ARGS[:_SEP], _ARGS[_SEP + 1:]
_CHANNEL = os.dup(1)          # report channel = the oracle's stdout pipe
os.dup2(2, 1)                 # pytest/candidate stdout goes to the log pipe
sys.stdout = sys.stderr
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, signal, xml.etree.ElementTree  # noqa: F401,E401
import pytest
import aios_oracle_worker_reporter as _reporter
_reporter._FD = _CHANNEL
sys.path.extend(_TREE)
raise SystemExit(pytest.main(_PYTEST_ARGS))
'''

ORACLE_IDENTITY = hashlib.sha256(
    canonical_json({"reporter": REPORTER_SOURCE, "bootstrap": WORKER_BOOTSTRAP_SOURCE,
                    "blackbox_stub": bc.WORKER_STUB_SOURCE,
                    "blackbox_contract": Path(bc.__file__).read_bytes().decode("utf-8"),
                    "oracle": Path(__file__).read_bytes().decode("utf-8")}).encode("utf-8")).hexdigest()


class OracleError(tte.TestEvidenceUnknown):
    """Oracle protocol could not establish completion: UNKNOWN."""


def mac(session_key: bytes, body: Mapping) -> str:
    return hmac.new(session_key, canonical_json(dict(body)).encode("utf-8"), hashlib.sha256).hexdigest()


def _priv_prefix() -> list[str]:
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


def install_worker_files(directory) -> None:
    os.makedirs(directory, mode=0o755, exist_ok=True)
    for name, source in ((REPORTER_MODULE + ".py", REPORTER_SOURCE), (WORKER_BOOTSTRAP, WORKER_BOOTSTRAP_SOURCE),
                         (bc.WORKER_STUB, bc.WORKER_STUB_SOURCE)):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(source)
        os.chmod(path, 0o444)
    os.chmod(directory, 0o555)


def _private_worker_dir(parent) -> str:
    path = tempfile.mkdtemp(prefix="w-", dir=parent)
    if os.geteuid() == 0:
        os.chown(path, WORKER_UID, WORKER_UID)
    else:
        subprocess.run(["sudo", "-n", "chown", f"{WORKER_UID}:{WORKER_UID}", path], check=True)
    return path  # mkdtemp: mode 0700, now owned by the worker UID only


def worker_command(python: str, worker_dir: str, tree: str, home: str, pytest_args: Sequence[str]) -> list[str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": home, "TMP": home, "TEMP": home,
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
           "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    return _priv_prefix() + [
        "unshare", "--pid", "--fork", "--kill-child", "--net", "--mount-proc",
        "setpriv", f"--reuid={WORKER_UID}", f"--regid={WORKER_UID}", "--clear-groups", "--no-new-privs",
        "env", "-i", *[f"{k}={v}" for k, v in sorted(env.items())],
        python, "-I", os.path.join(worker_dir, WORKER_BOOTSTRAP), tree, "--",
        "-q", "-p", REPORTER_MODULE, "-p", "no:cacheprovider", "--rootdir", tree, *pytest_args,
    ]


def run_worker(python, worker_dir, tree, scratch, pytest_args, timeout) -> dict:
    """Run one worker; the oracle owns nonce, pipes and termination observation."""
    nonce = secrets.token_hex(32)
    home = _private_worker_dir(scratch)
    proc = subprocess.Popen(worker_command(python, worker_dir, tree, home, pytest_args), cwd=tree,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            close_fds=True, start_new_session=True)
    timed_out = False
    try:
        out, err = proc.communicate(input=(nonce + "\n").encode(), timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)  # unshare dies -> --kill-child -> namespace dies
        except OSError:
            proc.kill()
        out, err = proc.communicate()
    # communicate() returned: every writer of the pipes (all namespace members) is gone.
    return {"nonce": nonce, "returncode": None if timed_out else proc.returncode, "timed_out": timed_out,
            "channel": out[:MAX_CHANNEL_BYTES + 1], "stderr": err}


def parse_channel(channel: bytes, nonce: str) -> tuple[list[dict] | None, str | None]:
    """Strict: every line must be a record for THIS nonce in exact sequence order."""
    if len(channel) > MAX_CHANNEL_BYTES:
        return None, "report channel exceeds size limit"
    try:
        text = channel.decode("utf-8")
    except UnicodeDecodeError:
        return None, "report channel is not UTF-8"
    if text and not text.endswith("\n"):
        return None, "report channel ends with a partial record"
    records = []
    for index, line in enumerate(text.split("\n")[:-1] if text else []):
        try:
            rec = json.loads(line)
        except ValueError:
            return None, "malformed report record"
        if not isinstance(rec, dict):
            return None, "malformed report record"
        if rec.get("nonce") != nonce:
            return None, "report record bound to another nonce (replay or substitution)"
        if rec.get("seq") != index or isinstance(rec.get("seq"), bool):
            return None, "report records duplicated, missing or out of order"
        records.append(rec)
    return records, None


def evaluate_worker(run: Mapping, expected_nodeid: str | None) -> dict:
    """Per-worker verdict from oracle-observed termination plus a strictly valid channel."""
    reasons = []
    out = {"nodeid": expected_nodeid, "verdict": "UNKNOWN", "reasons": reasons,
           "channel_sha256": hashlib.sha256(run["channel"]).hexdigest(),
           "stderr_sha256": hashlib.sha256(run["stderr"]).hexdigest()}
    rc = run["returncode"]
    if run["timed_out"]:
        reasons.append("worker timed out")
    elif rc is None or rc < 0:
        reasons.append(f"worker terminated abnormally: {rc}")
    records, error = parse_channel(run["channel"], run["nonce"])
    if error:
        reasons.append(error)
    if reasons:
        return out
    events = [r.get("event") for r in records]
    if events[:1] != ["start"] or events.count("start") != 1 or events.count("collected") != 1 \
            or events[-1:] != ["finish"] or events.count("finish") != 1 \
            or events.index("collected") != 1:
        reasons.append("worker lifecycle is incomplete or out of order")
        return out
    collected = records[1].get("nodeids")
    finish = records[-1]
    exitstatus = finish.get("exitstatus")
    if not isinstance(exitstatus, int) or isinstance(exitstatus, bool) or exitstatus != rc:
        reasons.append(f"worker exit {rc} differs from reported session status {exitstatus}")
        return out
    if expected_nodeid is None:  # inventory collection
        if rc != 0 or not isinstance(collected, list) or not collected \
                or not all(isinstance(x, str) for x in collected) or len(set(collected)) != len(collected):
            reasons.append("inventory collection did not complete")
            return out
        if len(records) != 3:
            reasons.append("unexpected records during collection")
            return out
        out.update(verdict="COLLECTED", nodeids=sorted(collected))
        return out
    if collected != [expected_nodeid]:
        reasons.append("worker did not collect exactly the dispatched trusted test")
        return out
    phases = {}
    for rec in records[2:-1]:
        if rec.get("event") != "report" or rec.get("nodeid") != expected_nodeid \
                or rec.get("when") not in ("setup", "call", "teardown") or rec.get("when") in phases \
                or rec.get("outcome") not in ("passed", "failed", "skipped"):
            reasons.append("report does not match the dispatched test")
            return out
        phases[rec["when"]] = rec["outcome"]
    if "failed" in phases.values():
        verdict = "FAIL"
    elif phases == {"setup": "passed", "call": "passed", "teardown": "passed"}:
        verdict = "PASS"
    else:
        reasons.append(f"trusted test did not run to a terminal pass/fail: {phases}")
        return out
    if exitstatus != (1 if verdict == "FAIL" else 0):
        reasons.append(f"session status {exitstatus} inconsistent with {verdict}")
        return out
    out["verdict"] = verdict
    return out


def run_oracle(request: Mapping) -> dict:
    """Oracle core. ``request`` comes from the orchestrator only (trusted)."""
    python, worker_dir = request["python"], request["worker_dir"]
    base_tree, cand_tree, scratch = request["base_tree_dir"], request["candidate_tree_dir"], request["scratch"]
    timeout = float(request.get("timeout", 300))
    inv = evaluate_worker(run_worker(python, worker_dir, base_tree, scratch, ["--collect-only"], timeout), None)
    result = {"schema": ORACLE_RESULT_SCHEMA, "run_nonce": request["run_nonce"],
              "oracle": {"identity": ORACLE_IDENTITY, "uid": os.geteuid(), "pid": os.getpid(),
                         "isolation": ORACLE_ISOLATION},
              "worker": {"uid": WORKER_UID, "namespaces": ["pid", "net", "mount"], "kill_child": True,
                         "no_new_privs": True, "tree": "READ_ONLY_RUNNER_OWNED", "python_flags": "-I"},
              "verdict_provenance": tte.VERDICT_PROVENANCE_CANDIDATE,
              # What the orchestrator materialised for THIS run; the signer must
              # recompute the same values from trusted inputs (closes proposal TOCTOU).
              "tested": dict(request["tested"]),
              "inventory": [], "tests": [], "status": "INCOMPLETE", "verdict": "UNKNOWN",
              "reasons": list(inv["reasons"])}
    if inv["verdict"] != "COLLECTED":
        return result
    result["inventory"] = inv["nodeids"]
    for nodeid in inv["nodeids"]:
        result["tests"].append(evaluate_worker(
            run_worker(python, worker_dir, cand_tree, scratch, [nodeid], timeout), nodeid))
    verdicts = [t["verdict"] for t in result["tests"]]
    if "UNKNOWN" in verdicts:
        result["reasons"].append("at least one trusted test has no independently established outcome")
        return result
    result["status"] = "COMPLETE"
    result["verdict"] = "FAIL" if "FAIL" in verdicts else "PASS"
    return result


def oracle_main() -> int:
    """Entry point of the separate oracle process. stdin: one JSON request line."""
    request = json.loads(sys.stdin.readline())
    session_key = bytes.fromhex(request.pop("session_key"))
    result = run_blackbox_oracle(request) if request.get("mode") == "blackbox" else run_oracle(request)
    sys.stdout.write(json.dumps({"type": ENVELOPE_TYPE, "result": result, "mac": mac(session_key, result)}) + "\n")
    sys.stdout.flush()
    return 0


# --- black-box contract oracle (F7 remediation) -------------------------------
#
# The worker never computes a verdict: it relays one observation (return value
# or exception type) for one oracle-chosen input. The oracle -- this process,
# which never imports candidate code -- evaluates the hidden expected outcome.

BLACKBOX_RESULT_SCHEMA = "aios.blackbox-oracle-result/v1"
BLACKBOX_WORKER_POLICY = {"uid": WORKER_UID, "namespaces": ["pid", "net", "mount"], "kill_child": True,
                          "no_new_privs": True, "tree": "READ_ONLY_RUNNER_OWNED", "python_flags": "-I",
                          "expected_outcomes": "HIDDEN_FROM_WORKER", "one_worker_per_case": True}
MAX_WORKER_STDERR = 1024 * 1024
_DRAIN_SECONDS = 10.0
# Runs as root inside the fresh mount namespace, BEFORE dropping to the worker
# UID: hide each trusted path (repository with the contracts and git objects)
# behind an empty, read-only, mode-000 tmpfs. Failure => worker never starts.
_HIDE_SCRIPT = ('while [ "$1" != "--" ]; do '
                'mount -t tmpfs -o ro,nosuid,nodev,noexec,mode=000,size=4k aios-hidden "$1" || exit 97; '
                'shift; done; shift; exec "$@"')


def blackbox_worker_command(python: str, worker_dir: str, tree: str, home: str,
                            hide_paths: Sequence[str]) -> list[str]:
    env = {"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": home, "TMP": home, "TEMP": home,
           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    for path in hide_paths:
        if not os.path.isabs(path) or path == "--":
            raise OracleError("hidden path must be absolute")
    return _priv_prefix() + [
        "unshare", "--pid", "--fork", "--kill-child", "--net", "--mount-proc",
        "/bin/sh", "-c", _HIDE_SCRIPT, "aios-hide", *hide_paths, "--",
        "setpriv", f"--reuid={WORKER_UID}", f"--regid={WORKER_UID}", "--clear-groups", "--no-new-privs",
        "env", "-i", *[f"{k}={v}" for k, v in sorted(env.items())],
        python, "-I", os.path.join(worker_dir, bc.WORKER_STUB), tree,
    ]


def bounded_run(command: Sequence[str], *, cwd, stdin_bytes: bytes, timeout: float,
                max_stdout: int, max_stderr: int) -> dict:
    """Run a worker with hard output bounds. The oracle alone observes termination.

    Exceeding a bound or the deadline kills the whole process group (the worker's
    PID namespace dies with it via --kill-child); pipes are then drained to EOF,
    proving no writer survives. Returned bytes are truncated to the bound + 1."""
    import selectors
    import time
    proc = subprocess.Popen(list(command), cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    try:
        proc.stdin.write(stdin_bytes)
    except BrokenPipeError:
        pass
    finally:
        try:
            proc.stdin.close()
        except BrokenPipeError:
            pass
    bufs = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    limits = {proc.stdout: max_stdout, proc.stderr: max_stderr}
    sel = selectors.DefaultSelector()
    for pipe in bufs:
        os.set_blocking(pipe.fileno(), False)
        sel.register(pipe, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    killed_at = None
    timed_out = oversized = writers_survived = False

    def _kill():
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
    while sel.get_map():
        now = time.monotonic()
        if killed_at is None and now >= deadline:
            timed_out = True
            _kill()
            killed_at = now
        if killed_at is not None and now >= killed_at + _DRAIN_SECONDS:
            writers_survived = True
            break
        wait = (deadline if killed_at is None else killed_at + _DRAIN_SECONDS) - now
        for key, _ in sel.select(timeout=max(0.0, min(wait, 0.5))):
            try:
                chunk = os.read(key.fileobj.fileno(), 65536)
            except BlockingIOError:
                continue
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            buf = bufs[key.fileobj]
            room = limits[key.fileobj] + 1 - len(buf)
            if room > 0:
                buf.extend(chunk[:room])
            if len(buf) > limits[key.fileobj] and killed_at is None:
                oversized = True
                _kill()
                killed_at = time.monotonic()
    sel.close()
    if writers_survived:
        _kill()
    try:
        returncode = proc.wait(timeout=_DRAIN_SECONDS)
    except subprocess.TimeoutExpired:
        _kill()
        returncode = None
        writers_survived = True
    for pipe in bufs:
        pipe.close()
    return {"returncode": None if (timed_out or oversized) else returncode, "timed_out": timed_out,
            "oversized": oversized, "writers_survived": writers_survived,
            "channel": bytes(bufs[proc.stdout]), "stderr": bytes(bufs[proc.stderr])}


def evaluate_blackbox_case(case: Mapping, run: Mapping, nonce: str) -> dict:
    """Trusted per-case evaluation. The worker contributes one observation, never a verdict."""
    reasons = []
    out = {"case_id": case["case_id"], "verdict": "UNKNOWN", "reasons": reasons, "observation": None,
           "channel_sha256": hashlib.sha256(run["channel"]).hexdigest(),
           "stderr_sha256": hashlib.sha256(run["stderr"]).hexdigest()}
    if run["oversized"]:
        reasons.append("worker output exceeds size limit")
    if run["timed_out"]:
        reasons.append("worker timed out")
    if run["writers_survived"]:
        reasons.append("worker pipes stayed open after kill")
    if not reasons and run["returncode"] != 0:
        reasons.append(f"worker did not exit cleanly ({run['returncode']}); its observation is not accepted")
    if reasons:
        return out
    try:
        observation = bc.parse_response(run["channel"], nonce=nonce, case_id=case["case_id"])
    except bc.ContractError as exc:
        reasons.append(str(exc))
        return out
    out["observation"] = observation
    out["verdict"] = bc.evaluate_case(case, observation)  # trusted interpreter, hidden expectation
    return out


def run_blackbox_case(request: Mapping, case: Mapping) -> dict:
    nonce = secrets.token_hex(32)
    home = _private_worker_dir(request["scratch"])
    command = blackbox_worker_command(request["python"], request["worker_dir"], request["candidate_tree_dir"],
                                      home, request["hide_paths"])
    run = bounded_run(command, cwd=request["candidate_tree_dir"], stdin_bytes=bc.worker_request(case, nonce),
                      timeout=float(request.get("timeout", 300)), max_stdout=bc.MAX_RESPONSE_BYTES,
                      max_stderr=MAX_WORKER_STDERR)
    return evaluate_blackbox_case(case, run, nonce)


def run_blackbox_oracle(request: Mapping) -> dict:
    """Black-box oracle core. Contracts come from git objects of the tested base, never from a tree."""
    result = {"schema": BLACKBOX_RESULT_SCHEMA, "run_nonce": request["run_nonce"],
              "oracle": {"identity": ORACLE_IDENTITY, "uid": os.geteuid(), "pid": os.getpid(),
                         "isolation": ORACLE_ISOLATION, "verdict_engine": "TRUSTED_ORACLE_INTERPRETER"},
              "worker": dict(BLACKBOX_WORKER_POLICY),
              "verdict_provenance": tte.VERDICT_PROVENANCE_REQUIRED,
              "tested": dict(request["tested"]), "contract_digest": None, "inventory": [], "cases": [],
              "white_box": [], "status": "INCOMPLETE", "verdict": "UNKNOWN", "reasons": []}
    try:
        contracts = bc.load_from_git(request["repo"], request["tested"]["base_sha"])
    except bc.ContractError as exc:
        result["reasons"].append(f"contracts could not be loaded: {exc}")
        return result
    result["contract_digest"] = contracts["digest"]
    result["inventory"] = [c["case_id"] for c in contracts["cases"]]
    # Existing pytest tests import candidate code in-process: their verdict cannot
    # be established independently. They are UNKNOWN, never PASS.
    result["white_box"] = [{"nodeid": p, "verdict": "UNKNOWN", "reason": bc.WHITE_BOX_REASON}
                           for p in contracts["white_box"]]
    for case in contracts["cases"]:
        result["cases"].append(run_blackbox_case(request, case))
    verdicts = [c["verdict"] for c in result["cases"]]
    if not verdicts:
        result["reasons"].append("base commit defines no black-box contracts")
    if "UNKNOWN" in verdicts:
        result["reasons"].append("at least one contract case has no independently established outcome")
    if result["white_box"]:
        result["reasons"].append(f"{len(result['white_box'])} white-box test file(s) are not convertible "
                                 "to black-box contracts: UNKNOWN")
    if "FAIL" in verdicts:
        result["verdict"] = "FAIL"  # sound: an independently evaluated expectation did not hold
    elif not result["reasons"]:
        result["verdict"] = "PASS"
    if not result["reasons"]:
        result["status"] = "COMPLETE"
    return result


# --- orchestrator ------------------------------------------------------------

TRUSTED_CODE_ROOT = str(Path(__file__).resolve().parent.parent)


def _readonly_tree(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            os.chmod(os.path.join(dirpath, name), 0o444)
        os.chmod(dirpath, 0o555)


def prepare_trees(repo: str, base_sha: str, files: Mapping[str, str], work: Path) -> tuple[Path, Path]:
    base, cand = work / "base", work / "candidate"
    archive = work / "base.tar"
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(work)}
    with archive.open("wb") as fh:
        subprocess.run(["git", "-c", "safe.directory=*", "-C", repo, "archive", "--format=tar", base_sha],
                       stdout=fh, env=env, check=True)
    for root in (base, cand):
        root.mkdir()
        with tarfile.open(archive, "r:") as tar:
            tar.extractall(root, filter="data")
    archive.unlink()
    for root in (base, cand):
        # Expected outcomes are trusted-side data only; no worker tree contains them.
        shutil.rmtree(root / bc.CONTRACT_DIR.rstrip("/"), ignore_errors=True)
    for rel, content in files.items():
        parts = Path(rel).parts
        if Path(rel).is_absolute() or ".." in parts or not parts:
            raise OracleError(f"unsafe patch path: {rel}")
        cursor = cand
        for part in parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise OracleError(f"patch path traverses a symlink: {rel}")
        cursor.parent.mkdir(parents=True, exist_ok=True)
        cursor.write_text(content, encoding="utf-8")
    _readonly_tree(base)
    _readonly_tree(cand)
    return base, cand


def _spawn_python(module: str, func: str, *, uid: int | None = None) -> list[str]:
    """``python -I`` running trusted code only (no PYTHONPATH, cwd or user site)."""
    code = (f"import sys; sys.path.insert(0, {TRUSTED_CODE_ROOT!r}); "
            f"from core.{module} import {func}; raise SystemExit({func}())")
    prefix = []
    if uid is not None:
        prefix = _priv_prefix() + ["setpriv", f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                                   "--no-new-privs", "env", "-i", "PATH=/usr/bin:/bin", "LANG=C.UTF-8"]
    return prefix + [sys.executable, "-I", "-c", code]


def run_independent_attested_tests(*, repo: str, repository: str, run_id: int, base_sha: str,
                                   proposal_paths: Sequence[str], signer_key_path: str, signer_state_dir: str,
                                   signer_uid: int = DEFAULT_SIGNER_UID, key_custody: str,
                                   timeout: float = 300, now: float | None = None,
                                   mode: str = "pytest") -> dict:
    """Orchestrate oracle and signer. Returns {"oracle": ..., "attestation" | "unknown_reason": ...}."""
    from .repair_reconcile import patch_digest
    if mode not in ("pytest", "blackbox"):
        raise OracleError("unknown oracle mode")
    files: dict[str, str] = {}
    for path in proposal_paths:
        for item in json.loads(Path(path).read_text(encoding="utf-8")).get("files", []):
            files[item["path"]] = item["content"]
    tested = {"base_sha": base_sha,
              "patch_digest": patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])}
    work = Path(tempfile.mkdtemp(prefix="aios-oracle-"))
    os.chmod(work, 0o755)
    try:
        base, cand = prepare_trees(repo, base_sha, files, work)
        worker_dir = work / "worker"
        install_worker_files(worker_dir)
        scratch = work / "scratch"
        scratch.mkdir(mode=0o711)
        run_nonce = secrets.token_hex(32)
        session_key = secrets.token_bytes(32)
        oracle = subprocess.run(
            _spawn_python("independent_oracle", "oracle_main"),
            input=json.dumps({"session_key": session_key.hex(), "run_nonce": run_nonce, "python": sys.executable,
                              "worker_dir": str(worker_dir), "base_tree_dir": str(base),
                              "candidate_tree_dir": str(cand), "scratch": str(scratch),
                              "timeout": timeout, "tested": tested, "mode": mode, "repo": str(repo),
                              "hide_paths": [os.path.realpath(repo)]}) + "\n",
            capture_output=True, text=True, close_fds=True)
        if oracle.returncode != 0:
            return {"oracle": None, "unknown_reason": f"oracle process failed: {oracle.stderr[-2000:]}"}
        envelope = json.loads(oracle.stdout)
        signer = subprocess.run(
            _spawn_python("attestation_signer", "signer_main", uid=signer_uid),
            input=json.dumps({"session_key": session_key.hex(), "run_nonce": run_nonce, "repository": repository,
                              "run_id": run_id, "base_sha": base_sha, "repo": repo,
                              "proposal_paths": list(proposal_paths), "key_path": signer_key_path,
                              "state_dir": signer_state_dir, "key_custody": key_custody, "now": now,
                              "envelope": envelope}) + "\n",
            capture_output=True, text=True, close_fds=True)
        reply = json.loads(signer.stdout) if signer.stdout.strip() else {"refused": signer.stderr[-2000:]}
        out = {"oracle": envelope["result"]}
        if "attestation" in reply:
            out["attestation"] = reply["attestation"]
        else:
            out["unknown_reason"] = reply.get("refused", "signer refused")
        return out
    finally:
        for dirpath, dirnames, _ in os.walk(work):
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if not os.path.islink(p):
                    os.chmod(p, stat.S_IRWXU)
        os.chmod(work, stat.S_IRWXU)
        shutil.rmtree(work, ignore_errors=True)


__all__ = ["BLACKBOX_RESULT_SCHEMA", "BLACKBOX_WORKER_POLICY", "blackbox_worker_command", "bounded_run",
           "evaluate_blackbox_case", "run_blackbox_case", "run_blackbox_oracle",
           "ORACLE_IDENTITY", "ORACLE_RESULT_SCHEMA", "ENVELOPE_TYPE", "OracleError", "evaluate_worker",
           "parse_channel", "run_oracle", "run_worker", "run_independent_attested_tests", "mac",
           "install_worker_files", "prepare_trees", "WORKER_UID", "DEFAULT_SIGNER_UID"]
