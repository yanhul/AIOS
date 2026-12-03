"""Independent completion oracle (F7) and orchestration of the F6 signing boundary.

Trust model after the F7-AUDIT-01..06 remediation (docs/SECURITY_L5_F3_F4_F6_F7.md,
"F7-AUDIT remediation: trust boundaries"):

* orchestrator (runner UID, trusted computing base): validates identities,
  prepares read-only runner-owned trees in a pinned run root, launches every
  other process through the sandbox supervisor (``sudo -n`` when not root),
  captures each worker's raw response bytes and the supervisor's status, and
  relays them. It never imports candidate code and never interprets a worker
  verdict. It CAN fabricate everything below it: it is trusted, not attested.
* sandbox supervisor (root, trusted, ``core/sandbox_supervisor.py``): builds and
  verifies one isolated process (credentials, namespaces, cgroup) and proves
  that no descendant survives.
* worker (worker UID, default 65534): candidate code, in a pivot_root sandbox
  with no host filesystem, no network, hard resource limits.
* oracle (oracle UID, default 61001): in the SAME kind of sandbox (no host
  filesystem: it cannot even name the signer key or ledger; no network; no
  secret). It parses the raw worker bytes it is handed and evaluates them.
  It holds no key and no shared secret; its output is a CLAIM.
* signer (signer UID, default 61002): supervisor ``host`` mode (verified
  credentials, no_new_privs, own cgroup/PID/net namespaces, host files under
  DAC). Holds the Ed25519 key and ledger. Recomputes every fact it can from
  trusted inputs: contracts from git objects, raw worker bytes it re-parses
  itself (so a compromised oracle cannot substitute an observation), the patch
  from the proposals. Its statement says ``execution_attestation =
  RUNNER_CLAIM_NOT_INDEPENDENTLY_ATTESTED``: nothing in this pipeline proves
  that the candidate actually executed to produce the observed bytes.

There is no MAC between oracle and signer any more (F7-AUDIT-01): with a shared
session key the oracle could forge "authenticated" envelopes. The oracle's
result reaches the signer only through the orchestrator's pipe; the signer
treats it as an untrusted claim and cross-checks it against the raw bytes.

Pytest mode keeps ``verdict_provenance = CANDIDATE_INTERPRETER``: its verdict is
computed inside the candidate interpreter, so it can never verify as PASS.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Mapping, Sequence

from .mutation import canonical_json
from . import blackbox_contract as bc
from . import run_cleanup as rc
from . import sandbox_identity as sid
from . import trusted_test_evidence as tte
from . import worker_sandbox as ws

WORKER_UID = sid.DEFAULT_WORKER_UID
DEFAULT_ORACLE_UID = sid.DEFAULT_ORACLE_UID
DEFAULT_SIGNER_UID = sid.DEFAULT_SIGNER_UID
ORACLE_RESULT_SCHEMA = "aios.independent-oracle-result/v2"
BLACKBOX_RESULT_SCHEMA = "aios.blackbox-oracle-result/v2"
ENVELOPE_TYPE = "AIOS_ORACLE_RESULT_CLAIM"
EXECUTION_ATTESTATION = tte.EXECUTION_ATTESTATION_RUNNER_CLAIM
REPORTER_MODULE = "aios_oracle_worker_reporter"
WORKER_BOOTSTRAP = "aios_oracle_worker_bootstrap.py"
ORACLE_ISOLATION = tte.ORACLE_ISOLATION_REQUIRED
MAX_CHANNEL_BYTES = 4 * 1024 * 1024
MAX_WORKER_STDERR = 1024 * 1024
MAX_ORACLE_OUTPUT = 64 * 1024 * 1024
TRUSTED_CODE_ROOT = str(Path(__file__).resolve().parent.parent)
TRUSTED_MOUNT = "/aios-trusted"
CAND = ws.CANDIDATE_MOUNT
STUB = ws.STUB_MOUNT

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
_CHANNEL = os.dup(1)          # report channel = the orchestrator's stdout pipe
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


def _source(name: str) -> str:
    return Path(__file__).with_name(name).read_bytes().decode("utf-8")


ORACLE_IDENTITY = hashlib.sha256(canonical_json({
    "reporter": REPORTER_SOURCE, "bootstrap": WORKER_BOOTSTRAP_SOURCE, "blackbox_stub": bc.WORKER_STUB_SOURCE,
    "blackbox_contract": _source("blackbox_contract.py"), "oracle": _source("independent_oracle.py"),
    "sandbox_supervisor": _source("sandbox_supervisor.py"), "worker_sandbox": _source("worker_sandbox.py"),
}).encode("utf-8")).hexdigest()

WORKER_POLICY = {"sandbox": ws.SANDBOX_POLICY, "python_flags": "-I", "one_worker_per_test": True}
BLACKBOX_WORKER_POLICY = {**WORKER_POLICY, "expected_outcomes": "NOT_MOUNTED_IN_WORKER"}


class OracleError(tte.TestEvidenceUnknown):
    """Oracle protocol could not establish completion: UNKNOWN."""


def install_worker_files(directory) -> None:
    os.makedirs(directory, mode=0o755, exist_ok=True)
    for name, source in ((REPORTER_MODULE + ".py", REPORTER_SOURCE), (WORKER_BOOTSTRAP, WORKER_BOOTSTRAP_SOURCE),
                         (bc.WORKER_STUB, bc.WORKER_STUB_SOURCE)):
        path = os.path.join(directory, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(source)
        os.chmod(path, 0o444)
    os.chmod(directory, 0o555)


# --- raw worker runs (orchestrator side) ---------------------------------------

def _stage(parent) -> str:
    return tempfile.mkdtemp(prefix="stage-", dir=parent)


def sandbox_run(*, parent, uid: int, binds, argv_tail, stdin_bytes: bytes, max_stdout: int, timeout: float,
                cwd: str = "/", rootfs: str = "sandbox", limits=None, lease_token: str | None = None,
                python: str | None = None) -> dict:
    if rootfs != "sandbox":  # Round 4: host mode exists only as spawn_signer (policy signer)
        raise sid.IdentityRefusal("sandbox_run launches sandboxed workers only; host mode is reserved for the signer")
    if rootfs == "sandbox":
        # F7-02 execution boundary for worker/oracle processes: the UID must have been consumed by THIS
        # run's lease token (single-use leases; no caller-chosen, shared or reused UID). The signer (host
        # mode) runs under the key-custody identity, validated separately by the signer itself.
        p = _isolation_cli("--assert-consumed", str(uid), str(lease_token))
        if p.returncode != 0:
            raise sid.IdentityRefusal(f"sandbox UID {uid!r} not leased to this run: {p.stderr.strip()[-200:]}")
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=uid, stage_dir=_stage(parent), binds=binds,
                          argv_tail=argv_tail, timeout=timeout, python=python, limits=limits,
                          stderr_max=MAX_WORKER_STDERR, rootfs=rootfs, cwd=cwd,
                          lease_token=lease_token if rootfs == "sandbox" else None)
    return ws.run_sandboxed(cfg, stdin_bytes=stdin_bytes, max_stdout=max_stdout)


def run_worker(python, worker_dir, tree, scratch, pytest_args, timeout, *, worker_uid: int, lease_token: str) -> dict:
    """One pytest-mode worker (candidate interpreter computes the verdict: CANDIDATE provenance)."""
    nonce = secrets.token_hex(32)
    run = sandbox_run(parent=scratch, uid=worker_uid, binds=[[tree, CAND], [worker_dir, STUB]],
                      argv_tail=[f"{STUB}/{WORKER_BOOTSTRAP}", CAND, "--", "-q", "-p", REPORTER_MODULE,
                                 "-p", "no:cacheprovider", "--rootdir", CAND, *pytest_args],
                      stdin_bytes=(nonce + "\n").encode(), max_stdout=MAX_CHANNEL_BYTES, timeout=timeout, cwd=CAND,
                      lease_token=lease_token, python=python)
    run["nonce"] = nonce
    return run


def run_blackbox_case(request: Mapping, case: Mapping) -> dict:
    """One black-box worker. Returns the raw run (bytes + verified sandbox status) and its nonce."""
    nonce = secrets.token_hex(32)
    run = sandbox_run(parent=request["scratch"], uid=request["worker_uid"],
                      binds=[[request["candidate_tree_dir"], CAND], [request["worker_dir"], STUB]],
                      argv_tail=[f"{STUB}/{bc.WORKER_STUB}", CAND],
                      stdin_bytes=bc.worker_request(case, nonce), max_stdout=bc.MAX_RESPONSE_BYTES,
                      timeout=float(request.get("timeout", 300)), cwd=CAND, lease_token=request["lease_token"])
    run["nonce"] = nonce
    return run


_RAW_KEYS = ("nonce", "returncode", "timed_out", "oversized", "writers_survived", "isolated",
             "isolation_reasons", "stderr_sha256", "limits_hit", "exit_signal")


def encode_run(run: Mapping, **ids) -> dict:
    """JSON form of a raw run for the oracle and the signer (channel bytes base64)."""
    return {**ids, **{k: run[k] for k in _RAW_KEYS}, "channel_b64": base64.b64encode(run["channel"]).decode()}


def decode_run(enc: Mapping) -> dict:
    if not isinstance(enc, Mapping) or not isinstance(enc.get("channel_b64"), str):
        raise OracleError("raw run record is malformed")
    run = {k: enc.get(k) for k in _RAW_KEYS}
    try:
        run["channel"] = base64.b64decode(enc["channel_b64"], validate=True)
    except ValueError as exc:
        raise OracleError("raw run channel is not base64") from exc
    return run


# --- pure evaluation (oracle side; re-run by the signer) ------------------------

def _isolation_reasons(run: Mapping) -> list[str]:
    if run.get("isolated") is not True:
        return ["worker sandbox was not established and verified: "
                + "; ".join(str(r) for r in (run.get("isolation_reasons") or ["no status"]))]
    return []


def _stderr_sha(run: Mapping) -> str:
    if isinstance(run.get("stderr"), (bytes, bytearray)):
        return hashlib.sha256(run["stderr"]).hexdigest()
    value = run.get("stderr_sha256")
    return value if isinstance(value, str) and len(value) == 64 else "0" * 64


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
    """Per-worker verdict from supervisor-observed termination plus a strictly valid channel."""
    reasons = _isolation_reasons(run)
    out = {"nodeid": expected_nodeid, "verdict": "UNKNOWN", "reasons": reasons,
           "channel_sha256": hashlib.sha256(run["channel"]).hexdigest(), "stderr_sha256": _stderr_sha(run)}
    rc_ = run["returncode"]
    if run["timed_out"]:
        reasons.append("worker timed out")
    elif rc_ is None or rc_ < 0:
        reasons.append(f"worker terminated abnormally: {rc_}")
    if run.get("oversized"):
        reasons.append("worker output exceeds size limit")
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
    if not isinstance(exitstatus, int) or isinstance(exitstatus, bool) or exitstatus != rc_:
        reasons.append(f"worker exit {rc_} differs from reported session status {exitstatus}")
        return out
    if expected_nodeid is None:  # inventory collection
        if rc_ != 0 or not isinstance(collected, list) or not collected \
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


def evaluate_blackbox_case(case: Mapping, run: Mapping, nonce: str) -> dict:
    """Trusted per-case evaluation. The worker contributes one observation, never a verdict."""
    reasons = _isolation_reasons(run)
    out = {"case_id": case["case_id"], "verdict": "UNKNOWN", "reasons": reasons, "observation": None,
           "channel_sha256": hashlib.sha256(run["channel"]).hexdigest(), "stderr_sha256": _stderr_sha(run)}
    if run.get("oversized"):
        reasons.append("worker output exceeds size limit")
    if run.get("timed_out"):
        reasons.append("worker timed out")
    if run.get("writers_survived"):
        reasons.append("worker descendants were not proven terminated")
    if not reasons and run.get("returncode") != 0:
        reasons.append(f"worker did not exit cleanly ({run.get('returncode')}); its observation is not accepted")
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


def _oracle_header(request: Mapping, schema: str, policy: Mapping) -> dict:
    return {"schema": schema, "run_nonce": request["run_nonce"],
            "oracle": {"identity": ORACLE_IDENTITY, "uid": os.geteuid(), "isolation": ORACLE_ISOLATION,
                       "verdict_engine": "TRUSTED_ORACLE_INTERPRETER"},
            "worker": {**policy, "uid": int(request["worker_uid"])},
            "tested": dict(request["tested"])}


def evaluate_pytest_runs(request: Mapping) -> dict:
    """Pytest-mode oracle core over raw runs (inventory run + one run per collected node id)."""
    result = {**_oracle_header(request, ORACLE_RESULT_SCHEMA, WORKER_POLICY),
              "verdict_provenance": tte.VERDICT_PROVENANCE_CANDIDATE,
              "inventory": [], "tests": [], "status": "INCOMPLETE", "verdict": "UNKNOWN", "reasons": []}
    inv = evaluate_worker(request["inventory_run"], None)
    result["reasons"].extend(inv["reasons"])
    if inv["verdict"] != "COLLECTED":
        return result
    result["inventory"] = inv["nodeids"]
    runs = request["test_runs"]
    if [r.get("nodeid") for r in runs] != inv["nodeids"]:
        result["reasons"].append("worker runs do not match the collected inventory")
        return result
    for entry in runs:
        result["tests"].append(evaluate_worker(entry["run"], entry["nodeid"]))
    verdicts = [t["verdict"] for t in result["tests"]]
    if "UNKNOWN" in verdicts:
        result["reasons"].append("at least one trusted test has no independently established outcome")
        return result
    result["status"] = "COMPLETE"
    result["verdict"] = "FAIL" if "FAIL" in verdicts else "PASS"
    return result


def evaluate_blackbox_runs(request: Mapping) -> dict:
    """Black-box oracle core over raw runs. ``contracts`` come from git objects of the tested base."""
    contracts = request["contracts"]
    result = {**_oracle_header(request, BLACKBOX_RESULT_SCHEMA, BLACKBOX_WORKER_POLICY),
              "verdict_provenance": tte.VERDICT_PROVENANCE_REQUIRED,
              "contract_digest": contracts.get("digest"), "test_inventory_digest": None,
              "inventory": [], "cases": [], "white_box": [], "status": "INCOMPLETE", "verdict": "UNKNOWN",
              "reasons": list(request.get("load_errors") or [])}
    if result["reasons"]:
        return result
    inventory = contracts["inventory"]
    result["test_inventory_digest"] = inventory["digest"]
    result["inventory"] = [c["case_id"] for c in contracts["cases"]]
    # White-box (pytest) tests import candidate code in-process: UNKNOWN, never PASS.
    result["white_box"] = [{"test": t, "verdict": "UNKNOWN", "reason": bc.WHITE_BOX_REASON}
                           for t in inventory["unknown_tests"]]
    runs = request["runs"]
    if [r.get("case_id") for r in runs] != result["inventory"]:
        result["reasons"].append("worker runs do not match the contract inventory")
        return result
    for case, entry in zip(contracts["cases"], runs):
        result["cases"].append(evaluate_blackbox_case(case, entry["run"], entry["run"]["nonce"]))
    verdicts = [c["verdict"] for c in result["cases"]]
    if not verdicts:
        result["reasons"].append("base commit defines no black-box contracts")
    if "UNKNOWN" in verdicts:
        result["reasons"].append("at least one contract case has no independently established outcome")
    if result["white_box"]:
        result["reasons"].append(f"{len(result['white_box'])} test(s) are white-box or security-critical "
                                 "without a black-box contract: UNKNOWN")
    if "FAIL" in verdicts:
        result["verdict"] = "FAIL"  # sound: an evaluated expectation did not hold
    elif not result["reasons"]:
        result["verdict"] = "PASS"
    if not result["reasons"]:
        result["status"] = "COMPLETE"
    return result


def oracle_main() -> int:
    """Entry point of the oracle process (oracle UID, inside its own sandbox). stdin: one JSON request."""
    request = json.loads(sys.stdin.buffer.read())
    if request.get("mode") == "blackbox":
        for entry in request["runs"]:
            entry["run"] = decode_run(entry["run"])
        result = evaluate_blackbox_runs(request)
    else:
        request["inventory_run"] = decode_run(request["inventory_run"])
        for entry in request["test_runs"]:
            entry["run"] = decode_run(entry["run"])
        result = evaluate_pytest_runs(request)
    os.write(1, (json.dumps({"type": ENVELOPE_TYPE, "result": result}, sort_keys=True) + "\n").encode("utf-8"))
    return 0


# --- in-process conveniences (tests; the production path is run_independent_attested_tests) ---

def run_oracle(request: Mapping) -> dict:
    """Run pytest-mode workers (sandboxed) and evaluate them in THIS process."""
    timeout = float(request.get("timeout", 300))
    args = (request["python"], request["worker_dir"])
    uid, tok = request["worker_uid"], request["lease_token"]
    inv_run = run_worker(*args, request["base_tree_dir"], request["scratch"], ["--collect-only"], timeout,
                         worker_uid=uid, lease_token=tok)
    inv = evaluate_worker(inv_run, None)
    runs = [{"nodeid": n, "run": run_worker(*args, request["candidate_tree_dir"], request["scratch"], [n], timeout,
                                            worker_uid=uid, lease_token=tok)}
            for n in inv.get("nodeids", [])]
    return evaluate_pytest_runs({**request, "inventory_run": inv_run, "test_runs": runs})


def run_blackbox_oracle(request: Mapping) -> dict:
    """Run black-box workers (sandboxed) and evaluate them in THIS process."""
    try:
        contracts = bc.load_from_git(request["repo"], request["tested"]["base_sha"])
    except bc.ContractError as exc:
        return evaluate_blackbox_runs({**request, "contracts": {}, "runs": [],
                                       "load_errors": [f"contracts could not be loaded: {exc}"]})
    runs = [{"case_id": c["case_id"], "run": run_blackbox_case(request, c)} for c in contracts["cases"]]
    return evaluate_blackbox_runs({**request, "contracts": contracts, "runs": runs})


# --- orchestrator ------------------------------------------------------------

def _readonly_tree(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        for name in filenames:
            os.chmod(os.path.join(dirpath, name), 0o444)
        os.chmod(dirpath, 0o555)


def prepare_trees(repo: str, base_sha: str, files: Mapping[str, str], work: Path) -> tuple[Path, Path]:
    base, cand = work / "base", work / "candidate"
    archive = work / "base.tar"
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(work),
           "GIT_NO_REPLACE_OBJECTS": "1"}  # F7-RT-04: the executed tree is the base commit's own tree
    with archive.open("wb") as fh:
        subprocess_run(["git", "--no-replace-objects", "-c", "safe.directory=*", "-C", repo, "archive",
                        "--format=tar", base_sha],
                       stdout=fh, env=env)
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


def subprocess_run(cmd, **kw):
    import subprocess
    return subprocess.run(cmd, check=True, **kw)


ORACLE_LIMITS = {"memory_bytes": 1024 * 1024 * 1024, "address_space_bytes": 4 * 1024 * 1024 * 1024, "pids": 8,
                 "nofile": 64, "fsize_bytes": 1024 * 1024}
SIGNER_LIMITS = {"memory_bytes": 512 * 1024 * 1024, "address_space_bytes": 4 * 1024 * 1024 * 1024, "pids": 32,
                 "nofile": 256, "fsize_bytes": 1024 * 1024}
ORACLE_BINDS = [[os.path.join(TRUSTED_CODE_ROOT, "core"), TRUSTED_MOUNT + "/core"]]  # nothing else is visible
_ENTRY = "import sys; sys.path.append({root!r}); from core.{module} import {func}; raise SystemExit({func}())"


def spawn_oracle(parent, ids: sid.Identities, request: Mapping, timeout: float, *, lease_token: str) -> dict:
    """Oracle process: oracle UID, own sandbox, only the trusted ``core`` package mounted."""
    run = sandbox_run(parent=parent, uid=ids.oracle_uid, binds=ORACLE_BINDS,
                      argv_tail=["-c", _ENTRY.format(root=TRUSTED_MOUNT, module="independent_oracle",
                                                     func="oracle_main")],
                      stdin_bytes=json.dumps(request).encode("utf-8"), max_stdout=MAX_ORACLE_OUTPUT,
                      timeout=timeout, limits=ORACLE_LIMITS, lease_token=lease_token)
    if not run["isolated"] or run["returncode"] != 0:
        raise OracleError("oracle process failed or was not isolated: "
                          f"rc={run['returncode']} {run['isolation_reasons']}")
    try:
        return json.loads(run["channel"])
    except ValueError as exc:
        raise OracleError("oracle output is not JSON") from exc


def spawn_signer(parent, ids: sid.Identities, request: Mapping, timeout: float = 300) -> dict:
    """Signer process: supervisor host mode, exactly as the root-owned signer policy defines it."""
    try:
        cfg = ws.build_signer_config(run_token=ws.new_run_token(), stage_dir=_stage(parent), timeout=timeout,
                                     limits=SIGNER_LIMITS, stderr_max=MAX_WORKER_STDERR)
    except ws.SandboxUnavailable as exc:
        return {"refused": f"signer process was not started: {exc}"}
    if cfg["worker_uid"] != ids.signer_uid:
        return {"refused": f"signer UID {ids.signer_uid!r} is not the policy signer identity"}
    run = ws.run_sandboxed(cfg, stdin_bytes=json.dumps(request).encode("utf-8"), max_stdout=16 * 1024 * 1024)
    if not run["isolated"]:
        return {"refused": f"signer process was not isolated: {run['isolation_reasons']}"}
    try:
        reply = json.loads(run["channel"]) if run["channel"].strip() else None
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        return {"refused": f"signer produced no reply (rc={run['returncode']}, signal={run['exit_signal']})"}
    return reply


def _identity_prerequisites(ids: sid.Identities, repo: str, key_path: str, state_dir: str) -> None:
    """BLOCKED unless identities are separated and nothing trusted is writable by oracle/worker/signer."""
    sid.validate_identities(ids)
    sid.check_not_writable_by([os.path.join(TRUSTED_CODE_ROOT, "core")], ids.as_dict().values(),
                              what="trusted code")
    for name in sorted(os.listdir(os.path.join(TRUSTED_CODE_ROOT, "core"))):
        if name.endswith(".py"):
            sid.check_not_writable_by([os.path.join(TRUSTED_CODE_ROOT, "core", name)], ids.as_dict().values(),
                                      what="trusted code")
    sid.check_not_writable_by([os.path.join(repo, ".git")], ids.as_dict().values(), what="trusted repository")
    for path in (os.path.dirname(os.path.abspath(key_path)), os.path.dirname(os.path.abspath(state_dir))):
        parent = os.path.dirname(path)  # the signer-private directory itself may be unreadable to us
        sid.check_not_writable_by([parent], [ids.oracle_uid, ids.worker_uid], what="signer material location")


def _isolation_cli(*args: str) -> subprocess.CompletedProcess:
    import subprocess
    from . import run_isolation
    prefix = [] if os.geteuid() == 0 else ["sudo", "-n"]
    return subprocess.run(prefix + [sys.executable, "-I", run_isolation.__file__, *args], capture_output=True, text=True)


def _run_uids(worker_uid, oracle_uid, uid_lease_owner=None) -> tuple[int, int, str]:
    """(worker, oracle, lease token) for one run. Fresh leases are taken for this run's token by default;
    explicit UIDs are accepted only together with the token they were leased to (``uid_lease_owner``).
    Each lease is consumed here, once (atomic). Anything else is IdentityRefusal (BLOCKED)."""
    explicit = [u for u in (worker_uid, oracle_uid) if u is not None]
    if explicit and uid_lease_owner is None:
        raise sid.IdentityRefusal("explicit run UIDs require the lease owner token they were leased to")
    token = uid_lease_owner or secrets.token_hex(16)
    missing = [u for u in (worker_uid, oracle_uid) if u is None]
    leased = []
    if missing:
        p = _isolation_cli("--lease", str(len(missing)), token)
        if p.returncode != 0:
            raise sid.IdentityRefusal(f"cannot lease run UIDs: {p.stderr.strip()[-200:]}")
        leased = json.loads(p.stdout)
    out = []
    for given in (worker_uid, oracle_uid):
        uid = leased.pop(0) if given is None else given
        ok = isinstance(uid, int) and not isinstance(uid, bool)
        p = _isolation_cli("--consume", str(uid), token) if ok else None
        if p is None or p.returncode != 0:
            reason = p.stderr.strip()[-200:] if p is not None else f"UID {uid!r} is not an integer"
            raise sid.IdentityRefusal(f"run UID {uid!r} refused: {reason}")
        out.append(uid)
    return out[0], out[1], token


def run_independent_attested_tests(*, repo: str, repository: str, run_id: int, base_sha: str,
                                   proposal_paths: Sequence[str], signer_key_path: str, signer_state_dir: str,
                                   signer_uid: int = DEFAULT_SIGNER_UID, oracle_uid: int | None = None,
                                   worker_uid: int | None = None, key_custody: str,
                                   timeout: float = 300, now: float | None = None, mode: str = "blackbox",
                                   uid_lease_owner: str | None = None,
                                   blocker_dir: str | None = None, work_parent: str | None = None,
                                   _after_workers=None) -> dict:
    """Orchestrate workers, oracle and signer. Returns a dict with ``oracle``, ``cleanup`` and either
    ``attestation``, ``unknown_reason`` or ``blocked_reason`` (an unmet security prerequisite)."""
    from .repair_reconcile import patch_digest
    if mode not in ("pytest", "blackbox"):
        raise OracleError("unknown oracle mode")
    # F7-02: worker and oracle UIDs are dedicated to this run: freshly leased (atomic, never reused) by
    # default; an explicitly supplied UID is accepted only if it is an unused lease (single use). Same-UID
    # processes of concurrent runs share per-UID kernel state (RLIMIT_NPROC, keyrings, quotas).
    try:
        worker_uid, oracle_uid, lease_token = _run_uids(worker_uid, oracle_uid, uid_lease_owner)
    except sid.IdentityRefusal as exc:
        return {"oracle": None, "blocked_reason": str(exc), "cleanup": None,
                "identities": {"oracle_uid": oracle_uid, "signer_uid": signer_uid, "worker_uid": worker_uid}}
    ids = sid.Identities(oracle_uid=oracle_uid, signer_uid=signer_uid, worker_uid=worker_uid)
    try:
        _identity_prerequisites(ids, repo, signer_key_path, signer_state_dir)
        workspace = rc.RunWorkspace(parent=work_parent, blocker_dir=blocker_dir)
    except (sid.IdentityRefusal, rc.CleanupBlocked) as exc:
        return {"oracle": None, "blocked_reason": str(exc), "cleanup": None, "identities": ids.as_dict()}
    out: dict = {"oracle": None, "identities": ids.as_dict()}
    try:
        files: dict[str, str] = {}
        for path in proposal_paths:
            for item in json.loads(Path(path).read_text(encoding="utf-8")).get("files", []):
                files[item["path"]] = item["content"]
        tested = {"base_sha": base_sha,
                  "patch_digest": patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])}
        work = Path(workspace.path)
        run_nonce = secrets.token_hex(32)
        signer_base = {"run_nonce": run_nonce, "repository": repository, "run_id": run_id, "base_sha": base_sha,
                       "repo": str(repo), "proposal_paths": [os.path.abspath(p) for p in proposal_paths],
                       "key_path": signer_key_path, "state_dir": signer_state_dir, "key_custody": key_custody,
                       "now": now, "identities": ids.as_dict()}
        # Signer prerequisites (key/ledger ownership, permissions, aliasing) BEFORE any candidate code runs.
        pre = spawn_signer(work, ids, {**signer_base, "preflight": True}, timeout=60)
        if pre.get("preflight") != "OK":
            out["blocked_reason"] = f"signer preflight refused: {pre.get('refused', pre)}"
            return out
        base, cand = prepare_trees(repo, base_sha, files, work)
        worker_dir = work / "worker"
        install_worker_files(worker_dir)
        common = {"run_nonce": run_nonce, "tested": tested, "worker_uid": worker_uid, "mode": mode}
        if mode == "blackbox":
            try:
                contracts = bc.load_from_git(repo, base_sha)
                load_errors = []
            except bc.ContractError as exc:
                contracts, load_errors = {"cases": [], "digest": None}, [f"contracts could not be loaded: {exc}"]
            req = {"candidate_tree_dir": str(cand), "worker_dir": str(worker_dir), "scratch": str(work),
                   "timeout": timeout, "worker_uid": worker_uid, "lease_token": lease_token}
            raw = [{"case_id": c["case_id"], "run": run_blackbox_case(req, c)} for c in contracts["cases"]]
            if _after_workers:
                _after_workers(work)
            encoded = [{"case_id": r["case_id"], "run": encode_run(r["run"])} for r in raw]
            oracle_req = {**common, "contracts": contracts, "runs": encoded, "load_errors": load_errors}
        else:
            inv_run = run_worker(sys.executable, str(worker_dir), str(base), str(work), ["--collect-only"],
                                 timeout, worker_uid=worker_uid, lease_token=lease_token)
            inv = evaluate_worker(inv_run, None)  # only to learn which node ids to dispatch
            test_runs = [{"nodeid": n, "run": run_worker(sys.executable, str(worker_dir), str(cand), str(work),
                                                         [n], timeout, worker_uid=worker_uid,
                                                         lease_token=lease_token)}
                         for n in inv.get("nodeids", [])]
            if _after_workers:
                _after_workers(work)
            encoded = [{"nodeid": r["nodeid"], "run": encode_run(r["run"])} for r in test_runs]
            oracle_req = {**common, "inventory_run": encode_run(inv_run), "test_runs": encoded}
        try:
            envelope = spawn_oracle(work, ids, oracle_req, timeout=max(120.0, timeout), lease_token=lease_token)
        except OracleError as exc:
            out["unknown_reason"] = str(exc)
            return out
        out["oracle"] = envelope.get("result") if isinstance(envelope, dict) else None
        reply = spawn_signer(work, ids, {**signer_base, "mode": mode, "envelope": envelope,
                                         "raw_runs": oracle_req.get("runs") or {
                                             "inventory_run": oracle_req.get("inventory_run"),
                                             "test_runs": oracle_req.get("test_runs")}})
        if "attestation" in reply:
            out["attestation"] = reply["attestation"]
        else:
            out["unknown_reason"] = reply.get("refused", "signer refused")
        return out
    except OracleError as exc:
        out["unknown_reason"] = str(exc)
        return out
    finally:
        report = workspace.cleanup()
        out["cleanup"] = report
        if not report["clean"]:
            # Residue may hold candidate data: the run is UNKNOWN and further runs are BLOCKED.
            out.pop("attestation", None)
            out["unknown_reason"] = f"run cleanup not verified: {report.get('errors') or report.get('foreign')}"


__all__ = ["BLACKBOX_RESULT_SCHEMA", "BLACKBOX_WORKER_POLICY", "DEFAULT_ORACLE_UID", "DEFAULT_SIGNER_UID",
           "ENVELOPE_TYPE", "EXECUTION_ATTESTATION", "ORACLE_BINDS", "ORACLE_LIMITS", "SIGNER_LIMITS", "ORACLE_IDENTITY", "ORACLE_RESULT_SCHEMA", "OracleError",
           "TRUSTED_CODE_ROOT", "WORKER_POLICY", "WORKER_UID", "decode_run", "encode_run", "evaluate_blackbox_case",
           "evaluate_blackbox_runs", "evaluate_pytest_runs", "evaluate_worker", "install_worker_files",
           "oracle_main", "parse_channel", "prepare_trees", "run_blackbox_case", "run_blackbox_oracle",
           "run_independent_attested_tests", "run_oracle", "run_worker", "sandbox_run", "spawn_oracle",
           "spawn_signer"]
