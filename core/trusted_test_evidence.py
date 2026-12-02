"""Trusted test evidence: completion oracle (F7) and runner attestation (F6).

Trust model
-----------
* Candidate-controlled: every byte written by the candidate patch and by the
  test process (stdout/stderr, JUnit XML, files, exit code, result JSON).
* Trusted runner: base-revision AIOS code that launches the test process in an
  OS sandbox (different UID, PID/network namespaces) and holds an Ed25519
  private key the sandboxed UID cannot read.
* Verifier (reconciliation / promotion): holds only the runner PUBLIC key
  (``AIOS_TEST_RUNNER_ED25519_KEYRING``) and never trusts unsigned fields.

Completion oracle (F7): a trusted pytest plugin, loaded from a runner-owned
directory ahead of the candidate tree, streams nonce-tagged lifecycle records
(start, collected inventory, per-test reports, session finish) to a dup of the
original stderr. The nonce reaches the plugin over stdin and is consumed before
candidate code is imported, so neither the environment nor /proc exposes it.
The runner, outside the test process, requires: exactly one start/collected/
finish record in order; a collected inventory that contains the trusted base
inventory; a terminal outcome for every collected test; finish counts that
match the reports; a process exit status equal to the reported session status;
JUnit totals that agree; no timeout and no signal. Anything else is UNKNOWN.
PASS is never inferred from exit code zero.

F7 boundary (PR #184 independent audit): candidate code runs in the SAME
interpreter as the plugin and pytest. It can register hook wrappers through
the live ``Config`` object, rebind ``_emit`` in the oracle module, or rewrite
reports before they are emitted, producing a fully consistent forged
lifecycle (records, JUnit, exit status). That is not "targeted memory
introspection"; it is a few lines of ordinary Python. Therefore the in-process
oracle is NOT a trust boundary: it is a crash/truncation detector only.

Enforced consequence: the runner records ``oracle_isolation`` =
``IN_PROCESS_WITH_CANDIDATE`` and never signs a PASS, and the verifier refuses
any statement that does not attest ``oracle_isolation`` =
``INDEPENDENT_PROCESS``. No runner in this repository can make that claim, so
trusted test status stays UNKNOWN (F7 BLOCKED) until an oracle that observes
test outcomes from outside the candidate interpreter exists.

Defence in depth that IS enforced here: the test interpreter starts in
isolated mode (``python -I``) through a runner-owned bootstrap, so a candidate
cannot shadow ``pytest``/stdlib/the oracle via ``PYTHONPATH``, cannot run
``sitecustomize``/``usercustomize`` before the oracle, and the candidate tree
is appended to ``sys.path`` only after pytest and the oracle are imported.
Every pytest configuration file name is a protected path.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import time
import xml.etree.ElementTree as ET
from typing import Iterable, Mapping, Sequence

from .mutation import TransitionError, canonical_json

ORACLE_MODULE = "aios_trusted_completion_oracle"
ORACLE_TAG = "\x1eAIOS-ORACLE"
TRUSTED_TEST_COMMAND = ("python", "-m", "pytest", "-q")
ATTESTATION_SCHEMA = "aios.trusted-test-attestation/v1"
ATTESTATION_TYPE = "TRUSTED_TEST_ATTESTATION_ED25519"
TEST_RUNNER_KEYRING_ENV = "AIOS_TEST_RUNNER_ED25519_KEYRING"
TEST_RUNNER_KEY_PATH_ENV = "AIOS_TEST_RUNNER_ED25519_KEY_PATH"
MAX_ATTESTATION_TTL_SECONDS = 6 * 3600
CLOCK_SKEW_SECONDS = 60
ATTESTATION_LEDGER_DIR = "test_attestations"
_ATTESTATION_ID = re.compile(r"TA-[0-9a-f]{32}\Z")
_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
_SHA40 = re.compile(r"[0-9a-f]{40}\Z")
_KEY_ID = re.compile(r"ed25519:[0-9a-f]{32}\Z")

PLUGIN_SOURCE = '''"""AIOS trusted completion oracle (runner-owned; never from the candidate tree)."""
import json as _json
import os as _os
import sys as _sys

_OUT = _os.dup(2)  # taken at import, before pytest capture redirects fd 2
_NONCE = _sys.stdin.readline().strip()
try:
    _sys.stdin.close()
except Exception:
    pass


def _emit(record):
    line = "%s %s %s\\n" % ("\\x1eAIOS-ORACLE", _NONCE, _json.dumps(record, sort_keys=True))
    _os.write(_OUT, line.encode("utf-8"))


def pytest_configure(config):
    _emit({"event": "start", "pid": _os.getpid()})


def pytest_collection_finish(session):
    _emit({"event": "collected", "nodeids": [item.nodeid for item in session.items]})


def pytest_runtest_logreport(report):
    if report.when == "call" or report.outcome != "passed":
        _emit({"event": "report", "nodeid": report.nodeid, "when": report.when,
               "outcome": report.outcome})


def pytest_sessionfinish(session, exitstatus):
    _emit({"event": "finish", "exitstatus": int(exitstatus),
           "testsfailed": int(session.testsfailed), "testscollected": int(session.testscollected)})
'''

PLUGIN_SHA256 = hashlib.sha256(PLUGIN_SOURCE.encode("utf-8")).hexdigest()

ORACLE_BOOTSTRAP = "aios_trusted_oracle_bootstrap.py"
ORACLE_ISOLATION_REQUIRED = "INDEPENDENT_PROCESS"
ORACLE_ISOLATION_THIS_RUNNER = "IN_PROCESS_WITH_CANDIDATE"
# Who computed each test's pass/fail verdict. A verdict computed inside an
# interpreter that executed candidate code is candidate-influenced, however
# well the oracle that collects it is isolated.
VERDICT_PROVENANCE_REQUIRED = "INDEPENDENT_OF_CANDIDATE"
VERDICT_PROVENANCE_CANDIDATE = "CANDIDATE_INTERPRETER"
KEY_CUSTODY_TEST_ONLY = "TEST_ONLY"
# F7-AUDIT-01: what a signed statement says about execution itself. Nothing in this
# repository can produce INDEPENDENTLY_ATTESTED (it would need e.g. hardware-rooted
# attestation of the worker); the verifier therefore never accepts a PASS.
EXECUTION_ATTESTATION_RUNNER_CLAIM = "RUNNER_CLAIM_NOT_INDEPENDENTLY_ATTESTED"
EXECUTION_ATTESTATION_REQUIRED = "INDEPENDENTLY_ATTESTED"

# Every file pytest or the interpreter reads as configuration / startup code.
_PROTECTED_NAMES = {"conftest.py", "pytest.ini", ".pytest.ini", "pytest.toml", ".pytest.toml",
                    "pyproject.toml", "setup.cfg", "tox.ini", "sitecustomize.py", "usercustomize.py",
                    ORACLE_MODULE + ".py", ORACLE_BOOTSTRAP}
# Top-level modules/packages that a candidate must not shadow in its tree.
_PROTECTED_TOP_LEVEL = {"pytest", "_pytest", "pluggy", "py", "iniconfig", "packaging",
                        ORACLE_MODULE, ORACLE_BOOTSTRAP[:-3]}

BOOTSTRAP_SOURCE = '''"""AIOS trusted oracle bootstrap (runner-owned; started with python -I)."""
import sys
_ARGS = sys.argv[1:]
_SEP = _ARGS.index("--")
_TREE, _PYTEST_ARGS = _ARGS[:_SEP], _ARGS[_SEP + 1:]
# python -I: no PYTHONPATH, no cwd/script dir, no user site. Put only this runner-owned
# directory first. Import pytest and the oracle BEFORE the candidate tree is reachable.
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import json, signal, xml.etree.ElementTree  # noqa: F401,E401
import pytest
import _pytest.junitxml  # noqa: F401
import aios_trusted_completion_oracle  # noqa: F401  (reads the nonce from stdin)
sys.path.extend(_TREE)  # candidate tree last: cannot shadow stdlib/site-packages
raise SystemExit(pytest.main(_PYTEST_ARGS))
'''
BOOTSTRAP_SHA256 = hashlib.sha256(BOOTSTRAP_SOURCE.encode("utf-8")).hexdigest()
# Oracle identity covers both runner-owned files that execute in the test interpreter.
PLUGIN_SHA256 = hashlib.sha256((PLUGIN_SOURCE + "\0" + BOOTSTRAP_SOURCE).encode("utf-8")).hexdigest()


class TestEvidenceUnknown(TransitionError):
    """Trusted test evidence is missing, unverifiable or incomplete: UNKNOWN, never PASS."""

class IndependentAttestationUnavailable(TestEvidenceUnknown):
    """The only remaining F7-RT-01 gate: no independent execution trust anchor is configured."""
    reason_code = "F7_RT_01_NO_INDEPENDENT_TRUST_ANCHOR"


def is_protected_test_path(path: str) -> bool:
    """Paths a candidate patch may not change: tests, test config, CI, oracle name."""
    parts = [p for p in str(path).replace("\\", "/").split("/") if p]
    if not parts:
        return True
    name = parts[-1]
    if name in _PROTECTED_NAMES or name.startswith("test_") or name.endswith("_test.py") \
            or name.endswith(".pth"):
        return True
    top = parts[0][:-3] if len(parts) == 1 and parts[0].endswith(".py") else parts[0]
    if top in _PROTECTED_TOP_LEVEL:
        return True
    return any(p in ("tests", "test", ".github") for p in parts[:-1])


def inventory_digest(nodeids: Iterable[str]) -> str:
    return hashlib.sha256(canonical_json(sorted(set(nodeids))).encode("utf-8")).hexdigest()


# --- Completion oracle (runner side, outside the test process) ---------------

def parse_oracle_records(stderr_text: str, nonce: str) -> list[dict]:
    prefix = f"{ORACLE_TAG} {nonce} "
    records = []
    for line in stderr_text.split("\n"):  # not splitlines(): it splits on \x1e
        if not line.startswith(prefix):
            continue
        try:
            record = json.loads(line[len(prefix):])
        except ValueError:
            records.append({"event": "malformed"})
            continue
        records.append(record if isinstance(record, dict) else {"event": "malformed"})
    return records


def _junit_totals(junit_xml: bytes | None):
    if not junit_xml:
        return None
    try:
        root = ET.fromstring(junit_xml)
    except ET.ParseError:
        return None
    suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
    if not suites:
        return None
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}
    for suite in suites:
        for key in totals:
            try:
                totals[key] += int(suite.get(key, "0"))
            except ValueError:
                return None
    totals["cases"] = sum(1 for suite in suites for _ in suite.iter("testcase"))
    return totals


def evaluate_completion(*, records: Sequence[Mapping], base_inventory: Iterable[str],
                        returncode: int | None, timed_out: bool,
                        junit_xml: bytes | None) -> dict:
    """Decide COMPLETE/INCOMPLETE and PASS/FAIL/UNKNOWN from out-of-process evidence."""
    reasons: list[str] = []
    base = sorted(set(base_inventory))
    result = {"status": "INCOMPLETE", "verdict": "UNKNOWN", "reasons": reasons,
              "base_inventory_count": len(base), "base_inventory_digest": inventory_digest(base),
              "collected": 0, "passed": 0, "failed": 0, "skipped": 0}
    if timed_out:
        reasons.append("test process timed out")
    if returncode is None:
        reasons.append("test process exit status unavailable")
    elif returncode < 0:
        reasons.append(f"test process terminated by signal {-returncode}")
    if not base:
        reasons.append("trusted base inventory is empty")
    events = [r.get("event") for r in records]
    if "malformed" in events:
        reasons.append("malformed oracle record")
    if events.count("start") != 1 or events[:1] != ["start"]:
        reasons.append("missing or duplicated oracle start record")
    if events.count("collected") != 1:
        reasons.append("missing or duplicated collected-inventory record")
    if events.count("finish") != 1 or events[-1:] != ["finish"]:
        reasons.append("missing finalization marker (session did not finish)")
    if reasons:
        return result

    collected_rec = next(r for r in records if r.get("event") == "collected")
    nodeids = collected_rec.get("nodeids")
    if not isinstance(nodeids, list) or not all(isinstance(x, str) for x in nodeids) \
            or len(set(nodeids)) != len(nodeids):
        reasons.append("collected inventory is malformed")
        return result
    result["collected"] = len(nodeids)
    missing = sorted(set(base) - set(nodeids))
    if missing:
        reasons.append(f"trusted base tests not collected: {missing[:5]}")
    outcomes: dict[str, str] = {}
    for rec in records:
        if rec.get("event") != "report":
            continue
        nodeid, when, outcome = rec.get("nodeid"), rec.get("when"), rec.get("outcome")
        if nodeid not in set(nodeids) or when not in ("setup", "call", "teardown") \
                or outcome not in ("passed", "failed", "skipped"):
            reasons.append("oracle report does not match collected inventory")
            break
        if outcome == "failed":
            outcomes[nodeid] = "failed"
        elif outcome == "skipped":
            if when == "call" and nodeid in base:
                reasons.append(f"trusted base test skipped at runtime: {nodeid}")
            outcomes.setdefault(nodeid, "skipped")
        else:
            outcomes.setdefault(nodeid, "passed")
    unreported = [n for n in nodeids if n not in outcomes]
    if unreported:
        reasons.append(f"tests without terminal outcome: {unreported[:5]}")
    failed = sum(1 for v in outcomes.values() if v == "failed")
    skipped = sum(1 for v in outcomes.values() if v == "skipped")
    passed = sum(1 for v in outcomes.values() if v == "passed")
    result.update(passed=passed, failed=failed, skipped=skipped)
    finish = records[-1]
    if finish.get("testscollected") != len(nodeids) or finish.get("testsfailed") != failed:
        reasons.append("finalization counts do not match per-test reports")
    exitstatus = finish.get("exitstatus")
    if returncode != exitstatus:
        reasons.append(f"process exit {returncode} differs from session status {exitstatus}")
    expected_status = 1 if failed else 0
    if exitstatus != expected_status:
        reasons.append(f"session status {exitstatus} inconsistent with {failed} failures")
    junit = _junit_totals(junit_xml)
    if junit is None:
        reasons.append("JUnit report missing or malformed")
    elif (junit["tests"] != len(nodeids) or junit["cases"] != len(nodeids)
          or junit["failures"] + junit["errors"] < failed
          or (failed == 0 and junit["failures"] + junit["errors"] != 0)):
        reasons.append("JUnit report disagrees with oracle inventory")
    if reasons:
        return result
    result["status"] = "COMPLETE"
    result["verdict"] = "FAIL" if failed else "PASS"
    return result


def install_oracle_plugin(directory) -> str:
    """Write the trusted plugin into a runner-owned directory (read-only to the test UID)."""
    os.makedirs(directory, mode=0o755, exist_ok=True)
    path = os.path.join(directory, ORACLE_MODULE + ".py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(PLUGIN_SOURCE)
    os.chmod(path, 0o644)
    boot = os.path.join(directory, ORACLE_BOOTSTRAP)
    with open(boot, "w", encoding="utf-8") as fh:
        fh.write(BOOTSTRAP_SOURCE)
    os.chmod(boot, 0o644)
    os.chmod(directory, 0o755)
    return path


MAX_CANDIDATE_OUTPUT = 32 * 1024 * 1024  # per stream; F7-02: the runner never buffers unbounded output


def _bounded_communicate(proc, stdin_bytes: bytes, timeout: float, limit: int = MAX_CANDIDATE_OUTPUT):
    """Feed stdin, read stdout/stderr keeping at most ``limit`` bytes each (the rest is drained and
    discarded), kill the process group on the deadline. Returns (out, err, timed_out, truncated)."""
    import selectors
    import signal
    import threading
    import time

    def feed():
        try:
            proc.stdin.write(stdin_bytes)
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
    threading.Thread(target=feed, daemon=True).start()
    bufs = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    sel = selectors.DefaultSelector()
    for f in bufs:
        sel.register(f, selectors.EVENT_READ)
    truncated = timed_out = False
    deadline = time.monotonic() + timeout
    while sel.get_map():
        left = deadline - time.monotonic()
        if left <= 0:
            timed_out = True
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            deadline = float("inf")  # keep draining until the pipes close
            continue
        for key, _ in sel.select(timeout=min(left, 0.5)):
            chunk = os.read(key.fileobj.fileno(), 1 << 16)
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            buf = bufs[key.fileobj]
            room = limit - len(buf)
            if room > 0:
                buf.extend(chunk[:room])
            if len(chunk) > max(room, 0):
                truncated = True
    sel.close()
    proc.wait()
    return bytes(bufs[proc.stdout]), bytes(bufs[proc.stderr]), timed_out, truncated


def run_pytest_with_oracle(launch_prefix: Sequence[str], *, python: str, cwd, env: Mapping[str, str],
                           oracle_dir, junit_path=None, extra_args: Sequence[str] = (),
                           timeout: float = 900) -> dict:
    """Launch pytest with the trusted oracle and collect out-of-process evidence."""
    import signal
    import subprocess
    import sys as _sys
    if _sys.version_info < (3, 11):
        raise TestEvidenceUnknown("completion oracle requires Python >= 3.11 (-P safe path)")
    nonce = secrets.token_hex(32)
    run_env = dict(env)
    # The candidate tree reaches the bootstrap as argv, never via PYTHONPATH
    # (python -I ignores it anyway; dropped so nothing else honours it).
    tree = [x for x in (run_env.pop("PYTHONPATH", "") or "").split(os.pathsep) if x] or [str(cwd)]
    run_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONINSPECT"):
        run_env.pop(name, None)
    # -I: isolated mode. No PYTHONPATH, no cwd on sys.path, no user site, so
    # candidate files cannot shadow pytest, the stdlib, sitecustomize or the oracle.
    boot = os.path.join(str(oracle_dir), ORACLE_BOOTSTRAP)
    args = [python, "-I", boot, *tree, "--", "-q", "-p", ORACLE_MODULE, "-p", "no:cacheprovider"]
    if junit_path is not None:
        args += ["--junitxml", str(junit_path)]
    args += list(extra_args)
    env_args = [f"{k}={v}" for k, v in sorted(run_env.items())]
    command = list(launch_prefix) + ["env", "-i", *env_args, *args]
    proc = subprocess.Popen(command, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    out, err, timed_out, truncated = _bounded_communicate(proc, (nonce + "\n").encode("utf-8"), timeout)
    stdout = out.decode("utf-8", "replace")
    stderr = err.decode("utf-8", "replace")
    junit = None
    if junit_path is not None:
        # F7-02: never follow a link the candidate may have swapped in (no check-then-open race).
        try:
            fd = os.open(junit_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            fd = None
        if fd is not None:
            import stat as _stat
            try:
                if _stat.S_ISREG(os.fstat(fd).st_mode):
                    with os.fdopen(fd, "rb") as fh:
                        fd = None
                        junit = fh.read(16 * 1024 * 1024)
            finally:
                if fd is not None:
                    os.close(fd)
    return {"returncode": None if timed_out else proc.returncode, "timed_out": timed_out,
            "output_truncated": truncated,
            "stdout": stdout, "stderr": stderr, "records": parse_oracle_records(stderr, nonce),
            "junit_xml": junit}


def collect_inventory(run: Mapping) -> list[str]:
    """Inventory from a ``--collect-only`` oracle run; UNKNOWN unless it finished cleanly."""
    records = run["records"]
    events = [r.get("event") for r in records]
    if (run["timed_out"] or run["returncode"] not in (0,) or events.count("collected") != 1
            or events[-1:] != ["finish"]):
        raise TestEvidenceUnknown("trusted base inventory collection did not complete")
    nodeids = next(r for r in records if r.get("event") == "collected").get("nodeids")
    if not isinstance(nodeids, list) or not nodeids or not all(isinstance(x, str) for x in nodeids):
        raise TestEvidenceUnknown("trusted base inventory is empty or malformed")
    return sorted(set(nodeids))


# --- Ed25519 runner attestation (F6) ----------------------------------------

def _crypto():
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey, Ed25519PublicKey)
    except ImportError as exc:  # pragma: no cover
        raise TestEvidenceUnknown("Ed25519 unavailable; trusted test evidence cannot be verified") from exc
    return InvalidSignature, serialization, Ed25519PrivateKey, Ed25519PublicKey


def key_id_for(public_key_hex: str) -> str:
    return "ed25519:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:32]


class TestRunnerSigner:
    """Runner-side signer. The key file must be unreadable by the sandboxed test UID."""

    def __init__(self, private_key):
        _, serialization, priv_cls, _ = _crypto()
        if not isinstance(private_key, priv_cls):
            raise ValueError("private_key must be an Ed25519PrivateKey")
        self._key = private_key
        raw = private_key.public_key().public_bytes(serialization.Encoding.Raw,
                                                    serialization.PublicFormat.Raw)
        self.public_key_hex = raw.hex()
        self.key_id = key_id_for(self.public_key_hex)

    @classmethod
    def from_pem_file(cls, path):
        _, serialization, _, _ = _crypto()
        with open(path, "rb") as fh:
            return cls(serialization.load_pem_private_key(fh.read(), password=None))

    def __repr__(self):
        return f"TestRunnerSigner(key_id={self.key_id!r})"

    def sign(self, statement: Mapping) -> dict:
        body = dict(statement)
        body["key_id"] = self.key_id
        sig = self._key.sign(canonical_json(body).encode("utf-8")).hex()
        return {"type": ATTESTATION_TYPE, "statement": body, "signature": sig}


class TestRunnerKeyring:
    """Verifier side: ``{"<key_id>": {"public_key": "<hex>", "revoked": false}}``."""

    def __init__(self, spec):
        if not isinstance(spec, Mapping) or not spec:
            raise ValueError("test runner keyring must be a non-empty mapping")
        self._keys = {}
        for key_id, entry in spec.items():
            if not isinstance(entry, Mapping) or set(entry) - {"public_key", "revoked"}:
                raise ValueError("test runner keyring entries hold public keys only")
            pub = entry.get("public_key")
            if not isinstance(pub, str) or not re.fullmatch(r"[0-9a-f]{64}", pub) or key_id_for(pub) != key_id:
                raise ValueError(f"test runner public key does not match key id: {key_id}")
            revoked = entry.get("revoked", False)
            if not isinstance(revoked, bool):
                raise ValueError("revoked must be boolean")
            self._keys[key_id] = (pub, revoked)

    @classmethod
    def from_env(cls, environ=None):
        raw = (os.environ if environ is None else environ).get(TEST_RUNNER_KEYRING_ENV)
        if not raw:
            return None
        try:
            return cls(json.loads(raw))
        except ValueError as exc:
            raise TestEvidenceUnknown(f"test runner keyring is invalid: {exc}") from exc

    def verify(self, key_id, signature_hex, payload: bytes):
        invalid, _, _, pub_cls = _crypto()
        entry = self._keys.get(key_id) if isinstance(key_id, str) else None
        if entry is None:
            raise TestEvidenceUnknown("test attestation key is not registered")
        if entry[1]:
            raise TestEvidenceUnknown("test attestation key has been revoked")
        if not isinstance(signature_hex, str) or not re.fullmatch(r"[0-9a-f]{128}", signature_hex):
            raise TestEvidenceUnknown("test attestation signature is malformed")
        try:
            pub_cls.from_public_bytes(bytes.fromhex(entry[0])).verify(bytes.fromhex(signature_hex), payload)
        except invalid as exc:
            raise TestEvidenceUnknown("test attestation signature is invalid") from exc


_STATEMENT_FIELDS = {
    "schema", "attestation_id", "repository", "run_id", "base_sha", "base_tree", "patch_digest",
    "command", "test_config_digest", "inventory_digest", "inventory_count", "oracle_plugin_sha256",
    "environment", "completion", "status", "stdout_sha256", "stderr_sha256", "junit_sha256",
    "issued_at", "expires_at", "key_id", "verdict_provenance", "blackbox_evidence",
    "contract_digest", "test_inventory_digest", "execution_attestation",
}


def build_statement(*, repository, run_id, base_sha, base_tree, patch_digest, test_config_digest,
                    base_inventory, environment, completion, stdout, stderr, junit_xml,
                    verdict_provenance, oracle_identity=None, now=None, ttl_seconds=3600,
                    command=TRUSTED_TEST_COMMAND, blackbox_evidence=None, contract_digest=None,
                    test_inventory_digest=None,
                    execution_attestation=EXECUTION_ATTESTATION_RUNNER_CLAIM) -> dict:
    issued = float(time.time() if now is None else now)
    return {
        "schema": ATTESTATION_SCHEMA, "attestation_id": "TA-" + secrets.token_hex(16),
        "repository": repository, "run_id": run_id, "base_sha": base_sha, "base_tree": base_tree,
        "patch_digest": patch_digest, "command": list(command),
        "test_config_digest": test_config_digest,
        "inventory_digest": inventory_digest(base_inventory), "inventory_count": len(set(base_inventory)),
        "oracle_plugin_sha256": PLUGIN_SHA256 if oracle_identity is None else oracle_identity,
        "environment": dict(environment),
        "completion": dict(completion), "status": completion.get("verdict", "UNKNOWN"),
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "junit_sha256": hashlib.sha256(junit_xml or b"").hexdigest(),
        "issued_at": issued, "expires_at": issued + float(ttl_seconds),
        "verdict_provenance": verdict_provenance,
        "blackbox_evidence": None if blackbox_evidence is None else dict(blackbox_evidence),
        "contract_digest": contract_digest, "test_inventory_digest": test_inventory_digest,
        "execution_attestation": execution_attestation,
    }


def _trusted_oracle_identities():
    from .independent_oracle import ORACLE_IDENTITY  # lazy: that module imports this one
    return {PLUGIN_SHA256, ORACLE_IDENTITY}


def _finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def verify_test_attestation(test: object, *, repository: str, run_id: int, base_sha: str,
                            patch_digest: str, trusted_repo: str | None = None,
                            keyring: "TestRunnerKeyring | None" = None, now: float | None = None) -> dict:
    """Return the verified statement or raise TestEvidenceUnknown. Never trusts unsigned fields.

    F7-AUDIT-04: the verifier owns contract loading. It takes only trusted identity
    (repository, run, base SHA, patch digest) and a trusted repository path, and
    itself loads the contracts and the test inventory from git objects of
    ``base_sha``, recomputes the base tree, protected-configuration digest,
    contract digest and inventory digests, and re-evaluates every recorded
    observation. There is no parameter through which a caller can supply
    contracts or expected digests: a mapping is never a trust anchor."""
    from . import blackbox_contract as bc
    if keyring is None:
        keyring = TestRunnerKeyring.from_env()
    if not isinstance(keyring, TestRunnerKeyring):
        raise TestEvidenceUnknown("no independent test-runner trust anchor configured; test status is UNKNOWN")
    if not isinstance(test, Mapping):
        raise TestEvidenceUnknown("trusted test evidence is missing")
    att = test.get("attestation")
    if not isinstance(att, Mapping) or set(att) != {"type", "statement", "signature"} \
            or att.get("type") != ATTESTATION_TYPE:
        raise TestEvidenceUnknown("trusted test evidence has no runner attestation")
    st = att["statement"]
    if not isinstance(st, Mapping) or set(st) != _STATEMENT_FIELDS:
        raise TestEvidenceUnknown("test attestation statement schema mismatch")
    keyring.verify(st.get("key_id"), att["signature"], canonical_json(dict(st)).encode("utf-8"))
    checks = [
        (st["schema"] == ATTESTATION_SCHEMA, "schema"),
        (isinstance(st["attestation_id"], str) and bool(_ATTESTATION_ID.fullmatch(st["attestation_id"])), "id"),
        (isinstance(repository, str) and st["repository"] == repository, "repository"),
        (st["run_id"] == run_id and not isinstance(st["run_id"], bool), "run_id"),
        (st["base_sha"] == base_sha and isinstance(base_sha, str) and bool(_SHA40.fullmatch(base_sha)), "base_sha"),
        (isinstance(st["base_tree"], str) and bool(_SHA40.fullmatch(st["base_tree"])), "base_tree"),
        (st["patch_digest"] == patch_digest, "patch_digest"),
        (st["command"] in (list(TRUSTED_TEST_COMMAND), list(bc.BLACKBOX_COMMAND)), "command"),
        (st["oracle_plugin_sha256"] in _trusted_oracle_identities(), "oracle plugin"),
        (all(isinstance(st[k], str) and bool(_HEX64.fullmatch(st[k])) for k in
             ("test_config_digest", "inventory_digest", "stdout_sha256", "stderr_sha256", "junit_sha256")),
         "digests"),
    ]
    for ok, label in checks:
        if not ok:
            raise TestEvidenceUnknown(f"test attestation {label} binding mismatch")
    comp = st["completion"]
    if (not isinstance(comp, Mapping) or comp.get("status") != "COMPLETE" or comp.get("verdict") != "PASS"
            or comp.get("reasons") != [] or comp.get("failed") != 0
            or comp.get("base_inventory_digest") != st["inventory_digest"]
            or comp.get("base_inventory_count") != st["inventory_count"]
            or not isinstance(st["inventory_count"], int) or st["inventory_count"] < 1):
        raise TestEvidenceUnknown("independent completion oracle did not verify a complete passing run")
    if st["status"] != "PASS":
        raise TestEvidenceUnknown("attested trusted test status is not PASS")
    env = st["environment"]
    if not isinstance(env, Mapping) or env.get("os_sandbox") != "REQUIRED_AND_USED":
        raise TestEvidenceUnknown("attested run was not isolated from the runner key")
    if env.get("oracle_isolation") != ORACLE_ISOLATION_REQUIRED:
        # F7: an oracle inside the candidate interpreter can be rewritten by the
        # candidate; its "COMPLETE/PASS" is not independent evidence.
        raise TestEvidenceUnknown("completion oracle was not isolated from candidate code "
                                  "(F7); test status is UNKNOWN")
    if not _finite(st["issued_at"]) or not _finite(st["expires_at"]) \
            or not 0 < st["expires_at"] - st["issued_at"] <= MAX_ATTESTATION_TTL_SECONDS:
        raise TestEvidenceUnknown("test attestation validity window is invalid")
    t = float(time.time() if now is None else now)
    if not math.isfinite(t) or t > st["expires_at"]:
        raise TestEvidenceUnknown("test attestation has expired")
    if st["issued_at"] > t + CLOCK_SKEW_SECONDS:
        raise TestEvidenceUnknown("test attestation is issued in the future")
    if st["verdict_provenance"] != VERDICT_PROVENANCE_REQUIRED:
        raise TestEvidenceUnknown("test verdicts were computed inside a candidate-controlled interpreter "
                                  "(F7); PASS is not independently corroborated")
    # F7: independent provenance is a claim; corroborate it from data, not from the signature.
    if st["command"] != list(bc.BLACKBOX_COMMAND) or env.get("verdict_engine") != "TRUSTED_ORACLE_INTERPRETER":
        raise TestEvidenceUnknown("independent verdict provenance without a black-box contract run (F7)")
    if not isinstance(trusted_repo, (str, os.PathLike)) or not str(trusted_repo):
        raise TestEvidenceUnknown("verifier has no trusted repository to load base contracts from; "
                                  "black-box verdicts cannot be re-evaluated: UNKNOWN")
    try:
        contracts = bc.load_from_git(trusted_repo, base_sha)  # verifier-owned, exact base commit
        from .attestation_signer import SignerRefusal, recompute_base
        try:
            base_tree, config_digest, _ = recompute_base(str(trusted_repo), base_sha)
        except SignerRefusal as exc:
            raise bc.ContractError(str(exc)) from exc
    except bc.ContractError as exc:
        raise TestEvidenceUnknown(f"verifier could not load the base commit's contracts/inventory: {exc}") from exc
    rebind = [
        (st["base_tree"] == base_tree == contracts["base_tree"], "base tree"),
        (st["test_config_digest"] == config_digest, "protected test configuration"),
        (st["contract_digest"] == contracts["digest"], "contract digest"),
        (st["test_inventory_digest"] == contracts["inventory"]["digest"], "test inventory digest"),
        (st["inventory_digest"] == inventory_digest(c["case_id"] for c in contracts["cases"]), "case inventory"),
        (st["inventory_count"] == len(contracts["cases"]), "case count"),
    ]
    for ok, label in rebind:
        if not ok:
            raise TestEvidenceUnknown(f"test attestation {label} differs from the verifier's own recomputation")
    if contracts["inventory"]["unknown_tests"]:
        raise TestEvidenceUnknown(f"{len(contracts['inventory']['unknown_tests'])} base test(s) are white-box or "
                                  "security-critical without a black-box contract: UNKNOWN")
    if contracts["inventory"].get("unknown_cases", [None]):  # F7-03: absent field = not derived = UNKNOWN
        raise TestEvidenceUnknown(f"{len(contracts['inventory'].get('unknown_cases') or [])} base test(s) have "
                                  "runtime cases the verifier cannot inventory statically (F7-03): UNKNOWN")
    try:
        verdicts = bc.reevaluate(contracts, st["blackbox_evidence"])
    except (bc.ContractError, AttributeError, KeyError, TypeError) as exc:
        raise TestEvidenceUnknown(f"black-box evidence does not independently re-evaluate: {exc}") from exc
    if verdicts != ["PASS"] * len(verdicts):
        raise TestEvidenceUnknown("verifier re-evaluation of black-box observations is not PASS")
    # F7-AUDIT-01: a valid signature over consistent observations proves neither that the
    # oracle was honest nor that the candidate executed. Without independent execution
    # attestation the observations are runner claims: UNKNOWN.
    if st["execution_attestation"] != EXECUTION_ATTESTATION_REQUIRED:
        raise TestEvidenceUnknown("observations are runner/oracle claims, not independently attested execution "
                                  "(F7-AUDIT-01): test status is UNKNOWN")
    # F7-RT-01: ``execution_attestation`` is a field of the statement signed by the runner key,
    # i.e. by the execution trust domain itself. Accepting INDEPENDENTLY_ATTESTED from it is
    # self-attestation: any holder of a registered runner key could sign PASS without running
    # anything. Independent attestation needs evidence verified against a SEPARATE trust anchor
    # (e.g. a remote/hardware attestation verifier); none exists in this repository, so this
    # verifier never accepts the claim: UNKNOWN until such an anchor is designed and reviewed.
    raise IndependentAttestationUnavailable("execution attestation is self-asserted by the runner key (same trust domain as "
                                               "execution); no independent execution-attestation trust anchor exists "
                                               "(F7-RT-01): test status is UNKNOWN")


def attestation_consumption(aios_dir, statement: Mapping, signature: str):
    """(rel_path, record, precondition) for create-once consumption in the authority store."""
    rel = os.path.join(ATTESTATION_LEDGER_DIR, statement["attestation_id"] + ".json")
    record = {
        "record_type": "TRUSTED_TEST_ATTESTATION_CONSUMPTION",
        "attestation_id": statement["attestation_id"], "repository": statement["repository"],
        "run_id": statement["run_id"], "base_sha": statement["base_sha"],
        "patch_digest": statement["patch_digest"],
        "signature_sha256": hashlib.sha256(signature.encode("utf-8")).hexdigest(),
    }

    def _absent(root):
        if os.path.lexists(os.path.join(root, rel)):
            raise TestEvidenceUnknown("trusted test attestation has already been consumed (replay)")
    return rel, record, _absent


__all__ = [
    "ATTESTATION_LEDGER_DIR", "ORACLE_MODULE", "PLUGIN_SOURCE", "PLUGIN_SHA256", "TEST_RUNNER_KEYRING_ENV",
    "TEST_RUNNER_KEY_PATH_ENV", "TRUSTED_TEST_COMMAND", "TestEvidenceUnknown", "TestRunnerKeyring",
    "TestRunnerSigner", "attestation_consumption", "build_statement", "evaluate_completion",
    "inventory_digest", "is_protected_test_path", "parse_oracle_records", "verify_test_attestation",
    "install_oracle_plugin", "run_pytest_with_oracle", "collect_inventory",
    "ORACLE_BOOTSTRAP", "BOOTSTRAP_SHA256", "ORACLE_ISOLATION_REQUIRED", "ORACLE_ISOLATION_THIS_RUNNER",
    "VERDICT_PROVENANCE_REQUIRED", "VERDICT_PROVENANCE_CANDIDATE", "KEY_CUSTODY_TEST_ONLY",
    "EXECUTION_ATTESTATION_RUNNER_CLAIM", "EXECUTION_ATTESTATION_REQUIRED",
]
