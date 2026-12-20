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

Completion oracle (F7): the current pytest plugin runs in the SAME
Python process as candidate code. Its lifecycle records are therefore
candidate-controlled: candidate code can inspect sys.modules, read plugin
state, forge records and write JUnit output. A nonce in plugin memory is not
a trust boundary. This implementation deliberately does NOT treat those
records as independent evidence. Production completion evaluation defaults
to UNKNOWN unless a future external oracle supplies authenticated evidence
from outside the candidate process.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from .process_env import child_process_environment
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

_PROTECTED_NAMES = {"conftest.py", "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini",
                    ORACLE_MODULE + ".py"}


class TestEvidenceUnknown(TransitionError):
    """Trusted test evidence is missing, unverifiable or incomplete: UNKNOWN, never PASS."""


def is_protected_test_path(path: str) -> bool:
    """Paths a candidate patch may not change: tests, test config, CI, oracle name."""
    parts = [p for p in str(path).replace("\\", "/").split("/") if p]
    if not parts:
        return True
    name = parts[-1]
    if name in _PROTECTED_NAMES or name.startswith("test_") or name.endswith("_test.py"):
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
    """Evaluate lifecycle evidence; in-process candidate records are never trusted.

    No caller-controlled flag can promote in-process records to trusted evidence.
    A future external oracle must use a separately authenticated evidence API.
    """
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
    # The plugin currently executes inside the candidate-controlled pytest
    # interpreter. Candidate code can inspect its module globals and forge
    # lifecycle records, so these records are not an independent trust source.
    # Keep the diagnostic counts above, but fail closed until the oracle is moved
    # behind a genuinely separate process boundary with authenticated IPC.
    reasons.append("candidate and completion oracle share a process; lifecycle records are forgeable")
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
    os.chmod(directory, 0o755)
    return path


def run_pytest_with_oracle(launch_prefix: Sequence[str], *, python: str, cwd, env: Mapping[str, str],
                           oracle_dir, junit_path=None, extra_args: Sequence[str] = (),
                           timeout: float = 900) -> dict:
    """Launch pytest with the trusted oracle and collect out-of-process evidence."""
    import signal
    import subprocess
    import sys as _sys
    if _sys.version_info < (3, 11):
        raise TestEvidenceUnknown("completion oracle requires Python >= 3.11 (-P safe path)")
    # No secret is delivered to candidate code: the plugin is in-process and
    # anything it reads can be introspected by the candidate. Empty marker only.
    nonce = ""
    run_env = dict(env)
    run_env["PYTHONPATH"] = os.pathsep.join([str(oracle_dir)] + [x for x in [env.get("PYTHONPATH")] if x])
    run_env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    run_env.pop("PYTEST_ADDOPTS", None)
    # Candidate payload environment goes through the default-deny policy (rejects unapproved or
    # credential-shaped keys, forces Git hardening) before it is spelled into the env -i argv.
    run_env = child_process_environment(run_env, caller="core.trusted_test_evidence.candidate_pytest")
    # -P: do not prepend the (candidate-controlled) cwd to sys.path, so a
    # candidate module cannot shadow the runner-owned oracle plugin.
    args = [python, "-P", "-m", "pytest", "-q", "-p", ORACLE_MODULE, "-p", "no:cacheprovider"]
    if junit_path is not None:
        args += ["--junitxml", str(junit_path)]
    args += list(extra_args)
    env_args = [f"{k}={v}" for k, v in sorted(run_env.items())]
    command = list(launch_prefix) + ["env", "-i", *env_args, *args]
    proc = subprocess.Popen(command, cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True,
                            env=child_process_environment(caller="core.trusted_test_evidence.launcher"))
    timed_out = False
    try:
        out, err = proc.communicate(input=b"", timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        out, err = proc.communicate()
    stdout = out.decode("utf-8", "replace")
    stderr = err.decode("utf-8", "replace")
    junit = None
    if junit_path is not None and os.path.isfile(junit_path) and not os.path.islink(junit_path):
        with open(junit_path, "rb") as fh:
            junit = fh.read(16 * 1024 * 1024)
    return {"returncode": None if timed_out else proc.returncode, "timed_out": timed_out,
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
    "issued_at", "expires_at", "key_id",
}


def build_statement(*, repository, run_id, base_sha, base_tree, patch_digest, test_config_digest,
                    base_inventory, environment, completion, stdout, stderr, junit_xml,
                    now=None, ttl_seconds=3600) -> dict:
    issued = float(time.time() if now is None else now)
    return {
        "schema": ATTESTATION_SCHEMA, "attestation_id": "TA-" + secrets.token_hex(16),
        "repository": repository, "run_id": run_id, "base_sha": base_sha, "base_tree": base_tree,
        "patch_digest": patch_digest, "command": list(TRUSTED_TEST_COMMAND),
        "test_config_digest": test_config_digest,
        "inventory_digest": inventory_digest(base_inventory), "inventory_count": len(set(base_inventory)),
        "oracle_plugin_sha256": PLUGIN_SHA256, "environment": dict(environment),
        "completion": dict(completion), "status": completion.get("verdict", "UNKNOWN"),
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "junit_sha256": hashlib.sha256(junit_xml or b"").hexdigest(),
        "issued_at": issued, "expires_at": issued + float(ttl_seconds),
    }


def _finite(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def verify_test_attestation(test: object, *, repository: str, run_id: int, base_sha: str,
                            patch_digest: str, keyring: "TestRunnerKeyring | None" = None,
                            now: float | None = None) -> dict:
    """Return the verified statement or raise TestEvidenceUnknown. Never trusts unsigned fields."""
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
        (st["repository"] == repository, "repository"),
        (st["run_id"] == run_id and not isinstance(st["run_id"], bool), "run_id"),
        (st["base_sha"] == base_sha and isinstance(base_sha, str) and bool(_SHA40.fullmatch(base_sha)), "base_sha"),
        (isinstance(st["base_tree"], str) and bool(_SHA40.fullmatch(st["base_tree"])), "base_tree"),
        (st["patch_digest"] == patch_digest, "patch_digest"),
        (st["command"] == list(TRUSTED_TEST_COMMAND), "command"),
        (st["oracle_plugin_sha256"] == PLUGIN_SHA256, "oracle plugin"),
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
    if not _finite(st["issued_at"]) or not _finite(st["expires_at"]) \
            or not 0 < st["expires_at"] - st["issued_at"] <= MAX_ATTESTATION_TTL_SECONDS:
        raise TestEvidenceUnknown("test attestation validity window is invalid")
    t = float(time.time() if now is None else now)
    if not math.isfinite(t) or t > st["expires_at"]:
        raise TestEvidenceUnknown("test attestation has expired")
    if st["issued_at"] > t + CLOCK_SKEW_SECONDS:
        raise TestEvidenceUnknown("test attestation is issued in the future")
    return dict(st)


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
]
