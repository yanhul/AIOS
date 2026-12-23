import pytest

from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV
from core.provider_ed25519 import ED25519_KEYRING_ENV
from tests.provider_keys import ED25519_PUBLIC_KEYRING_JSON, KEYRING_JSON as PROVIDER_KEYRING_JSON, SIGNING_KEYS_JSON
from tests.retry_issuers import KEYRING_JSON
try:  # jobs without cryptography run subsets that never authorize; authorize() then fails closed
    from tests.authority_keys import TRUSTED_KEYS_JSON, signer as _authority_test_signer
except ImportError:  # pragma: no cover
    TRUSTED_KEYS_JSON = _authority_test_signer = None
import core.authority as _authority
from tests import git_test_env as _git_test_env  # snapshots the original environment at import


@pytest.fixture(autouse=True)
def _deployment_trust_anchors(monkeypatch):
    """Simulate deployment-supplied trust anchors (never stored in AIOS state)."""
    monkeypatch.setenv(RETRY_KEYRING_ENV, KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_KEYRING_ENV, PROVIDER_KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_SIGNING_KEYS_ENV, SIGNING_KEYS_JSON)
    # Ed25519 authority: verifier gets public keys via env; the test harness
    # plays the separate authority-signer process by registering a signer.
    monkeypatch.delenv("AIOS_AUTHORITY_SIGNING_KEY_FILE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SIGNING_KEY", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_SECRET", raising=False)
    if TRUSTED_KEYS_JSON is not None:
        monkeypatch.setenv("AIOS_AUTHORITY_TRUSTED_KEYS", TRUSTED_KEYS_JSON)
        monkeypatch.setattr(_authority, "_process_signer", _authority_test_signer())
    monkeypatch.setenv("AIOS_EVIDENCE_SIGNING_SECRET", "unit-test-evidence-secret-32")
    if ED25519_PUBLIC_KEYRING_JSON is not None:
        monkeypatch.setenv(ED25519_KEYRING_ENV, ED25519_PUBLIC_KEYRING_JSON)


@pytest.fixture(autouse=True)
def _isolate_absorption_artifacts(tmp_path, monkeypatch):
    """Keep pytest and nested pytest runs from writing into tracked research artifacts."""
    outputs = (
        "AIOS_ABSORPTION_OUT",
        "AIOS_ABSORPTION_VERIFY",
        "AIOS_ABSORPTION_EXECUTOR_OUT",
        "AIOS_ABSORPTION_VERIFY_OUT",
        "AIOS_ABSORPTION_PROMOTION_OUT",
        "AIOS_ABSORPTION_RUNTIME_PROOF_OUT",
        "AIOS_ABSORPTION_REPAIR_OUT",
        "AIOS_ABSORPTION_OUTCOME",
    )
    for name in outputs:
        monkeypatch.setenv(name, str(tmp_path / (name.lower() + ".json")))


@pytest.fixture(autouse=True)
def _hermetic_git(request, monkeypatch):
    """Real Git binary first on PATH and no host GIT_* variables for Git-executing tests."""
    if request.module.__name__ in _git_test_env.GIT_TEST_MODULES:
        _git_test_env.apply(monkeypatch)


# --- D8b-C: test anchor principal -------------------------------------------
# The governed path requires an external anchor. The suite runs the reference
# service as a separate process under the SAME UID (simulated principal: it
# demonstrates the protocol, it is not an independent trust root). It uses
# --auto-enroll so each test's fresh namespace is enrolled on first use;
# enrollment strictness is tested against a strict service in its own tests.

import subprocess as _subprocess
import sys as _sys
import tempfile as _tempfile
import uuid as _uuid
from pathlib import Path as _Path

from core.anchor import ANCHOR_NAMESPACE_ENV, ANCHOR_PUBLIC_KEY_ENV, ANCHOR_SOCKET_ENV


def start_anchor_service(directory, *, auto_enroll, socket_adopt=False):
    """Start a reference anchor service; returns (process, socket, public key hex)."""
    root = _Path(__file__).resolve().parents[1]
    state = str(_Path(directory) / "state")
    sock = str(_Path(directory) / "anchor.sock")
    public = _subprocess.run([_sys.executable, "-m", "core.anchor_service", "init", "--state", state],
                             cwd=str(root), check=True, capture_output=True, text=True).stdout.strip()
    argv = [_sys.executable, "-m", "core.anchor_service", "serve", "--state", state, "--socket", sock]
    if auto_enroll:
        argv.append("--auto-enroll")
    if socket_adopt:
        argv.append("--allow-socket-adopt")
    import os as _os
    env = dict(_os.environ)
    if auto_enroll or socket_adopt:
        env["AIOS_ANCHOR_SERVICE_TEST_ONLY"] = "1"
    proc = _subprocess.Popen(argv, cwd=str(root), stdout=_subprocess.PIPE, stderr=_subprocess.PIPE, text=True,
                             env=env)
    if proc.stdout.readline().strip() != "ready":
        proc.kill()
        raise RuntimeError("anchor service failed to start: " + proc.stderr.read())
    return proc, sock, public


_ANCHOR_STATE_DIR = {"path": None}


@pytest.fixture(scope="session")
def _anchor_service():
    directory = _tempfile.mkdtemp(prefix="aios-anchor-")  # short path: AF_UNIX limit
    _ANCHOR_STATE_DIR["path"] = str(_Path(directory) / "state")
    proc, sock, public = start_anchor_service(directory, auto_enroll=True, socket_adopt=True)
    yield sock, public
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(autouse=True)
def _anchor_environment(request, monkeypatch):
    if request.node.get_closest_marker("no_anchor"):
        for name in (ANCHOR_SOCKET_ENV, ANCHOR_PUBLIC_KEY_ENV, ANCHOR_NAMESPACE_ENV):
            monkeypatch.delenv(name, raising=False)
        return
    sock, public = request.getfixturevalue("_anchor_service")
    monkeypatch.setenv(ANCHOR_SOCKET_ENV, sock)
    monkeypatch.setenv(ANCHOR_PUBLIC_KEY_ENV, public)
    monkeypatch.setenv(ANCHOR_NAMESPACE_ENV, "test-" + _uuid.uuid4().hex)


def pytest_configure(config):
    config.addinivalue_line("markers", "no_anchor: run without any external anchor configured")


# Modules written before D8b-C seed or tamper L3/L6 directly and then test the
# L6-backing / identity layer behind the anchor. For them the anchor first
# ADOPTS whatever local state it finds (simulated operator adoption, or an
# attacker who also drives the anchor socket), so their assertions still
# exercise the layer they were written for. Anchor-only detection is tested
# without adoption in tests/test_d8b_anchor.py.
_ANCHOR_ADOPTING_MODULES = {
    "test_ws_a_authority_state", "test_b2_verify_resume_and_legacy", "test_orchestrator",
    "test_b3_1_policy_preservation", "test_b2_execution_identity", "test_v1_workload_orchestration",
    "test_d8b_terminal_authority", "test_d8b_reproducers",
}


def adopt_local_state(anchor, inner):
    """Re-baseline ``anchor`` to the store's current local state (test only)."""
    from core.anchor import digest
    from core.effect_authority import read_terminal_decision
    state, version = inner.load_versioned()
    wal = anchor.wal_identity(inner) or {"wal_id": None, "generation": None, "head": None, "sequence": 0}
    decision = None
    aios_dir = anchor.aios_dir
    if aios_dir is not None and isinstance(state, dict) and state.get("status") in ("PASS", "BLOCKED", "INCONCLUSIVE"):
        try:
            decision = read_terminal_decision(aios_dir, anchor.execution_id)
        except Exception:
            decision = None
        if decision is not None and decision.get("status") != state.get("status"):
            decision = None
    point = {"version": version, "digest": digest(state), "wal_id": wal["wal_id"],
             "generation": wal["generation"], "wal_head": wal["head"], "wal_sequence": wal["sequence"],
             "terminal_status": decision["status"] if decision else None,
             "terminal_decision_digest": digest(dict(decision)) if decision else None,
             "prepared_at": None}
    if point["terminal_status"] is None and not _anchor_record_is_terminal(anchor):
        anchor._call("adopt", committed=point)
    else:
        # v4.2: the adopt operation can no longer install or replace a terminal
        # point. These legacy modules model an attacker who controls the anchor
        # (same UID): they rewrite the anchor's state file directly.
        _force_anchor_point(anchor, point)


def _anchor_record_is_terminal(anchor):
    record = anchor.client.call("read", store_id=anchor.store_id, execution_id=anchor.execution_id)["record"]
    return record is not None and (record["committed"]["terminal_status"] is not None
                                   or (record["pending"] or {}).get("terminal_status") is not None)


def _force_anchor_point(anchor, point):
    """Test-only: rewrite one execution record in the session anchor's state file."""
    import fcntl
    import json as _json
    import os as _os
    from core.anchor import AnchorRefused, canonical, validate_point
    try:
        validate_point(point, pending=False)
    except ValueError as exc:  # same outcome as a refused adopt
        raise AnchorRefused("anchor refused adopt: " + str(exc)) from None
    state_dir = _ANCHOR_STATE_DIR["path"]
    lock = _os.open(_os.path.join(state_dir, "state.lock"), _os.O_RDWR | _os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        path = _os.path.join(state_dir, "anchor-state.json")
        with open(path, "rb") as fh:
            data = _json.loads(fh.read())
        ns = data["namespaces"].setdefault(anchor.client.namespace,
                                           {"store_id": anchor.store_id, "executions": {}})
        old = ns["executions"].get(anchor.execution_id)
        ns["executions"][anchor.execution_id] = {"counter": 0 if old is None else old["counter"] + 1,
                                                 "pending": None, "committed": dict(point)}
        tmp = path + ".force.tmp"
        fd = _os.open(tmp, _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, 0o600)
        with _os.fdopen(fd, "wb") as fh:
            fh.write(canonical(data))
            fh.flush()
            _os.fsync(fh.fileno())
        _os.replace(tmp, path)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        _os.close(lock)


@pytest.fixture(autouse=True)
def _anchor_adoption_for_pre_d8b_c_modules(request, monkeypatch):
    if request.module.__name__.rsplit(".", 1)[-1] not in _ANCHOR_ADOPTING_MODULES:
        return
    import core.orchestrator as _orch
    real = _orch.GovernedAnchor.verify_continuity

    def adopting(self, inner, state, version, decision):
        if version > 0 or state is not None:
            adopt_local_state(self, inner)
        return real(self, inner, state, version, decision)

    monkeypatch.setattr(_orch.GovernedAnchor, "verify_continuity", adopting)
