# AIOS-CONTRACT: D8b-C external monotonic anchor: continuity of L3/L6 is checked against a separate principal
# AIOS-REGRESSION: Rollback, truncation, replacement, downgrade and total loss of local state went undetected
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: The anchor service runs under the test UID (simulated principal); see test_residual_*
# AIOS-BASELINE: D8b review round 2 (D8b-C MISSING at 0f4512e)
"""D8b-C: the governed path is anchored. No adoption here: every attack below
is detected by the anchor itself, before the L6-backing layer runs.

The reference anchor service runs as a separate process but under the same
UID as the tests, so it is a SIMULATED principal: the residual tests show what
that means. Independence requires deploying it as another principal.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

import core.effect_authority as ea
import core.orchestrator as orch
from core.anchor import (
    ANCHOR_NAMESPACE_ENV, ANCHOR_PUBLIC_KEY_ENV, ANCHOR_SOCKET_ENV, AnchorClient, AnchorRefused,
    AnchorUnavailable, GovernedAnchor, digest,
)
from core.durable_wal import WAL_DOMAIN, WAL_GENESIS
from core.orchestrator import ANCHOR_REASON, derive_execution_id
from core.wal_state_store import WalStateStore
from tests.conftest import start_anchor_service
from tests.test_ws_a_authority_state import Adapter, governed, make_world

ROOT = Path(__file__).resolve().parents[1]


def _canon(body):
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _rows(store):
    return [json.loads(l) for l in Path(store.wal_path).read_text().splitlines() if l.strip()]


def _write(store, rows):
    Path(store.wal_path).write_bytes(b"".join(_canon(r) for r in rows))


def _rechain(rows, *, version=2):
    wal_id = next((r["wal_id"] for r in rows if r.get("wal_id")), "f" * 32)
    out, prev = [], WAL_GENESIS
    for i, r in enumerate(rows):
        if version == 1:
            body = {"version": 1, "sequence": i + 1, "transition": r["transition"], "payload": r["payload"]}
            out.append({**body, "checksum": hashlib.sha256(_canon(body)).hexdigest()})
            continue
        body = {"version": 2, "sequence": i + 1, "transition": r["transition"], "payload": r["payload"],
                "wal_id": wal_id, "generation": 1, "prev": prev}
        prev = hashlib.sha256(WAL_DOMAIN + _canon(body)).hexdigest()
        out.append({**body, "checksum": prev})
    return out


def _passed(tmp_path, name="s.json"):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / name))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    return world, store


def _blocked_by_anchor(world, store, fragment=""):
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(store.snapshot_path)))
    assert result["status"] == "BLOCKED", result
    assert result["block_reason"].startswith(ANCHOR_REASON), result["block_reason"]
    assert fragment in result["block_reason"], result["block_reason"]
    assert result["persisted"] is False and adapter.calls == 0
    return result


def _execution(world):
    return derive_execution_id(world["contract_id"], world["actor"])


# --- configuration and authenticity of the anchor ----------------------------

@pytest.mark.no_anchor
def test_no_anchor_configured_fails_closed_before_anything_runs(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    adapter = Adapter()
    result = governed(world, adapter, store)
    assert result["status"] == "BLOCKED" and result["persisted"] is False
    assert "no external anchor is configured" in result["block_reason"]
    assert adapter.calls == 0 and store.load_versioned() == (None, 0)


def test_unreachable_anchor_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv(ANCHOR_SOCKET_ENV, str(tmp_path / "nowhere.sock"))
    world = make_world(tmp_path / "aios")
    result = governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "unreachable" in result["block_reason"]


@pytest.fixture
def private_service():
    services = []

    def start(*, auto_enroll=False):
        directory = tempfile.mkdtemp(prefix="aios-anc-")
        proc, sock, public = start_anchor_service(directory, auto_enroll=auto_enroll)
        services.append((proc, directory))
        return sock, public, directory

    yield start
    for proc, directory in services:
        proc.terminate()
        proc.wait(timeout=10)
        shutil.rmtree(directory, ignore_errors=True)


def test_impostor_anchor_with_another_key_is_refused(tmp_path, monkeypatch, private_service):
    sock, _other_public, _ = private_service(auto_enroll=True)
    monkeypatch.setenv(ANCHOR_SOCKET_ENV, sock)  # trusted key stays the real anchor's
    world = make_world(tmp_path / "aios")
    result = governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "untrusted key" in result["block_reason"]


def test_replayed_anchor_answer_is_refused(tmp_path):
    client = AnchorClient.from_environment()
    captured = {}
    real_recv = socket.socket.recv

    def capture(self, n):
        data = real_recv(self, n)
        captured.setdefault("raw", b"")
        captured["raw"] += data
        return data

    socket.socket.recv = capture
    try:
        client.call("read", store_id="AS-" + "0" * 32, execution_id="EX-" + "1" * 64)
    finally:
        socket.socket.recv = real_recv
    path = tempfile.mktemp(prefix="aios-replay-", suffix=".sock")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)

    def replay_once():
        conn, _ = server.accept()
        conn.recv(65536)
        conn.sendall(captured["raw"])
        conn.close()

    thread = threading.Thread(target=replay_once)
    thread.start()
    try:
        stale = AnchorClient(path, os.environ[ANCHOR_PUBLIC_KEY_ENV], client.namespace)
        with pytest.raises(AnchorUnavailable, match="stale or replayed"):
            stale.call("read", store_id="AS-" + "0" * 32, execution_id="EX-" + "1" * 64)
    finally:
        thread.join(timeout=10)
        server.close()
        os.unlink(path)


# --- bootstrap / enrollment ---------------------------------------------------

def test_unenrolled_namespace_is_never_a_fresh_installation(tmp_path, monkeypatch, private_service):
    sock, public, directory = private_service(auto_enroll=False)
    monkeypatch.setenv(ANCHOR_SOCKET_ENV, sock)
    monkeypatch.setenv(ANCHOR_PUBLIC_KEY_ENV, public)
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    result = governed(world, Adapter(), store)
    assert result["status"] == "BLOCKED" and "not enrolled" in result["block_reason"]
    assert store.load_versioned() == (None, 0)
    # Explicit operator enrollment on the anchor side, then the run proceeds.
    store_id = ea.load_store_identity(world["aios"])
    subprocess.run([sys.executable, "-m", "core.anchor_service", "enroll", "--state",
                    str(Path(directory) / "state"), "--namespace", os.environ[ANCHOR_NAMESPACE_ENV],
                    "--store-id", store_id], cwd=str(ROOT), check=True)
    assert governed(world, Adapter(), store)["status"] == "PASS"


def test_local_state_unknown_to_the_anchor_is_refused(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    store.save_if({"contract_id": world["contract_id"], "permit_id": world["permit_id"],
                   "policy_digest": world["contract"]["policy_digest"],
                   "execution_id": _execution(world), "identity_version": 1, "actor": world["actor"]}, 0)
    _blocked_by_anchor(world, store, "never recorded")


def test_genuine_run_and_resume_are_anchored_end_to_end(tmp_path):
    world, store = _passed(tmp_path)
    anchor = GovernedAnchor(AnchorClient.from_environment(), ea.load_store_identity(world["aios"]),
                            _execution(world), world["aios"])
    state, version = store.load_versioned()
    anchor.verify_continuity(store, state, version, ea.read_terminal_decision(world["aios"], _execution(world)))
    committed = anchor.record["committed"]
    assert committed["version"] == version and committed["digest"] == digest(state)
    assert committed["terminal_status"] == "PASS" and committed["wal_id"] == store.wal.replay().wal_id
    assert governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))["status"] == "PASS"


# --- rollback, truncation, replacement, downgrade, loss ------------------------

def test_tail_truncation_rollback_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    _write(store, _rows(store)[:-1])
    _blocked_by_anchor(world, store, "rollback, truncation or loss")


def test_total_loss_of_local_l3_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    os.unlink(store.wal_path)
    os.unlink(store.snapshot_path)
    _blocked_by_anchor(world, store, "rollback, truncation or loss")


def test_l6_terminal_decision_rollback_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    os.unlink(Path(world["aios"]) / ea.TERMINAL_DECISION_DIR / (_execution(world) + ".json"))
    _blocked_by_anchor(world, store, "anchored L6 terminal decision is missing")


def test_l3_and_l6_rolled_back_together_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    os.unlink(Path(world["aios"]) / ea.TERMINAL_DECISION_DIR / (_execution(world) + ".json"))
    _write(store, _rows(store)[:1])
    _blocked_by_anchor(world, store, "rollback, truncation or loss")


def test_replaced_authority_store_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    shutil.rmtree(world["aios"])
    world = make_world(tmp_path / "aios")  # fresh L5/L6 with a new store identity
    _blocked_by_anchor(world, store, "store replaced or lost")


def test_whole_wal_replacement_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    other_world = make_world(tmp_path / "other-aios")
    os.environ[ANCHOR_NAMESPACE_ENV] += "-other"
    try:
        _w, other = _passed(tmp_path / "other")
    finally:
        os.environ[ANCHOR_NAMESPACE_ENV] = os.environ[ANCHOR_NAMESPACE_ENV][:-len("-other")]
    shutil.copyfile(other.wal_path, store.wal_path)
    _blocked_by_anchor(world, store)


def test_v1_downgrade_of_the_same_states_is_detected(tmp_path):
    world, store = _passed(tmp_path)
    _write(store, _rechain(_rows(store), version=1))
    assert store.load_versioned()[1] > 0  # still a readable legacy WAL
    _blocked_by_anchor(world, store, "downgraded WAL")


def test_chain_aware_forged_append_is_an_unanchored_write(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "veto"})
    rows = _rows(store)
    forged = dict(rows[-1]["payload"]["state"], status="PASS")
    rows.append({"transition": rows[-1]["transition"], "payload": {**rows[-1]["payload"], "state": forged}})
    _write(store, _rechain(rows))
    _blocked_by_anchor(world, store, "unanchored or replaced write")


# --- crash protocol and concurrency ----------------------------------------------

class _Crash(BaseException):
    pass


def test_crash_after_prepare_before_local_write_is_rolled_forward_safely(tmp_path, monkeypatch):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    real = WalStateStore.commit_prepared

    def crash_on_terminal(self, record, expected):  # the terminal write
        if record["payload"]["state"].get("status") == "PASS":
            raise _Crash()
        return real(self, record, expected)

    with monkeypatch.context() as m:
        m.setattr(WalStateStore, "commit_prepared", crash_on_terminal)
        with pytest.raises(_Crash):
            governed(world, Adapter(), store)
    pending = GovernedAnchor(AnchorClient.from_environment(), ea.load_store_identity(world["aios"]),
                             _execution(world)).client.call(
        "read", store_id=ea.load_store_identity(world["aios"]), execution_id=_execution(world))["record"]
    assert pending["pending"] is not None and pending["pending"]["version"] == store.load_versioned()[1] + 1
    assert pending["pending"]["terminal_status"] == "PASS"
    result = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
    # D8b v4.2: a terminal pending point is never aborted (that would let the
    # runtime erase a veto). Without the local write the run is held BLOCKED by
    # the anchor layer; no false PASS, the pending terminal stays in place.
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(orch.ANCHOR_REASON), result
    assert "terminal pending" in result["block_reason"], result
    record = AnchorClient.from_environment().call(
        "read", store_id=ea.load_store_identity(world["aios"]), execution_id=_execution(world))["record"]
    assert record["pending"] is not None and record["pending"]["terminal_status"] == "PASS"
    assert record["committed"]["version"] == store.load_versioned()[1]


def test_crash_after_local_write_before_confirm_is_confirmed_on_resume(tmp_path, monkeypatch):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    real = GovernedAnchor.confirm
    calls = {"n": 0}

    def crash_once(self, inner, version):
        calls["n"] += 1
        if calls["n"] == 2:
            raise _Crash()
        return real(self, inner, version)

    with monkeypatch.context() as m:
        m.setattr(GovernedAnchor, "confirm", crash_once)
        with pytest.raises(_Crash):
            governed(world, Adapter(), store)
    written = store.load_versioned()
    result = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
    assert result.get("block_reason", "").startswith(ANCHOR_REASON) is False, result
    anchor = GovernedAnchor(AnchorClient.from_environment(), ea.load_store_identity(world["aios"]),
                            _execution(world))
    record = anchor.client.call("read", store_id=anchor.store_id, execution_id=anchor.execution_id)["record"]
    assert record["pending"] is None and record["committed"]["version"] >= written[1]


@pytest.mark.parametrize("failing_prepare", [1, 2])
def test_anchor_lost_mid_run_fails_closed(tmp_path, monkeypatch, failing_prepare):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    real = AnchorClient.call
    calls = {"prepare": 0}

    def flaky(self, op, **fields):
        if op == "prepare":
            calls["prepare"] += 1
            if calls["prepare"] == failing_prepare:
                raise AnchorUnavailable("anchor unreachable: simulated outage")
        return real(self, op, **fields)

    with monkeypatch.context() as m:
        m.setattr(AnchorClient, "call", flaky)
        outcome = None
        try:
            outcome = governed(world, Adapter(), store)
        except Exception as exc:
            outcome = exc
    # Nothing past the failed prepare reached L3.
    assert store.load_versioned()[1] == failing_prepare - 1
    if failing_prepare == 1:  # bootstrap never written: resumes cleanly once the anchor is back
        assert isinstance(outcome, dict) and outcome["status"] == "BLOCKED" or isinstance(outcome, Exception)
        assert governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))["status"] == "PASS"
    else:  # terminal write lost after L6 decided: never a false PASS, decision kept
        assert isinstance(outcome, Exception)
        result = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
        assert result["status"] == "BLOCKED" and result["block_reason"].startswith(orch.L6_BACKING_REASON)
        assert ea.read_terminal_decision(world["aios"], _execution(world))["status"] == "PASS"


def _raw_record(store, state):
    """A correctly chained WAL record for ``state`` (not written): an attacker
    with socket access can always build one."""
    return store.wal.prepare_append(transition="STATE_COMMITTED", payload={"namespace": "state", "state": state})


def test_concurrent_runtimes_cannot_both_advance_the_anchor(tmp_path):
    world, store = _passed(tmp_path)
    client = AnchorClient.from_environment()
    store_id, execution_id = ea.load_store_identity(world["aios"]), _execution(world)
    a = GovernedAnchor(client, store_id, execution_id)
    b = GovernedAnchor(client, store_id, execution_id)
    a.record = b.record = client.call("read", store_id=store_id, execution_id=execution_id)["record"]
    a.record = {**a.record, "committed": {**a.record["committed"], "terminal_status": None,
                                          "terminal_decision_digest": None}}
    with pytest.raises(AnchorRefused, match="terminal"):
        a.prepare(store, a.record["committed"]["version"] + 1, {"x": 1}, None, wal_record=_raw_record(store, {"x": 1}))


def test_counter_cas_refuses_a_stale_writer(tmp_path):
    world = make_world(tmp_path / "aios")
    client = AnchorClient.from_environment()
    store_id = ea.load_store_identity(world["aios"], create=True)
    execution_id = _execution(world)
    a = GovernedAnchor(client, store_id, execution_id)
    a._call("begin")
    b = GovernedAnchor(client, store_id, execution_id)
    b.record = dict(a.record)
    a.prepare(None, 1, {"n": 1}, None)
    with pytest.raises(AnchorRefused, match="counter mismatch|already pending"):
        b.prepare(None, 1, {"n": 2}, None)


# --- residual limitations (documented, not remediated) -------------------------

def test_residual_a_same_uid_attacker_can_drive_the_anchor_forward(tmp_path):
    """The anchor authenticates monotonicity, not the writer: a compromised
    runtime can prepare/confirm a forged successor (writer auth BLOCKED).
    The L6 layer still refuses a forged PASS (see the reproducer tests)."""
    world, store = _passed(tmp_path)
    world2 = make_world(tmp_path / "aios2")
    os.environ[ANCHOR_NAMESPACE_ENV] += "-r"
    try:
        store2 = WalStateStore(str(tmp_path / "r.json"))
        governed(world2, Adapter(), store2, verifier=lambda r, s: {"verified": False, "evidence": "veto"})
        client = AnchorClient.from_environment()
        anchor = GovernedAnchor(client, ea.load_store_identity(world2["aios"]), _execution(world2))
        state, version = store2.load_versioned()
        anchor.record = client.call("read", store_id=anchor.store_id, execution_id=anchor.execution_id)["record"]
        assert anchor.record["committed"]["terminal_status"] == "INCONCLUSIVE"
        with pytest.raises(AnchorRefused):  # terminal executions cannot be advanced
            forged = dict(state, note="forged")
            anchor.prepare(store2, version + 1, forged, None, wal_record=_raw_record(store2, forged))
    finally:
        os.environ[ANCHOR_NAMESPACE_ENV] = os.environ[ANCHOR_NAMESPACE_ENV][:-2]
    client = AnchorClient.from_environment()
    store_id = ea.load_store_identity(world["aios"])
    fresh = GovernedAnchor(client, store_id, "EX-" + "a" * 64)
    fresh._call("begin")
    fresh.prepare(None, 1, {"forged": True}, None)  # anyone with socket access can do this
    fresh.confirm(None, 1)
    assert fresh.record["committed"]["digest"] == digest({"forged": True})


def test_residual_anchor_under_the_same_uid_can_be_rolled_back_by_editing_its_state(
        tmp_path, monkeypatch, private_service):
    """Run under the runtime's UID the anchor's own state is writable, so it is
    not an independent trust root: restoring an old anchor state together with
    old local state goes undetected. Independence needs another principal."""
    sock, public, directory = private_service(auto_enroll=True)
    monkeypatch.setenv(ANCHOR_SOCKET_ENV, sock)
    monkeypatch.setenv(ANCHOR_PUBLIC_KEY_ENV, public)
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    state_file = Path(directory) / "state" / "anchor-state.json"
    governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "veto"})
    snapshot_wal, snapshot_anchor = Path(store.wal_path).read_bytes(), state_file.read_bytes()
    decision = Path(world["aios"]) / ea.TERMINAL_DECISION_DIR / (_execution(world) + ".json")
    # roll both L3 and the anchor back to after the first record
    rows = _rows(store)[:1]
    _write(store, rows)
    decision.unlink()
    data = json.loads(snapshot_anchor)
    rec = data["namespaces"][os.environ[ANCHOR_NAMESPACE_ENV]]["executions"][_execution(world)]
    rec["committed"] = {"version": 1, "digest": digest(rows[0]["payload"]["state"]), "wal_id": rows[0]["wal_id"],
                        "generation": 1, "wal_head": rows[0]["checksum"], "wal_sequence": 1,
                        "terminal_status": None, "terminal_decision_digest": None, "prepared_at": None}
    rec["pending"] = None
    state_file.write_bytes(json.dumps(data).encode())
    result = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
    assert not result.get("block_reason", "").startswith(ANCHOR_REASON)  # the anchor was fooled


def test_killed_anchor_service_blocks_and_restart_with_its_state_continues(tmp_path, monkeypatch):
    directory = tempfile.mkdtemp(prefix="aios-anc-")
    try:
        proc, sock, public = start_anchor_service(directory, auto_enroll=True)
        monkeypatch.setenv(ANCHOR_SOCKET_ENV, sock)
        monkeypatch.setenv(ANCHOR_PUBLIC_KEY_ENV, public)
        world = make_world(tmp_path / "aios")
        store = WalStateStore(str(tmp_path / "s.json"))
        assert governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False,
                                                                       "evidence": "veto"})["status"] == "INCONCLUSIVE"
        proc.kill()  # SIGKILL: the service's state was fsynced before each answer
        proc.wait(timeout=10)
        down = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
        assert down["status"] == "BLOCKED" and "unreachable" in down["block_reason"]
        proc, sock, public2 = start_anchor_service(directory, auto_enroll=False)
        assert public2 == public
        again = governed(world, Adapter(), WalStateStore(str(store.snapshot_path)))
        assert again["status"] == "INCONCLUSIVE", again  # continuity proven from the restarted anchor
    finally:
        proc.kill()
        proc.wait(timeout=10)
        shutil.rmtree(directory, ignore_errors=True)
