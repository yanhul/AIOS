"""F-03/F-03b: every public-writer launch boundary is an anchored L5/L6 fact.

Covers: the two audit probes (kernel + service restarted in local-cli), fault
injection between durable intent / W reservation / FD transfer / receipt,
restart on the actual SQLite ledger and witness anchor, anchor restore and
corruption, duplicate exec, and local-cli controls with and without local_stop.
Model-free: in-process kernel, real SQLite files, socketpairs. No provider.
"""
import os
import shutil
import socket
import sqlite3
import threading
import pytest
from core.vnext_anchor import AnchorDenied, FixtureAnchor
import core.vnext_authority as authority
from core.vnext_authority import Denied, Kernel, digest
from core.vnext_ipc import recv_frame, send_frame, recv_fence_fds
from core.vnext_ledger import Ledger
from core.vnext_service import KernelService
from tests.dr_reset.test_public_writer import pilot, WriterFake, BEFORE, A  # noqa: F401
from tests.dr_reset.test_public_timon_receiver import graph_pilot  # noqa: F401

MISSION = "00000000-0000-4000-8000-000000000001"
# Kept literal so this file also runs (red) on the pre-fix baseline.
LAUNCH_MODE = getattr(authority, "LAUNCH_MODE", "public-launch-mode")
STOP = {"status": "LOCAL_SCOPE_EMPTY", "mission": MISSION, "scope_digest": "a" * 64, "method": "populated_zero"}


def _proof(plan, stop=False):
    _, proof = WriterFake(plan, BEFORE, A).observe(MISSION, "b" * 40)
    assert "local_stop" not in proof
    return {**proof, "local_stop": dict(STOP)} if stop else proof


def _receipt(h, sub, proof):
    body = {"store": sub["store"], "effect": sub["effect"], "operation": sub["operation"],
            "submission": digest(sub), "receiver_instance": sub["receiver_instance"],
            "evidence": digest({"operation": sub["operation"], "submission": sub, "proposal": proof}),
            "outcome": "OBSERVED_SUCCESS", "proposal": proof}
    return h.sign("receiver", "receipt", body)


def _service(kernel, plan, mode):
    return KernelService(kernel, {"receiver": os.getuid()}, public_timon_review=digest(plan), public_timon_mode=mode)


def _call(service, env):
    a, z = socket.socketpair()
    with a, z:
        send_frame(a, {"request": env})
        service.handler()(z, None, None)
        return recv_frame(a)


def _service_native_exec(service, h, b):
    """Actual native exec through the service; recipient closes FDs like the launcher."""
    a, z = socket.socketpair()
    t = threading.Thread(target=service.handler(), args=(z, None, None), daemon=True)
    t.start()
    try:
        send_frame(a, {"request": h.sign("receiver", "receiver-exec-public-timon", b)})
        reply = recv_frame(a)
        if reply.get("ok") is not True:
            return reply
        fds = recv_fence_fds(a, 2)
        for fd in fds:
            os.close(fd)
        return reply
    finally:
        a.close(); t.join(2); z.close()


def _restart(h):
    """Fresh objects over the SAME ledger and witness SQLite files."""
    return Kernel(Ledger(h.path), h.principals, h.witness, clock=lambda: h.time, anchor=FixtureAnchor(h.anchor.filename))


def _intents(h, op):
    return h.sql("SELECT count(*) FROM proofs WHERE subject=? AND kind=?", (op, LAUNCH_MODE))[0][0]


def _modes(h, op):
    import json
    return [json.loads(r[0])["mode"] for r in h.sql("SELECT envelope FROM proofs WHERE subject=? AND kind=?", (op, LAUNCH_MODE))]


def _reserved(h, sub):
    return h.anchor.receiver_reservation(h.ledger.store_id, sub["operation"], sub["receiver"], sub["receiver_instance"], digest(sub))


def _native_gate(kernel, h, b, plan):
    with kernel.timon_transfer_gate(h.sign("receiver", "receiver-exec-public-timon", b), digest(plan), native=True):
        pass


def _assert_native_only_hold(kernel, h, sub, b, plan, *, reserved):
    """Every non-native or repeated route stays closed; no fresh W reservation."""
    with pytest.raises(Denied):
        _native_gate(kernel, h, b, plan)
    with pytest.raises(Denied):
        with kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
            pytest.fail("local-cli downgrade admitted")
    with pytest.raises(Denied):
        with kernel.repo_public_writer_gate(h.sign("broker", "receiver-send", {"effect": sub["effect"], "operation": sub["operation"]}),
                                            "receiver", sub["receiver_instance"]):
            pytest.fail("in-process launch admitted")
    with pytest.raises(Denied):
        kernel.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan))
    for mode in ("local-cli", "native-backend"):
        assert _call(_service(kernel, plan, mode), h.sign("receiver", "receiver-start-public-timon", b))["ok"] is False
    assert _intents(h, sub["operation"]) == 1
    assert _reserved(h, sub) is reserved


# --- the two audit probes, now green -----------------------------------------

def test_probe1_kernel_rejects_native_receipt_without_local_stop(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _native_gate(h.kernel, h, b, plan)
    with pytest.raises(Denied, match="local scope exit"):
        h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan)))
    assert h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True))) == "OBSERVED"


def test_probe2_restarted_local_cli_service_and_kernel_reject(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _native_gate(h.kernel, h, b, plan)
    k2 = _restart(h)
    assert _call(_service(k2, plan, "local-cli"), _receipt(h, sub, _proof(plan)))["ok"] is False
    with pytest.raises(Denied, match="local scope exit"):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))
    assert _call(_service(k2, plan, "local-cli"), _receipt(h, sub, _proof(plan, stop=True))) == {"ok": True, "value": "OBSERVED"}


# --- fault injection ---------------------------------------------------------

def test_crash_after_durable_intent_before_reservation(graph_pilot, monkeypatch):
    h, sub, b, plan, _ = graph_pilot
    def crash(*a, **k):
        raise AnchorDenied("injected crash before W reservation")
    monkeypatch.setattr(h.anchor, "reserve_receiver", crash)
    with pytest.raises((Denied, AnchorDenied)):
        _native_gate(h.kernel, h, b, plan)
    monkeypatch.undo()
    assert _intents(h, sub["operation"]) == 1 and _reserved(h, sub) is False
    _assert_native_only_hold(h.kernel, h, sub, b, plan, reserved=False)
    # No reservation -> no receipt at all, even with local_stop.
    with pytest.raises(Denied):
        h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True)))
    k2 = _restart(h)
    _assert_native_only_hold(k2, h, sub, b, plan, reserved=False)
    assert _service_native_exec(_service(k2, plan, "native-backend"), h, b)["ok"] is False
    assert _reserved(h, sub) is False


def test_crash_after_reservation_before_fd_transfer(graph_pilot, monkeypatch):
    h, sub, b, plan, _ = graph_pilot
    import core.vnext_service as service_module
    def crash(*a, **k):
        raise OSError("injected crash before FD transfer")
    monkeypatch.setattr(service_module, "send_fence_fds", crash)
    a, z = socket.socketpair()
    with a, z:
        send_frame(a, {"request": h.sign("receiver", "receiver-exec-public-timon", b)})
        _service(h.kernel, plan, "native-backend").handler()(z, None, None)
        assert recv_frame(a)["value"]["status"] == "PUBLIC_TIMON_NATIVE_EXEC_FENCED"  # status frame precedes FDs
        assert recv_frame(a)["ok"] is False  # FD transfer crashed; launcher got no FDs
    monkeypatch.undo()
    assert _intents(h, sub["operation"]) == 1 and _reserved(h, sub) is True
    _assert_native_only_hold(h.kernel, h, sub, b, plan, reserved=True)
    k2 = _restart(h)
    _assert_native_only_hold(k2, h, sub, b, plan, reserved=True)
    with pytest.raises(Denied, match="local scope exit"):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))
    assert k2.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True))) == "OBSERVED"


def test_lost_ack_after_fd_transfer_no_fresh_reservation(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    svc = _service(h.kernel, plan, "native-backend")
    assert _service_native_exec(svc, h, b)["value"]["authority"] == "NATIVE_EXEC_ONLY"
    # Launcher lost the ACK and retries; operator restarts in either mode.
    assert _service_native_exec(svc, h, b)["ok"] is False
    k2 = _restart(h)
    assert _service_native_exec(_service(k2, plan, "native-backend"), h, b)["ok"] is False
    _assert_native_only_hold(k2, h, sub, b, plan, reserved=True)
    with sqlite3.connect(h.anchor.filename) as db:
        assert db.execute("SELECT count(*) FROM receiver_ops WHERE operation=?", (sub["operation"],)).fetchone()[0] == 1


def test_receipt_lost_ack_is_idempotent_and_never_drops_local_stop(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _native_gate(h.kernel, h, b, plan)
    good = _receipt(h, sub, _proof(plan, stop=True))
    assert h.kernel.receive_cooperative(good) == "OBSERVED"
    k2 = _restart(h)
    assert k2.receive_cooperative(good) == "OBSERVED"  # same receipt replay after lost ACK
    with pytest.raises(Denied):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))


def test_revocation_before_intent_commit_leaves_nothing_durable(graph_pilot):
    h, sub, b, plan, c = graph_pilot
    permit = h.sql("SELECT permit FROM effects WHERE id=?", (sub["effect"],))[0][0]
    h.anchor.record_negative(h.ledger.store_id, "permit", permit, {"injected": "negative"})
    with pytest.raises(Denied):
        _native_gate(h.kernel, h, b, plan)
    assert _intents(h, sub["operation"]) == 0 and _reserved(h, sub) is False


def test_duplicate_native_exec_is_denied_once_intent_exists(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _native_gate(h.kernel, h, b, plan)
    with pytest.raises(Denied):
        _native_gate(h.kernel, h, b, plan)
    assert _intents(h, sub["operation"]) == 1


# --- actual ledger / witness anchor restore and corruption --------------------

def _backup(src, dst):
    with sqlite3.connect(src) as s, sqlite3.connect(dst) as d:
        s.backup(d)


def _restore(bak, path):
    for suffix in ("", "-wal", "-shm"):
        p = str(path) + suffix
        if os.path.exists(p):
            os.remove(p)
    _backup(bak, path)
    os.chmod(path, 0o600)


def test_witness_anchor_restored_before_intent_fails_closed(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    bak = tmp_path / "anchor-before-intent.sqlite"
    _backup(h.anchor.filename, bak)
    _native_gate(h.kernel, h, b, plan)
    _restore(bak, h.anchor.filename)
    k2 = _restart(h)
    with pytest.raises(Denied):
        _native_gate(k2, h, b, plan)
    with pytest.raises(Denied):
        with k2.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
            pytest.fail("restored anchor allowed local-cli")
    with pytest.raises(Denied):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))


def test_ledger_restored_before_intent_fails_closed(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    bak = tmp_path / "ledger-before-intent.sqlite"
    _backup(h.path, bak)
    _native_gate(h.kernel, h, b, plan)
    _restore(bak, h.path)  # intent erased from L5 by rollback
    k2 = _restart(h)
    with pytest.raises(Denied):
        with k2.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
            pytest.fail("ledger rollback allowed local-cli downgrade")
    with pytest.raises(Denied):
        _native_gate(k2, h, b, plan)
    with pytest.raises(Denied):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))


def test_corrupted_witness_anchor_fails_closed(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    for suffix in ("-wal", "-shm"):
        p = str(h.anchor.filename) + suffix
        if os.path.exists(p):
            os.remove(p)
    with open(h.anchor.filename, "r+b") as f:
        f.write(b"\0" * 4096)
    with pytest.raises((Denied, AnchorDenied)):
        _native_gate(_restart(h), h, b, plan)
    assert _intents(h, sub["operation"]) == 0


# --- local-cli controls: valid fixtures are not tightened ---------------------

def test_local_cli_control_without_local_stop_still_accepted(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    with h.kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
        pass
    assert _modes(h, sub["operation"]) == ["local-cli"]
    assert h.kernel.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan))["status"] == "OBSERVATION_ACTIVE"
    assert _call(_service(h.kernel, plan, "local-cli"), _receipt(h, sub, _proof(plan))) == {"ok": True, "value": "OBSERVED"}


def test_local_cli_control_with_local_stop_still_accepted(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    with h.kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
        pass
    assert h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True))) == "OBSERVED"


def test_native_service_still_requires_local_stop_without_intent(graph_pilot):
    """Defence in depth unchanged: native-configured service keeps its own check."""
    h, sub, b, plan, _ = graph_pilot
    with h.kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
        pass
    assert _call(_service(h.kernel, plan, "native-backend"), _receipt(h, sub, _proof(plan)))["ok"] is False


def test_local_cli_start_then_native_exec_is_denied(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    with h.kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
        pass
    with pytest.raises(Denied):
        _native_gate(h.kernel, h, b, plan)
    assert _modes(h, sub["operation"]) == ["local-cli"]


def test_crash_between_anchor_reserve_and_ledger_commit_holds(graph_pilot, monkeypatch):
    """Anchor pending + old L5 state is ambiguous: everything non-negative is refused."""
    h, sub, b, plan, _ = graph_pilot
    def crash(*a, **k):
        raise AnchorDenied("injected crash after reserve, before L5 commit")
    monkeypatch.setattr(h.anchor, "fence", crash)
    with pytest.raises(Denied):
        _native_gate(h.kernel, h, b, plan)
    monkeypatch.undo()
    assert _intents(h, sub["operation"]) == 0 and _reserved(h, sub) is False
    k2 = _restart(h)
    with pytest.raises(Denied):
        _native_gate(k2, h, b, plan)
    with pytest.raises(Denied):
        with k2.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
            pytest.fail("ambiguous anchor allowed local-cli")
    assert _reserved(h, sub) is False
