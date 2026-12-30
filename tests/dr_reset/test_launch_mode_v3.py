"""F-03b: explicit launch mode for every boundary, legacy quarantine, v3 schema boundary.

Model-free. Real SQLite ledger + FixtureAnchor files, real forked processes for
the race. No provider. Offline migration is NOT implemented; the post-migration
state is simulated only to test the quarantine rule (see
_simulate_offline_cutoff).
"""
import hashlib
import multiprocessing
import os
import sqlite3
import pytest
from core.vnext_anchor import AnchorDenied
import core.vnext_ledger as ledger_module
from core.vnext_authority import Denied, digest
from core.vnext_ledger import Ledger

# Literal fallback so this file also runs (red) on the 547b34a baseline.
SCHEMA_VERSION = getattr(ledger_module, "SCHEMA_VERSION", 3)
from tests.dr_reset.test_public_writer import pilot, WriterFake, BEFORE, A  # noqa: F401
from tests.dr_reset.test_public_timon_receiver import graph_pilot  # noqa: F401
from tests.dr_reset.test_native_intent_binding import (_proof, _receipt, _restart, _reserved, _modes,
                                                       _native_gate, _service, _call)


def _start_gate(kernel, h, b, plan):
    with kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
        pass


def _inprocess_gate(kernel, h, sub):
    req = h.sign("broker", "receiver-send", {"effect": sub["effect"], "operation": sub["operation"]})
    with kernel.repo_public_writer_gate(req, "receiver", sub["receiver_instance"]):
        pass


def _all_grants_denied(kernel, h, sub, b, plan):
    for attempt in (lambda: _native_gate(kernel, h, b, plan), lambda: _start_gate(kernel, h, b, plan),
                    lambda: _inprocess_gate(kernel, h, sub)):
        with pytest.raises(Denied):
            attempt()


def _simulate_offline_cutoff(h):
    """FIXTURE ONLY: the state an explicit offline v2->v3 migration would leave.
    Every event up to now belongs to the pre-binding era. The anchor is advanced
    like the kernel does (reserve before L5 commit, finish after)."""
    with h.ledger.transaction() as db:
        pre = h.ledger.state_digest(db)
        db.execute("UPDATE schema_guard SET launch_mode_cutoff=(SELECT max(seq) FROM events)")
        post = h.ledger.state_digest(db)
        h.anchor.reserve(h.ledger.store_id, pre, post)
    h.anchor.finish(h.ledger.store_id, post)


# --- (1) explicit, durable mode for every boundary ----------------------------

def test_local_cli_mode_is_durable_before_grant(graph_pilot, monkeypatch):
    h, sub, b, plan, _ = graph_pilot
    monkeypatch.setattr(h.anchor, "reserve_receiver", lambda *a, **k: (_ for _ in ()).throw(AnchorDenied("crash")))
    with pytest.raises((Denied, AnchorDenied)):
        _start_gate(h.kernel, h, b, plan)
    monkeypatch.undo()
    assert _modes(h, sub["operation"]) == ["local-cli"] and _reserved(h, sub) is False
    k2 = _restart(h)
    _all_grants_denied(k2, h, sub, b, plan)
    with pytest.raises(Denied):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan)))
    assert _modes(h, sub["operation"]) == ["local-cli"] and _reserved(h, sub) is False


def test_inprocess_mode_recorded_and_exclusive(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _inprocess_gate(h.kernel, h, sub)
    assert _modes(h, sub["operation"]) == ["in-process"] and _reserved(h, sub) is True
    _all_grants_denied(h.kernel, h, sub, b, plan)
    with pytest.raises(Denied):
        h.kernel.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan))
    assert h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan))) == "OBSERVED"


def test_reservation_without_mode_is_quarantined(graph_pilot):
    """A W reservation with no mode (pre-patch style) never gets a mode, grant or receipt."""
    h, sub, b, plan, _ = graph_pilot
    h.anchor.reserve_receiver(h.ledger.store_id, sub["operation"], sub["receiver"], sub["receiver_instance"], digest(sub))
    _all_grants_denied(h.kernel, h, sub, b, plan)
    for proof in (_proof(plan), _proof(plan, stop=True)):
        with pytest.raises(Denied):
            h.kernel.receive_cooperative(_receipt(h, sub, proof))
    with pytest.raises(Denied):
        h.kernel.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan), native=True)
    assert _modes(h, sub["operation"]) == []


# --- legacy quarantine (post-migration state simulated) -----------------------

def test_legacy_operation_without_mode_is_quarantined(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _simulate_offline_cutoff(h)
    _all_grants_denied(h.kernel, h, sub, b, plan)
    for native in (False, True):
        with pytest.raises(Denied):
            h.kernel.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan), native=native)
    with pytest.raises(Denied):
        h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True)))
    assert _modes(h, sub["operation"]) == [] and _reserved(h, sub) is False


def test_legacy_stored_receipt_is_read_only_history(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    _start_gate(h.kernel, h, b, plan)
    stored = _receipt(h, sub, _proof(plan))
    assert h.kernel.receive_cooperative(stored) == "OBSERVED"
    raw_before = h.sql("SELECT receipt FROM effects WHERE id=?", (sub["effect"],))
    _simulate_offline_cutoff(h)
    k2 = _restart(h)
    assert k2.receive_cooperative(stored) == "OBSERVED"  # identical replay: history, no new effect
    with pytest.raises(Denied):
        k2.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True)))  # different receipt: refused
    status = k2.receiver_reconciliation_status(h.sign("receiver", "receiver-reconciliation-status",
        {"store": h.ledger.store_id, "effect": sub["effect"], "operation": sub["operation"], "receiver_instance": sub["receiver_instance"]}))
    assert status["state"] == "OBSERVED" and status["authority"] == "NONE"
    assert h.sql("SELECT receipt FROM effects WHERE id=?", (sub["effect"],)) == raw_before
    _all_grants_denied(k2, h, sub, b, plan)


# --- crash between anchor reserve and L5 commit, and after L5 commit ----------

def test_crash_after_ledger_commit_before_anchor_finish(graph_pilot, monkeypatch):
    h, sub, b, plan, _ = graph_pilot
    def crash(*a, **k):
        raise AnchorDenied("injected crash after L5 commit, before anchor finish")
    monkeypatch.setattr(h.anchor, "_finish", crash)
    with pytest.raises(Denied, match="finalization uncertain"):
        _native_gate(h.kernel, h, b, plan)
    monkeypatch.undo()
    assert _modes(h, sub["operation"]) == ["native-exec"] and _reserved(h, sub) is False
    k2 = _restart(h)  # anchor pending == committed L5 head: recovers, intent stays
    assert k2.timon_observation_status(h.sign("receiver", "receiver-watch-public-timon", b), digest(plan), native=True)["status"] == "AWAITING_LOCAL_ADMISSION"
    _all_grants_denied(k2, h, sub, b, plan)
    assert _reserved(h, sub) is False


# --- (2) version boundary -----------------------------------------------------

def _sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def _as_v2_fixture(src, dst):
    """FIXTURE: a pre-v3 ledger byte image (no schema_guard, user_version=2)."""
    with sqlite3.connect(src) as s, sqlite3.connect(dst) as d:
        s.backup(d)
    with sqlite3.connect(dst) as d:
        d.execute("DROP TABLE schema_guard")
        d.execute("PRAGMA user_version=2")
        d.execute("PRAGMA journal_mode=DELETE")
    os.chmod(dst, 0o600)


def test_v2_ledger_refused_read_only_bytes_and_receipts_preserved(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    _start_gate(h.kernel, h, b, plan)
    assert h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan))) == "OBSERVED"
    old = tmp_path / "v2.sqlite"
    _as_v2_fixture(h.path, old)
    before, files_before = _sha(old), sorted(os.listdir(tmp_path))
    with sqlite3.connect(f"file:{old}?mode=ro", uri=True) as db:
        receipts = db.execute("SELECT id,receipt FROM effects ORDER BY id").fetchall()
    for _ in range(2):
        with pytest.raises(ValueError, match="unsupported ledger schema"):
            Ledger(old)
    assert _sha(old) == before and sorted(os.listdir(tmp_path)) == files_before  # no -wal/-shm, no byte change
    with sqlite3.connect(f"file:{old}?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert db.execute("SELECT id,receipt FROM effects ORDER BY id").fetchall() == receipts


def test_schema_boundary_checked_in_every_transaction(graph_pilot):
    h, sub, b, plan, _ = graph_pilot
    k = h.kernel  # opened at v3
    with sqlite3.connect(h.path) as db:
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
    with pytest.raises((Denied, ValueError)):
        _native_gate(k, h, b, plan)
    with pytest.raises((Denied, ValueError)):
        k.receive_cooperative(_receipt(h, sub, _proof(plan, stop=True)))
    with sqlite3.connect(h.path) as db:
        db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        db.execute("DELETE FROM schema_guard")
    with pytest.raises((Denied, ValueError)):
        _start_gate(k, h, b, plan)
    assert _modes(h, sub["operation"]) == []


def test_fresh_ledger_is_v3_with_zero_cutoff(tmp_path):
    p = tmp_path / "fresh.sqlite"
    Ledger(p)
    with sqlite3.connect(f"file:{p}?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (SCHEMA_VERSION,)
        assert db.execute("SELECT version,launch_mode_cutoff FROM schema_guard").fetchall() == [(SCHEMA_VERSION, 0)]


# --- two real processes racing on one operation --------------------------------

def _racer(h, b, plan, native, barrier, out):
    try:
        k = _restart(h)
        barrier.wait(10)
        _native_gate(k, h, b, plan) if native else _start_gate(k, h, b, plan)
        out.put(("granted", native))
    except Denied:
        out.put(("denied", native))
    except BaseException as exc:  # noqa: BLE001 - reported to the parent
        out.put(("error:" + type(exc).__name__, native))


@pytest.mark.parametrize("pair", [(True, False), (True, True), (False, False)])
def test_two_process_race_single_mode_single_reservation(graph_pilot, pair):
    h, sub, b, plan, _ = graph_pilot
    ctx = multiprocessing.get_context("fork")
    barrier, out = ctx.Barrier(2), ctx.Queue()
    procs = [ctx.Process(target=_racer, args=(h, b, plan, native, barrier, out)) for native in pair]
    for p in procs:
        p.start()
    for p in procs:
        p.join(30)
    results = sorted(out.get(timeout=5) for _ in procs)
    assert [r[0] for r in results].count("granted") == 1, results
    assert all(r[0] in ("granted", "denied") for r in results), results
    granted = next(r[1] for r in results if r[0] == "granted")
    assert _modes(h, sub["operation"]) == ["native-exec" if granted else "local-cli"]
    with sqlite3.connect(h.anchor.filename) as db:
        assert db.execute("SELECT count(*) FROM receiver_ops WHERE operation=?", (sub["operation"],)).fetchone()[0] == 1


def test_uncheckpointed_v2_wal_with_zero_header_refused_without_opening(tmp_path):
    """Crash with committed schema v2 only in WAL: do not checkpoint or mutate."""
    import subprocess, sys
    old=tmp_path/"legacy-crashed.sqlite"
    code="""import sqlite3,os,sys
os.umask(0o077); db=sqlite3.connect(sys.argv[1])
db.execute('PRAGMA journal_mode=WAL'); db.execute('PRAGMA wal_autocheckpoint=0')
db.execute('CREATE TABLE old_data(body TEXT)'); db.execute("INSERT INTO old_data VALUES ('fixture')")
db.execute('PRAGMA user_version=2'); db.commit(); os._exit(0)
"""
    subprocess.run([sys.executable,"-c",code,str(old)],check=True)
    assert int.from_bytes(old.read_bytes()[60:64],"big")==0
    assert os.path.isfile(str(old)+"-wal")
    before={p.name:_sha(p) for p in tmp_path.iterdir()}
    with pytest.raises(ValueError,match="unsupported ledger schema"):
        Ledger(old)
    assert {p.name:_sha(p) for p in tmp_path.iterdir()}==before
