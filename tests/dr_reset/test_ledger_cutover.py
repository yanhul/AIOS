"""Offline v2->v3 cutover through a SEPARATE W service process (reference only).

Fixture setup (labelled): a real public-writer operation is produced on a v3
harness, its bytes are turned into a genuine-shaped v2 ledger with live WAL
frames, and the W anchor's committed head is provisioned to that v2
commitment as an old deployment would have it. Everything after that is the
real protocol: owner-signed approval, W compare-and-reserve over IPC,
single publication, W finish, recovery. No provider, no network beyond the
local socket, fixture keys only.
"""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import time
import pytest
from core.vnext_anchor import AnchorDenied, FixtureAnchor
from core.vnext_authority import Denied, Kernel, VERSION, canonical, digest
from core.vnext_ipc import IPCError
from core.vnext_ledger import Ledger
from core.vnext_witness_ipc import REFERENCE_STOP_PROOF
import scripts.dr_reset_ledger_cutover as cut
from scripts.dr_reset_ledger_migration_prepare import prepare, _v2_state, _json, _sha
from tests.dr_reset.test_public_writer import pilot, WriterFake, BEFORE, A  # noqa: F401
from tests.dr_reset.test_public_timon_receiver import graph_pilot  # noqa: F401
from tests.dr_reset.test_native_intent_binding import _proof, _receipt, _native_gate

ROOT = Path(__file__).resolve().parents[2]
W_CHILD = r"""
import json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import Principal
from core.vnext_witness_ipc import WitnessService
cfg = json.loads(Path(sys.argv[1]).read_text())
principals = {n: Principal(r, bytes.fromhex(k)) for n, (r, k) in cfg["principals"].items()}
key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(cfg["key"]).read_text()))
WitnessService(FixtureAnchor(Path(cfg["anchor"])), cfg["store"], principals, cfg["uids"], cfg["kernel_uid"],
               "witness", key, cfg["grant"], cutover_mode=cfg["mode"]).serve(cfg["socket"])
"""


class Env:
    def __init__(self, h, sub, b, plan, root, *, receipt, w_mode="offline-reference"):
        self.h, self.sub, self.b, self.plan, self.root = h, sub, b, plan, root
        if receipt:
            with h.kernel.timon_transfer_gate(h.sign("receiver", "receiver-start-public-timon", b), digest(plan)):
                pass
            assert h.kernel.receive_cooperative(_receipt(h, sub, _proof(plan))) == "OBSERVED"
        self.stored = h.sql("SELECT receipt FROM effects WHERE id=?", (sub["effect"],))[0][0]
        live = root / "live"
        live.mkdir(mode=0o700)
        self.target = live / "ledger.sqlite"
        self.pre = self._make_v2()
        self._provision_w_head(self.pre)
        self.candidate = root / "candidate"
        self.manifest = prepare(self.target, self.candidate, expected_store=h.ledger.store_id, expected_head=self.pre)
        self.proc, self.socket = self._start_w(w_mode)
        self.client = cut.WitnessClient(str(self.socket), os.getuid(), h.principals, "witness", "owner", h.keys["owner"])

    def _make_v2(self):
        """FIXTURE: v2 byte image (header v2) plus uncheckpointed WAL frames."""
        work = self.root / "work.sqlite"
        with sqlite3.connect(self.h.path) as s, sqlite3.connect(work) as d:
            s.backup(d)
        db = sqlite3.connect(work, isolation_level=None)
        db.execute("PRAGMA journal_mode=DELETE")
        db.execute("DELETE FROM proofs WHERE kind='public-launch-mode'")
        db.execute("DELETE FROM events WHERE kind='LAUNCH_MODE_BOUND'")
        db.execute("DROP TABLE schema_guard")
        db.execute("PRAGMA user_version=2")
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
        db.execute("INSERT INTO events(kind,subject,payload) VALUES('FIXTURE_WAL_FRAME','none','{}')")
        for suffix in ("", "-wal"):  # crash image: WAL frames not yet checkpointed
            data = Path(str(work) + suffix).read_bytes()
            fd = os.open(str(self.target) + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, data); os.close(fd)
        db.close()
        assert Path(str(self.target) + "-wal").stat().st_size > 0
        copy = self.root / "pre-probe"
        copy.mkdir()
        for suffix in ("", "-wal"):
            shutil.copyfile(str(self.target) + suffix, str(copy / "x.sqlite") + suffix)
        with sqlite3.connect(copy / "x.sqlite") as db:
            return _sha(_json(_v2_state(db)).encode())

    def _provision_w_head(self, head):
        """FIXTURE: W committed head as an old v2 deployment would have it."""
        with sqlite3.connect(self.h.anchor.filename) as db:
            db.execute("UPDATE stores SET head=?,pending=NULL WHERE store=?", (head, self.h.ledger.store_id))
            db.execute("INSERT OR IGNORE INTO history VALUES(?,?)", (self.h.ledger.store_id, head))

    def _start_w(self, mode):
        wdir = self.root / "w"
        wdir.mkdir(mode=0o700)
        keyfile = wdir / "witness.key"
        from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption
        keyfile.write_text(self.h.keys["witness"].private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()).hex())
        os.chmod(keyfile, 0o600)
        me = os.getuid()
        uids = {n: (me if n in ("owner", "witness") else 900000 + i) for i, n in enumerate(self.h.principals)}
        grant = self.h.sign("owner", "witness-fixture-grant", {"store": self.h.ledger.store_id, "issuer": "issuer",
                            "permit": "p1", "permit_digest": "d" * 64, "expires": 2 ** 40})
        cfg = {"principals": {n: (p.role, p.key.hex()) for n, p in self.h.principals.items()}, "uids": uids,
               "kernel_uid": 990000, "grant": [grant], "anchor": str(self.h.anchor.filename),
               "store": self.h.ledger.store_id, "key": str(keyfile), "mode": mode, "socket": str(wdir / "w.sock")}
        (wdir / "cfg.json").write_text(json.dumps(cfg))
        proc = subprocess.Popen([sys.executable, "-c", W_CHILD, str(wdir / "cfg.json")], cwd=ROOT,
                                env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)})
        for _ in range(200):
            if (wdir / "w.sock").exists():
                break
            time.sleep(.02)
        assert proc.poll() is None and (wdir / "w.sock").exists()
        return proc, wdir / "w.sock"

    def approval(self, **change):
        body = {"store": self.h.ledger.store_id, "release": cut.release_identity(), "predecessor": self.pre,
                "new_head": self.manifest["candidate_head"], "candidate_sha256": self.manifest["candidate_sha256"],
                "manifest_sha256": _sha((self.candidate / "MANIFEST.json").read_bytes()),
                "launch_mode_cutoff": self.manifest["launch_mode_cutoff"], "mode": "offline-reference",
                "stop_proof": dict(REFERENCE_STOP_PROOF), "target": cut.target_identity(self.target),
                "expires": int(time.time()) + 600}  # fixture value, not a default
        body.update(change)
        if change:
            return self.h.sign("owner", "ledger-cutover-approval", body)
        # The default approval is ONE envelope: recovery must present the exact
        # approval W reserved, so it is never regenerated within a test.
        if not hasattr(self, "_default_approval"):
            self._default_approval = self.h.sign("owner", "ledger-cutover-approval", body)
        return self._default_approval

    def run(self, fn="cutover", approval=None):
        f = cut.cutover if fn == "cutover" else cut.recover
        return f(self.target, self.candidate, approval or self.approval(), witness_client=self.client,
                 principals=self.h.principals, store=self.h.ledger.store_id)

    def w(self):
        s = self.client.status(self.h.ledger.store_id)
        return s["head"], s["pending"]

    def close(self):
        self.proc.terminate(); self.proc.wait(5)


@pytest.fixture
def env(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    e = Env(h, sub, b, plan, tmp_path, receipt=True)
    yield e
    e.close()


@pytest.fixture
def env_unlaunched(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    e = Env(h, sub, b, plan, tmp_path, receipt=False)
    yield e
    e.close()


def _kernel_after(e):
    return Kernel(Ledger(e.target), e.h.principals, e.h.witness, clock=lambda: e.h.time,
                  anchor=FixtureAnchor(e.h.anchor.filename))


def _assert_committed(e):
    assert e.w() == (e.manifest["candidate_head"], None)
    assert cut._target_is_candidate(cut._paths(e.target), e.approval()["body"])
    archive = cut._paths(e.target)["archive"]
    with pytest.raises(ValueError, match="unsupported ledger schema"):
        Ledger(archive / "ledger.sqlite")  # old schema refused, archived bytes untouched


# --- happy path + restart + history + quarantine -------------------------------

def test_cutover_commits_restart_opens_v3_and_old_receipt_reads(env):
    before = {p.name: p.read_bytes() for p in env.target.parent.iterdir()}
    r = env.run()
    assert r["status"] == "CUTOVER_COMMITTED" and r["production"] == "HOLD"
    assert r["independent_stop_proof"] == "NOT_AVAILABLE"
    _assert_committed(env)
    archive = cut._paths(env.target)["archive"]
    assert {p.name: p.read_bytes() for p in archive.iterdir()} == {k: v for k, v in before.items() if k.startswith("ledger.sqlite")}
    assert env.run("recover")["status"] == "ALREADY_COMMITTED"
    with pytest.raises(cut.Hold):
        env.run()  # never a second publication
    k = _kernel_after(env)  # restart: anchored v3 transaction verifies against W
    assert k.receive_cooperative(json.loads(env.stored)) == "OBSERVED"  # old signed receipt, history only
    with pytest.raises(Denied):
        k.receive_cooperative(_receipt(env.h, env.sub, _proof(env.plan, stop=True)))


def test_old_unlaunched_operation_gets_no_grant_after_cutover(env_unlaunched):
    e = env_unlaunched
    assert e.run()["status"] == "CUTOVER_COMMITTED"
    k = _kernel_after(e)
    with pytest.raises(Denied, match="quarantined"):
        _native_gate(k, e.h, e.b, e.plan)
    with pytest.raises(Denied, match="quarantined"):
        with k.timon_transfer_gate(e.h.sign("receiver", "receiver-start-public-timon", e.b), digest(e.plan)):
            pytest.fail("legacy grant")


def test_rollback_to_predecessor_is_refused(env):
    assert env.run()["status"] == "CUTOVER_COMMITTED"
    archive = cut._paths(env.target)["archive"]
    os.unlink(env.target)
    for name in ("ledger.sqlite", "ledger.sqlite-wal"):
        os.rename(archive / name, env.target.parent / name)
    with pytest.raises(cut.Hold, match="rollback rejected"):
        env.run("recover")
    with pytest.raises(ValueError, match="unsupported ledger schema"):
        Ledger(env.target)
    with pytest.raises(AnchorDenied):
        FixtureAnchor(env.h.anchor.filename).verify(env.h.ledger.store_id, env.pre)
    assert env.w() == (env.manifest["candidate_head"], None)


# --- refusals before any W change ----------------------------------------------

@pytest.mark.parametrize("change", [{"candidate_sha256": "0" * 64}, {"manifest_sha256": "0" * 64},
                                    {"release": "0" * 64}, {"target": "0" * 64}, {"expires": 1},
                                    {"mode": "production"},
                                    {"stop_proof": {"kind": "offline-reference-local-scan", "independent": True}}])
def test_bad_approval_refused_without_w_or_file_change(env, change):
    before = (env.w(), sorted(p.name for p in env.target.parent.iterdir()))
    with pytest.raises((cut.Hold, AnchorDenied)):
        env.run(approval=env.approval(**change))
    assert (env.w(), sorted(p.name for p in env.target.parent.iterdir())) == before


def test_old_principal_still_running_refused(env):
    fd = os.open(env.target, os.O_RDONLY)
    holder = subprocess.Popen(["sleep", "30"], pass_fds=(fd,))
    os.close(fd)
    try:
        with pytest.raises(cut.Hold, match="exclusive stop"):
            env.run()
        assert env.w() == (env.pre, None)
    finally:
        holder.kill(); holder.wait()


def test_competing_w_pending_head_refused_and_untouched(env):
    other = "e" * 64
    FixtureAnchor(env.h.anchor.filename).reserve(env.h.ledger.store_id, env.pre, other)
    with pytest.raises(cut.Hold, match="exact predecessor"):
        env.run()
    assert env.w() == (env.pre, other)
    with pytest.raises(cut.Hold, match="not the cutover W reserved"):
        env.run("recover")
    assert env.w() == (env.pre, other)


def test_competing_reserve_between_status_and_reserve(env, monkeypatch):
    other = "e" * 64
    real = cut.WitnessClient.reserve
    def race(self, approval):
        FixtureAnchor(env.h.anchor.filename).reserve(env.h.ledger.store_id, env.pre, other)
        return real(self, approval)
    monkeypatch.setattr(cut.WitnessClient, "reserve", race)
    with pytest.raises(cut.Hold, match="compare-and-reserve"):
        env.run()
    assert env.w() == (env.pre, other) and not cut._paths(env.target)["stage"].exists()
    assert Path(str(env.target) + "-wal").exists()  # predecessor untouched


def test_w_with_cutover_disabled_refuses(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    e = Env(h, sub, b, plan, tmp_path, receipt=False, w_mode="disabled")
    try:
        with pytest.raises(cut.Hold, match="compare-and-reserve"):
            e.run()
        assert e.w() == (e.pre, None)
    finally:
        e.close()


# --- fault injection: reserve / commit / finish ---------------------------------

def test_lost_reserve_ack_reconciles_forward_only_with_reserved_approval(env, monkeypatch):
    real, reserved = cut.WitnessClient.reserve, []
    def lost(self, approval):
        real(self, approval)
        reserved.append(approval)
        raise IPCError("reserve ACK lost")
    monkeypatch.setattr(cut.WitnessClient, "reserve", lost)
    assert env.run()["status"] == "HOLD_RECONCILE"
    monkeypatch.undo()
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    assert Path(str(env.target) + "-wal").exists()  # not yet published
    with pytest.raises(cut.Hold):
        env.run()  # a fresh cutover never re-reserves
    # A different (here: already expired) approval is not the reserved one.
    expired = env.approval(expires=int(time.time()) - 1)
    with pytest.raises(cut.Hold, match="not the cutover W reserved"):
        env.run("recover", approval=expired)
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    assert env.run("recover", approval=reserved[0])["status"] == "RECONCILED_COMMITTED"
    _assert_committed(env)


@pytest.mark.parametrize("crash_at", [1, 2, 3])
def test_crash_during_publication_reconciles_exact_candidate(env, monkeypatch, crash_at):
    real, calls = cut._move, []
    def crash(src, dst):
        calls.append(src)
        if len(calls) == crash_at:
            raise OSError("injected crash during publication")
        real(src, dst)
    monkeypatch.setattr(cut, "_move", crash)
    with pytest.raises(OSError):
        env.run()
    monkeypatch.undo()
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    assert env.run("recover")["status"] == "RECONCILED_COMMITTED"
    _assert_committed(env)
    assert _kernel_after(env).receive_cooperative(json.loads(env.stored)) == "OBSERVED"


def test_crash_after_publish_before_finish(env, monkeypatch):
    monkeypatch.setattr(cut.WitnessClient, "finish", lambda *a, **k: (_ for _ in ()).throw(IPCError("crash")))
    assert env.run()["status"] == "HOLD_RECONCILE"
    monkeypatch.undo()
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    assert env.run("recover")["status"] == "RECONCILED_COMMITTED"
    _assert_committed(env)


def test_lost_finish_ack_is_idempotent(env, monkeypatch):
    real = cut.WitnessClient.finish
    def lost(self, approval, head):
        real(self, approval, head)
        raise IPCError("finish ACK lost")
    monkeypatch.setattr(cut.WitnessClient, "finish", lost)
    assert env.run()["status"] == "HOLD_RECONCILE"
    monkeypatch.undo()
    assert env.run("recover")["status"] == "ALREADY_COMMITTED"
    _assert_committed(env)


def test_pending_with_wrong_published_bytes_holds(env, monkeypatch):
    monkeypatch.setattr(cut.WitnessClient, "finish", lambda *a, **k: (_ for _ in ()).throw(IPCError("crash")))
    env.run()
    monkeypatch.undo()
    with open(env.target, "r+b") as f:
        f.seek(200); f.write(b"\xff")
    with pytest.raises(cut.Hold):
        env.run("recover")
    assert env.w() == (env.pre, env.manifest["candidate_head"])  # W never cleared or finished
