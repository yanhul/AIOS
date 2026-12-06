"""P1 unit/integration tests for core.r5c_vstore (R5c v9 SR-5.2).

These tests use process-level fault injection only. They do NOT simulate power loss and prove
nothing about on-device durability (that is RT-S12, tests/r5c_p2/, BLOCKED)."""
import os
import threading

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core import r5c_vstore as vs

SEAL = b"test-seal-key-not-production-0001"


@pytest.fixture()
def ka():
    k = Ed25519PrivateKey.generate()      # test fixture key, never a production K_A
    rec = vs.canonical({"type": vs.EPOCH_TYPE, "epoch": 3})
    return k.public_key(), rec, k.sign(rec)


@pytest.fixture()
def store_root(tmp_path, ka):
    pub, rec, sig = ka
    root = str(tmp_path / "vstore")
    vs.provision_store(root, seal_key=SEAL, epoch_record=rec, epoch_signature=sig, ka_public_key=pub, hwm_ms=1000)
    return root


def recover(root, ka, fs=None, **kw):
    pub, rec, sig = ka
    return vs.startup_recover(root, seal_key=SEAL, epoch_record=rec, epoch_signature=sig,
                              ka_public_key=pub, fs=fs or vs.FsOps(), **kw)


def lay(root):
    return vs.Layout(root)


class FailAt(vs.FsOps):
    """Raise OSError at the n-th call of `op` (optionally only for a path suffix). Fault injection, not a mock of success."""

    def __init__(self, op, path_suffix=None, nth=1):
        super().__init__()
        self.op, self.suffix, self.nth, self.count = op, path_suffix, nth, 0

    def _maybe(self, op, path):
        if op == self.op and (self.suffix is None or path.endswith(self.suffix)):
            self.count += 1
            if self.count == self.nth:
                raise OSError(5, f"injected {op} failure", path)

    def open_dir(self, path):
        self._maybe("open_dir", path)
        return super().open_dir(path)

    def fsync_dir(self, path):
        fd = self.open_dir(path)
        try:
            self.ev("fsync_dir", path)
            self._maybe("fsync_dir", path)
            os.fsync(fd)
        finally:
            os.close(fd)

    def rename_noreplace(self, src, dst):
        self._maybe("rename_noreplace", dst)
        super().rename_noreplace(src, dst)


def order(events, *needles):
    """Index of each needle (op, path-suffix or step name) in the event list, in order of first match after the previous."""
    idx, start = [], 0
    for n in needles:
        for i in range(start, len(events)):
            op, p = events[i]
            if (op, p) == n or (op == n[0] and p.endswith(n[1])):
                idx.append(i)
                start = i + 1
                break
        else:
            raise AssertionError(f"{n} not found after index {start}")
    return idx


# ---------------------------------------------------------------- happy path
def test_happy_path_commit_and_restart(store_root, ka):
    st = recover(store_root, ka)
    for i in range(3):
        r = st.commit([{"op": "x", "i": i}], 2000 + i)
        assert r.seq == i + 1
    st.close()
    st2 = recover(store_root, ka)
    assert st2.base.seq == 3 and st2.base.hwm == 2002
    assert sorted(os.listdir(lay(store_root).committed)) == ["seg.3.1", "seg.3.2", "seg.3.3"]
    assert os.listdir(lay(store_root).pending) == []
    st2.close()


def test_commit_step_order_tier_l(store_root, ka):
    st = recover(store_root, ka)
    st.fs.events.clear()
    st.commit([{"a": 1}], 5000)
    steps = [p for op, p in st.fs.events if op == "step"]
    assert steps == ["S0c", "S0d", "S2", "S3", "S5", "S6", "S6a", "S6b"]
    assert not any(op == "anchor" for op, _ in st.fs.events)   # Tier-L: no S4
    st.close()


def test_hwm_never_decreases(store_root, ka):
    st = recover(store_root, ka)
    st.commit([], 9000)
    st.commit([], 100)
    assert st.base.hwm == 9000
    st.close()


# ---------------------------------------------------------------- LR-4 / committed / SV-6b on all branches
def _crash_at_s6a(store_root, ka):
    st = recover(store_root, ka, fs=FailAt("rename_noreplace", "committed/seg.3.1"))
    with pytest.raises(vs.ClockStateUnavailable):
        st.commit([{"x": 1}], 3000)
    assert st.fail_stopped
    st.close()


def test_pending_segment_recovery_lr4(store_root, ka):
    _crash_at_s6a(store_root, ka)
    L = lay(store_root)
    assert os.listdir(L.committed) == [] and len(os.listdir(L.pending)) == 1
    fs = vs.FsOps()
    st = recover(store_root, ka, fs=fs)
    assert st.base.seq == 1 and ("LR-4", L.committed_name(3, 1)) in st.log
    assert os.listdir(L.pending) == []
    order(fs.events, ("step", "SV-6"), ("rename_noreplace", "committed/seg.3.1"),
          ("step", "SV-6b"), ("fsync_dir", "committed"), ("fsync_dir", "pending"), ("step", "SV-7"))
    st.close()


def test_already_committed_segment_recovery(store_root, ka):
    # crash between S6a and S6b: inject failure on the first S6b fsync
    st = recover(store_root, ka, fs=FailAt("fsync_dir", "ledger/committed", nth=2))   # nth=1 is startup SV-6b
    with pytest.raises(vs.ClockStateUnavailable):
        st.commit([{"x": 1}], 3000)
    st.close()
    L = lay(store_root)
    assert os.listdir(L.committed) == ["seg.3.1"]
    fs = vs.FsOps()
    st = recover(store_root, ka, fs=fs)
    assert st.base.seq == 1 and not any(e[0] == "LR-4" for e in st.log)
    order(fs.events, ("step", "SV-6"), ("step", "SV-6b"), ("fsync_dir", "committed"), ("fsync_dir", "pending"), ("step", "SV-7"))
    st.close()


@pytest.mark.parametrize("branch", ["genesis", "committed", "lr4"])
def test_sv6b_runs_on_every_branch_before_first_serve(store_root, ka, branch):
    if branch == "committed":
        st = recover(store_root, ka); st.commit([], 2000); st.close()
    elif branch == "lr4":
        _crash_at_s6a(store_root, ka)
    fs = vs.FsOps()
    srv = vs.VServer(lambda: recover(store_root, ka, fs=fs))
    assert srv.handle({"records": [], "decision_time_ms": 1}) == vs.UNAVAILABLE   # before start
    assert srv.start() == "SERVING"
    assert srv.handle({"records": [], "decision_time_ms": 7000})["status"] == "OK"
    i = order(fs.events, ("step", "SV-6b"), ("fsync_dir", "ledger/committed"), ("fsync_dir", "ledger/pending"),
              ("step", "SV-7"), ("step", "SV-9"), ("serve", "1"))
    assert i == sorted(i)
    srv.store.close()


# ---------------------------------------------------------------- SV-6b failures: fail-closed, nothing served
@pytest.mark.parametrize("op,suffix,code", [
    ("open_dir", "ledger/committed", "SV6B_FSYNC_COMMITTED_FAILED"),
    ("fsync_dir", "ledger/committed", "SV6B_FSYNC_COMMITTED_FAILED"),
    ("open_dir", "ledger/pending", "SV6B_FSYNC_PENDING_FAILED"),
    ("fsync_dir", "ledger/pending", "SV6B_FSYNC_PENDING_FAILED"),
])
@pytest.mark.parametrize("branch", ["committed", "lr4"])
def test_sv6b_failure_fails_closed(store_root, ka, op, suffix, code, branch):
    if branch == "committed":
        st = recover(store_root, ka); st.commit([], 2000); st.close()
    else:
        _crash_at_s6a(store_root, ka)
    # nth: in the LR-4 branch nothing else opens these dirs before SV-6b during startup
    srv = vs.VServer(lambda: recover(store_root, ka, fs=FailAt(op, suffix)))
    assert srv.start() == "UNAVAILABLE" and srv.diagnostic == code
    assert srv.handle({"records": [], "decision_time_ms": 9}) == vs.UNAVAILABLE
    assert srv.served == 0 and srv.store is None
    # lock released: a correct restart still works
    st = recover(store_root, ka); assert st.base.seq == 1; st.close()


# ---------------------------------------------------------------- no-replace collision
def test_noreplace_collision_never_overwrites(store_root, ka):
    L = lay(store_root)
    st = recover(store_root, ka)
    target = L.committed_name(3, 1)
    with open(target, "wb") as f:
        f.write(b"SENTINEL")
    os.chmod(target, 0o600)
    with pytest.raises(vs.ClockStateUnavailable):
        st.commit([{"x": 1}], 2000)
    assert open(target, "rb").read() == b"SENTINEL"
    with pytest.raises(vs.ClockStateUnavailable, match="FAIL_STOPPED"):
        st.commit([], 2001)                              # fail-stop: no further commits
    st.close()
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        recover(store_root, ka)
    assert ei.value.code == "LEDGER_SEGMENT_DUPLICATE"   # LR-6
    assert open(target, "rb").read() == b"SENTINEL"


# ---------------------------------------------------------------- HWM / ledger corrupt, missing, ambiguous
def _expect(store_root, ka, code):
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        recover(store_root, ka)
    assert ei.value.code == code


def _committed_store(store_root, ka, n=2):
    st = recover(store_root, ka)
    for i in range(n):
        st.commit([{"i": i}], 2000 + i)
    st.close()
    return lay(store_root)


def test_current_missing(store_root, ka):
    os.unlink(lay(store_root).current); _expect(store_root, ka, "HWM_CURRENT_INVALID")


def test_current_truncated(store_root, ka):
    L = _committed_store(store_root, ka)
    data = open(L.current, "rb").read()
    with open(L.current, "wb") as f:
        f.write(data[: len(data) // 2])
    _expect(store_root, ka, "HWM_CURRENT_INVALID")


def test_current_bitflip_seal(store_root, ka):
    L = _committed_store(store_root, ka)
    data = bytearray(open(L.current, "rb").read())
    i = data.index(b'"hwm":') + 6
    data[i] = ord("9") if data[i] != ord("9") else ord("8")
    open(L.current, "wb").write(bytes(data))
    _expect(store_root, ka, "HWM_CURRENT_INVALID")


def test_wrong_epoch_record(store_root, ka):
    pub, _, _ = ka
    k = Ed25519PrivateKey.generate()
    rec = vs.canonical({"type": vs.EPOCH_TYPE, "epoch": 4})
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        vs.startup_recover(store_root, seal_key=SEAL, epoch_record=rec, epoch_signature=k.sign(rec), ka_public_key=pub)
    assert ei.value.code == "EPOCH_RECORD_INVALID"


def test_wrong_seal_key(store_root, ka):
    pub, rec, sig = ka
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        vs.startup_recover(store_root, seal_key=b"other", epoch_record=rec, epoch_signature=sig, ka_public_key=pub)
    assert ei.value.code == "HWM_CURRENT_INVALID"


def test_lr2_committed_segment_missing(store_root, ka):
    L = _committed_store(store_root, ka, 3)
    os.unlink(L.committed_name(3, 1)); _expect(store_root, ka, "LEDGER_SEGMENT_MISSING")


def test_lr3_committed_segment_corrupt(store_root, ka):
    L = _committed_store(store_root, ka, 3)
    p = L.committed_name(3, 2)
    open(p, "ab").write(b" ")
    _expect(store_root, ka, "LEDGER_SEGMENT_CORRUPT")


def test_lr5_pending_corrupt(store_root, ka):
    _crash_at_s6a(store_root, ka)
    L = lay(store_root)
    p = os.path.join(L.pending, os.listdir(L.pending)[0])
    data = open(p, "rb").read()
    open(p, "wb").write(data[:-3])
    _expect(store_root, ka, "LEDGER_SEGMENT_CORRUPT")


def test_lr7_committed_ahead(store_root, ka):
    L = _committed_store(store_root, ka, 1)
    p = L.committed_name(3, 5)
    open(p, "wb").write(b"x"); os.chmod(p, 0o600)
    _expect(store_root, ka, "LEDGER_AHEAD_OF_HWM")


def test_lr10_pending_ahead(store_root, ka):
    L = _committed_store(store_root, ka, 1)
    p = L.pending_name(3, 9, "a" * 32)
    open(p, "wb").write(b"x"); os.chmod(p, 0o600)
    _expect(store_root, ka, "LEDGER_PENDING_AHEAD")


def test_lr11_referenced_segment_absent(store_root, ka):
    L = _committed_store(store_root, ka, 1)
    os.unlink(L.committed_name(3, 1)); _expect(store_root, ka, "LEDGER_SEGMENT_MISSING")


@pytest.mark.parametrize("name,mode", [("junk", 0o600), ("seg.3.1.ZZ", 0o600)])
def test_lr13_bad_name(store_root, ka, name, mode):
    L = _committed_store(store_root, ka, 1)
    p = os.path.join(L.pending, name)
    open(p, "wb").write(b"x"); os.chmod(p, mode)
    _expect(store_root, ka, "LEDGER_STORE_TAMPERED")


def test_lr13_bad_mode(store_root, ka):
    L = _committed_store(store_root, ka, 1)
    os.chmod(L.committed_name(3, 1), 0o644)
    _expect(store_root, ka, "LEDGER_STORE_TAMPERED")


@pytest.mark.parametrize("which", ["pending", "committed", "quarantine", "hwm"])
def test_lr14_layout(store_root, ka, which):
    L = lay(store_root)
    d = getattr(L, which)
    os.chmod(d, 0o755)
    _expect(store_root, ka, "LEDGER_STORE_LAYOUT_INVALID")
    os.chmod(d, 0o700)
    os.rename(d, d + ".x"); os.symlink(d + ".x", d)
    _expect(store_root, ka, "LEDGER_STORE_LAYOUT_INVALID")


def test_tier_a_refused(store_root, ka):
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        recover(store_root, ka, tier="A")
    assert ei.value.code == "TIER_A_NOT_IMPLEMENTED"


# ---------------------------------------------------------------- Tier-L: temp never adopted; orphans quarantined
def test_tier_l_temp_never_adopted_and_orphans_quarantined(store_root, ka):
    st = recover(store_root, ka, fs=FailAt("fsync_dir", "vstore/hwm", nth=1))   # fails at S3
    with pytest.raises(vs.ClockStateUnavailable):
        st.commit([{"x": 1}], 2000)
    st.close()
    L = lay(store_root)
    assert os.path.exists(L.tmp_name(3, 1)) and len(os.listdir(L.pending)) == 1
    st = recover(store_root, ka)
    assert st.base.seq == 0                                   # temp not adopted
    q = sorted(os.listdir(L.quarantine))
    assert q[0].startswith("hwm.tmp.3.1") or q[1].startswith("hwm.tmp.3.1")
    assert any(x.startswith("pending.seg.3.1.") for x in q)
    assert os.listdir(L.pending) == []
    st.close()


# ---------------------------------------------------------------- lock, refusal, concurrency, canonical
def test_second_process_lock(store_root, ka):
    st = recover(store_root, ka)
    with pytest.raises(vs.StoreLocked):
        recover(store_root, ka)
    st.close()


def test_refusal_before_s0a_writes_nothing(store_root, ka):
    st = recover(store_root, ka)

    def refuse(_b):
        raise vs.Refusal("STALE_VERSION")
    with pytest.raises(vs.Refusal):
        st.commit([{"x": 1}], 2000, precheck=refuse)
    L = lay(store_root)
    assert os.listdir(L.pending) == [] and os.listdir(L.committed) == [] and st.base.seq == 0
    assert st.fail_stopped is None
    st.close()


def test_concurrent_commits_serialized(store_root, ka):
    st = recover(store_root, ka)
    out, errs = [], []

    def worker(i):
        try:
            out.append(st.commit([{"w": i}], 2000 + i).seq)
        except Exception as e:      # noqa: BLE001
            errs.append(e)
    th = [threading.Thread(target=worker, args=(i,)) for i in range(16)]
    [t.start() for t in th]; [t.join() for t in th]
    assert not errs and sorted(out) == list(range(1, 17))
    st.close()
    st = recover(store_root, ka)
    assert st.base.seq == 16
    st.close()


@pytest.mark.parametrize("raw", [b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":1.5}', b'{"b":1, "a":2}', b'{"b":1,"a":2}'])
def test_parse_canonical_rejects(raw):
    with pytest.raises(ValueError):
        vs.parse_canonical(raw)


# ---------------------------------------------------------------- regression tests for independent R5c findings
def test_f1_quarantine_collision_fails_startup_closed(store_root, ka):
    st = recover(store_root, ka, fs=FailAt("fsync_dir", "vstore/hwm", nth=1))
    with pytest.raises(vs.ClockStateUnavailable):
        st.commit([{"x": 1}], 2000)
    st.close()
    L = lay(store_root)
    collision = os.path.join(L.quarantine, "hwm.tmp.3.1")
    with open(collision, "wb") as f:
        f.write(b"occupied")
    os.chmod(collision, 0o600)
    with pytest.raises(vs.ClockStateUnavailable) as ei:
        recover(store_root, ka)
    assert ei.value.code == "QUARANTINE_FAILED"


@pytest.mark.parametrize("op,suffix", [
    ("listdir", "ledger/committed"),
    ("flock", "ledger/LOCK"),
])
def test_f2_startup_oserror_is_unavailable(store_root, ka, op, suffix):
    class Broken(vs.FsOps):
        def listdir(self, path):
            if op == "listdir" and path.endswith(suffix):
                raise PermissionError("injected")
            return super().listdir(path)

    fs = Broken()
    srv = vs.VServer(lambda: recover(store_root, ka, fs=fs))
    if op == "flock":
        def broken_flock(*args):
            raise OSError(37, "injected ENOLCK")
        original = vs.fcntl.flock
        vs.fcntl.flock = broken_flock
        try:
            assert srv.start() == "UNAVAILABLE"
        finally:
            vs.fcntl.flock = original
    else:
        assert srv.start() == "UNAVAILABLE"
    assert srv.store is None and srv.served == 0
    assert srv.handle({"records": [], "decision_time_ms": 1}) == vs.UNAVAILABLE


@pytest.mark.parametrize("request,reason", [
    ("not-a-dict", "INVALID_REQUEST"),
    (None, "INVALID_REQUEST"),
    ({"records": "abc", "decision_time_ms": 10}, "INVALID_RECORDS"),
    ({"records": None, "decision_time_ms": 10}, "INVALID_RECORDS"),
    ({"records": [], "decision_time_ms": 10, "hwm_override": 1}, "INVALID_REQUEST"),
    ({"records": []}, "INVALID_REQUEST"),
])
def test_f3_malformed_request_rejected_without_commit(store_root, ka, request, reason):
    srv = vs.VServer(lambda: recover(store_root, ka))
    assert srv.start() == "SERVING"
    result = srv.handle(request)
    assert result == {"status": "REJECTED", "reason_code": reason}
    assert srv.served == 0 and srv.store.base.seq == 0
    srv.store.close()
    st = recover(store_root, ka)
    assert st.base.seq == 0
    st.close()


@pytest.mark.parametrize("records", ["abc", None, [1.5], [b"x"]])
def test_commit_rejects_noncanonical_record_inputs_before_write(store_root, ka, records):
    st = recover(store_root, ka)
    with pytest.raises(vs.Refusal, match="INVALID_RECORDS"):
        st.commit(records, 100)
    assert st.base.seq == 0 and st.fail_stopped is None
    assert os.listdir(lay(store_root).pending) == []
    st.close()
