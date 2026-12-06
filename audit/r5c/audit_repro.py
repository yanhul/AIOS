import os, sys, shutil, traceback
sys.path.insert(0, "/tmp/audit_aios")
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core import r5c_vstore as vs
from tests.test_r5c_vstore import FailAt, SEAL
k = Ed25519PrivateKey.generate(); REC = vs.canonical({"type": vs.EPOCH_TYPE, "epoch": 3}); SIG = k.sign(REC); PUB = k.public_key()
def fresh(name):
    r = f"/tmp/audit_{name}"; shutil.rmtree(r, ignore_errors=True)
    vs.provision_store(r, seal_key=SEAL, epoch_record=REC, epoch_signature=SIG, ka_public_key=PUB, hwm_ms=1); return r
def rec(r, fs=None, **kw): return vs.startup_recover(r, seal_key=SEAL, epoch_record=REC, epoch_signature=SIG, ka_public_key=PUB, fs=fs or vs.FsOps(), **kw)
def case(name, fn):
    print(f"\n## {name}")
    try: fn()
    except Exception: traceback.print_exc(limit=1, file=sys.stdout)

def r1():
    r = fresh("r1"); L = vs.Layout(r)
    for i in (1, 2):
        st = rec(r, fs=FailAt("fsync_dir", "audit_r1/hwm"))           # crash-equivalent at S3 (process-level)
        try: st.commit([{"i": i}], 10)
        except vs.ClockStateUnavailable as e: print(f"crash{i}: commit -> {e.code}")
        st.close()
        st = rec(r); print(f"restart{i}: seq={st.base.seq} log={[x[0] for x in st.log]}"); 
        if i == 1: st.close()
    print("quarantine:", sorted(os.listdir(L.quarantine)), "hwm:", sorted(os.listdir(L.hwm)))
    try: st.commit([{"i": 3}], 11); print("commit OK")
    except vs.ClockStateUnavailable as e: print("first commit after restart2 ->", e.code, "|", e.detail[:60])
    st.close()
    st = rec(r)
    try: st.commit([{"i": 4}], 12); print("commit OK")
    except vs.ClockStateUnavailable as e: print("restart3 first commit ->", e.code)
    st.close()

def r2():
    r = fresh("r2")
    class BadList(vs.FsOps):
        def listdir(self, p):
            if p.endswith("committed"): raise PermissionError(13, "injected", p)
            return super().listdir(p)
    srv = vs.VServer(lambda: rec(r, fs=BadList()))
    try: print("start ->", srv.start())
    except Exception as e: print("start() raised", type(e).__name__, "| state:", srv.state, "served:", srv.served, "| handle ->", srv.handle({"records": [], "decision_time_ms": 1}))

def r2b():
    r = fresh("r2b")
    st = rec(r, fs=FailAt("rename_noreplace", "committed/seg.3.1"))
    try: st.commit([], 5)
    except vs.ClockStateUnavailable: pass
    st.close()
    class NoRenameat2(vs.FsOps):
        def rename_noreplace(self, s, d): raise AttributeError("undefined symbol: renameat2")
    srv = vs.VServer(lambda: rec(r, fs=NoRenameat2()))
    try: print("start ->", srv.start())
    except Exception as e: print("start() raised", type(e).__name__, "| state:", srv.state, "served:", srv.served)

def r3():
    r = fresh("r3"); L = vs.Layout(r)
    for n in ("garbage", "current.bak", "tmp.3.007"):
        open(os.path.join(L.hwm, n), "wb").write(b"x")
    os.mkdir(os.path.join(L.hwm, "subdir"))
    st = rec(r); print("startup OK seq", st.base.seq, "hwm/:", sorted(os.listdir(L.hwm))); st.close()

def r4():
    r = fresh("r4"); L = vs.Layout(r)
    os.chmod(L.lock, 0o666); st = rec(r); print("LOCK mode 0666 accepted:", st.base.seq == 0); st.close()
    os.unlink(L.lock); os.symlink("/tmp/audit_lock_target", L.lock); open("/tmp/audit_lock_target", "w").close()
    try: rec(r)
    except vs.ClockStateUnavailable as e: print("LOCK symlink ->", e.code)
    os.unlink(L.lock)
    try: rec(r)
    except vs.ClockStateUnavailable as e: print("LOCK missing ->", e.code)
    r2_ = fresh("r4b"); a = rec(r2_); srv = vs.VServer(lambda: rec(r2_)); print("contention ->", srv.start(), srv.diagnostic); a.close()

def r6():
    r = fresh("r6"); L = vs.Layout(r)
    p = L.pending_name(2, 1, "b" * 32); open(p, "wb").write(b"x"); os.chmod(p, 0o600)
    try: rec(r)
    except vs.ClockStateUnavailable as e: print("foreign-epoch pending ->", e.code)

def r7():
    r = fresh("r7"); L = vs.Layout(r)
    p = L.pending_name(3, 1, "c" * 32); open(p, "wb").write(b"orphan"); os.chmod(p, 0o600)
    open(os.path.join(L.quarantine, "pending.seg.3.1." + "c" * 32), "wb").write(b"older")
    srv = vs.VServer(lambda: rec(r)); print("start ->", srv.start(), "| log:", [x[0] for x in srv.store.log], "| handle ->", srv.handle({"records": [], "decision_time_ms": 2}))
    srv.store.close()

def r11():
    r = fresh("r11"); srv = vs.VServer(lambda: rec(r)); srv.start()
    try: print(srv.handle({"records": [1.5], "decision_time_ms": 2}))
    except Exception as e: print("handle raised", type(e).__name__, e, "| files:", os.listdir(vs.Layout(r).pending), "| seq", srv.store.base.seq, "| fail_stopped", srv.store.fail_stopped)
    try: print(srv.handle({"records": [], "decision_time_ms": 2, "hwm_override": 0, "keys": "x"}))
    except Exception as e: print("raised", e)
    srv.store.close()

for n, f in [("R1 repeated same-seq crash -> quarantine collision", r1), ("R2 non-ClockState exception in startup", r2),
             ("R2b renameat2 unavailable during LR-4", r2b), ("R3 unknown files in hwm/", r3), ("R4 LOCK checks", r4),
             ("R6 foreign-epoch pending (G7)", r6), ("R7 quarantine failure then SERVING", r7), ("R11 handle(): invalid records / unknown fields", r11)]:
    case(n, f)
