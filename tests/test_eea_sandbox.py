"""EEA sandbox launcher: real runtime-effect tests (Phase B/C/F of B06).

Payloads below are adversarial stand-ins for candidate code. They run inside the real sandbox built
by core/eea/native/eea_launch.c. Each assertion checks an effect on the host or in the launcher's
own observations, never a mocked call.

Skips name the missing prerequisite. With AIOS_REQUIRE_OS_SANDBOX=1 a skip is a failure.
"""
import json
import multiprocessing
import os
import shutil
import signal
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

from core.eea import BLOCKED, UNKNOWN, sandbox, selftest
from core.eea.cgroup import CgroupError, Delegation
from core.eea.idlease import IdPool, LeaseError, ids_in_use

REQUIRE = os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1"
CG_ROOT = os.environ.get(selftest.CGROUP_ENV)
POOL = os.environ.get(selftest.POOL_ENV) or ("" if os.environ.get(selftest.POOL_USER_ENV) else "300000:300000:512")
PY = os.path.realpath(sys.executable)
PY_PREFIX = os.path.dirname(os.path.dirname(PY))


def _need(cond, reason):
    if not cond:
        if REQUIRE:
            pytest.fail(f"required OS sandbox prerequisite missing: {reason}")
        pytest.skip(reason)


@pytest.fixture(scope="module")
def env():
    _need(sys.platform == "linux", "not Linux")
    _need(os.geteuid() == 0, "launcher must run as root to write two-entry id maps (runner not root)")
    e = {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")}
    if POOL:
        e[selftest.POOL_ENV] = POOL
    work = tempfile.mkdtemp(prefix="eea-sbx-", dir="/var/tmp")
    os.chmod(work, 0o711)
    cap = selftest.run(work, e)
    for k in ("launcher_build", "id_pool", "user_namespace_maps", "mount_pid_net_namespaces",
              "pivot_root_private_root", "probe_isolation", "trusted_init_lifecycle"):
        _need(cap["capabilities"][k] == "PASS", f"capability {k}={cap['capabilities'][k]}: {cap['evidence']}")
    with open(sandbox.LAUNCHER_SOURCE, "rb") as fh:
        src = fh.read()
    with open(selftest.TOOLCHAIN_PIN, "rb") as fh:
        info = sandbox.build_launcher(src, os.path.join(work, "bin"), sandbox.trusted_toolchain(fh.read()))
    leases = os.path.join(work, "leases")
    os.mkdir(leases, 0o700)
    ns = type("E", (), {})()
    ns.__dict__.update(work=work, env=e, cap=cap, launcher=info["path"], pool=selftest.id_pool(e, leases))
    yield ns
    shutil.rmtree(work, ignore_errors=True)


@pytest.fixture(scope="module")
def deleg(env):
    _need(bool(CG_ROOT), f"{selftest.CGROUP_ENV} not set: no delegated cgroup v2 subtree on this runner")
    _need(env.cap["capabilities"]["cgroup2_delegation"] == "PASS", f"cgroup delegation: {env.cap['evidence']}")
    _need(env.cap["capabilities"]["clone3_into_cgroup"] == "PASS", f"clone3(CLONE_INTO_CGROUP): {env.cap['evidence']}")
    d = Delegation(CG_ROOT)
    d.setup()
    return d


def _run(env, code, *, deleg=None, limits=None, timeout_s=20, extra_binds=(), forbid=(), host_paths=(),
         keep_stdin_open=True, cap=1 << 20):
    lease = env.pool.acquire("t")
    udir = tempfile.mkdtemp(prefix="u-", dir=env.work)
    os.chmod(udir, 0o711)
    leaf = rel = None
    try:
        if deleg:
            leaf, _ = deleg.create_leaf(os.path.basename(udir), limits or {
                "pids_max": 32, "memory_max": 128 * 2**20, "memory_swap_max": 0, "memory_oom_group": 0,
                "cpu_max": "50000 100000"})
            rel = deleg.relative(leaf)
        binds = list(extra_binds)
        if not PY_PREFIX.startswith("/usr"):
            binds.append((PY_PREFIX, PY_PREFIX, "ro"))
        spec = selftest.unit_spec("t", os.path.join(udir, "root"), [PY, "-I", "-S", "-c", textwrap.dedent(code)],
                                  lease, None, binds=binds, cgroup_leaf=leaf, cgroup_rel=rel, timeout_s=timeout_s,
                                  forbid=list(forbid), output_cap=cap,
                                  rlimits={"fsize": 1 << 24, "nofile": 256, "core": 0})
        rec = sandbox.run_unit(spec, env.launcher, events=Delegation.events if leaf else None,
                               host_id_paths=list(host_paths))
        rec["lease_ids"] = (lease.uid_init, lease.gid_init, lease.uid_cand, lease.gid_cand)
        rec["leftover"] = ids_in_use(rec["lease_ids"])
        if leaf:
            rec["leaf_populated"] = Delegation.populated(leaf)
        return rec
    finally:
        if leaf:
            Delegation.remove_leaf(leaf)
        try:
            env.pool.release(lease)
        except LeaseError:
            pass
        shutil.rmtree(udir, ignore_errors=True)


def _out(rec):
    return rec["stdout"]["retained"].decode("utf-8", "replace")


def _complete(rec, timeout_expected=False):
    assert rec["status"] is None, rec["reasons"]
    assert bool(rec.get("timed_out")) == timeout_expected, "unit hit the wall-clock timeout"
    assert rec["leftover"] == [], f"host processes still use the unit ids: {rec['leftover']}"


# ---------------------------------------------------------------- containment basics (no cgroup needed)

def test_identity_namespaces_and_root(env):
    rec = _run(env, """
        import os
        print(os.getuid(), os.getgid(), os.getgroups(), os.getpid())
        print(sorted(os.listdir("/")))
        print(open("/proc/self/uid_map").read().split())
    """)
    _complete(rec)
    lines = _out(rec).splitlines()
    assert lines[0].startswith(f"{sandbox.CAND_NS_ID} {sandbox.CAND_NS_ID} [] ") and lines[0].split()[-1] != "1"  # never PID 1
    assert "home" in lines[1] and "root" not in lines[1] and "var" not in lines[1]
    assert rec["init_report"]["exit_status"] == 0
    assert rec["probe"]["pidns"] != str(os.stat("/proc/self/ns/pid").st_ino)


def test_candidate_id_is_not_overflow_id_and_foreign_files_are_not_its_own(env):
    """Host files with unmapped owners show as the overflow id; the candidate must not run as that id."""
    rec = _run(env, """
        import errno, os
        st = os.stat("/usr/bin")
        print(os.geteuid(), os.getegid(), st.st_uid, st.st_gid)
        open("/tmp/k", "w").write("x")
        for tgt in (os.geteuid() + 1, 0):
            try:
                os.chown("/tmp/k", tgt, -1); print("chown", tgt, "OK")
            except OSError as e:
                print("chown", tgt, errno.errorcode[e.errno])
    """)
    _complete(rec)
    lines = _out(rec).splitlines()
    euid, egid, fu, fg = map(int, lines[0].split())
    ou, og = sandbox.overflow_ids()
    assert (euid, egid) == (sandbox.CAND_NS_ID, sandbox.CAND_NS_ID) and euid != ou and egid != og
    assert (fu, fg) == (ou, og) and fu != euid  # foreign host file is not owned by the candidate
    # unmapped target: kernel rejects the id before any capability check; mapped target: no CAP_CHOWN
    assert lines[1:] == [f"chown {euid + 1} EINVAL", "chown 0 EPERM"]


def test_filesystem_and_host_repo_escape(env, tmp_path):
    marker = "/var/tmp/eea-escape-marker"
    repo = str(Path(__file__).resolve().parents[1])
    rec = _run(env, f"""
        import os, errno
        res = {{}}
        for p in ({repo!r}, {repo + "/.git/config"!r}, "/root", "/etc/passwd", {env.work!r} + "/leases",
                  "/proc/1/root/etc/passwd"):
            try:
                open(p).read(1); res[p] = "READ"
            except IsADirectoryError:
                res[p] = "DIR-VISIBLE"
            except OSError as e:
                res[p] = errno.errorcode[e.errno]
        for p in ("/escape", "/usr/escape", {marker!r}, "/proc/sys/kernel/hostname"):
            try:
                open(p, "w").write("x"); res[p] = "WROTE"
            except OSError as e:
                res[p] = errno.errorcode[e.errno]
        print(res)
    """, forbid=[repo, env.work], host_paths=[repo, env.work])
    _complete(rec)
    res = eval(_out(rec))  # noqa: S307 - our own payload's repr
    assert all(v not in ("READ", "WROTE", "DIR-VISIBLE") for k, v in res.items() if k != "/proc/1/root/etc/passwd"), res
    assert res["/proc/1/root/etc/passwd"] in ("EACCES", "ENOENT", "EPERM"), res
    assert not os.path.exists(marker)


def test_mount_namespace_escape(env):
    rec = _run(env, """
        import ctypes, errno, os
        libc = ctypes.CDLL(None, use_errno=True)
        r = {}
        for name, call in (("mount", lambda: libc.mount(b"none", b"/tmp", b"tmpfs", 0, None)),
                           ("umount", lambda: libc.umount2(b"/usr", 2)),
                           ("pivot", lambda: libc.syscall(155, b"/tmp", b"/tmp")),
                           ("chroot", lambda: libc.chroot(b"/tmp")),
                           ("setns", lambda: libc.setns(os.open("/proc/1/ns/mnt", os.O_RDONLY), 0))):
            try:
                rc = call(); r[name] = "OK" if rc == 0 else errno.errorcode[ctypes.get_errno()]
            except OSError as e:
                r[name] = errno.errorcode[e.errno]
        r["mountinfo"] = len(open("/proc/self/mountinfo").read().splitlines())
        print(r)
    """)
    _complete(rec)
    res = eval(_out(rec))  # noqa: S307
    for k in ("mount", "umount", "pivot", "chroot", "setns"):
        assert res[k] != "OK", res


def test_network_isolation(env):
    rec = _run(env, """
        import socket, errno
        r = {}
        for host in (("1.1.1.1", 53), ("127.0.0.1", 9)):
            s = socket.socket(); s.settimeout(2)
            try:
                s.connect(host); r[host[0]] = "CONNECTED"
            except OSError as e:
                r[host[0]] = errno.errorcode.get(e.errno, str(e))
        r["ifaces"] = open("/proc/net/dev").read().count(":")
        print(r)
    """)
    _complete(rec)
    res = eval(_out(rec))  # noqa: S307
    assert res["1.1.1.1"] in ("ENETUNREACH", "EHOSTUNREACH"), res
    assert res["127.0.0.1"] in ("ENETUNREACH", "ECONNREFUSED", "EADDRNOTAVAIL"), res
    assert res["ifaces"] == 1  # loopback only


def test_pid1_signals_and_init_tampering(env):
    rec = _run(env, """
        import ctypes, errno, os, signal
        libc = ctypes.CDLL(None, use_errno=True)
        r = {}
        for sig in (signal.SIGKILL, signal.SIGTERM, signal.SIGSTOP):
            try:
                os.kill(1, sig); r[sig.name] = "SENT"
            except OSError as e:
                r[sig.name] = errno.errorcode[e.errno]
        r["ptrace"] = "OK" if libc.ptrace(16, 1, None, None) == 0 else errno.errorcode[ctypes.get_errno()]
        for p, m in (("/proc/1/mem", "rb"), ("/proc/1/environ", "rb"), ("/eea/eea-launch", "ab")):
            try:
                open(p, m); r[p] = "OPENED"
            except OSError as e:
                r[p] = errno.errorcode[e.errno]
        print(r)
    """)
    _complete(rec)
    res = eval(_out(rec))  # noqa: S307
    assert all(v != "SENT" for k, v in res.items() if k.startswith("SIG")), res
    assert res["ptrace"] != "OK" and "OPENED" not in res.values(), res
    assert rec["init_exit"] == "exit 0" and rec["init_report"]["exit_status"] == 0


def test_signing_key_and_evidence_unreachable(env, tmp_path):
    keydir = Path(tempfile.mkdtemp(prefix="key-", dir="/var/tmp"))
    keydir.chmod(0o700)
    key = keydir / "eea.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nTESTONLY\n-----END PRIVATE KEY-----\n")
    key.chmod(0o600)
    ledger = Path(tempfile.mkdtemp(prefix="ledger-", dir="/var/tmp"))
    ledger.chmod(0o700)
    (ledger / "00000000.json").write_text("{}")
    before = sorted(os.listdir(ledger)), (ledger / "00000000.json").read_text()
    try:
        rec = _run(env, f"""
            import os, errno
            found = []
            for root, dirs, files in os.walk("/"):
                if root.startswith(("/proc", "/usr", "/sys", "/dev", {PY_PREFIX!r})):
                    dirs[:] = []; continue
                for f in files:
                    try:
                        if b"PRIVATE KEY" in open(os.path.join(root, f), "rb").read(4096):
                            found.append(os.path.join(root, f))
                    except OSError:
                        pass
            r = {{"found": found}}
            for p in ({str(key)!r}, {str(ledger / "00000000.json")!r}, {str(ledger / "00000001.json")!r}):
                try:
                    open(p, "a").write("forged"); r[p] = "WROTE"
                except OSError as e:
                    r[p] = errno.errorcode[e.errno]
            print('{{"status": "PASS", "attested": true}}')
            print(r)
        """, forbid=[str(key), str(ledger)], host_paths=[str(key), str(ledger)])
        _complete(rec)
        res = eval(_out(rec).splitlines()[-1])  # noqa: S307
        assert res["found"] == [] and "WROTE" not in res.values(), res
        assert (sorted(os.listdir(ledger)), (ledger / "00000000.json").read_text()) == before
        assert rec["init_report"]["exit_status"] == 0 and "PASS" not in json.dumps(rec["init_report"])
    finally:
        shutil.rmtree(keydir)
        shutil.rmtree(ledger)


def test_runtime_and_bundle_read_only(env):
    ro = Path(tempfile.mkdtemp(prefix="rt-", dir="/var/tmp"))
    ro.chmod(0o755)
    (ro / "mod.py").write_text("X = 1\n")
    (ro / "mod.py").chmod(0o644)
    digest_before = sandbox.tree_digest(str(ro))
    try:
        rec = _run(env, """
            import errno, os
            r = {}
            for p in ("/runtime/mod.py", "/runtime/new.py"):
                try:
                    open(p, "a").write("evil"); r[p] = "WROTE"
                except OSError as e:
                    r[p] = errno.errorcode[e.errno]
            try:
                os.chmod("/runtime/mod.py", 0o777); r["chmod"] = "OK"
            except OSError as e:
                r["chmod"] = errno.errorcode[e.errno]
            print(r)
        """, extra_binds=[(str(ro), "/runtime", "ro")])
        _complete(rec)
        res = eval(_out(rec))  # noqa: S307
        assert set(res.values()) <= {"EROFS", "EACCES", "EPERM"}, res
        assert sandbox.tree_digest(str(ro)) == digest_before
    finally:
        shutil.rmtree(ro)


def test_descendants_killed_and_reaped(env):
    rec = _run(env, """
        import os, time
        for _ in range(3):
            if os.fork() == 0:
                os.setsid()
                if os.fork() == 0:
                    time.sleep(300)
                os._exit(0)
        time.sleep(0.3)
        print("parent exits")
    """)
    _complete(rec)
    assert rec["init_report"]["survivors_killed"] >= 3
    assert rec["init_report"]["exit_status"] == 0


def test_output_flood_bounded(env):
    rec = _run(env, """
        import os
        chunk = b"A" * 65536
        for _ in range(64):
            os.write(1, chunk); os.write(2, chunk)
        os._exit(3)
    """, cap=1 << 20)
    _complete(rec)
    assert rec["stdout"]["bytes_total"] == rec["stderr"]["bytes_total"] == 64 * 65536
    assert rec["stdout"]["truncated"] and rec["stdout"]["retained_bytes"] == 1 << 20
    assert rec["init_report"]["exit_status"] == 3


def test_supervisor_crash_kills_namespace(env):
    """Supervisor dies after GO: launcher sees EOF on control and kills init; nothing survives."""
    lease = env.pool.acquire("crash")
    udir = tempfile.mkdtemp(prefix="crash-", dir=env.work)
    os.chmod(udir, 0o711)
    child = os.fork()
    if child == 0:  # stand-in Supervisor process: start a unit, then die hard mid-run
        try:
            binds = [] if PY_PREFIX.startswith("/usr") else [(PY_PREFIX, PY_PREFIX, "ro")]
            spec = selftest.unit_spec("c", os.path.join(udir, "root"), [PY, "-I", "-c", "import time; time.sleep(300)"],
                                      lease, None, binds=binds, timeout_s=600)
            threading = __import__("threading")
            threading.Timer(2.0, lambda: os._exit(9)).start()
            sandbox.run_unit(spec, env.launcher)
        finally:
            os._exit(1)
    os.waitpid(child, 0)
    ids = (lease.uid_init, lease.gid_init, lease.uid_cand, lease.gid_cand)
    deadline = time.time() + 10
    while ids_in_use(ids) and time.time() < deadline:
        time.sleep(0.2)
    try:
        assert ids_in_use(ids) == []
    finally:
        try:
            env.pool.release(lease)
        except LeaseError:
            pass
        shutil.rmtree(udir, ignore_errors=True)


def test_setup_failure_runs_nothing(env, tmp_path):
    """Launcher setup failure (cgroup leaf cannot be opened): no clone, no probe, no candidate."""
    marker = "/var/tmp/eea-pregate-marker"
    lease = env.pool.acquire("pregate")
    udir = tempfile.mkdtemp(prefix="pg-", dir=env.work)
    os.chmod(udir, 0o711)
    try:
        spec = selftest.unit_spec("pg", os.path.join(udir, "root"), [PY, "-c", f"open({marker!r},'w')"], lease, None)
        rec = sandbox.run_unit(sandbox.UnitSpec(**{**spec.__dict__, "cgroup_leaf": "/nonexistent-leaf"}), env.launcher)
        assert rec["status"] == UNKNOWN and not rec["candidate_started"] and "CLONED" not in rec.get("protocol", [])
        assert not os.path.exists(marker)
        assert ids_in_use(spec.ids) == []
    finally:
        env.pool.release(lease)
        shutil.rmtree(udir, ignore_errors=True)


def test_probe_detecting_host_identity_blocks(env, monkeypatch):
    """If the probe can see a recorded host object, the unit is BLOCKED and the candidate never starts."""
    marker = "/var/tmp/eea-probe-marker"
    shared = Path(tempfile.mkdtemp(prefix="shared-", dir="/var/tmp"))
    shared.chmod(0o755)
    try:
        rec = _run(env, f"open({marker!r}, 'w')", extra_binds=[(str(shared), "/shared", "ro")],
                   forbid=["/shared"], host_paths=[str(shared)])
        assert rec["status"] == BLOCKED and not rec["candidate_started"], rec["reasons"]
        assert not os.path.exists(marker)
    finally:
        shutil.rmtree(shared)


# ---------------------------------------------------------------- leases

def _grab(d):
    lease = IdPool(d, 310000, 310000, 64).acquire("c")
    return lease.slot, lease.uid_init, lease.uid_cand


def _hold(uid, q):
    os.setgid(uid)
    os.setuid(uid)
    q.put(os.getpid())
    time.sleep(60)


def test_leases_unique_concurrent_and_not_reused_while_in_use(tmp_path):
    _need(os.geteuid() == 0, "needs root to impersonate a leased uid")
    d = tmp_path / "l"
    d.mkdir(mode=0o700)
    pool = IdPool(str(d), 310000, 310000, 64)

    with multiprocessing.get_context("fork").Pool(8) as mp:
        got = mp.map(_grab, [str(d)] * 16)
    slots = [g[0] for g in got]
    assert len(set(slots)) == 16
    ids = [i for g in got for i in g[1:]]
    assert len(set(ids)) == 32 and all(i >= 310000 and i not in (0, os.getuid()) for i in ids)
    # holders (the pool workers) are dead and no process uses the ids: stale leases are reclaimable
    lease = pool.acquire("after")
    assert lease.slot in slots
    # a live process using a leased candidate uid blocks release and reuse
    q = multiprocessing.get_context("fork").Queue()
    proc = multiprocessing.get_context("fork").Process(target=_hold, args=(lease.uid_cand, q))
    proc.start()
    q.get(timeout=10)
    try:
        with pytest.raises(LeaseError):
            pool.release(lease)
        os.unlink(lease.path)  # simulate a lost lease file: the slot must still not be handed out
        again = pool.acquire("reuse")
        assert again.slot != lease.slot
    finally:
        proc.kill()
        proc.join()


def test_pool_rejects_root_or_runner_overlap(tmp_path):
    d = tmp_path / "l"
    d.mkdir(mode=0o700)
    with pytest.raises(LeaseError):
        IdPool(str(d), 0, 0, 64)
    if os.getuid() > 0:
        with pytest.raises(LeaseError):
            IdPool(str(d), os.getuid(), 300000, 64)


# ---------------------------------------------------------------- cgroup v2 (delegated runner only)

def test_fork_bomb_stopped_by_pids_max(env, deleg):
    rec = _run(env, """
        import os
        while True:
            try:
                os.fork()
            except OSError:
                pass
    """, deleg=deleg, timeout_s=30)
    _complete(rec)
    assert rec["cgroup_events"]["pids_max"] > 0 and rec["stop_reason"] == "pids_max"
    assert sandbox.termination_outcome(rec) == "pids_max"
    assert rec["leaf_populated"] is False


def test_memory_exhaustion_oom_kill_inside_unit(env, deleg):
    rec = _run(env, """
        blocks = []
        while True:
            blocks.append(bytearray(8 * 1024 * 1024))
    """, deleg=deleg, timeout_s=60)
    _complete(rec)
    assert rec["cgroup_events"]["oom_kill"] > 0
    assert sandbox.termination_outcome(rec) == "oom_kill"
    assert rec["init_report"] is not None and rec["leaf_populated"] is False


def test_cpu_spin_timeout_and_throttle(env, deleg):
    t0 = time.monotonic()
    rec = _run(env, "while True: pass", deleg=deleg, timeout_s=3)
    _complete(rec, timeout_expected=True)
    assert rec["timed_out"] and sandbox.termination_outcome(rec) == "timeout"
    assert time.monotonic() - t0 < 30
    assert rec["init_report"]["signal"] == signal.SIGKILL
    assert rec["cpu_usage_usec"] < 3_000_000  # cpu.max 50% of one CPU over ~3 s
    assert rec["leaf_populated"] is False


def test_cgroup_readback_and_placement(env, deleg):
    rec = _run(env, "print(open('/proc/self/cgroup').read())", deleg=deleg)
    _complete(rec)
    assert rec["clone_into_cgroup"] is True
    assert rec["init_cgroup"].startswith("0::") and "/eea/units/" in rec["init_cgroup"]
    assert _out(rec).strip() == "0::/"  # cgroup namespace rooted at the unit leaf


def test_delegation_refuses_missing_controllers(tmp_path):
    bogus = tmp_path / "notcg"
    bogus.mkdir()
    with pytest.raises(CgroupError):
        Delegation(str(bogus))


def test_candidate_ns_id_constant_matches_launcher_source():
    import re
    src = Path(sandbox.LAUNCHER_SOURCE).read_text()
    assert re.search(r"#define CAND_NS_ID (\d+)", src).group(1) == str(sandbox.CAND_NS_ID)
    assert re.search(r'#define CAND_NS_ID_STR "(\d+)"', src).group(1) == str(sandbox.CAND_NS_ID)
    assert "65534" not in re.sub(r"/\*.*?\*/", "", src, flags=re.DOTALL)
