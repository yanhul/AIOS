# AIOS-CONTRACT: F7-02 cross-run isolation. A trusted-test execution cannot read, modify or plant files of
#                another (concurrent or later) execution, cannot plant anything that survives it (/tmp,
#                /var/tmp, /dev/shm, /run, kernel keyrings), cannot read the runner checkout, and leftovers
#                of a crashed run are not readable by later runs. Each execution has a dedicated UID.
# AIOS-REGRESSION: F7-02 (all executions shared UID 65534 and the host /tmp; reproduced read/modify/plant).
# AIOS-OWNER: security/F7 independent verification (claude/f7-hardening-verification-aios-07x2ap)
# AIOS-BASELINE: at c66c405 run B reads/modifies run A's 0600 files, plants a conftest in A's tree and
#                plants /tmp, /var/tmp, /dev/shm, /run/lock and user-keyring data that a later run reads.
# AIOS-COVERAGE-GAP: Linux namespaces + root/passwordless sudo required (skipped otherwise: NOT a pass);
#                    kernel exploits and side channels (timing, CPU caches) are out of scope.
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

import pytest

from core import run_isolation as ri

ROOT = Path(__file__).resolve().parent.parent

sandbox = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not all(shutil.which(x) for x in ("sudo", "unshare", "setpriv"))
    or subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0,
    reason="OS namespace sandbox requires Linux passwordless sudo, unshare and setpriv")

DRIVER = ("import json, sys; sys.path.insert(0, {root!r})\n"
          "from scripts import ci_repair_run_trusted_tests as r\n"
          "rc = r.main()\n")

SHARED = ("/tmp", "/var/tmp", "/dev/shm", "/run/lock")


def _prepare(tmp_path, name, test_body, where=None):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    root = (where or tmp_path) / name
    (root / "tests").mkdir(parents=True)
    for args in (["init", "-q"], ["config", "user.email", "t@example.invalid"], ["config", "user.name", "t"]):
        subprocess.run(["git", *args], cwd=root, check=True)
    (root / "module.py").write_text("VALUE = 1\n")
    (root / "tests" / "test_mod.py").write_text(test_body)
    (root / "RUNNER_CHECKOUT_SECRET").write_text("runner-only")
    subprocess.run(["git", "add", "."], cwd=root, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=root, check=True)
    base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True,
                          check=True).stdout.strip()
    keydir = tmp_path / f"{name}-key"
    keydir.mkdir(mode=0o700)
    key = keydir / "runner.pem"
    key.write_bytes(Ed25519PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(key, 0o600)
    proposal = {"schema": 2, "run_id": 17, "repository": "o/r", "base_sha": base, "attempt": 1,
                "files": [{"path": "module.py", "content": "VALUE = 2\n"}]}
    (root / "proposal.json").write_text(json.dumps(proposal))
    (root / "repair-apply-result.json").write_text(json.dumps({
        "schema": 1, "status": "PATCH_APPLIED_RECEIPTS_ACCEPTED", "run_id": 17, "repository": "o/r",
        "base_sha": base}))
    env = {**{k: v for k, v in os.environ.items() if not k.startswith(("AIOS_", "GITHUB_", "RUNNER_"))},
           "AIOS_REPAIR_RUN_ID": "17", "AIOS_REPAIR_SHA": base, "GITHUB_REPOSITORY": "o/r",
           "AIOS_REPAIR_PROPOSALS": str(root / "proposal.json"), "AIOS_REPAIR_REQUIRE_OS_SANDBOX": "1",
           "AIOS_TEST_RUNNER_ED25519_KEY_PATH": str(key), "PYTHONDONTWRITEBYTECODE": "1"}
    return root, env


def _host_world_writable():
    """World-writable directories on the host outside the paths the sandbox replaces with private tmpfs."""
    out = []
    for top in ("/var", "/srv", "/opt", "/home", "/usr", "/etc"):
        for dirpath, dirnames, _ in os.walk(top):
            if os.stat(dirpath).st_mode & 0o002 and not dirpath.startswith(("/var/tmp", "/run")):
                out.append(dirpath)
            if len(out) > 20:
                return out
    return out


def _start(root, env):
    return subprocess.Popen([sys.executable, "-c", DRIVER.format(root=str(ROOT))], cwd=root, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)


def _result(root, proc):
    out, err = proc.communicate(timeout=600)
    assert proc.returncode == 0, out[-2000:] + err[-2000:]
    return json.loads((root / "repair-test-result.json").read_text())


def _passed(result):
    """The candidate's own assertions ran and passed (a complete PASS of its test)."""
    c = result["completion"]
    return c["status"] == "COMPLETE" and c["verdict"] == "PASS", (c, result["results"][0]["stdout_tail"][-3000:])


A_TEST = textwrap.dedent('''\
    import glob, os, time
    def test_a_private_material_survives_a_concurrent_run():
        for d in (os.environ["TMPDIR"], os.environ["HOME"], os.getcwd()):
            fd = os.open(os.path.join(d, "a-secret.txt"), os.O_WRONLY | os.O_CREAT, 0o600)
            os.write(fd, b"A-SECRET"); os.close(fd)
        open("/tmp/a-runs.marker", "w").write("A is running")   # a beacon B would find in a shared /tmp
        time.sleep(12)
        for d in (os.environ["TMPDIR"], os.environ["HOME"], os.getcwd()):
            assert open(os.path.join(d, "a-secret.txt")).read() == "A-SECRET"
        assert not os.path.exists(os.path.join(os.getcwd(), "tests", "conftest.py"))
        assert sorted(os.listdir("/tmp")) == sorted(["a-runs.marker"] + [x for x in os.listdir("/tmp") if x.startswith("aios-repair-tests-")])
    ''')

B_TEST = textwrap.dedent('''\
    import ctypes, glob, os
    def test_b_cannot_reach_run_a_or_plant_anything():
        mine = os.path.dirname(os.environ["TMPDIR"])
        others = [p for p in glob.glob("/tmp/aios-repair-tests-*") if p != mine]
        assert others == [], others                                   # other runs are invisible
        assert not os.path.exists("/tmp/a-runs.marker")                  # A's /tmp is not B's /tmp
        hits = [p for r in ("/tmp", "/var/tmp", "/dev/shm", "/run", "/home", "/root")
                for p in glob.glob(r + "/**/a-secret.txt", recursive=True)]
        assert hits == [], hits
        assert os.path.isdir(RUNNER_DIR) and os.listdir(RUNNER_DIR) == []  # own runner checkout hidden
        for d in ("/tmp", "/var/tmp", "/dev/shm"):                      # private, writable, discarded
            open(os.path.join(d, "planted-by-b"), "w").write("payload")
        for d in ["/run/lock", "/etc", "/usr", "/home"] + HOST_WORLD_WRITABLE:  # nothing else on the host
            try:
                open(os.path.join(d, "planted-by-b"), "w").write("payload")
            except OSError:
                continue
            raise AssertionError("host path writable: " + d)
        libc = ctypes.CDLL(None, use_errno=True)
        assert libc.syscall(248, b"user", b"aios-planted", b"x", 1, ctypes.c_long(-4)) == -1   # add_key
        assert ctypes.get_errno() == 1                                                       # EPERM
        assert os.getuid() >= 1100000000 and os.getuid() != 65534
    ''')

C_TEST = textwrap.dedent('''\
    import glob, os
    def test_c_sees_nothing_left_by_earlier_runs():
        for d in ("/tmp", "/var/tmp", "/dev/shm", "/run/lock"):
            assert not os.path.exists(os.path.join(d, "planted-by-b")), d
        mine = os.path.dirname(os.environ["TMPDIR"])
        assert [p for p in glob.glob("/tmp/aios-repair-tests-*") if p != mine] == []
        assert [p for r in ("/tmp", "/var/tmp", "/dev/shm", "/run", "/home", "/root")
                for p in glob.glob(r + "/**/a-secret.txt", recursive=True)] == []
    ''')


@sandbox
def test_concurrent_and_later_runs_are_isolated_from_each_other(tmp_path):
    ra, ea = _prepare(tmp_path, "run-a", A_TEST)
    # B's runner checkout lives OUTSIDE /tmp (like a CI workspace) so hiding it is actually exercised, and a
    # world-writable host directory outside the private tmpfs exists, so read-only host mounts are exercised.
    outside = Path(tempfile.mkdtemp(prefix="aios-f702-", dir=str(ROOT.parent)))
    os.chmod(outside, 0o755)
    world = outside / "world-writable"
    world.mkdir()
    os.chmod(world, 0o1777)
    try:
        b_test = B_TEST.replace("RUNNER_DIR", repr(str(outside / "run-b"))).replace(
            "HOST_WORLD_WRITABLE", repr([str(world)] + _host_world_writable()))
        rb, eb = _prepare(tmp_path, "run-b", b_test, where=outside)
        assert (rb / "RUNNER_CHECKOUT_SECRET").read_text() == "runner-only"
        pa = _start(ra, ea)
        time.sleep(5)  # A is inside its test, holding its material
        res_b = _result(rb, _start(rb, eb))
        res_a = _result(ra, pa)
        assert not (world / "planted-by-b").exists()  # the host-side view agrees
    finally:
        shutil.rmtree(outside, ignore_errors=True)
    assert _passed(res_b)[0], _passed(res_b)[1]
    assert _passed(res_a)[0], _passed(res_a)[1]
    assert res_a["isolation"]["uid"] != res_b["isolation"]["uid"]
    for d in SHARED:  # nothing B wrote reached the host
        assert not os.path.exists(os.path.join(d, "planted-by-b")) and not os.path.exists(os.path.join(d, "a-runs.marker"))
    rc_, ec = _prepare(tmp_path, "run-c", C_TEST)
    res_c = _result(rc_, _start(rc_, ec))
    assert _passed(res_c)[0], _passed(res_c)[1]


@sandbox
def test_leftovers_of_a_crashed_run_are_not_readable_by_a_later_run(tmp_path):
    crash_test = textwrap.dedent('''\
        import os, time
        def test_crash():
            fd = os.open(os.path.join(os.environ["TMPDIR"], "crash-secret.txt"), os.O_WRONLY | os.O_CREAT, 0o600)
            os.write(fd, b"CRASH-SECRET"); os.close(fd)
            time.sleep(60)
        ''')
    rx, ex = _prepare(tmp_path, "run-x", crash_test)
    before = set(Path("/tmp").glob("aios-repair-tests-*"))
    px = _start(rx, ex)
    deadline = time.time() + 60
    leftover = []
    while time.time() < deadline and not leftover:
        time.sleep(0.5)
        leftover = [p for p in set(Path("/tmp").glob("aios-repair-tests-*")) - before
                    if subprocess.run(["sudo", "-n", "test", "-e", str(p / "tmp" / "crash-secret.txt")]).returncode == 0]
    assert leftover, "crashing run never wrote its secret"
    os.killpg(px.pid, signal.SIGKILL)  # the runner dies: no ownership restore, no TemporaryDirectory cleanup
    px.wait()
    time.sleep(1)
    try:
        st = os.stat(leftover[0])
        assert oct(st.st_mode & 0o777) == "0o711"
        probe_test = ("import os\ndef test_probe():\n"
                      f"    p = {str(leftover[0] / 'tmp' / 'crash-secret.txt')!r}\n"
                      "    try:\n        open(p).read()\n    except OSError:\n        return\n"
                      "    raise AssertionError('leftover secret readable')\n")
        ry, ey = _prepare(tmp_path, "run-y", probe_test)
        res_y = _result(ry, _start(ry, ey))
        assert _passed(res_y)[0], _passed(res_y)[1]
        # Also from the host side under a different, unprivileged UID: the 0700 owner-only directory denies it.
        other = ri.lease_ids(1, owner=ri.secrets.token_hex(16))[0]
        p = subprocess.run(["setpriv", f"--reuid={other}", f"--regid={other}", "--clear-groups", "cat",
                            str(leftover[0] / "tmp" / "crash-secret.txt")], capture_output=True)
        assert p.returncode != 0 and b"CRASH-SECRET" not in p.stdout
    finally:
        subprocess.run(["sudo", "-n", "rm", "-rf", *map(str, leftover)], check=False)


def test_runner_never_follows_a_swapped_junit_link(tmp_path, monkeypatch):
    """The runner reads the candidate-writable junit path with O_NOFOLLOW (no check-then-open race)."""
    from core import trusted_test_evidence as tte
    secret = tmp_path / "runner-only.pem"
    secret.write_text("RUNNER-KEY")
    junit = tmp_path / "junit.xml"

    real_popen = subprocess.Popen

    def swapping_popen(*a, **k):
        os.symlink(secret, junit)  # the candidate swapped the report for a link to a runner file
        return real_popen(["true"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    monkeypatch.setattr(subprocess, "Popen", swapping_popen)
    run = tte.run_pytest_with_oracle([], python=sys.executable, cwd=tmp_path, env={}, oracle_dir=tmp_path,
                                     junit_path=junit, timeout=5)
    assert run["junit_xml"] is None


def test_hidden_runner_path_cannot_contain_a_sandbox_directory(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    import ci_repair_run_trusted_tests as runner
    hide = [str(tmp_path.resolve())]
    with pytest.raises(SystemExit, match="inside hidden runner path"):
        runner._launch_prefix(True, {"HOME": "/h"}, uid=ri.ID_RANGE[0], cwd=tmp_path / "x", hide=hide,
                              binds=[(tmp_path / "x", True)])


@pytest.mark.skipif(os.geteuid() != 0, reason="UID leases require root (R4-N1)")
def test_allocated_ids_are_unused_and_distinct():
    used = ri._used_ids()
    ids = ri.lease_ids(8, owner=ri.secrets.token_hex(16))
    assert len(set(ids)) == 8 and not (set(ids) & used) and 65534 not in ids
    assert all(ri.ID_RANGE[0] <= i < ri.ID_RANGE[1] for i in ids)


@pytest.mark.parametrize("machine", ["x86_64", "aarch64"])
def test_keyring_seccomp_program_denies_exactly_the_keyring_syscalls(machine):
    import struct
    prog = ri.keyring_seccomp_program(machine)
    ins = [struct.unpack("HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]

    def run(arch, nr):
        pc = 0
        while True:
            code, jt, jf, k = ins[pc]
            if code == 0x20:
                acc = arch if k == 4 else nr
                pc += 1
            elif code == 0x15:
                pc += 1 + (jt if acc == k else jf)
            elif code == 0x35:
                pc += 1 + (jt if acc >= k else jf)
            elif code == 0x06:
                return k
    arch = ri._AUDIT_ARCH[machine]
    denied = set(ri._KEYRING_NR[machine])
    for nr in range(0, 460):
        assert run(arch, nr) == (ri.SECCOMP_RET_ERRNO | 1 if nr in denied else ri.SECCOMP_RET_ALLOW), nr
    assert run(0x40000003, 0) == ri.SECCOMP_RET_KILL_PROCESS  # another architecture (i386) is killed
    if machine == "x86_64":
        assert run(arch, 0x40000000 + 250) == ri.SECCOMP_RET_ERRNO | 1  # x32 ABI keyctl


# --- path 2: supervisor sandbox (oracle architecture) ---------------------------------------

def _supervisor_available():
    return sys.platform.startswith("linux") and (os.geteuid() == 0 or subprocess.run(
        ["sudo", "-n", "true"], capture_output=True).returncode == 0)


supervised = pytest.mark.skipif(not _supervisor_available(), reason="supervisor sandbox needs root/passwordless sudo")


def _sandbox_run(uid, code, parent, token):
    from core import independent_oracle as io
    r = io.sandbox_run(parent=parent, uid=uid, binds=[], argv_tail=["-c", code], stdin_bytes=b"",
                       max_stdout=65536, timeout=30, lease_token=token)
    assert r["isolated"], r
    return r["channel"].decode().strip()


@supervised
def test_supervised_workers_with_the_same_uid_have_no_keyring_channel(tmp_path):
    """Two workers of ONE run share its leased UID; the keyring is still denied to both (seccomp)."""
    from tests.f7_audit_support import lease_run
    os.chmod(tmp_path, 0o755)
    (uid,), token = lease_run(1)
    plant = ("import ctypes, os\nl = ctypes.CDLL(None, use_errno=True)\n"
             "k = l.syscall(248, b'user', b'aios-p2', b'payload', 7, ctypes.c_long(-4))\n"
             "print(k, ctypes.get_errno())\n")
    read = ("import ctypes\nl = ctypes.CDLL(None, use_errno=True)\n"
            "print(l.syscall(249, b'user', b'aios-p2', None, 0), ctypes.get_errno())\n")
    assert _sandbox_run(uid, plant, str(tmp_path), token) == "-1 1"   # add_key: EPERM
    assert _sandbox_run(uid, read, str(tmp_path), token) == "-1 1"    # request_key: EPERM


@supervised
@pytest.mark.parametrize("case", ["shared-65534", "never-leased", "leased-not-consumed", "other-run-token",
                                  "token-of-nobody"])
def test_supervised_sandbox_refuses_uids_not_consumed_by_this_run(tmp_path, case):
    """F2: every worker/oracle launch checks that its UID was consumed by this run's lease token."""
    from core import independent_oracle as io
    from tests.f7_audit_support import lease_run
    from core import sandbox_identity as sid
    os.chmod(tmp_path, 0o755)
    (uid,), token = lease_run(1)
    other_uids, other_token = lease_run(1)
    fresh_token = ri.secrets.token_hex(16)
    unconsumed = ri.lease_ids(1, owner=fresh_token)[0]
    uid_, tok_ = {"shared-65534": (65534, token), "never-leased": (ri.ID_RANGE[0] + 3, token),
                  "leased-not-consumed": (unconsumed, fresh_token), "other-run-token": (other_uids[0], token),
                  "token-of-nobody": (uid, None)}[case]
    with pytest.raises(sid.IdentityRefusal, match="not leased to this run"):
        io.sandbox_run(parent=str(tmp_path), uid=uid_, binds=[], argv_tail=["-c", "print('RAN')"],
                       stdin_bytes=b"", max_stdout=99, timeout=10, lease_token=tok_)


@supervised
def test_supervisor_reports_a_worker_without_the_keyring_filter():
    sys.path.insert(0, str(ROOT / "core"))
    import sandbox_supervisor as sup
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        problems = sup.verify_worker(child.pid, {"worker_uid": os.getuid(), "worker_gid": os.getgid(),
                                                 "rootfs": "host"}, sup.host_namespaces())
        assert "keyring seccomp filter not installed" in problems
    finally:
        child.kill()
        child.wait()


@supervised
def test_concurrent_supervised_runs_with_dedicated_uids_do_not_share_process_limits(tmp_path):
    """Same-UID workers share RLIMIT_NPROC (run A starved run B: 0/20 forks); dedicated UIDs do not."""
    import threading
    os.chmod(tmp_path, 0o755)
    from tests.f7_audit_support import lease_run
    (ua,), ta = lease_run(1)
    (ub,), tb = lease_run(1)
    hog = ("import os, time\nn = 0\nfor _ in range(62):\n    try:\n        pid = os.fork()\n    except OSError:\n"
           "        break\n    if pid == 0:\n        time.sleep(8); os._exit(0)\n    n += 1\nprint(n); time.sleep(8)\n")
    probe = ("import os\nok = 0\nfor _ in range(20):\n    try:\n        pid = os.fork()\n    except OSError:\n"
             "        continue\n    if pid == 0:\n        os._exit(0)\n    os.waitpid(pid, 0); ok += 1\nprint(ok)\n")
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("a", _sandbox_run(ua, hog, str(tmp_path), ta)))
    t.start()
    time.sleep(3)
    out["b"] = _sandbox_run(ub, probe, str(tmp_path), tb)
    t.join()
    assert out["a"] == "62" and out["b"] == "20", out


def test_orchestrator_allocates_a_dedicated_worker_uid_by_default():
    import inspect
    from core import independent_oracle as io
    assert inspect.signature(io.run_independent_attested_tests).parameters["worker_uid"].default is None


# --- P0 remediation after the independent audit of bcfb923 ------------------------------------

def _launcher():
    sys.path.insert(0, str(ROOT / "scripts"))
    import ci_repair_run_trusted_tests as runner
    return runner


@pytest.fixture(autouse=True)
def _remove_test_cgroups():
    yield
    if "ci_repair_run_trusted_tests" in sys.modules:
        runner = sys.modules["ci_repair_run_trusted_tests"]
        for token in list(runner._CGROUP_TOKENS):
            runner._remove_cgroup(token, [])
        runner._CGROUP_TOKENS.clear()


def _execution(tmp_root, code, *, limits=None, drop_flag=None, wait=True, uid=None, token=None):
    """One sandboxed execution through the real launcher prefix (same layout/ownership as main())."""
    runner = _launcher()
    if uid is None:
        token = ri.secrets.token_hex(16)
        uid = runner._lease_ids([token])[0]
    t = Path(tempfile.mkdtemp(prefix="aios-repair-tests-", dir=tmp_root))
    os.chmod(t, 0o711)
    d = {n: t / n for n in ("repo", "home", "tmp")}
    for p in d.values():
        p.mkdir(mode=0o700)
        os.chown(p, uid, uid)
    env = runner._trusted_test_env(test_root=d["repo"], home=d["home"], tmp=d["tmp"], run_id=1, repository="o/r")
    pre = runner._launch_prefix(True, env, uid=uid, cwd=d["repo"], hide=[], binds=[(d[n], True) for n in d],
                                timeout=120, limits=limits, token=token)
    if drop_flag:
        pre.remove(drop_flag)
    proc = subprocess.Popen(pre + ["env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-I", "-c", code],
                            cwd=d["repo"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            start_new_session=True)
    if not wait:
        return proc, uid, t
    out, err = proc.communicate(timeout=180)
    return proc.returncode, out.strip(), err.strip(), uid


IPC_A = textwrap.dedent('''\
    import ctypes, os, time
    l = ctypes.CDLL(None, use_errno=True); rt = ctypes.CDLL("librt.so.1", use_errno=True)
    l.shmat.restype = ctypes.c_void_p
    sid = l.shmget(0x41494F53, 64, 0o1000 | 0o666)
    ctypes.memmove(l.shmat(sid, None, 0), b"RUN-A-SECRET", 12)
    assert l.msgget(0x41494F54, 0o1000 | 0o666) >= 0
    class Attr(ctypes.Structure):
        _fields_ = [("f", ctypes.c_long), ("m", ctypes.c_long), ("s", ctypes.c_long), ("c", ctypes.c_long), ("pad", ctypes.c_long * 4)]
    a = Attr(0, 4, 32, 0)
    assert rt.mq_open(b"/aios-run-a", 0o100 | 2, 0o666, ctypes.byref(a)) >= 0, ctypes.get_errno()
    print("A-READY", flush=True)
    time.sleep(6)
    ''')

IPC_B = textwrap.dedent('''\
    import ctypes, os
    l = ctypes.CDLL(None, use_errno=True); rt = ctypes.CDLL("librt.so.1", use_errno=True)
    out = []
    out.append(l.shmget(0x41494F53, 0, 0) == -1 and ctypes.get_errno() == 2)          # cannot find/read
    out.append(l.msgget(0x41494F54, 0) == -1 and ctypes.get_errno() == 2)             # cannot find queue
    out.append(rt.mq_open(b"/aios-run-a", 2) == -1 and ctypes.get_errno() == 2)       # POSIX mq invisible
    shm = open("/proc/sysvipc/shm").read().splitlines()[1:]
    msg = open("/proc/sysvipc/msg").read().splitlines()[1:]
    out.append(shm == [] and msg == [])                                               # cannot enumerate
    print("B", out)
    ''')


@sandbox
def test_ipc_objects_of_one_execution_are_invisible_to_a_concurrent_one(tmp_path):
    """Audit #1: SysV shm/msg and POSIX mqueues were shared with the host and every other run."""
    pa, _, ta = _execution(tmp_path, IPC_A, wait=False)
    try:
        assert pa.stdout.readline().strip() == "A-READY", pa.stderr.read()[-500:]
        rc, out, err, _ = _execution(tmp_path, IPC_B)
        assert rc == 0 and out == "B [True, True, True, True]", (out, err)
    finally:
        pa.communicate(timeout=60)
    assert "41494f53" not in open("/proc/sysvipc/shm").read()  # nothing survives on the host
    assert "41494f54" not in open("/proc/sysvipc/msg").read()
    import ctypes
    rt = ctypes.CDLL("librt.so.1", use_errno=True)
    assert rt.mq_open(b"/aios-run-a", 0) == -1


@sandbox
def test_helper_refuses_to_run_without_a_private_ipc_namespace(tmp_path):
    rc, out, err, _ = _execution(tmp_path, "print('RAN')", drop_flag="--ipc")
    assert rc == 125 and "RAN" not in out and "ipc namespace is not private" in err, (rc, out, err)


RUNNER_KILL = textwrap.dedent('''\
    import os, subprocess, sys, tempfile, time
    sys.path[:0] = [{root!r}, {scripts!r}]
    import ci_repair_run_trusted_tests as r
    import secrets
    tok = secrets.token_hex(16)
    uid = r._lease_ids([tok])[0]
    t = tempfile.mkdtemp(prefix="aios-repair-tests-", dir={tmp!r}); os.chmod(t, 0o711)
    d = {{n: os.path.join(t, n) for n in ("repo", "home", "tmp")}}
    for p in d.values():
        os.mkdir(p, 0o700); os.chown(p, uid, uid)
    env = r._trusted_test_env(test_root=d["repo"], home=d["home"], tmp=d["tmp"], run_id=1, repository="o/r")
    pre = r._launch_prefix(True, env, uid=uid, cwd=d["repo"], hide=[], binds=[(d[n], True) for n in d], token=tok)
    code = ("import os, time\\nfor _ in range(3):\\n    os.fork()\\n"
            "for i in range(240):\\n    open('alive-%d' % os.getpid(), 'a').write('x'); time.sleep(0.25)\\n")
    subprocess.Popen(pre + ["env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-I", "-c", code], cwd=d["repo"],
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    print(uid, t, flush=True)
    time.sleep(3600)
    ''')


def _uid_processes(uid):
    out = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if f"\t{uid}\t" in open(f"/proc/{pid}/status").read():
                out.append(int(pid))
        except OSError:
            pass
    return out


@sandbox
@pytest.mark.parametrize("delay", [0.0, 4.0], ids=["killed-during-startup", "killed-while-running"])
def test_runner_sigkill_terminates_the_whole_candidate_tree(tmp_path, delay):
    """Audit #3: the candidate (and its descendants) survived SIGKILL of the runner and kept writing."""
    runner = subprocess.Popen([sys.executable, "-c", RUNNER_KILL.format(
        root=str(ROOT), scripts=str(ROOT / "scripts"), tmp=str(tmp_path))], stdout=subprocess.PIPE, text=True)
    uid, tdir = runner.stdout.readline().split()
    time.sleep(delay)
    runner.kill()
    runner.wait()
    deadline = time.time() + 10
    while _uid_processes(uid) and time.time() < deadline:
        time.sleep(0.2)
    left = _uid_processes(uid)
    for pid in left:
        os.kill(pid, signal.SIGKILL)
    assert left == [], f"candidate processes survived the runner: {left}"
    files = list((Path(tdir) / "repo").iterdir())
    before = {f: f.stat().st_size for f in files}
    time.sleep(1.5)
    assert {f: f.stat().st_size for f in files} == before  # nothing is still writing


HOG = textwrap.dedent('''\
    import os, sys, time
    n = 0
    for _ in range(300):
        try:
            pid = os.fork()
        except OSError:
            break
        if pid == 0:
            time.sleep(6); os._exit(0)
        n += 1
    print("forked", n, flush=True)
    try:
        blob = bytearray(1024 ** 3)  # 1 GiB > the 256 MiB limit
        blob[::4096] = b"x" * len(blob[::4096])
        print("allocated", flush=True)
    except MemoryError:
        print("memory-error", flush=True)
    ''')


@sandbox
def test_pid_and_memory_limits_contain_one_execution_without_starving_another(tmp_path):
    """Bounded: one execution is capped at 64 pids / 256 MiB inside its own cgroup; a concurrent
    execution still forks freely."""
    pa, _, _ = _execution(tmp_path, HOG, limits={"pids": 64, "memory_bytes": 256 * 1024 ** 2}, wait=False)
    time.sleep(2)
    probe = ("import os\nok = 0\nfor _ in range(20):\n    pid = os.fork()\n    if pid == 0:\n        os._exit(0)\n"
             "    os.waitpid(pid, 0); ok += 1\nprint(ok)\n")
    rc, out, err, _ = _execution(tmp_path, probe)
    out_a, err_a = pa.communicate(timeout=120)
    assert rc == 0 and out == "20", (out, err)
    forked = int(out_a.split("forked", 1)[1].split()[0])
    assert forked < 64, out_a
    assert "allocated" not in out_a, (out_a, err_a)  # OOM-killed or MemoryError inside its own cgroup


def test_runner_output_is_bounded():
    from core import trusted_test_evidence as tte
    p = subprocess.Popen([sys.executable, "-c", "import sys\nsys.stdout.write('x' * (3 * 1024 * 1024))\n"
                                                "sys.stderr.write('y' * 1024)\n"],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    out, err, timed_out, truncated = tte._bounded_communicate(p, b"", 30, limit=1024 * 1024)
    assert len(out) == 1024 * 1024 and len(err) == 1024 and truncated and not timed_out


@sandbox
def test_non_ascii_and_space_mount_points_are_remounted_read_only(tmp_path):
    """Audit #8: a non-ASCII host mount point made every sandboxed run fail (mountinfo mis-decoded)."""
    points = [Path(f"/mnt/aios-é-{os.getpid()}"), Path(f"/mnt/aios sp {os.getpid()}")]
    mounted = []
    try:
        for pt in points:
            pt.mkdir(parents=True)
            subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=1777", "aios-test", str(pt)], check=True)
            mounted.append(pt)
        code = ("import os, sys\nfor p in sys.argv[1:]:\n    try:\n        open(os.path.join(p, 'x'), 'w')\n"
                "        print('WRITABLE')\n    except OSError as e:\n        print(e.errno)\n")
        rc, out, err, _ = _execution(tmp_path, code.replace("sys.argv[1:]", repr([str(p) for p in points])))
        assert rc == 0 and out.split() == ["30", "30"], (rc, out, err)  # EROFS
    finally:
        for pt in mounted:
            subprocess.run(["umount", str(pt)], check=False)
        for pt in points:
            if pt.exists():
                pt.rmdir()


def test_mountinfo_unescape_handles_octal_and_utf8():
    assert ri._unescape("/mnt/a\\040b") == "/mnt/a b"
    assert ri._unescape("/mnt/aios-é") == "/mnt/aios-é"
    assert ri._is_proc("/proc") and ri._is_proc("/proc/sys") and not ri._is_proc("/procfoo")


root_only = pytest.mark.skipif(os.geteuid() != 0, reason="UID leases and cgroups need root")


@root_only
def test_uid_lease_lifecycle_rejects_every_unsafe_use(tmp_path):
    """F2: valid / none / expired / consumed / other run / arbitrary / restart-reuse."""
    d = str(tmp_path / "leases")
    me, other = ri.secrets.token_hex(16), ri.secrets.token_hex(16)
    ids = ri.lease_ids(4, d, owner=me)
    assert len(set(ids)) == 4 and all(ri.ID_RANGE[0] <= i < ri.ID_RANGE[1] for i in ids)
    ri.consume_lease(ids[0], me, d)                                         # valid
    ri.assert_consumed(ids[0], me, d)
    with pytest.raises(ri.IsolationError, match="already used"):
        ri.consume_lease(ids[0], me, d)                                     # consumed (also: restart + reuse)
    with pytest.raises(ri.IsolationError, match="another run"):
        ri.consume_lease(ids[1], other, d)                                  # lease of another run
    with pytest.raises(ri.IsolationError, match="consumed by another run"):
        ri.assert_consumed(ids[0], other, d)
    with pytest.raises(ri.IsolationError, match="not leased"):
        ri.consume_lease(ri.ID_RANGE[0] + 7, me, d)                         # no lease
    for bad in (65534, 0, 61001, True, "1200000000"):
        with pytest.raises(ri.IsolationError, match="allocation range"):
            ri.consume_lease(bad, me, d)                                    # arbitrary caller UID
    expired = ri.lease_ids(1, d, owner=me, ttl=-1)[0]
    with pytest.raises(ri.IsolationError, match="expired"):
        ri.consume_lease(expired, me, d)                                    # expired
    for bad_owner in (None, "x", "Z" * 32, 7):
        with pytest.raises(ri.IsolationError, match="run token"):
            ri.lease_ids(1, d, owner=bad_owner)
    os.chmod(d, 0o777)
    with pytest.raises(ri.IsolationError, match="root-owned"):
        ri.lease_ids(1, d, owner=me)


@root_only
def test_two_processes_consuming_one_lease_concurrently_only_one_wins(tmp_path):
    d = str(tmp_path / "leases")
    me = ri.secrets.token_hex(16)
    uid = ri.lease_ids(1, d, owner=me)[0]
    code = ("import sys, time; sys.path.insert(0, {root!r}); from core import run_isolation as ri\n"
            "t = float(sys.argv[1])\nwhile time.time() < t: pass\n"
            "try:\n    ri.consume_lease({uid}, {me!r}, {d!r}); print('WON')\n"
            "except ri.IsolationError as e:\n    print('LOST')\n").format(root=str(ROOT), uid=uid, me=me, d=d)
    start = str(time.time() + 1.0)
    procs = [subprocess.Popen([sys.executable, "-c", code, start], stdout=subprocess.PIPE, text=True) for _ in range(8)]
    results = sorted(p.communicate(timeout=60)[0].strip() for p in procs)
    assert results.count("WON") == 1 and results.count("LOST") == 7, results


@sandbox
def test_helper_refuses_an_execution_whose_lease_is_missing_reused_or_foreign(tmp_path):
    """F2 at the execution boundary: the helper consumes the lease; a crash after consume never allows
    a second launch with the same UID, and an unleased or foreign UID never runs."""
    runner = _launcher()
    tok = ri.secrets.token_hex(16)
    uid = runner._lease_ids([tok])[0]
    rc, out, _, _ = _execution(tmp_path, "print('RAN')", uid=uid, token=tok)
    assert rc == 0 and out == "RAN"
    rc, out, err, _ = _execution(tmp_path, "print('RAN')", uid=uid, token=tok)           # reuse after use/crash
    assert rc == 125 and "RAN" not in out and "already used" in err, err
    other = ri.secrets.token_hex(16)
    uid2 = runner._lease_ids([other])[0]
    rc, out, err, _ = _execution(tmp_path, "print('RAN')", uid=uid2, token=tok)          # foreign lease
    assert rc == 125 and "RAN" not in out and "another run" in err, err
    rc, out, err, _ = _execution(tmp_path, "print('RAN')", uid=ri.ID_RANGE[0] + 11, token=tok)  # no lease
    assert rc == 125 and "RAN" not in out and "not leased" in err, err


# --- F1: cgroup ownership, sweep and cleanup are fail-closed --------------------------------

def _fake_cgroup(token, *, lock=True, member=None):
    base = Path(ri.CGROUP_ROOT) / "pids" if (Path(ri.CGROUP_ROOT) / "pids").is_dir() else Path(ri.CGROUP_ROOT)
    cg = base / f"aios-run-{token}"
    cg.mkdir()
    if lock:
        Path(ri._lock_dir(), token).touch(mode=0o600)
    if member is not None:
        (cg / "cgroup.procs").write_text(str(member))
    return cg


def _sweep():
    runner = _launcher()
    p = runner._privileged_isolation("--sweep-cgroups")
    return p.returncode, json.loads(p.stdout)


@sandbox
def test_sweep_removes_a_stale_cgroup_whose_owner_is_dead(tmp_path):
    tok = ri.secrets.token_hex(16)
    cg = _fake_cgroup(tok)
    rc, res = _sweep()
    assert rc == 0 and tok in res["removed"] and not cg.exists() and not Path(ri.LOCK_DIR, tok).exists()


@sandbox
def test_sweep_kills_members_of_an_ownerless_dead_runs_cgroup(tmp_path):
    tok = ri.secrets.token_hex(16)
    victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    cg = _fake_cgroup(tok, member=victim.pid)
    rc, res = _sweep()
    victim.wait(timeout=10)
    assert rc == 0 and tok in res["removed"] and victim.returncode == -9 and not cg.exists()


@sandbox
def test_sweep_without_a_provable_owner_blocks_new_sandboxes(tmp_path):
    tok = ri.secrets.token_hex(16)
    cg = _fake_cgroup(tok, lock=False)
    try:
        rc, res = _sweep()
        assert rc == 125 and tok in res["unverified"] and cg.exists()   # never deleted blindly
        assert "not clean" in (_launcher()._sweep_problem() or "")
    finally:
        cg.rmdir()


def test_leaked_or_unreadable_cleanup_is_reported_not_hidden(monkeypatch, tmp_path):
    monkeypatch.setattr(ri, "LOCK_DIR", str(tmp_path / "locks"))
    (tmp_path / "locks").mkdir()
    tok = ri.secrets.token_hex(16)
    (tmp_path / "locks" / tok).touch()
    monkeypatch.setattr(ri, "_cgroup_paths", lambda t: ["/nonexistent/aios-run-" + t])
    for state in ("leaked", "unreadable"):
        monkeypatch.setattr(ri, "_empty_and_remove", lambda p, d, s=state: s)
        assert ri._clean_token(tok, blocking=False) == state
        assert ri.remove_cgroups(tok) == [f"aios-run-{tok}: {state}"]
    assert (tmp_path / "locks" / tok).exists()  # the ownership record is kept until cleanup is proven


@sandbox
def test_sweep_never_touches_the_cgroup_of_a_concurrently_running_execution(tmp_path):
    pa, _, _ = _execution(tmp_path, "import time\nprint('UP', flush=True)\ntime.sleep(5)\nprint('DONE')", wait=False)
    assert pa.stdout.readline().strip() == "UP"
    rc, res = _sweep()
    out, err = pa.communicate(timeout=60)
    assert rc == 0 and len(res["in_use"]) >= 1 and pa.returncode == 0 and out.strip() == "DONE", (res, err)


@sandbox
def test_main_does_not_start_a_sandbox_when_the_sweep_is_not_clean(tmp_path, monkeypatch):
    runner = _launcher()
    monkeypatch.setattr(runner, "_sweep_problem", lambda: "cgroup sweep is not clean (rc=125): {'leaked': ['x']}")
    started = []
    monkeypatch.setattr(runner.tte, "run_pytest_with_oracle", lambda *a, **k: started.append(1))
    ra, env = _prepare(tmp_path, "run-blocked", "def test_x():\n    pass\n")
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.chdir(ra)
    assert runner.main() == 0
    res = json.loads((ra / "repair-test-result.json").read_text())
    assert started == [] and res["status"] == "UNKNOWN" and res["attestation"] is None
    assert any("sandbox not started" in r for r in res["completion"]["unknown_reasons"]), res["completion"]


def test_caller_limits_can_only_tighten():
    lim = ri._limits({"limits": {"pids": 10 ** 6, "memory_bytes": 10 ** 12, "fsize_bytes": 10 ** 12, "tmp_bytes": 1}})
    assert lim["pids"] == ri.DEFAULT_LIMITS["pids"] and lim["memory_bytes"] == ri.DEFAULT_LIMITS["memory_bytes"]
    assert lim["fsize_bytes"] == ri.DEFAULT_LIMITS["fsize_bytes"] and lim["tmp_bytes"] == 1
    for bad in ({"pids": 0}, {"pids": -1}, {"pids": True}, {"other": 1}):
        with pytest.raises(ri.IsolationError):
            ri._limits({"limits": bad})


def test_verify_child_rejects_an_unconfined_process():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
    try:
        problems = ri.verify_child(child.pid, ri.ID_RANGE[0])
        assert "keyring seccomp filter not installed" in problems and any("credentials" in p for p in problems)
    finally:
        child.kill()
        child.wait()


@supervised
def test_concurrent_runs_keep_their_own_worker_identity_in_signing_requests(repo_factory=None):
    """F3: no module-level run identity. Concurrent requests (completion order reversed, repeated) each
    carry, evaluate and declare exactly their own leased worker UID."""
    import threading
    from tests import f7_audit_support as sup
    for _ in range(3):
        repos = [sup.Repo(), sup.Repo()]
        results, delays = {}, [0.8, 0.0]

        def build(i):
            time.sleep(delays[i])  # the first to start finishes last
            req, _, work = sup.signing_request(repos[i], {"calc.py": sup.BUGGY + "\n"})
            sup.rm_work(work)
            results[i] = req
        ts = [threading.Thread(target=build, args=(i,)) for i in range(2)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        uids = [results[i]["identities"]["worker_uid"] for i in range(2)]
        assert uids[0] != uids[1] and all(u >= ri.ID_RANGE[0] for u in uids)
        for i in range(2):
            assert results[i]["envelope"]["result"]["worker"]["uid"] == uids[i]
        for r in repos:
            r.cleanup()


# --- round 3: discovery errors, allocator errors, supervisor-level lease, concurrent real signer ---

def test_cgroup_discovery_errors_are_unreadable_never_clean(monkeypatch, tmp_path):
    """F1: an existing controller hierarchy or lock directory that cannot be listed is reported, and a
    cgroup path whose existence cannot be determined is never treated as absent."""
    monkeypatch.setattr(ri, "LOCK_DIR", str(tmp_path / "locks"))
    (tmp_path / "locks").mkdir()
    real_listdir = os.listdir

    def denied(path):
        if str(path).startswith(ri.CGROUP_ROOT) or str(path) == ri.LOCK_DIR:
            raise PermissionError(13, "Permission denied")
        return real_listdir(path)
    monkeypatch.setattr(ri.os, "listdir", denied)
    res = ri.sweep_stale_cgroups()
    assert res["unreadable"] and res["removed"] == [] and any(ri.CGROUP_ROOT in u for u in res["unreadable"])
    monkeypatch.setattr(ri.os, "listdir", real_listdir)

    def stat_denied(path, *a, **k):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(ri.os, "stat", stat_denied)
    assert ri._clean_token(ri.secrets.token_hex(16), blocking=False) == "unreadable"  # no lock, state unknown


def test_uid_inventory_errors_refuse_allocation(monkeypatch):
    """UID allocator: a process or account file it cannot read means the in-use set is unknown."""
    import builtins
    real_open = builtins.open

    def flaky(path, *a, **k):
        if str(path).startswith("/proc/") and str(path).endswith("/status") and str(path) != "/proc/self/status":
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **k)
    monkeypatch.setattr(builtins, "open", flaky)
    with pytest.raises(ri.IsolationError, match="cannot read credentials"):
        ri._used_ids()
    monkeypatch.setattr(builtins, "open", lambda p, *a, **k: (_ for _ in ()).throw(PermissionError(13, "x"))
                        if str(p) == "/etc/passwd" else real_open(p, *a, **k))
    with pytest.raises(ri.IsolationError, match="cannot read /etc/passwd"):
        ri._used_ids()


def _direct_supervisor(tmp_path, uid, token, rootfs="sandbox"):
    """Bypass io.sandbox_run entirely: build a config and run the supervisor directly."""
    from core import worker_sandbox as ws
    stage = tempfile.mkdtemp(dir=str(tmp_path))
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=uid, stage_dir=stage, binds=[],
                          argv_tail=["-c", "print('RAN')"], timeout=10, rootfs=rootfs, lease_token=token)
    return ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=99)


@supervised
@pytest.mark.parametrize("case", ["valid", "no-token", "shared-65534", "never-leased", "leased-not-consumed",
                                  "other-run-token", "malformed-record"])
def test_supervisor_itself_enforces_the_run_lease(tmp_path, case):
    """F2: the supervisor (execution boundary) verifies the lease; going around sandbox_run does not help."""
    from tests.f7_audit_support import lease_run
    os.chmod(tmp_path, 0o755)
    (uid,), token = lease_run(1)
    (other_uid,), _ = lease_run(1)
    fresh = ri.secrets.token_hex(16)
    unconsumed = ri.lease_ids(1, owner=fresh)[0]
    if case == "malformed-record":
        bad_uid = ri.lease_ids(1, owner=fresh)[0]
        Path(ri.LEASE_DIR, f"{bad_uid}.used").write_text("{not json")
    uid_, tok_ = {"valid": (uid, token), "no-token": (uid, None), "shared-65534": (65534, token),
                  "never-leased": (ri.ID_RANGE[0] + 17, token), "leased-not-consumed": (unconsumed, fresh),
                  "other-run-token": (other_uid, token),
                  "malformed-record": (locals().get("bad_uid"), fresh)}[case]
    r = _direct_supervisor(tmp_path, uid_, tok_)
    if case == "valid":
        assert r["isolated"] and r["channel"].decode().strip() == "RAN", r
    else:
        expected = {"no-token": "without a valid run lease token", "shared-65534": "not a leased per-run identity",
                    "never-leased": "was not consumed by any run", "leased-not-consumed": "was not consumed by any run",
                    "other-run-token": "was consumed by another run", "malformed-record": "lease record is malformed"}
        assert not r["isolated"] and r["channel"] == b"", r
        assert any(x == "lease: worker launch without a valid run lease token" if case == "no-token"
                   else (x.startswith("lease: ") and expected[case] in x) for x in r["isolation_reasons"]), r


@supervised
def test_host_mode_rejects_a_worker_lease(tmp_path):
    from tests.f7_audit_support import lease_run
    os.chmod(tmp_path, 0o755)
    (uid,), token = lease_run(1)
    from core import worker_sandbox as ws
    # Round 4: the only host-mode config is the policy signer's; adding a worker lease to it is refused.
    cfg = ws.build_signer_config(run_token=ws.new_run_token(), stage_dir=tempfile.mkdtemp(dir=str(tmp_path)),
                                 timeout=10)
    cfg["lease_token"] = token
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=99)
    assert not r["isolated"] and r["channel"] == b"" and r["status"].get("exit_code") is None, r
    assert any(x.startswith("policy: ") and "lease_token" in x for x in r["isolation_reasons"]), r


@supervised
@pytest.mark.parametrize("first", [0, 1], ids=["A-invoked-first", "B-invoked-first"])
def test_concurrent_real_signing_keeps_each_runs_identity(monkeypatch, first):
    """F3 (Round 4): two runs are signed concurrently by the real signer process. Deterministic schedule
    (barrier + events, no sleeps): both spawn_signer calls are in flight together (barrier), the run invoked
    FIRST is held until the run invoked SECOND has completed, so completion order is the reverse of
    invocation order -- both orders are recorded and asserted. Each attestation keeps its own run ID, base
    SHA and worker UID. Authenticity is NOT claimed: verification stays TestEvidenceUnknown (F7-RT-01)."""
    import threading
    from core import trusted_test_evidence as tte
    from core import worker_sandbox as ws
    from tests import f7_audit_support as sup
    second = 1 - first
    run_ids = (11, 22)
    repos = [sup.Repo(extra={"NOTE.txt": "run A\n"}), sup.Repo(extra={"NOTE.txt": "run B\n"})]  # distinct base SHAs
    assert repos[0].base != repos[1].base
    reqs = [sup.signing_request(r, {"calc.py": sup.FIXED}, run_id=rid) for r, rid in zip(repos, run_ids)]
    lock, invoked, completed, errors, replies = threading.Lock(), [], [], [], {}
    both_in_flight = threading.Barrier(2, timeout=120)
    first_invoked, second_done = threading.Event(), threading.Event()
    real = ws.run_sandboxed

    def gated(cfg, *, stdin_bytes, max_stdout, **kw):
        i = run_ids.index(json.loads(stdin_bytes)["run_id"])
        with lock:
            invoked.append(i)
        if i == first:
            first_invoked.set()
        both_in_flight.wait()
        r = real(cfg, stdin_bytes=stdin_bytes, max_stdout=max_stdout, **kw)
        if i == first and not second_done.wait(timeout=180):
            raise AssertionError("second run never completed")
        with lock:
            completed.append(i)
        if i == second:
            second_done.set()
        return r
    monkeypatch.setattr(ws, "run_sandboxed", gated)

    def sign(i):
        try:
            replies[i] = sup.sign(reqs[i][0], reqs[i][2])
        except BaseException as exc:  # noqa: B902 - reported below
            errors.append((i, repr(exc)))
        finally:
            with lock:
                launched = i in invoked
            # R4-F1: a refusal before launch (e.g. an untrusted policy) returns without ever reaching
            # run_sandboxed; release every wait at once instead of hanging on the events for minutes.
            if errors or not launched:
                if not launched:
                    errors.append((i, f"returned without launching the signer: {replies.get(i)!r}"))
                first_invoked.set()
                second_done.set()
                both_in_flight.abort()
    try:
        ts = {i: threading.Thread(target=sign, args=(i,)) for i in (first, second)}
        ts[first].start()
        assert first_invoked.wait(timeout=120)  # invocation order is fixed before the second thread exists
        assert not errors, errors
        ts[second].start()
        for t in ts.values():
            t.join(timeout=300)
        assert not errors and not any(t.is_alive() for t in ts.values()), errors
        assert all("attestation" in replies[i] for i in range(2)), replies
        assert invoked == [first, second] and completed == [second, first], (invoked, completed)
        uids = [reqs[i][0]["identities"]["worker_uid"] for i in range(2)]
        assert uids[0] != uids[1]
        for i in range(2):
            assert "attestation" in replies[i], replies[i]
            st = replies[i]["attestation"]["statement"]
            assert st["environment"]["worker_uid"] == uids[i], (i, st["environment"])
            assert st["run_id"] == run_ids[i] and st["base_sha"] == repos[i].base, (i, st)
            assert st["run_id"] != run_ids[1 - i] and st["base_sha"] != repos[1 - i].base
            with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-RT-01\)|not independently attested"):
                tte.verify_test_attestation({"attestation": replies[i]["attestation"]}, repository="o/r",
                                            run_id=run_ids[i], base_sha=repos[i].base,
                                            patch_digest=reqs[i][0]["envelope"]["result"]["tested"]["patch_digest"],
                                            trusted_repo=str(repos[i].repo), keyring=reqs[i][1])
    finally:
        for r, (_, _, work) in zip(repos, reqs):
            sup.rm_work(work)
            r.cleanup()
