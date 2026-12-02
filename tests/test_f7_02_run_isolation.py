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
        other = ri.allocate_ids(1)[0]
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

    class FakeProc:
        pid, returncode = 0, 0

        def __init__(self, *a, **k):
            os.symlink(secret, junit)  # the candidate swapped the report for a link to a runner file

        def communicate(self, input=None, timeout=None):
            return b"", b""
    monkeypatch.setattr(subprocess, "Popen", FakeProc)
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


def test_allocated_ids_are_unused_and_distinct():
    used = ri._used_ids()
    ids = ri.allocate_ids(8)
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


def _sandbox_run(uid, code, parent):
    from core import independent_oracle as io
    r = io.sandbox_run(parent=parent, uid=uid, binds=[], argv_tail=["-c", code], stdin_bytes=b"",
                       max_stdout=65536, timeout=30)
    assert r["isolated"], r
    return r["channel"].decode().strip()


@supervised
def test_supervised_workers_with_the_same_uid_have_no_keyring_channel(tmp_path):
    os.chmod(tmp_path, 0o755)
    plant = ("import ctypes, os\nl = ctypes.CDLL(None, use_errno=True)\n"
             "k = l.syscall(248, b'user', b'aios-p2', b'payload', 7, ctypes.c_long(-4))\n"
             "print(k, ctypes.get_errno())\n")
    read = ("import ctypes\nl = ctypes.CDLL(None, use_errno=True)\n"
            "print(l.syscall(249, b'user', b'aios-p2', None, 0), ctypes.get_errno())\n")
    assert _sandbox_run(65534, plant, str(tmp_path)) == "-1 1"   # add_key: EPERM
    assert _sandbox_run(65534, read, str(tmp_path)) == "-1 1"    # request_key: EPERM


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
    ua, ub = ri.allocate_ids(2)
    hog = ("import os, time\nn = 0\nfor _ in range(62):\n    try:\n        pid = os.fork()\n    except OSError:\n"
           "        break\n    if pid == 0:\n        time.sleep(8); os._exit(0)\n    n += 1\nprint(n); time.sleep(8)\n")
    probe = ("import os\nok = 0\nfor _ in range(20):\n    try:\n        pid = os.fork()\n    except OSError:\n"
             "        continue\n    if pid == 0:\n        os._exit(0)\n    os.waitpid(pid, 0); ok += 1\nprint(ok)\n")
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("a", _sandbox_run(ua, hog, str(tmp_path))))
    t.start()
    time.sleep(3)
    out["b"] = _sandbox_run(ub, probe, str(tmp_path))
    t.join()
    assert out["a"] == "62" and out["b"] == "20", out


def test_orchestrator_allocates_a_dedicated_worker_uid_by_default():
    import inspect
    from core import independent_oracle as io
    assert inspect.signature(io.run_independent_attested_tests).parameters["worker_uid"].default is None
