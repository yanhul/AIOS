#!/usr/bin/env python3
"""F7 runtime adversarial probes (F7-02 sandbox, F7-05 identity, F7-06 cleanup/crash).

Each probe runs real processes on this host and returns {"id","finding","result","evidence"}.
result: PASS (attack contained / defect absent), FAIL (attack succeeded / defect present),
BLOCKED (prerequisite missing). Run as root. Prints JSON list.
"""
from __future__ import annotations

import json, os, signal, subprocess, sys, tempfile, textwrap, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core import worker_sandbox as ws  # noqa: E402
from core import sandbox_identity as si  # noqa: E402

def _lease_once():
    """F7-02: workers run only under a UID leased to and consumed by this probe run's token (root)."""
    import secrets as _s
    from core import run_isolation as _ri
    token = _s.token_hex(16)
    uid = _ri.lease_ids(1, owner=token)[0]
    _ri.consume_lease(uid, token)
    return uid, token


UID, LEASE_TOKEN = _lease_once()


def _worker_script(tmp: Path, body: str) -> Path:
    d = tmp / "stub"
    d.mkdir(exist_ok=True)
    p = d / "probe.py"
    p.write_text(textwrap.dedent(body))
    return d


def run_probe(body: str, timeout=10, limits=None, stdin=b"", max_stdout=1 << 20, extra_binds=()):
    tmp = Path(tempfile.mkdtemp(prefix="f7probe-"))
    stub = _worker_script(tmp, body)
    stage = tmp / "stage"; stage.mkdir()
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=UID, lease_token=LEASE_TOKEN, stage_dir=str(stage),
                          binds=[[str(stub), ws.STUB_MOUNT], *extra_binds],
                          argv_tail=[ws.STUB_MOUNT + "/probe.py"], timeout=timeout, limits=limits)
    r = ws.run_sandboxed(cfg, stdin_bytes=stdin, max_stdout=max_stdout)
    r["channel"] = r["channel"].decode("utf-8", "replace")
    r["run_token"] = cfg["run_token"]
    return r


def _out(r):
    try:
        return json.loads(r["channel"])
    except ValueError:
        return {"raw": r["channel"][:500]}


ESCAPE = r'''
import os, json, socket, errno
res = {}
def tryit(name, fn):
    try:
        res[name] = ["ALLOWED", repr(fn())[:120]]
    except Exception as e:
        res[name] = ["DENIED", type(e).__name__ + ":" + str(getattr(e, "errno", ""))]
tryit("etc_passwd", lambda: open("/etc/passwd").read(10))
tryit("proc", lambda: os.listdir("/proc"))
tryit("sys", lambda: os.listdir("/sys"))
tryit("dev_list", lambda: sorted(os.listdir("/dev")))
tryit("root_list", lambda: sorted(os.listdir("/")))
tryit("host_secret", lambda: open(os.environ.get("SECRET_PATH", "/root/.secret")).read())
tryit("write_root", lambda: open("/x", "w"))
tryit("write_stub", lambda: open("/aios/x", "w"))
tryit("mknod", lambda: os.mknod("/scratch/n", 0o20666, os.makedev(1, 3)))
tryit("exec_scratch", lambda: (open("/scratch/e", "w").write("#!/usr/bin/sh\n"), os.chmod("/scratch/e", 0o755), os.execv("/scratch/e", ["e"])))
tryit("net_ext", lambda: socket.create_connection(("1.1.1.1", 53), timeout=2))
tryit("net_lo", lambda: socket.create_connection(("127.0.0.1", 22), timeout=2))
tryit("setuid0", lambda: os.setuid(0))
tryit("chroot", lambda: os.chroot("/"))
tryit("symlink_escape", lambda: (os.symlink("/proc/1/root/etc/passwd", "/scratch/l"), open("/scratch/l").read(5)))
tryit("ptrace_pid1_root", lambda: os.listdir("/proc/1/root"))
fds = []
for fd in range(3, 256):
    try:
        os.fstat(fd); fds.append(fd)
    except OSError:
        pass
res["inherited_fds"] = fds
fd_targets = {}
for fd in fds:
    try:
        fd_targets[fd] = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as e:
        fd_targets[fd] = "unreadable"
res["fd_targets"] = fd_targets
res["ids"] = [os.getresuid(), os.getresgid(), os.getgroups()]
res["env"] = sorted(os.environ)
res["hostname"] = socket.gethostname()
import sys; sys.stdout.write(json.dumps(res)); sys.stdout.flush()
'''


def probe_escape():
    secret = Path("/root/.f7_probe_secret"); secret.write_text("TOPSECRET"); os.chmod(secret, 0o644)
    os.environ["F7_LEAK_ENV"] = "leak"
    try:
        r = run_probe(ESCAPE)
    finally:
        secret.unlink()
    o = _out(r)
    allowed = [k for k, v in o.items() if isinstance(v, list) and v and v[0] == "ALLOWED"]
    bad = [k for k in allowed if k not in ("dev_list", "root_list")]
    if o.get("inherited_fds"):
        bad.append("inherited_fds")
    if "F7_LEAK_ENV" in o.get("env", []):
        bad.append("env_leak")
    return {"id": "F7-02-escape-matrix", "finding": "F7-02", "result": "PASS" if r["isolated"] and not bad and o.get("ids") else "FAIL",
            "evidence": {"isolated": r["isolated"], "reasons": r["isolation_reasons"], "observed": o, "violations": bad}}


def probe_forkbomb():
    body = r'''
import os, time
n = 0
try:
    while True:
        if os.fork() == 0:
            time.sleep(60); os._exit(0)
        n += 1
except OSError as e:
    print(n, e.errno, flush=True)
time.sleep(1)
'''
    t = time.time()
    r = run_probe(body, timeout=8)
    leftovers = subprocess.run(["pgrep", "-u", str(UID)], capture_output=True, text=True).stdout.split()
    ok = r["status"].get("descendants_survived") is False and not leftovers and r["status"].get("cgroup_removed") is True
    return {"id": "F7-02-forkbomb", "finding": "F7-02", "result": "PASS" if ok else "FAIL",
            "evidence": {"channel": r["channel"][:200], "limits_hit": r["limits_hit"], "elapsed": round(time.time() - t, 2),
                         "descendants_survived": r["status"].get("descendants_survived"),
                         "cgroup_removed": r["status"].get("cgroup_removed"), "host_leftover_pids": leftovers}}


def probe_detached_descendant_timeout():
    body = r'''
import os, time
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        while True: time.sleep(0.1)
    os._exit(0)
while True: time.sleep(0.1)
'''
    r = run_probe(body, timeout=2)
    leftovers = subprocess.run(["pgrep", "-u", str(UID)], capture_output=True, text=True).stdout.split()
    ok = r["timed_out"] and not leftovers and r["status"].get("descendants_survived") is False and not r["isolated"] is None
    return {"id": "F7-02-timeout-detached", "finding": "F7-02", "result": "PASS" if ok else "FAIL",
            "evidence": {"timed_out": r["timed_out"], "returncode": r["returncode"], "leftovers": leftovers,
                         "status_reasons": r["status"].get("reasons")}}


def probe_stderr_overflow():
    body = r'''
import sys
sys.stdout.write("{}"); sys.stdout.flush()
sys.stderr.write("E" * (4 * 1024 * 1024)); sys.stderr.flush()
'''
    tmp_limits = None
    tmp = Path(tempfile.mkdtemp(prefix="f7probe-"))
    stub = _worker_script(tmp, body)
    stage = tmp / "stage"; stage.mkdir()
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=UID, lease_token=LEASE_TOKEN, stage_dir=str(stage),
                          binds=[[str(stub), ws.STUB_MOUNT]], argv_tail=[ws.STUB_MOUNT + "/probe.py"],
                          timeout=10, stderr_max=64 * 1024)
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=1024)
    ok = r["oversized"] and r["returncode"] is None
    return {"id": "F7-02-stderr-overflow", "finding": "F7-02", "result": "PASS" if ok else "FAIL",
            "evidence": {"oversized": r["oversized"], "returncode": r["returncode"],
                         "stderr_bytes": r["status"].get("stderr_bytes")}}


def probe_memory():
    body = r'''
x = []
while True:
    x.append(bytearray(16 * 1024 * 1024))
'''
    r = run_probe(body, timeout=20, limits={"memory_bytes": 64 * 1024 * 1024, "address_space_bytes": 4 * 1024 ** 3})
    ok = r["returncode"] != 0 and (r["limits_hit"].get("memory") or r["exit_signal"] == 9 or r["returncode"] is None)
    return {"id": "F7-02-memory", "finding": "F7-02", "result": "PASS" if ok else "FAIL",
            "evidence": {"returncode": r["returncode"], "exit_signal": r["exit_signal"], "limits_hit": r["limits_hit"]}}


def _leaked_cgroups(token):
    hits = []
    for base, dirs, _ in os.walk("/sys/fs/cgroup"):
        for d in dirs:
            if d == f"aios-sandbox-{token}":
                hits.append(os.path.join(base, d))
        if base.count("/") > 5:
            dirs[:] = []
    return hits


def _live(pids):
    """Exclude zombies (already dead, awaiting reaping by host init)."""
    out = []
    for p in pids:
        try:
            st = open(f"/proc/{p}/status").read()
        except OSError:
            continue
        if "State:\tZ" not in st:
            out.append(p)
    return out


def _kill_supervisor_run(stage_parent):
    body = "import os, time\nfor _ in range(3):\n    if os.fork() == 0:\n        while True: time.sleep(0.1)\nwhile True: time.sleep(0.1)\n"
    tmp = Path(tempfile.mkdtemp(prefix="f7probe-"))
    stub = _worker_script(tmp, body)
    stage = Path(tempfile.mkdtemp(prefix="stage-", dir=stage_parent))
    token = ws.new_run_token()
    cfg = ws.build_config(run_token=token, uid=UID, lease_token=LEASE_TOKEN, stage_dir=str(stage), binds=[[str(stub), ws.STUB_MOUNT]],
                          argv_tail=[ws.STUB_MOUNT + "/probe.py"], timeout=30)
    import threading

    def killer():
        for _ in range(100):
            time.sleep(0.1)
            out = subprocess.run(["pgrep", "-f", token], capture_output=True, text=True).stdout.split()
            if out and subprocess.run(["pgrep", "-u", str(UID)], capture_output=True, text=True).stdout.split():
                time.sleep(0.5)
                for p in out:
                    try:
                        os.kill(int(p), signal.SIGKILL)
                    except OSError:
                        pass
                return
    th = threading.Thread(target=killer); th.start()
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=1024)
    th.join()
    return token, r


def probe_supervisor_kill_blocks_next_run():
    """F7-06: a leaked sandbox cgroup inside a RunWorkspace must make cleanup unclean and block the next run."""
    from core import run_cleanup as rc
    blockers = tempfile.mkdtemp(prefix="f7blk-"); os.chmod(blockers, 0o700)
    w = rc.RunWorkspace(blocker_dir=blockers)
    token, r = _kill_supervisor_run(w.path)
    time.sleep(0.5)
    rep = w.cleanup()
    try:
        rc.RunWorkspace(blocker_dir=blockers)
        nxt = "STARTED"
    except rc.CleanupBlocked as exc:
        nxt = "BLOCKED: " + str(exc)[:160]
    for path in _leaked_cgroups(token):
        try: os.rmdir(path)
        except OSError: pass
    ok = (not r["isolated"]) and not rep["clean"] and nxt.startswith("BLOCKED")
    return {"id": "F7-06-supervisor-kill-blocks-next-run", "finding": "F7-06", "result": "PASS" if ok else "FAIL",
            "evidence": {"isolated": r["isolated"], "cleanup_clean": rep["clean"],
                         "external_residue": rep.get("external_residue"), "next_run": nxt}}


def probe_supervisor_kill():
    """F7-06: SIGKILL the supervisor mid-run. Do workers survive? Is the cgroup leaked? Is it detected?"""
    body = r'''
import os, time
for _ in range(3):
    if os.fork() == 0:
        while True: time.sleep(0.1)
while True: time.sleep(0.1)
'''
    tmp = Path(tempfile.mkdtemp(prefix="f7probe-"))
    stub = _worker_script(tmp, body)
    stage = tmp / "stage"; stage.mkdir()
    token = ws.new_run_token()
    cfg = ws.build_config(run_token=token, uid=UID, lease_token=LEASE_TOKEN, stage_dir=str(stage), binds=[[str(stub), ws.STUB_MOUNT]],
                          argv_tail=[ws.STUB_MOUNT + "/probe.py"], timeout=30)
    cmd = ws.supervisor_command(cfg)
    killer_done = {}

    def killer():
        for _ in range(100):
            time.sleep(0.1)
            out = subprocess.run(["pgrep", "-f", token], capture_output=True, text=True).stdout.split()
            if out and subprocess.run(["pgrep", "-u", str(UID)], capture_output=True, text=True).stdout.split():
                time.sleep(0.5)
                for p in out:
                    try:
                        os.kill(int(p), signal.SIGKILL)
                    except OSError:
                        pass
                killer_done["killed"] = out
                return
    import threading
    th = threading.Thread(target=killer); th.start()
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=1024)
    th.join()
    time.sleep(1.0)
    leftovers = _live(subprocess.run(["pgrep", "-u", str(UID)], capture_output=True, text=True).stdout.split())
    leaked = _leaked_cgroups(token)
    detected = any("cgroup" in x and "leak" in x for x in r["isolation_reasons"])
    for p in leftovers:
        try: os.kill(int(p), signal.SIGKILL)
        except OSError: pass
    time.sleep(0.3)
    for path in leaked:
        try: os.rmdir(path)
        except OSError: pass
    ok = not leftovers and (not leaked or detected)
    return {"id": "F7-06-supervisor-kill", "finding": "F7-06", "result": "PASS" if ok else "FAIL",
            "evidence": {"killed": killer_done.get("killed"), "isolated": r["isolated"],
                         "isolation_reasons": r["isolation_reasons"], "surviving_worker_pids": leftovers,
                         "leaked_cgroups": leaked, "leak_reported_to_orchestrator": detected}}


def probe_identity_euid_evasion():
    """F7-05: a process with real uid != signer but effective/saved uid == signer UID (can read the key)."""
    signer = 61002
    child = os.fork()
    if child == 0:
        os.setresgid(4242, 4242, 4242)
        os.setresuid(4242, signer, signer)
        time.sleep(5)
        os._exit(0)
    time.sleep(0.3)
    try:
        si.validate_identities(si.Identities(oracle_uid=61001, signer_uid=signer, worker_uid=65534), orchestrator_uid=0)
        refused = None
    except si.IdentityRefusal as exc:
        refused = str(exc)
    finally:
        os.kill(child, signal.SIGKILL); os.waitpid(child, 0)
    return {"id": "F7-05-euid-dedication-evasion", "finding": "F7-05", "result": "PASS" if refused else "FAIL",
            "evidence": {"process": {"ruid": 4242, "euid": signer, "suid": signer},
                         "validate_identities": refused or "ACCEPTED (identity treated as dedicated)"}}


def probe_identity_gid_collision():
    """F7-05: a process whose gid == worker uid (worker gid == uid by construction)."""
    child = os.fork()
    if child == 0:
        os.setresgid(65534, 65534, 65534); os.setresuid(4243, 4243, 4243)
        time.sleep(5); os._exit(0)
    time.sleep(0.3)
    try:
        si.validate_identities(si.Identities(oracle_uid=61001, signer_uid=61002, worker_uid=65534), orchestrator_uid=0)
        refused = None
    except si.IdentityRefusal as exc:
        refused = str(exc)
    finally:
        os.kill(child, signal.SIGKILL); os.waitpid(child, 0)
    return {"id": "F7-05-gid-dedication-evasion", "finding": "F7-05", "result": "PASS" if refused else "FAIL",
            "evidence": {"process": {"uid": 4243, "gid": 65534},
                         "validate_identities": refused or "ACCEPTED (identity treated as dedicated)"}}


PROBES = [probe_escape, probe_forkbomb, probe_detached_descendant_timeout, probe_stderr_overflow, probe_memory,
          probe_supervisor_kill, probe_supervisor_kill_blocks_next_run, probe_identity_euid_evasion, probe_identity_gid_collision]


def main():
    if os.geteuid() != 0:
        print(json.dumps([{"id": "all", "result": "BLOCKED", "evidence": "requires root"}])); return 2
    only = set(sys.argv[1:])
    out = []
    for p in PROBES:
        if only and p.__name__ not in only:
            continue
        try:
            out.append(p())
        except Exception as exc:  # a probe that cannot run is BLOCKED, never PASS
            out.append({"id": p.__name__, "result": "BLOCKED", "evidence": f"{type(exc).__name__}: {exc}"})
    print(json.dumps(out, indent=1, sort_keys=True, default=str))
    return 0 if all(x["result"] == "PASS" for x in out) else 1


if __name__ == "__main__":
    raise SystemExit(main())
