"""SysV IPC cross-run channel through the bcfb923 host-rootfs launcher. Usage: python3 ipc_repro.py <repo>"""
import json, os, subprocess, sys, tempfile
ROOT = sys.argv[1]; sys.path[:0] = [ROOT, ROOT + "/scripts"]
import ci_repair_run_trusted_tests as r
from core import run_isolation as ri
def run(code):
    uid = ri.allocate_ids(1)[0]
    t = tempfile.mkdtemp(prefix="aios-repair-tests-"); os.chmod(t, 0o711)
    d = {n: os.path.join(t, n) for n in ("repo", "home", "tmp")}
    for p in d.values(): os.mkdir(p, 0o700); os.chown(p, uid, uid)
    env = r._trusted_test_env(test_root=d["repo"], home=d["home"], tmp=d["tmp"], run_id=1, repository="o/r")
    pre = r._launch_prefix(True, env, uid=uid, cwd=d["repo"], hide=[], binds=[(d[n], True) for n in d])
    p = subprocess.run(pre + ["env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-I", "-c", code],
                       cwd=d["repo"], capture_output=True, text=True, timeout=60)
    subprocess.run(["rm", "-rf", t]); return uid, (p.stdout.strip() or p.stderr.strip()[-300:])
A = ("import ctypes, os\nl = ctypes.CDLL(None, use_errno=True)\nl.shmat.restype = ctypes.c_void_p\n"
     "sid = l.shmget(0x41494f53, 64, 0o1000 | 0o666)\naddr = l.shmat(sid, None, 0)\n"
     "ctypes.memmove(addr, b'RUN-A-SECRET', 12)\nmq = l.msgget(0x41494f54, 0o1000 | 0o666)\n"
     "print('uid', os.getuid(), 'shm', sid, 'msgq', mq)\n")
B = ("import ctypes, os\nl = ctypes.CDLL(None, use_errno=True)\nl.shmat.restype = ctypes.c_void_p\n"
     "sid = l.shmget(0x41494f53, 0, 0)\nout = 'ABSENT'\n"
     "if sid >= 0:\n    a = l.shmat(sid, None, 0)\n    out = ctypes.string_at(a, 12).decode()\n"
     "print('uid', os.getuid(), 'reads', out)\n")
ua, oa = run(A); ub, ob = run(B)
host = subprocess.run(["ipcs", "-m", "-q"], capture_output=True, text=True).stdout
print(json.dumps({"A": oa, "B": ob, "host_ipcs_has_key": "0x41494f53" in host or "41494f53" in host}))
for k in ("0x41494f53",): subprocess.run(["ipcrm", "-M", k]); subprocess.run(["ipcrm", "-Q", "0x41494f54"])
