"""Cross-run channels between two supervisor sandboxes (core/sandbox_supervisor.py) with the same worker UID.
Usage: python3 path2_repro.py <repo_root> [worker_uid_A worker_uid_B]"""
import json, os, sys, tempfile, textwrap
ROOT = sys.argv[1]; sys.path.insert(0, ROOT)
from core import independent_oracle as io
ua, ub = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 else (65534, 65534)
parent = tempfile.mkdtemp(prefix="aios-p2-"); os.chmod(parent, 0o755)
def run(uid, code):
    r = io.sandbox_run(parent=parent, uid=uid, binds=[], argv_tail=["-c", code], stdin_bytes=b"",
                       max_stdout=65536, timeout=20)
    return {"isolated": r["isolated"], "out": r["channel"].decode(errors="replace").strip(), "rc": r["returncode"],
            "reasons": r.get("isolation_reasons")}
plant = textwrap.dedent('''
    import ctypes, os, json
    l = ctypes.CDLL(None, use_errno=True); out = {"uid": os.getuid()}
    k = l.syscall(248, b"user", b"aios-p2-planted", b"cross-run-payload", 17, ctypes.c_long(-4))
    out["keyring_add"] = k > 0
    for d in ("/tmp", "/var/tmp", "/dev/shm", "/scratch"):
        try: open(d + "/planted", "w").write("x"); out["file:" + d] = "WRITTEN"
        except Exception as e: out["file:" + d] = type(e).__name__
    out["host_tmp_visible"] = os.path.exists("/tmp")
    print(json.dumps(out))
''')
read = textwrap.dedent('''
    import ctypes, os, json
    l = ctypes.CDLL(None, use_errno=True); out = {"uid": os.getuid()}
    k = l.syscall(249, b"user", b"aios-p2-planted", None, 0)
    buf = ctypes.create_string_buffer(64); n = l.syscall(250, 11, k, buf, 64) if k > 0 else -1
    out["keyring_read"] = buf.raw[:n].decode() if n > 0 else "ABSENT"
    out["scratch_listing"] = sorted(os.listdir("/scratch")) if os.path.isdir("/scratch") else None
    print(json.dumps(out))
''')
res = {"A_plant": run(ua, plant), "B_read": run(ub, read)}
os.system(f"setpriv --reuid={ua} --regid={ua} --clear-groups python3 -c \"import ctypes;l=ctypes.CDLL(None);k=l.syscall(249,b'user',b'aios-p2-planted',None,0);k>0 and l.syscall(250,21,k)\"")
print(json.dumps(res, indent=1))
