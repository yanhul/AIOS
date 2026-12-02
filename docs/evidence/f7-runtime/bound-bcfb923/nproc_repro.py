"""Concurrent interference through per-UID RLIMIT_NPROC between two supervisor sandboxes. Usage: <root> uidA uidB"""
import json, os, sys, tempfile, threading, time
sys.path.insert(0, sys.argv[1]); from core import independent_oracle as io
ua, ub = int(sys.argv[2]), int(sys.argv[3])
parent = tempfile.mkdtemp(prefix="aios-np-"); os.chmod(parent, 0o755)
hog = "import os,time\nkids=[]\nfor _ in range(62):\n    try:\n        pid=os.fork()\n    except OSError:\n        break\n    if pid==0:\n        time.sleep(8); os._exit(0)\n    kids.append(pid)\nprint(len(kids)); time.sleep(8)"
probe = "import os\nok=0\nfor _ in range(20):\n    try:\n        pid=os.fork()\n    except OSError:\n        continue\n    if pid==0: os._exit(0)\n    os.waitpid(pid,0); ok+=1\nprint(ok)"
out = {}
def a(): out["A_forked"] = io.sandbox_run(parent=parent, uid=ua, binds=[], argv_tail=["-c", hog], stdin_bytes=b"", max_stdout=99, timeout=20)["channel"].decode().strip()
t = threading.Thread(target=a); t.start(); time.sleep(3)
out["B_forks_ok_of_20"] = io.sandbox_run(parent=parent, uid=ub, binds=[], argv_tail=["-c", probe], stdin_bytes=b"", max_stdout=99, timeout=20)["channel"].decode().strip()
t.join(); print(json.dumps(out))
