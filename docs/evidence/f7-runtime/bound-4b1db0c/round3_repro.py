"""Round-3 reproducers (root). Usage: python3 round3_repro.py <checkout>"""
import builtins, inspect, json, os, secrets, sys, tempfile
ROOT = sys.argv[1]; sys.path.insert(0, ROOT)
from core import run_isolation as ri, worker_sandbox as ws
out = {}
# F1 discovery: the cgroup hierarchy cannot be listed
real_listdir = os.listdir
def denied(p):
    if str(p).startswith(ri.CGROUP_ROOT):  # only the cgroup hierarchy is unreadable
        raise PermissionError(13, "Permission denied")
    return real_listdir(p)
ri.os.listdir = denied
res = ri.sweep_stale_cgroups()
ri.os.listdir = real_listdir
bad = {k: v for k, v in res.items() if k in ("leaked", "unreadable", "unverified", "busy") and v}
out["F1_listdir_denied"] = {"result": res, "reported_as_clean": not bad}
# F1: no lock file and the cgroup path's existence cannot be determined (stat denied)
real_stat = os.stat
def stat_denied(p, *a, **k):
    if str(p).startswith(ri.CGROUP_ROOT):
        raise PermissionError(13, "Permission denied")
    return real_stat(p, *a, **k)
ri.os.stat = stat_denied
real_isdir = os.path.isdir
ri.os.path.isdir = lambda p: (False if str(p).startswith(ri.CGROUP_ROOT) and isinstance(stat_denied, object) and _deny_isdir(p) else real_isdir(p))
def _deny_isdir(p):
    try:
        stat_denied(p); return False
    except PermissionError:
        return True  # os.path.isdir swallows the error and answers False
tok = secrets.token_hex(16)
try:
    out["F1_stat_denied_no_lock"] = ri._clean_token(tok, blocking=False) if hasattr(ri, "_clean_token") else "n/a"
finally:
    ri.os.stat = real_stat; ri.os.path.isdir = real_isdir
# UID allocator: a process status file cannot be read
real_open = builtins.open
def flaky(p, *a, **k):
    if str(p).startswith("/proc/") and str(p).endswith("/status") and str(p) != "/proc/self/status":
        raise PermissionError(13, "Permission denied")
    return real_open(p, *a, **k)
builtins.open = flaky
try:
    n = len(ri._used_ids()); out["UIDINV_proc_denied"] = {"outcome": f"returned {n} ids silently (in-use set incomplete)"}
except ri.IsolationError as e:
    out["UIDINV_proc_denied"] = {"outcome": "refused: " + str(e)[:80]}
finally:
    builtins.open = real_open
# F2: run the supervisor directly (bypassing io.sandbox_run) with the shared UID 65534 and no lease
stage = tempfile.mkdtemp(prefix="r3-"); os.chmod(stage, 0o755)
kw = {"lease_token": None} if "lease_token" in inspect.signature(ws.build_config).parameters else {}
cfg = ws.build_config(run_token=ws.new_run_token(), uid=65534, stage_dir=stage, binds=[], argv_tail=["-c", "print('RAN')"],
                      timeout=10, **kw)
r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=99)
out["F2_supervisor_direct_65534_no_lease"] = {"isolated": r["isolated"], "channel": r["channel"].decode().strip(),
                                              "reasons": r.get("isolation_reasons")}
print(json.dumps(out, indent=1, default=str))
