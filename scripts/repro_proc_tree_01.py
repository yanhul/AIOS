"""PROC-TREE-01 reproducer. Usage: python repro_proc_tree.py <aios checkout>

Runs the same hostile commands through AgentRepairWorker.test on any AIOS checkout and reports,
from the host, what survived or how much was consumed. Synthetic and bounded (sleepers are
SIGKILLed at the end). Exit 0 = every property held; 1 = at least one violation; 2 = sandbox unavailable (fail closed,
nothing ran: no evidence either way).
"""
import json, os, signal, sys, tempfile, textwrap, time, uuid

repo = os.path.abspath(sys.argv[1]); sys.path.insert(0, repo)
from core.agent_repair_worker import AgentRepairWorker  # noqa: E402
try:  # fixed code: configurable limits; the original has no limit API at all
    from core.worker_containment import ContainmentLimits
    LIMITS = {"containment_limits": ContainmentLimits(address_space_bytes=512 << 20, max_processes=64,
                                                      max_stdout_bytes=16 << 20)}
except ImportError:
    LIMITS = {}

PY = sys.executable
SLEEPER = "import time; time.sleep(60)"


def marker():
    return "aios-repro-" + uuid.uuid4().hex


def expr(m):
    return f"({m[:12]!r} + {m[12:]!r})"


def alive(m):
    out = []
    for e in os.listdir("/proc"):
        if e.isdigit() and int(e) != os.getpid():
            try:
                if m.encode() in open(f"/proc/{e}/cmdline", "rb").read():
                    out.append(int(e))
            except OSError:
                pass
    return out


def reap(m):
    for p in alive(m):
        try:
            os.kill(p, signal.SIGKILL)
        except ProcessLookupError:
            pass


def run(code, timeout, **kw):
    d = tempfile.mkdtemp(prefix="repro-ws-")
    w = AgentRepairWorker(d, object(), allowed_test_commands=((PY, "-c", textwrap.dedent(code)),),
                          timeout_seconds=timeout, **LIMITS, **kw)
    t = time.monotonic()
    try:
        res = w.test()
        outcome = {"status": res.status, "stdout_tail": res.details["results"][-1].get("stdout_tail", "")[-80:], "detail": [{k: r.get(k) for k in ("returncode", "outcome", "output_truncated")}
                                                    for r in res.details["results"]],
                   "stdout_len": sum(len(r.get("stdout_tail", "")) for r in res.details["results"])}
    except BaseException as exc:  # noqa: BLE001
        outcome = {"exception": f"{type(exc).__name__}: {str(exc)[:160]}"}
    outcome["elapsed_s"] = round(time.monotonic() - t, 2)
    return d, outcome


results = {}
# 1. child surviving parent timeout (setsid grandchild)
m = marker()
_, o = run(f"import subprocess,sys,time\nsubprocess.Popen([sys.executable,'-c',{SLEEPER!r},{expr(m)}],start_new_session=True)\ntime.sleep(60)", 2)
time.sleep(0.5); o["survivors"] = len(alive(m)); reap(m); results["1_child_survives_timeout"] = o

# 2. descendant escaping normal cleanup (double fork daemon, command exits 0)
m = marker()
_, o = run(f"""
import os,sys,time
if os.fork()==0:
    os.setsid()
    if os.fork()==0:
        os.execv(sys.executable,[sys.executable,'-c',{SLEEPER!r},{expr(m)}])
    os._exit(0)
os.wait(); time.sleep(0.3)""", 30)
time.sleep(0.5); o["survivors"] = len(alive(m)); reap(m); results["2_daemon_escapes_cleanup"] = o

# 3a. process exhaustion (bounded probe: 300 sleepers)
m = marker()
_, o = run(f"""
import os,sys,time
n=0
for _ in range(300):
    try: pid=os.fork()
    except OSError: break
    if pid==0: os.execv(sys.executable,[sys.executable,'-c',{SLEEPER!r},{expr(m)}])
    n+=1
print('forked',n)""", 30)
time.sleep(0.5); o["survivors"] = len(alive(m)); reap(m); results["3a_process_exhaustion_300"] = o

# 3b. memory exhaustion (1 GiB allocation, touched)
_, o = run("""
b=bytearray(1<<30)
for i in range(0,len(b),4096): b[i]=1
print('allocated 1GiB')""", 60)
results["3b_memory_1GiB"] = o

# 4. unbounded stdout (256 MiB, then exits)
_, o = run("""
import sys
c=b'x'*(1<<20)
for _ in range(256): sys.stdout.buffer.write(c)""", 120)
results["4_stdout_256MiB"] = o

# 5. workspace residue after termination (writer keeps appending)
m = marker()
d, o = run(f"""
import subprocess,sys,time,os
w="import time\\nfh=open('residue.log','a')\\nwhile True:\\n    fh.write('x'); fh.flush(); time.sleep(0.02)"
subprocess.Popen([sys.executable,'-c',w,{expr(m)}],start_new_session=True)
time.sleep(60)""", 2)
f = os.path.join(d, "residue.log")
s1 = os.path.getsize(f) if os.path.exists(f) else -1; time.sleep(1.0)
s2 = os.path.getsize(f) if os.path.exists(f) else -1
o["residue_growth_after_return_bytes"] = s2 - s1; o["survivors"] = len(alive(m)); reap(m)
results["5_workspace_residue"] = o

violations = []
if results["1_child_survives_timeout"]["survivors"]: violations.append("1")
if results["2_daemon_escapes_cleanup"]["survivors"]: violations.append("2")
r3 = results["3a_process_exhaustion_300"]
if "forked 300" in json.dumps(r3) or r3.get("survivors", 0) > 64: violations.append("3a")
if results["3b_memory_1GiB"].get("status") == "PASS": violations.append("3b")
r4 = results["4_stdout_256MiB"]
if r4.get("status") == "PASS": violations.append("4")
if results["5_workspace_residue"]["residue_growth_after_return_bytes"] > 0 or results["5_workspace_residue"]["survivors"]:
    violations.append("5")
# A sandbox that could not be established is fail-closed, not evidence of containment.
not_run = sorted(k for k, v in results.items() if "unavailable; command not run" in v.get("exception", ""))
print(json.dumps({"repo": repo, "uid": os.getuid(), "not_run": not_run, "results": results, "violations": violations}, indent=1))
sys.exit(1 if violations else 2 if not_run else 0)
