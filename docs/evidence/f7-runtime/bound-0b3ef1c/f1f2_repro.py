"""F1/F2 reproducers against a checkout (run as root). Usage: python3 f1f2_repro.py <repo>"""
import json, os, secrets, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = sys.argv[1]; sys.path[:0] = [ROOT, ROOT + "/scripts"]
import ci_repair_run_trusted_tests as r
from core import run_isolation as ri
CG = Path(ri.CGROUP_ROOT) / "pids"
out = {}
def sweep():
    p = r._privileged_isolation("--sweep-cgroups")
    return p.returncode, p.stdout.strip()
def launcher_blocks():
    if hasattr(r, "_sweep_problem"):
        return bool(r._sweep_problem())
    return False  # baseline: the launcher ignores the sweep result entirely (no check exists)
# F1-a: ownerless cgroup with a live member (e.g. leaked by a killed runner)
tok = secrets.token_hex(16); cg = CG / f"aios-run-{tok}"; cg.mkdir()
victim = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
(cg / "cgroup.procs").write_text(str(victim.pid))
rc, res = sweep(); out["F1a_member_no_owner"] = {"sweep_rc": rc, "sweep": res, "launcher_blocks_new_sandbox": launcher_blocks(),
                                                  "cgroup_still_exists": cg.exists(), "victim_alive": victim.poll() is None}
victim.kill(); victim.wait()
for _ in range(50):
    try: cg.rmdir(); break
    except OSError: time.sleep(0.05)
# F1-b: a live run's cgroup that is still empty (created, not yet joined): owner alive
tok2 = secrets.token_hex(16); cg2 = CG / f"aios-run-{tok2}"
holder = None
if hasattr(ri, "LOCK_DIR"):
    lock = Path(ri._lock_dir(), tok2); lock.touch(mode=0o600)
    holder = subprocess.Popen([sys.executable, "-c", f"import fcntl, os, time\nfd = os.open({str(lock)!r}, os.O_RDONLY)\n"
                               "fcntl.flock(fd, fcntl.LOCK_EX)\nprint('LOCKED', flush=True)\ntime.sleep(30)"], stdout=subprocess.PIPE, text=True)
    holder.stdout.readline()
cg2.mkdir()
rc, res = sweep(); out["F1b_live_owner_empty_cgroup"] = {"sweep_rc": rc, "sweep": res, "live_runs_cgroup_deleted": not cg2.exists()}
if holder: holder.kill(); holder.wait()
if cg2.exists(): cg2.rmdir()
if hasattr(ri, "LOCK_DIR"):
    try: os.unlink(Path(ri.LOCK_DIR, tok2))
    except FileNotFoundError: pass
# F2: the same leased UID used for two executions (crash-after-launch / reuse)
def execute(uid, token):
    t = tempfile.mkdtemp(prefix="aios-repair-tests-"); os.chmod(t, 0o711)
    d = {n: os.path.join(t, n) for n in ("repo", "home", "tmp")}
    for p in d.values(): os.mkdir(p, 0o700); os.chown(p, uid, uid)
    env = r._trusted_test_env(test_root=d["repo"], home=d["home"], tmp=d["tmp"], run_id=1, repository="o/r")
    kw = {"token": token} if token else {}
    pre = r._launch_prefix(True, env, uid=uid, cwd=d["repo"], hide=[], binds=[(d[n], True) for n in d], **kw)
    p = subprocess.run(pre + ["env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-I", "-c", "print('RAN')"], cwd=d["repo"],
                       capture_output=True, text=True)
    for t_ in list(r._CGROUP_TOKENS):
        r._remove_cgroup(t_, []); r._CGROUP_TOKENS.remove(t_)
    subprocess.run(["rm", "-rf", t]); return p.returncode, p.stdout.strip(), p.stderr.strip()[-120:]
if hasattr(r, "_sweep_problem"):
    token = secrets.token_hex(16); uid = r._lease_ids([token])[0]
else:
    token = None; uid = r._lease_ids(1)[0]
out["F2_same_uid_first"] = execute(uid, token)
out["F2_same_uid_reused"] = execute(uid, token)
out["F2_unleased_uid"] = execute(ri.ID_RANGE[0] + 13, token)
print(json.dumps(out, indent=1))
