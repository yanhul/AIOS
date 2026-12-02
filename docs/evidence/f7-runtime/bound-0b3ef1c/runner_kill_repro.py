"""SIGKILL the RUNNER process (the one holding the pipes) while its candidate runs; does the candidate tree die?
Usage: python3 runner_kill_repro.py <repo> [when]   when = early (right after spawn) | late (candidate running)"""
import json, os, signal, subprocess, sys, tempfile, textwrap, time
ROOT, when = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "late")
RUNNER = textwrap.dedent(f'''
    import os, subprocess, sys, tempfile, time
    sys.path[:0] = [{ROOT!r}, {ROOT + "/scripts"!r}]
    import ci_repair_run_trusted_tests as r
    from core import run_isolation as ri
    uid = (r._lease_ids(1) if hasattr(r, "_lease_ids") else ri.allocate_ids(1))[0]
    t = tempfile.mkdtemp(prefix="aios-repair-tests-"); os.chmod(t, 0o711)
    d = {{n: os.path.join(t, n) for n in ("repo", "home", "tmp")}}
    for p in d.values(): os.mkdir(p, 0o700); os.chown(p, uid, uid)
    env = r._trusted_test_env(test_root=d["repo"], home=d["home"], tmp=d["tmp"], run_id=1, repository="o/r")
    pre = r._launch_prefix(True, env, uid=uid, cwd=d["repo"], hide=[], binds=[(d[n], True) for n in d])
    code = "import os, time\\nfor _ in range(3):\\n    os.fork() if os.fork() else None\\nfor i in range(120):\\n    open('alive-%d' % os.getpid(), 'a').write('x'); time.sleep(0.5)\\n"
    p = subprocess.Popen(pre + ["env", "-i", "PATH=/usr/bin:/bin", sys.executable, "-I", "-c", code], cwd=d["repo"],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    print(uid, t, flush=True)
    time.sleep(3600)
''')
runner = subprocess.Popen([sys.executable, "-c", RUNNER], stdout=subprocess.PIPE, text=True)
uid, tdir = runner.stdout.readline().split()
time.sleep(0.05 if when == "early" else 4)
runner.kill(); runner.wait()                      # the runner is SIGKILLed
def procs():
    out = []
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if f"\t{uid}\t" in open(f"/proc/{pid}/status").read(): out.append(pid)
        except OSError: pass
    return out
time.sleep(1.5)
alive = procs()
files = [f for f in os.listdir(os.path.join(tdir, "repo"))] if os.path.isdir(os.path.join(tdir, "repo")) else []
sizes1 = {f: os.path.getsize(os.path.join(tdir, "repo", f)) for f in files}; time.sleep(2)
sizes2 = {f: os.path.getsize(os.path.join(tdir, "repo", f)) for f in files}
print(json.dumps({"when": when, "candidate_procs_after_runner_sigkill": len(alive), "still_writing": sizes1 != sizes2}))
for pid in alive:
    try: os.kill(int(pid), signal.SIGKILL)
    except ProcessLookupError: pass
subprocess.run(["rm", "-rf", tdir])
