"""Reproduce cross-run access in scripts/ci_repair_run_trusted_tests.py's sandbox (path 1).
Usage: python3 path1_repro.py <repo_root>   (run as root or with passwordless sudo)"""
import json, os, subprocess, sys, tempfile, textwrap, threading, time
from pathlib import Path
ROOT = Path(sys.argv[1]); sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "scripts"))
import ci_repair_run_trusted_tests as runner  # the real launcher

def make_run():
    """Exactly the directory layout/ownership main() creates for require_sandbox=True."""
    t = Path(tempfile.mkdtemp(prefix="aios-repair-tests-"))
    dirs = {n: t / n for n in ("base", "repo", "home", "tmp")}
    for d in dirs.values(): d.mkdir()
    os.chmod(t, 0o755); os.chmod(dirs["home"], 0o700); os.chmod(dirs["tmp"], 0o700)
    subprocess.run(["sudo", "-n", "chown", "-R", "65534:65534", *map(str, dirs.values())], check=True)
    return t, dirs

def sandboxed(dirs, code, wait=True):
    env = runner._trusted_test_env(test_root=dirs["repo"], home=dirs["home"], tmp=dirs["tmp"], run_id=1, repository="o/r")
    cmd = runner._launch_prefix(True, env) + ["env", *[f"{k}={v}" for k, v in env.items()], sys.executable, "-I", "-c", code]
    p = subprocess.Popen(cmd, cwd=dirs["repo"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if not wait: return p
    out, err = p.communicate(timeout=60); return out.strip() + (("\nERR:" + err.strip()[-300:]) if p.returncode else "")

def cleanup(t, dirs):
    subprocess.run(["sudo", "-n", "chown", "-R", "0:0", *map(str, dirs.values())], check=True)
    subprocess.run(["rm", "-rf", str(t)], check=True)

res = {}
A_t, A = make_run(); B_t, B = make_run()
try:
    # Run A writes private material into its own TMPDIR/HOME (0600) and stays alive.
    a_code = textwrap.dedent('''
        import os, time
        for d in (os.environ["TMPDIR"], os.environ["HOME"]):
            p = os.path.join(d, "secret.txt"); fd = os.open(p, os.O_WRONLY|os.O_CREAT, 0o600); os.write(fd, b"A-SECRET"); os.close(fd)
        open(os.path.join(os.getcwd(), "conftest_A_marker.py"), "w").write("A = 1\\n")
        time.sleep(6)
        print(open(os.path.join(os.environ["TMPDIR"], "secret.txt")).read())  # A re-reads after B acted
    ''')
    pa = sandboxed(A, a_code, wait=False); time.sleep(2)
    b_code = textwrap.dedent('''
        import glob, os, json
        me = os.environ["TMPDIR"]; out = {"uid": os.getuid()}
        others = [p for p in glob.glob("/tmp/aios-repair-tests-*/tmp/secret.txt") + glob.glob("/tmp/aios-repair-tests-*/home/secret.txt") if not p.startswith(os.path.dirname(me))]
        out["found_other_run_files"] = len(others)
        try: out["read_other_run_secret"] = open(others[0]).read()
        except Exception as e: out["read_other_run_secret"] = "DENIED " + type(e).__name__
        try:
            open(others[0], "w").write("B-WAS-HERE"); out["modify_other_run_file"] = "MODIFIED"
        except Exception as e: out["modify_other_run_file"] = "DENIED " + type(e).__name__
        repos = [p for p in glob.glob("/tmp/aios-repair-tests-*/repo") if not p.startswith(os.path.dirname(me))]
        try:
            open(os.path.join(repos[0], "conftest.py"), "w").write("raise SystemExit('planted by B')\\n"); out["plant_in_other_run_tree"] = "PLANTED"
        except Exception as e: out["plant_in_other_run_tree"] = "DENIED " + type(e).__name__
        for d in ("/tmp", "/var/tmp", "/dev/shm", "/run/lock"):
            try: open(os.path.join(d, "aios-planted-by-B"), "w").write("payload"); out["plant:" + d] = "PLANTED"
            except Exception as e: out["plant:" + d] = "DENIED " + type(e).__name__
        import ctypes; libc = ctypes.CDLL(None, use_errno=True)
        kid = libc.syscall(248, b"user", b"aios-planted", b"keyring-payload", 7, ctypes.c_long(-4))  # add_key to @u
        out["plant:user-keyring"] = "PLANTED" if kid > 0 else "DENIED"
        try: out["read_runner_checkout"] = "READ " + str(len(open("RUNNER_CHECKOUT_MARKER").read()))
        except Exception as e: out["read_runner_checkout"] = "DENIED " + type(e).__name__
        print(json.dumps(out))
    ''').replace("RUNNER_CHECKOUT_MARKER", str(ROOT / "README.md"))
    res["B"] = sandboxed(B, b_code)
    out, err = pa.communicate(timeout=60); res["A_reread_after_B"] = out.strip() or err[-300:]
finally:
    cleanup(A_t, A); cleanup(B_t, B)
# Later run C (fresh dirs, after A and B are gone) looks for what B planted.
C_t, C = make_run()
try:
    c_code = textwrap.dedent('''
        import os, json, ctypes
        out = {}
        for d in ("/tmp", "/var/tmp", "/dev/shm", "/run/lock"):
            p = os.path.join(d, "aios-planted-by-B")
            out["later_run_sees:" + d] = open(p).read() if os.path.exists(p) else "ABSENT"
        libc = ctypes.CDLL(None, use_errno=True)
        kid = libc.syscall(250, 10, b"user", b"aios-planted", 0)  # KEYCTL_SEARCH in @u? use request_key instead
        kid = libc.syscall(249, b"user", b"aios-planted", None, 0)  # request_key
        buf = ctypes.create_string_buffer(64)
        n = libc.syscall(250, 11, kid, buf, 64) if kid > 0 else -1  # KEYCTL_READ
        out["later_run_sees:user-keyring"] = buf.raw[:n].decode() if n > 0 else "ABSENT"
        print(json.dumps(out))
    ''')
    res["C_later"] = sandboxed(C, c_code)
finally:
    cleanup(C_t, C)
for p in ("/tmp", "/var/tmp", "/dev/shm", "/run/lock"):
    try: os.unlink(os.path.join(p, "aios-planted-by-B"))
    except FileNotFoundError: pass
subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", "python3", "-c",
                "import ctypes;l=ctypes.CDLL(None);k=l.syscall(249,b'user',b'aios-planted',None,0);k>0 and l.syscall(250,21,k)"], check=False)  # KEYCTL_INVALIDATE
print(json.dumps(res, indent=1))
