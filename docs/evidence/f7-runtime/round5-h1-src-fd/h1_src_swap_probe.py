"""H1 follow-up probe: a bind SOURCE swapped for a symlink after the caller's realpath() and before the root
supervisor opens it. Exit 1 = VULNERABLE (worker read root-only content), 0 = fail-closed.
Usage (as root): python3 -I h1_src_swap_probe.py <repo> <workdir outside /tmp>"""
import os, shutil, sys
repo, W = sys.argv[1], os.path.join(sys.argv[2], "h1_src_swap")
sys.path.insert(0, repo)
from core import worker_sandbox as ws
from tests.f7_audit_support import leased_kw
shutil.rmtree(W, ignore_errors=True); os.makedirs(W); os.chmod(W, 0o755)
priv = f"{W}/priv"; os.makedirs(f"{priv}/pub"); os.chmod(priv, 0o700); os.chmod(f"{priv}/pub", 0o755)
open(f"{priv}/pub/secret", "w").write("SECRET\n"); os.chmod(f"{priv}/pub/secret", 0o644)
P = f"{W}/attacker"; os.makedirs(f"{P}/repo"); os.chmod(P, 0o777)
code = "import os;print('READ', open('/r/secret').read().strip() if os.path.exists('/r/secret') else None)"
leaked = False
for swap in (False, True):
    if os.path.islink(f"{P}/repo"): os.unlink(f"{P}/repo")
    shutil.rmtree(f"{P}/repo", ignore_errors=True); os.makedirs(f"{P}/repo")
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir="/tmp",
                          binds=[(f"{P}/repo", "/r")], argv_tail=["-c", code], timeout=20)
    if swap:
        os.rmdir(f"{P}/repo"); os.symlink(f"{priv}/pub", f"{P}/repo")
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096)
    print("swap" if swap else "control", "ok", r["status"]["ok"], "reasons", r["status"]["reasons"], "channel", r["channel"])
    leaked |= b"SECRET" in r["channel"]
shutil.rmtree(W)
print("VULNERABLE" if leaked else "NOT-REPRODUCED")
sys.exit(1 if leaked else 0)
