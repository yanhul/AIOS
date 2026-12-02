"""H5: whoever can run scripts/install_signer_host_policy.py as root (the runner, via the same passwordless sudo
that tests/conftest.py uses) chooses code_root; any root-owned, non-writable tree is accepted, e.g. an OLDER
checkout. Host mode then runs that older signer. Run as root: python3 -I h5_policy_code_root_downgrade.py <repo> <old-root>"""
import json, os, secrets, subprocess, sys
repo, old = sys.argv[1], os.path.realpath(sys.argv[2]); py = os.path.realpath(sys.executable)
POL = "/etc/aios/signer-host-policy.json"; assert not os.path.exists(POL)
subprocess.run(["chmod", "-R", "go-w", old], check=True)
try:
    subprocess.run([py, "-I", f"{repo}/scripts/install_signer_host_policy.py", "install", "--signer-uid", "64999",
                    "--signer-gid", "64999", "--python", py, "--code-root", old], check=True, capture_output=True)
    sys.path.insert(0, f"{repo}/core"); import worker_sandbox as ws
    cfg = ws.build_signer_config(run_token=secrets.token_hex(8), stage_dir="/tmp", timeout=20)
    r = ws.run_sandboxed(cfg, stdin_bytes=b"{}", max_stdout=4096)
    print("argv[-1] code root:", old in cfg["argv"][-1], "| status ok:", r["status"].get("ok"), "| reply:", r["channel"][:120])
    ran_old = r["status"].get("ok") and old in cfg["argv"][-1] and r["channel"]
finally:
    if os.path.exists(POL): os.unlink(POL)
print("DOWNGRADE-ACCEPTED" if ran_old else "refused"); sys.exit(1 if ran_old else 0)
