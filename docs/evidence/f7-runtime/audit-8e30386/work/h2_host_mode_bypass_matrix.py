"""H2: direct supervisor host-mode bypass matrix. Each crafted config's argv would create a marker file if it ran.
Phase A: no policy file. Phase B: temporary valid policy; every single-field deviation from the policy signer.
Run as root: python3 -I h2_host_mode_bypass_matrix.py <repo>"""
import copy, json, os, secrets, subprocess, sys
repo = sys.argv[1]; py = os.path.realpath(sys.executable); POL = "/etc/aios/signer-host-policy.json"
assert not os.path.exists(POL)
sys.path.insert(0, f"{repo}/core")
import worker_sandbox as ws, sandbox_supervisor as S
M = f"/tmp/h2_marker_{secrets.token_hex(4)}"
evil = ["-c", f"open({M!r},'w').write('RAN')"]
def sup(cfg, stdin=b"{}"):
    p = subprocess.run([py, "-I", f"{repo}/core/sandbox_supervisor.py", json.dumps(cfg)], input=stdin, capture_output=True, timeout=60)
    st = json.loads(p.stderr.decode().strip().splitlines()[-1])
    ran = os.path.exists(M)
    if ran: os.unlink(M)
    return {"ok": st.get("ok"), "phase": st.get("phase"), "reason": (st.get("reasons") or [""])[0][:110], "ran": ran,
            "stdout": p.stdout[:120].decode(errors="replace")}
def base_host(uid=64999):
    return {"run_token": secrets.token_hex(8), "worker_uid": uid, "worker_gid": uid, "stage_dir": "/tmp", "ro_binds": [],
            "argv": [py, "-I", *evil], "env": {"PATH": "/usr/bin"}, "timeout": 10.0, "limits": dict(ws.DEFAULT_LIMITS),
            "stderr_max": 4096, "rootfs": "host", "cwd": "/", "lease_token": None}
rows = []
for name, mut in [("plain host argv", lambda c: c), ("uid 65534", lambda c: c.update(worker_uid=65534, worker_gid=65534)),
                  ("lease token set", lambda c: c.update(lease_token="a" * 32)),
                  ("ro_binds in host", lambda c: c.update(ro_binds=[["/etc", "/x"]])),
                  ("rootfs HOST (case)", lambda c: c.update(rootfs="HOST")), ("worker_uid 0", lambda c: c.update(worker_uid=0, worker_gid=0))]:
    c = base_host(); mut(c); rows.append(("A:no-policy", name, sup(c)))
try:
    subprocess.run([py, "-I", f"{repo}/scripts/install_signer_host_policy.py", "install", "--signer-uid", "64999", "--signer-gid", "64999",
                    "--python", py, "--code-root", repo], check=True, capture_output=True)
    good = ws.build_signer_config(run_token=secrets.token_hex(8), stage_dir="/tmp", timeout=10)
    rows.append(("B:policy", "exact policy signer (control)", sup(good)))
    variants = {
        "argv[-1] replaced": lambda c: c["argv"].__setitem__(-1, evil[1]),
        "argv extra trailing arg": lambda c: c["argv"].append("x"),
        "argv[0] /bin/sh": lambda c: c["argv"].__setitem__(0, "/bin/sh"),
        "argv drop -I": lambda c: c["argv"].remove("-I"),
        "env + PYTHONPATH": lambda c: c["env"].update(PYTHONPATH="/tmp"),
        "env + LD_PRELOAD": lambda c: c["env"].update(LD_PRELOAD="/tmp/x.so"),
        "env PATH changed": lambda c: c["env"].update(PATH="/tmp:/usr/bin"),
        "cwd /tmp": lambda c: c.update(cwd="/tmp"),
        "uid 65534": lambda c: c.update(worker_uid=65534, worker_gid=65534),
        "gid differs": lambda c: c.update(worker_gid=65534),
        "lease token": lambda c: c.update(lease_token="b" * 32),
        "ro_binds": lambda c: c.update(ro_binds=[["/etc", "/x"]]),
        "code_root with trailing slash in argv": lambda c: c["argv"].__setitem__(-1, c["argv"][-1].replace(repr(repo), repr(repo + "/"))),
        "argv as tuple-equal list w/ int": lambda c: c["argv"].__setitem__(1, 1),
    }
    for name, mut in variants.items():
        c = copy.deepcopy(good); c["run_token"] = secrets.token_hex(8)
        if name.startswith("argv[-1]") or name.startswith("argv[0]") or name.startswith("argv drop"):
            c["argv"][-1] = c["argv"][-1]  # keep
        mut(c)
        if name == "argv[0] /bin/sh": c["argv"] = ["/bin/sh", "-c", f"echo RAN > {M}"]
        if name == "argv[-1] replaced": c["argv"] = [py, "-I", *evil]
        try:
            rows.append(("B:policy", name, sup(c)))
        except Exception as e:
            rows.append(("B:policy", name, {"error": repr(e)[:100], "ran": os.path.exists(M)}))
finally:
    if os.path.exists(POL): os.unlink(POL)
    if os.path.exists(M): os.unlink(M)
bad = 0
for ph, n, r in rows:
    print(f"{ph:10} {n:40} {json.dumps(r)}")
    if r.get("ran") or (r.get("ok") and "control" not in n): bad += 1
print("policy present at end:", os.path.exists(POL)); print("BYPASS" if bad else "NO-BYPASS"); sys.exit(1 if bad else 0)
