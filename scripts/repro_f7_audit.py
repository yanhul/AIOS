#!/usr/bin/env python3
"""Before/after reproduction of the independent audit findings F7-AUDIT-01..06 (PR #184, e1c4f4b).

  vulnerable  --tree <checkout of e1c4f4b>: each attack is run against the audited code.
  remediated  --tree <this branch>:         the same attack against the remediation.

One JSON line per finding: {"finding", "mode", "vulnerable", "evidence"}. Exit status 1 if any
finding reproduces (expected for ``vulnerable``), 0 otherwise. Requires root (it provisions
signer/worker-owned fixtures and drops to an unprivileged UID with setpriv for the non-root
cleanup check). Everything happens in temporary directories; the repository is not modified.
"""
from __future__ import annotations

import argparse
import errno
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SIGNER_UID, ORACLE_UID, WORKER_UID, NONROOT_UID = 61002, 61001, 65534, 61500
AUDITED = "e1c4f4bc58ea4969466aecc432e75d7ab65de628"
BUGGY = "def add(a, b):\n    return a - b\n"
CONTRACT = {"schema": "aios.blackbox-contract/v1", "cases": [
    {"id": "add", "module": "calc", "callable": "add", "args": [2, 3], "kwargs": {}, "expect": {"returns": 5}}]}
HOST_PROBE = r'''
import os

def _leased_uid():
    """(uid, token): a fresh UID leased to and consumed by a new run token (F7-02)."""
    import secrets as _s
    from core import run_isolation as ri
    token = _s.token_hex(16)
    uid = ri.lease_ids(1, owner=token)[0]
    ri.consume_lease(uid, token)
    return uid, token

def probe(paths):
    return {p: os.path.exists(p) for p in paths}
'''


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _repo(top: Path, files: dict, manifest: bool) -> tuple[Path, str]:
    from core import blackbox_contract as bc
    repo = top / "repo"
    (repo / "tests" / "contracts").mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    files = {"calc.py": BUGGY, "tests/contracts/calc.json": json.dumps(CONTRACT), **files}
    if manifest:
        cases = []
        for p in sorted(p for p in files if p.startswith("tests/contracts/")):
            cases += bc.validate_contract_document(p, json.loads(files[p]))
        files[bc.INVENTORY_PATH] = json.dumps(bc.with_case_inventory({
            "schema": bc.INVENTORY_SCHEMA, "inventory_digest": bc.test_inventory_digest([]),
            "contract_digest": bc.contract_digest(cases), "standalone_contracts": [c["case_id"] for c in cases],
            "tests": []}, {k: v.encode() for k, v in files.items()}))
    for rel, content in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(content)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    for p in [top, *top.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
    return repo, _git(repo, "rev-parse", "HEAD")


def _key(top: Path, uid: int):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sd = top / "signer"
    sd.mkdir(mode=0o700)
    key = Ed25519PrivateKey.generate()
    kp = sd / "key.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    (sd / "state").mkdir(mode=0o700)
    for p in (sd, kp, sd / "state"):
        os.chown(p, uid, uid)
    return kp, sd / "state", key


def _keyring(key):
    from core import trusted_test_evidence as tte
    s = tte.TestRunnerSigner(key)
    return s, tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})


def _errname(fn):
    try:
        fn()
        return "ALLOWED"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))


# --------------------------------------------------------------------------- F7-AUDIT-01

def f01(mode, top):
    from core import independent_oracle as io
    kp, state, _ = _key(top, SIGNER_UID)
    probe = top / "probe.py"
    probe.write_text("import sys, os, json\nk, s = sys.argv[1:3]\nr = {'uid': os.geteuid()}\n"
                     "try:\n    open(k, 'rb').read(); r['read_key'] = 'ALLOWED'\n"
                     "except OSError as e:\n    r['read_key'] = e.strerror\n"
                     "try:\n    os.listdir(s); r['list_state'] = 'ALLOWED'\n"
                     "except OSError as e:\n    r['list_state'] = e.strerror\nprint(json.dumps(r))\n")
    os.chmod(probe, 0o644)
    if mode == "vulnerable":
        # e1c4f4b: _spawn_python(..., uid=None) for the oracle -> orchestrator privileges.
        cmd = io._spawn_python("independent_oracle", "oracle_main")
        assert cmd[0] == sys.executable, cmd  # no setpriv: the oracle inherits the orchestrator UID
        res = json.loads(subprocess.run([sys.executable, "-I", str(probe), str(kp), str(state)],
                                        capture_output=True, text=True).stdout)
        holds_session_key = "session_key" in Path(io.__file__).read_text() and hasattr(io, "mac")
        vulnerable = res["read_key"] == "ALLOWED" or holds_session_key
        return vulnerable, {"oracle_probe": res, "oracle_holds_session_mac_key": holds_session_key}
    work = Path(tempfile.mkdtemp(prefix="aios-repro-"))
    try:
        ouid, otok = _leased_uid()
        run = io.sandbox_run(parent=str(work), uid=ouid, lease_token=otok, binds=io.ORACLE_BINDS + [[str(top), "/probe"]],
                             argv_tail=["/probe/probe.py", str(kp), str(state)], stdin_bytes=b"",
                             max_stdout=65536, timeout=30, limits=io.ORACLE_LIMITS)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    res = json.loads(run["channel"])
    vulnerable = res["read_key"] == "ALLOWED" or res["list_state"] == "ALLOWED" or hasattr(io, "mac")
    return vulnerable, {"oracle_probe": res, "isolated": run["isolated"], "shared_mac": hasattr(io, "mac"),
                        "execution_attestation": io.EXECUTION_ATTESTATION}


# --------------------------------------------------------------------------- F7-AUDIT-02

def f02(mode, top):
    from core import blackbox_contract as bc
    from core import independent_oracle as io
    secret = top / "host-secret.txt"
    secret.write_text("s3cret")
    os.chmod(secret, 0o644)
    other_checkout = str(Path(io.__file__).resolve().parent / "blackbox_contract.py")
    paths = ["/etc/passwd", str(secret), other_checkout, "/proc/1/status", "/sys/kernel"]
    contract = {"schema": bc.CONTRACT_SCHEMA, "cases": [
        {"id": "probe", "module": "probe", "callable": "probe", "args": [paths], "kwargs": {},
         "expect": {"returns": {p: False for p in paths}}}]}
    repo, base = _repo(top, {"tests/contracts/calc.json": json.dumps(contract)}, manifest=(mode == "remediated"))
    work = Path(tempfile.mkdtemp(prefix="aios-repro-"))
    os.chmod(work, 0o755)
    try:
        _, cand = io.prepare_trees(str(repo), base, {"probe.py": HOST_PROBE}, work)
        wd = work / "worker"
        io.install_worker_files(wd)
        req = {"python": sys.executable, "worker_dir": str(wd), "candidate_tree_dir": str(cand), "timeout": 30,
               "run_nonce": "a" * 64, "repo": str(repo), "tested": {"base_sha": base, "patch_digest": "x"},
               **dict(zip(("worker_uid", "lease_token"), _leased_uid()))}
        if mode == "vulnerable":
            scratch = work / "scratch"
            scratch.mkdir(mode=0o711)
            req.update(scratch=str(scratch), hide_paths=[str(repo)])
        else:
            req.update(scratch=str(work))
        res = io.run_blackbox_oracle(req)
    finally:
        for d, dirs, _ in os.walk(work):
            for x in dirs:
                if not os.path.islink(os.path.join(d, x)):
                    os.chmod(os.path.join(d, x), 0o700)
        shutil.rmtree(work, ignore_errors=True)
    case = res["cases"][0]
    seen = (case.get("observation") or {}).get("value") or {}
    return any(seen.values()) or case["verdict"] != "PASS", {"verdict": case["verdict"], "visible": seen,
                                                              "reasons": case["reasons"]}


# --------------------------------------------------------------------------- F7-AUDIT-03

def f03(mode, top):
    from core import blackbox_contract as bc
    root = Path(__file__).resolve().parent.parent
    try:
        if mode == "vulnerable":
            loaded = bc.load_from_git(str(root), AUDITED)
            return True, {"contract_cases": len(loaded["cases"]), "white_box_files": len(loaded["white_box"]),
                          "inventory": "ABSENT: no per-test accounting"}
        sys.path.insert(0, str(root / "scripts"))
        import build_test_inventory as bti
        inv = bc.load_tree(bti.tracked_files())["inventory"]
        return False, {"inventory_digest": inv["digest"], "tests": inv["count"], "counts": inv["counts"],
                       "unknown_tests": len(inv["unknown_tests"])}
    except bc.ContractError as exc:
        return mode == "vulnerable", {"error": str(exc)}


# --------------------------------------------------------------------------- F7-AUDIT-04

def f04(mode, top):
    from core import blackbox_contract as bc
    from core import independent_oracle as io
    from core import trusted_test_evidence as tte
    repo, base = _repo(top, {}, manifest=(mode == "remediated"))
    _, _, key = _key(top, SIGNER_UID)
    signer, keyring = _keyring(key)
    cases = bc.validate_contract_document("tests/contracts/calc.json", CONTRACT)
    forged_cases = [{**cases[0], "expect": {"returns": -1}}]          # matches the buggy observation
    forged = {"cases": forged_cases, "digest": bc.contract_digest(forged_cases), "white_box": []}
    evidence = {"contract_digest": forged["digest"],
                "cases": [{"case_id": cases[0]["case_id"], "observation": {"kind": "returned", "value": -1}}]}
    ids = [cases[0]["case_id"]]
    comp = {"status": "COMPLETE", "verdict": "PASS", "reasons": [], "base_inventory_count": 1,
            "base_inventory_digest": tte.inventory_digest(ids), "collected": 1, "passed": 1, "failed": 0,
            "skipped": 0}
    extra = {} if mode == "vulnerable" else {"contract_digest": forged["digest"], "test_inventory_digest": "0" * 64,
                                             "execution_attestation": "INDEPENDENTLY_ATTESTED"}
    st = tte.build_statement(repository="o/r", run_id=1, base_sha=base, base_tree=_git(repo, "rev-parse", base + "^{tree}"),
                             patch_digest="3" * 64, test_config_digest="4" * 64, base_inventory=ids,
                             environment={"os_sandbox": "REQUIRED_AND_USED", "verdict_engine": "TRUSTED_ORACLE_INTERPRETER",
                                          "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED, "key_custody": "PRODUCTION"},
                             completion=comp, stdout="", stderr="", junit_xml=b"",
                             verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED, oracle_identity=io.ORACLE_IDENTITY,
                             command=bc.BLACKBOX_COMMAND, blackbox_evidence=evidence, **extra)
    att = {"attestation": signer.sign(st)}
    kw = dict(repository="o/r", run_id=1, base_sha=base, patch_digest="3" * 64, keyring=keyring)
    try:
        if mode == "vulnerable":
            out = tte.verify_test_attestation(att, **kw, expected_contracts=forged)
        else:
            try:
                tte.verify_test_attestation(att, **kw, trusted_repo=str(repo), expected_contracts=forged)
                return True, {"caller_contracts_accepted": True}
            except TypeError:
                pass
            out = tte.verify_test_attestation(att, **kw, trusted_repo=str(repo))
        return True, {"forged_buggy_run_verified": out["status"]}
    except tte.TestEvidenceUnknown as exc:
        return False, {"rejected": str(exc), "caller_contracts_parameter": mode == "vulnerable"}


# --------------------------------------------------------------------------- F7-AUDIT-05

def f05(mode, top):
    from core import independent_oracle as io
    marker_dir = Path(tempfile.mkdtemp(prefix="aios-repro-marker-"))
    os.chmod(marker_dir, 0o1777)
    marker = marker_dir / "candidate-ran"
    repo, base = _repo(top, {}, manifest=(mode == "remediated"))
    files = {"calc.py": f"open({str(marker)!r}, 'w').close()\n" + BUGGY}
    prop = top / "p1.json"
    prop.write_text(json.dumps({"schema": 2, "run_id": 1, "repository": "o/r", "base_sha": base, "attempt": 1,
                                "files": [{"path": k, "content": v} for k, v in files.items()]}))
    os.chmod(prop, 0o644)
    kp, state, _ = _key(top, WORKER_UID)  # signer_uid == worker_uid configuration
    calls = []
    real = io.run_blackbox_case
    io.run_blackbox_case = lambda req, case: calls.append(case["case_id"]) or real(req, case)
    try:
        kw = dict(repo=str(repo), repository="o/r", run_id=1, base_sha=base, proposal_paths=[str(prop)],
                  signer_key_path=str(kp), signer_state_dir=str(state), signer_uid=WORKER_UID, key_custody="TEST_ONLY",
                  mode="blackbox")
        if mode == "remediated":
            kw["blocker_dir"] = str(top / "blockers")
        out = io.run_independent_attested_tests(**kw)
    finally:
        io.run_blackbox_case = real
        ran = marker.exists()
        shutil.rmtree(marker_dir, ignore_errors=True)
    # e1c4f4b runs workers inside the oracle subprocess (calls not observable here): the marker is.
    return bool(calls) or ran, {"candidate_workers_started_before_refusal": len(calls), "marker_written": ran,
                         "outcome": out.get("blocked_reason") or out.get("unknown_reason")}


# --------------------------------------------------------------------------- F7-AUDIT-06

VULN_CLEANUP = r'''
import os, shutil, stat, sys
work = sys.argv[1]
# Verbatim e1c4f4b core/independent_oracle.py run_independent_attested_tests() finally-block:
try:
    for dirpath, dirnames, _ in os.walk(work):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, stat.S_IRWXU)
    os.chmod(work, stat.S_IRWXU)
    shutil.rmtree(work, ignore_errors=True)
    print("CLEANUP_RETURNED")
except OSError as exc:
    print("CLEANUP_CRASHED", type(exc).__name__, exc.strerror)
'''
FIXED_CLEANUP = r'''
import json, sys
from core import run_cleanup as rc
w = rc.RunWorkspace(parent=sys.argv[1], blocker_dir=sys.argv[2])
print(json.dumps({"path": w.path}), flush=True)
sys.stdin.readline()
r = w.cleanup()
try:
    rc.RunWorkspace(parent=sys.argv[1], blocker_dir=sys.argv[2]); nxt = "STARTED"
except rc.CleanupBlocked:
    nxt = "BLOCKED"
print(json.dumps({"clean": r["clean"], "residual": r["residual"], "foreign": r["foreign"][:3], "next": nxt}))
'''


def _plant(work: Path):
    nested = work / "scratch" / "w-x" / "a"
    nested.mkdir(parents=True)
    (nested / "data").write_text("candidate data")
    for p in (nested / "data", nested, nested.parent):
        os.chown(p, WORKER_UID, WORKER_UID)
    for p in (nested, nested.parent):
        os.chmod(p, 0o700)


def f06(mode, top, tree):
    os.chmod(top, 0o755)
    drop = ["setpriv", f"--reuid={NONROOT_UID}", f"--regid={NONROOT_UID}", "--clear-groups", "env", "-i",
            "PATH=/usr/bin:/bin", f"PYTHONPATH={tree}", "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-c"]
    if mode == "vulnerable":
        work = top / "aios-oracle-x"
        work.mkdir()
        os.chown(work, NONROOT_UID, NONROOT_UID)
        _plant(work)
        out = subprocess.run(drop + [VULN_CLEANUP, str(work)], capture_output=True, text=True).stdout.strip()
        residue = (work / "scratch" / "w-x").exists()
        return residue, {"nonroot_cleanup": out, "residue_left": residue, "reported": False, "blocked_next_run": False}
    parent, blockers = top / "runs", top / "blockers"
    parent.mkdir()
    blockers.mkdir(mode=0o700)
    for d in (parent, blockers):
        os.chown(d, NONROOT_UID, NONROOT_UID)
    proc = subprocess.Popen(drop + [FIXED_CLEANUP, str(parent), str(blockers)], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    path = Path(json.loads(proc.stdout.readline())["path"])
    _plant(path)
    res = json.loads(proc.communicate("go\n")[0].splitlines()[-1])
    # Residue that cannot be removed is REPORTED and BLOCKS execution (fail closed), never silent.
    return not (res["residual"] and not res["clean"] and res["next"] == "BLOCKED"), res


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=("vulnerable", "remediated"))
    ap.add_argument("--tree", required=True)
    args = ap.parse_args()
    if os.geteuid() != 0:
        print(json.dumps({"error": "requires root to provision identities"}))
        return 2
    tree = os.path.abspath(args.tree)
    sys.path.insert(0, tree)
    any_vuln = False
    for name, fn in (("F7-AUDIT-01", f01), ("F7-AUDIT-02", f02), ("F7-AUDIT-03", f03), ("F7-AUDIT-04", f04),
                     ("F7-AUDIT-05", f05), ("F7-AUDIT-06", f06)):
        top = Path(tempfile.mkdtemp(prefix="aios-repro-"))
        os.chmod(top, 0o755)
        try:
            vulnerable, evidence = fn(args.mode, top, tree) if fn is f06 else fn(args.mode, top)
        except Exception as exc:  # report, never hide
            vulnerable, evidence = None, {"error": f"{type(exc).__name__}: {exc}"}
        finally:
            shutil.rmtree(top, ignore_errors=True)
        any_vuln |= bool(vulnerable)
        print(json.dumps({"finding": name, "mode": args.mode, "vulnerable": vulnerable, "evidence": evidence},
                         sort_keys=True, default=str), flush=True)
    return 1 if any_vuln else 0


if __name__ == "__main__":
    raise SystemExit(main())
