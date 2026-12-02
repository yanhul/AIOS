# AIOS-CONTRACT: shared fixtures (not a test module) for the F7 / F7-AUDIT tests: synthetic repos with
#                explicit inventories, signer keys owned by the signer UID, production-path signing.
# AIOS-REGRESSION: support for F7-AUDIT-01..06 regression tests.
# AIOS-OWNER: security/F7-AUDIT remediation (PR #184 independent audit of e1c4f4b)
# AIOS-BASELINE: n/a (fixtures); synthetic repos are never evidence of AIOS suite coverage.
# AIOS-COVERAGE-GAP: requires root or passwordless sudo for the sandbox and key provisioning.
"""Shared fixtures for the F7 black-box / F7-AUDIT tests (not a test module).

Synthetic repositories built here are FIXTURES for exercising the oracle,
signer and verifier. They are never evidence that the AIOS test suite is
covered: that is established only by tests/contracts/INVENTORY.json of the
real repository (tests/test_f7_audit_inventory.py).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from core import blackbox_contract as bc
from core import independent_oracle as io
from core import sandbox_identity as sid
from core import trusted_test_evidence as tte
from core.repair_reconcile import patch_digest

SIGNER_UID = io.DEFAULT_SIGNER_UID
ORACLE_UID = io.DEFAULT_ORACLE_UID
IDS = sid.Identities(oracle_uid=ORACLE_UID, signer_uid=SIGNER_UID, worker_uid=io.WORKER_UID)
BUGGY = "def add(a, b):\n    return a - b\n\ndef div(a, b):\n    return a / b\n\ndef shape():\n    return {}\n"
FIXED = ("def add(a, b):\n    return a + b\n\ndef div(a, b):\n    return a / b\n\n"
         "def shape():\n    return {'ok': True, 'n': [1, 2.5, None]}\n")
CONTRACT = {"schema": bc.CONTRACT_SCHEMA, "cases": [
    {"id": "add", "module": "calc", "callable": "add", "args": [2, 3], "kwargs": {}, "expect": {"returns": 5}},
    {"id": "div-zero", "module": "calc", "callable": "div", "args": [1, 0], "kwargs": {},
     "expect": {"raises": "ZeroDivisionError"}},
    {"id": "shape", "module": "calc", "callable": "shape", "args": [], "kwargs": {},
     "expect": {"returns": {"ok": True, "n": [1, 2.5, None]}}},
]}


def sandbox_available() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if os.geteuid() == 0:
        return True
    return subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


def manifest_for(files: dict[str, str], *, classes: dict[str, tuple] | None = None) -> dict:
    """Explicit inventory manifest. ``classes``: test id -> (class, security_critical, contracts, why).
    Unlisted tests are WHITE_BOX_NOT_CONVERTIBLE; uncovered cases are standalone contracts."""
    cases = []
    for path in sorted(p for p in files if bc.is_contract_path(p) and p != bc.INVENTORY_PATH):
        cases.extend(bc.validate_contract_document(path, json.loads(files[path])))
    ids = sorted(t for p in files if bc.is_white_box_test_path(p)
                 for t in bc.static_test_ids(p, files[p].encode()))
    classes = classes or {}
    tests, covered = [], set()
    for tid in ids:
        cls, crit, contracts, why = classes.get(tid, ("WHITE_BOX_NOT_CONVERTIBLE", False, [],
                                                      "imports candidate code in-process"))
        covered.update(contracts)
        tests.append({"id": tid, "class": cls, "security_critical": crit, "contracts": contracts,
                      "justification": why})
    return bc.with_case_inventory(
        {"schema": bc.INVENTORY_SCHEMA, "inventory_digest": bc.test_inventory_digest(ids),
         "contract_digest": bc.contract_digest(cases),
         "standalone_contracts": sorted(c["case_id"] for c in cases if c["case_id"] not in covered),
         "tests": tests}, {k: v.encode() for k, v in files.items()})


class Repo:
    def __init__(self, extra=None, contract=CONTRACT, manifest=True, classes=None, parent=None):
        self.top = Path(tempfile.mkdtemp(prefix="aios-bb-test-", dir=parent))
        os.chmod(self.top, 0o755)
        self.repo = self.top / "repo"
        (self.repo / "tests" / "contracts").mkdir(parents=True)
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        self.files = {"calc.py": BUGGY, "tests/contracts/calc.json": json.dumps(contract), **(extra or {})}
        if manifest:
            self.files[bc.INVENTORY_PATH] = json.dumps(manifest_for(self.files, classes=classes))
        self.commit(self.files, "base")

    def commit(self, files, message="update", remanifest=False, classes=None):
        self.files.update(files)
        if remanifest:
            self.files[bc.INVENTORY_PATH] = json.dumps(manifest_for(self.files, classes=classes))
        for rel, content in self.files.items():
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-qm", message, "--allow-empty")
        self.base = self.git("rev-parse", "HEAD")
        for p in self.repo.rglob("*"):  # world-readable on purpose: isolation must not rely on modes
            if not p.is_symlink():
                os.chmod(p, 0o755 if p.is_dir() else 0o644)
        return self.base

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True,
                              text=True).stdout.strip()

    def proposal(self, files, name="p1.json", run_id=5):
        body = {"schema": 2, "run_id": run_id, "repository": "o/r", "base_sha": self.base, "attempt": 1,
                "files": [{"path": k, "content": v} for k, v in files.items()]}
        path = self.top / name
        path.write_text(json.dumps(body), encoding="utf-8")
        os.chmod(path, 0o644)
        return path

    def cleanup(self):
        if os.geteuid() == 0:
            shutil.rmtree(self.top, ignore_errors=True)
        else:
            subprocess.run(["sudo", "-n", "rm", "-rf", str(self.top)], check=False)


def patch_of(files):
    return patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])


def keys(top, uid=SIGNER_UID):
    """Signer key + ledger, private to ``uid``. Returns (key_path, state_dir, keyring, signer)."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sd = Path(tempfile.mkdtemp(dir=top, prefix="signer-"))
    os.chmod(sd, 0o700)
    key = Ed25519PrivateKey.generate()
    kp = sd / "key.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    state = sd / "state"
    state.mkdir(mode=0o700)
    for p in (sd, kp, state):
        os.chown(p, uid, uid)
    s = tte.TestRunnerSigner(key)
    return kp, state, tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}}), s


def work_dir(prefix="aios-bb-run-") -> Path:
    work = Path(tempfile.mkdtemp(prefix=prefix))
    os.chmod(work, 0o755)
    return work


def leased_since(t0: float) -> list[int]:
    """UIDs leased (core/run_isolation.py registry) at or after ``t0``: the dedicated run UIDs of a test."""
    from core import run_isolation as ri
    out = []
    for p in Path(ri.LEASE_DIR).iterdir():
        if p.name.isdigit() and p.stat().st_mtime >= t0 - 1:
            out.append(int(p.name))
    return out


def uid_processes(uids) -> str:
    """``ps`` lines of any process running as one of ``uids`` (empty string: none)."""
    lines = []
    for uid in uids:
        r = subprocess.run(["ps", "-u", str(uid), "-o", "pid=,args="], capture_output=True, text=True)
        lines.append(r.stdout.strip())
    return "\n".join(x for x in lines if x)


def lease_run(count: int = 1):
    """Fresh UIDs leased to and consumed by a new run token (F7-02), as the orchestrator does.
    Returns (uids, token). Each call is an independent run identity: no shared mutable state."""
    import secrets as _secrets
    from core import run_isolation as ri
    token = _secrets.token_hex(16)
    uids = ri.lease_ids(count, owner=token)
    for uid in uids:
        ri.consume_lease(uid, token)
    return uids, token


def leased_kw() -> dict:
    """``uid``/``lease_token`` keyword arguments for a worker of a fresh run (direct build_config use)."""
    (uid,), token = lease_run(1)
    return {"uid": uid, "lease_token": token}


def raw_blackbox(repo, files, timeout=30, work=None, run_identity=None):
    """``run_identity``: (worker_uid, lease_token) of the run; a fresh one is leased when omitted."""
    """Run sandboxed black-box workers for the repo's contracts. Returns (contracts, raw runs, work)."""
    work = work or work_dir()
    _, cand = io.prepare_trees(str(repo.repo), repo.base, files, work)
    worker_dir = work / "worker"
    io.install_worker_files(worker_dir)
    contracts = bc.load_from_git(str(repo.repo), repo.base)
    if run_identity is None:
        (wuid,), token = lease_run(1)
    else:
        wuid, token = run_identity
    req = {"candidate_tree_dir": str(cand), "worker_dir": str(worker_dir), "scratch": str(work),
           "timeout": timeout, "worker_uid": wuid, "lease_token": token}
    raw = [{"case_id": c["case_id"], "run": io.run_blackbox_case(req, c)} for c in contracts["cases"]]
    return contracts, raw, work


def oracle_in_process(repo, files, timeout=30, run_nonce="a" * 64):
    """Oracle core evaluated in this (trusted) test process over sandboxed worker runs."""
    work = work_dir()
    try:
        _, cand = io.prepare_trees(str(repo.repo), repo.base, files, work)
        worker_dir = work / "worker"
        io.install_worker_files(worker_dir)
        return io.run_blackbox_oracle({
            "worker_dir": str(worker_dir), "candidate_tree_dir": str(cand), "scratch": str(work),
            "timeout": timeout, "run_nonce": run_nonce, "repo": str(repo.repo),
            **dict(zip(("worker_uid", "lease_token"), (lambda u, t: (u[0], t))(*lease_run(1)))),
            "tested": {"base_sha": repo.base, "patch_digest": patch_of(files)}})
    finally:
        rm_work(work)


def rm_work(work):
    for dirpath, dirnames, _ in os.walk(work):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
    shutil.rmtree(work, ignore_errors=True)


def by_id(result):
    return {c["case_id"].split("::")[1]: c for c in result["cases"]}


def e2e(repo, files, **kw):
    prop = repo.proposal(files)
    kp, state, keyring, _ = keys(repo.top)
    out = io.run_independent_attested_tests(
        repo=str(repo.repo), repository="o/r", run_id=5, base_sha=repo.base, proposal_paths=[str(prop)],
        signer_key_path=str(kp), signer_state_dir=str(state), key_custody="TEST_ONLY", mode="blackbox",
        blocker_dir=str(repo.top / "blockers"), **kw)
    return out, keyring, patch_of(files)


def verify(repo, att, keyring, patch, **kw):
    kw.setdefault("trusted_repo", str(repo.repo))
    return tte.verify_test_attestation({"attestation": att}, repository="o/r", run_id=5, base_sha=repo.base,
                                       patch_digest=patch, keyring=keyring, **kw)


def signing_request(repo, files, result_mutator=None, raw_mutator=None, run_id=5):
    """A real black-box run, then a signing request as the orchestrator would send it."""
    prop = repo.proposal(files, run_id=run_id)
    kp, state, keyring, _ = keys(repo.top)
    run_nonce = os.urandom(32).hex()
    (wuid,), token = lease_run(1)  # this request's own run identity (no module-level state)
    contracts, raw, work = raw_blackbox(repo, files, run_identity=(wuid, token))
    try:
        encoded = [{"case_id": r["case_id"], "run": io.encode_run(r["run"])} for r in raw]
        decoded = [{"case_id": e["case_id"], "run": io.decode_run(e["run"])} for e in encoded]
        result = io.evaluate_blackbox_runs({"run_nonce": run_nonce, "tested": {"base_sha": repo.base,
                                                                               "patch_digest": patch_of(files)},
                                            "worker_uid": wuid, "contracts": contracts,
                                            "runs": decoded})
        result["oracle"]["uid"] = ORACLE_UID  # as in production: evaluated under the oracle UID
        if result_mutator:
            result_mutator(result)
        if raw_mutator:
            raw_mutator(encoded)
        req = {"run_nonce": run_nonce, "repository": "o/r", "run_id": run_id, "base_sha": repo.base,
               "repo": str(repo.repo), "proposal_paths": [str(prop)], "key_path": str(kp), "state_dir": str(state),
               "key_custody": "TEST_ONLY", "now": None, "mode": "blackbox",
               "identities": {**IDS.as_dict(), "worker_uid": wuid},
               "envelope": {"type": io.ENVELOPE_TYPE, "result": result}, "raw_runs": encoded}
        return req, keyring, work
    except BaseException:
        rm_work(work)
        raise


def sign(req, work=None):
    """Production signing path: signer UID process through the supervisor (host mode)."""
    parent = work or work_dir("aios-bb-sign-")
    try:
        return io.spawn_signer(str(parent), IDS, req, timeout=120)
    finally:
        if work is None:
            rm_work(parent)


_VULN_ANCHOR = "def enforce_host_policy(cfg, policy_path=SIGNER_POLICY_PATH):\n"


def vulnerable_supervisor_copy(directory) -> Path:
    """DELIBERATELY VULNERABLE TEST-ONLY supervisor copy: host-mode policy enforcement removed (the pre-Round-4
    behaviour). Used only for negative controls that must show a probe DETECTS a host-root worker. The
    production supervisor refuses such a launch (tests/test_f7_host_mode_policy.py)."""
    from core import worker_sandbox as ws
    src = Path(ws.SUPERVISOR_PATH).read_text(encoding="utf-8")
    assert src.count(_VULN_ANCHOR) == 1, "vulnerable-copy anchor missing"
    out = Path(directory) / "vulnerable_supervisor_TEST_ONLY.py"
    out.write_text(src.replace(_VULN_ANCHOR, _VULN_ANCHOR + "    return  # TEST-ONLY: policy disabled\n"),
                   encoding="utf-8")
    os.chmod(out, 0o444)
    return out


def install_host_root_negative_control(monkeypatch, directory):
    """Replace io.sandbox_run by a host-root launcher (same UID drop, namespaces and limits, no pivot_root)
    that goes through the TEST-ONLY vulnerable supervisor copy. Negative control only."""
    from core import worker_sandbox as ws
    vuln = vulnerable_supervisor_copy(directory)

    def vulnerable(*, parent, uid, binds, argv_tail, stdin_bytes, max_stdout, timeout, cwd="/", rootfs="sandbox",
                   lease_token=None, limits=None):
        mapping = {dst: src for src, dst in binds}

        def host(x):
            for dst, src in mapping.items():
                if x == dst or x.startswith(dst + "/"):
                    return src + x[len(dst):]
            return x
        cfg = ws.build_config(run_token=ws.new_run_token(), uid=uid, stage_dir=tempfile.mkdtemp(dir=parent),
                              binds=[], argv_tail=[host(x) for x in argv_tail], timeout=timeout, limits=limits,
                              stderr_max=io.MAX_WORKER_STDERR, cwd=host(cwd))
        cfg.update(rootfs="host", ro_binds=[], lease_token=None,
                   env={**cfg["env"], "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"})
        for k in ("TMPDIR", "TMP", "TEMP"):
            cfg["env"].pop(k, None)
        cmd = ws.priv_prefix() + [sys.executable, "-I", str(vuln), json.dumps(cfg, sort_keys=True)]
        return ws.run_sandboxed(cfg, stdin_bytes=stdin_bytes, max_stdout=max_stdout, command=cmd)
    monkeypatch.setattr(io, "sandbox_run", vulnerable)
