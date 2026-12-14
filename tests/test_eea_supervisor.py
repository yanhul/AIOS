"""EEA (PR #197) adversarial tests: Supervisor preflight, verifier, ledger, output drain.

Verifier tests sign fixtures with a throwaway test key pinned only in a test anchors file; that key
is never in eea/trust_anchors.json and these fixtures are not evidence of any real run.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import ATTESTED, BLOCKED, UNKNOWN, capability, supervisor
from core.eea import evidence as ev_mod
from core.eea.canonical import digest, sha256_hex
from core.eea.ledger import EvidenceLedger, NonceLedger
from core.eea.output_drain import drain
from core.eea.protected import is_eea_protected_path
from core.eea.signer import Signer
from core.eea import trust_pin
from core.eea.trust_anchor import load_trust_anchors
from core.eea.verify import verify
from core.trusted_test_evidence import is_protected_test_path

ROOT = Path(__file__).resolve().parents[1]
REPO_ID = 1


def pin_doc(anchors_sha256, **over):
    now = int(time.time())
    d = {"schema": trust_pin.SCHEMA, "repository_id": REPO_ID, "environment": "eea-test",
         "anchors_sha256": anchors_sha256, "issued_at": now - 60, "expires_at": now + 86400}
    d.update(over)
    return d


def pin_env(anchors_sha256, **over):
    """Test pin via the inline source. Pins a test anchors file only; never a production pin."""
    return {trust_pin.INLINE_ENV: json.dumps(pin_doc(anchors_sha256, **over))}


def tpin(anchors_sha256, **over):
    return trust_pin.parse(json.dumps(pin_doc(anchors_sha256, **over)), "env")
ENV = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_CONFIG_GLOBAL": os.devnull, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
SENTINEL_CODE = "import pathlib; pathlib.Path({p!r}).write_text('candidate code ran')\n"


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=ENV, check=True, capture_output=True).stdout.decode().strip()


def _key(tmp_path, name="k.pem", mode=0o600):
    d = tmp_path / "keys"
    d.mkdir(exist_ok=True, mode=0o700)
    k = Ed25519PrivateKey.generate()
    p = d / name
    p.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    p.chmod(mode)
    return p, k


def _anchors_doc(signer, custody=("ci-runner-file",)):
    return json.dumps({"schema": "aios.eea.trust_anchors/v1", "allowed_custody": list(custody),
                       "keys": [{"key_id": signer.key_id, "public_key": signer.public_key_hex,
                                 "revoked": False}]}, sort_keys=True).encode()


@pytest.fixture
def repo(tmp_path):
    """Supervisor-owned repo: base commit carries the real EEA code; candidate branch is attacker-made."""
    work = tmp_path / "src"
    work.mkdir()
    for rel in supervisor.SELF_PATHS + ("eea/resource_policy.json",):
        (work / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, work / rel)
    keyp, _ = _key(tmp_path)
    signer = Signer.from_runner_file(str(keyp))
    (work / "eea/trust_anchors.json").write_bytes(_anchors_doc(signer))
    shutil.copy(ROOT / "eea/requirements.lock", work / "eea/requirements.lock")
    (work / "tests").mkdir()
    (work / "tests/__init__.py").write_text("")
    (work / "tests/test_a.py").write_text("from app.mod import value\n\n\ndef test_a():\n    assert value() == 1\n\n\n"
                                          "def test_b():\n    assert True\n")
    (work / "app").mkdir()
    (work / "app/__init__.py").write_text("")
    (work / "app/mod.py").write_text("def value():\n    return 1\n")
    _git(work, "init", "-q", "-b", "main")
    _git(work, "add", "-A")
    _git(work, "commit", "-qm", "base")
    base = _git(work, "rev-parse", "HEAD")
    sentinel = tmp_path / "SENTINEL"
    ledger = tmp_path / "ledger"
    ledger.mkdir(mode=0o700)

    def candidate(files, name="cand"):
        _git(work, "checkout", "-q", "-B", name, base)
        for rel, content in files.items():
            (work / rel).parent.mkdir(parents=True, exist_ok=True)
            (work / rel).write_text(content)
        _git(work, "add", "-A")
        _git(work, "commit", "-qm", name)
        head = _git(work, "rev-parse", "HEAD")
        _git(work, "checkout", "-q", "main")
        return head

    def request(head, **kw):
        r = {"run_id": "run-1", "repository": "yanhul/AIOS", "repository_id": 1, "pr_number": 7,
             "pr_base_sha": base, "pr_head_sha": head, "merge_base_sha": base}
        r.update(kw)
        return r

    pin = sha256_hex((work / "eea/trust_anchors.json").read_bytes())
    benign = {"core/feature.py": SENTINEL_CODE.format(p=str(sentinel)),
              "core/sitecustomize_like.py": SENTINEL_CODE.format(p=str(sentinel))}
    ns = type("R", (), {})()
    ns.__dict__.update(work=work, git_dir=str(work / ".git"), base=base, candidate=candidate, request=request,
                       pin=pin, key=str(keyp), ledger=str(ledger), sentinel=sentinel, benign=benign,
                       signer=signer, tmp=tmp_path)
    return ns


@pytest.fixture
def launches(monkeypatch):
    calls = []
    real = supervisor.launch_candidate

    def spy(*a, **k):
        calls.append(1)
        return real(*a, **k)
    monkeypatch.setattr(supervisor, "launch_candidate", spy)
    return calls


def _run(r, head, env_extra=None, **kw):
    env = {"PATH": ENV["PATH"]}
    env.update(env_extra or {})
    args = dict(git_dir=r.git_dir, key_path=r.key, ledger_dir=r.ledger, candidate_roots=(str(r.tmp / "cand"),),
                environ=env)
    args.update(kw)
    return supervisor.run(r.request(head), **args)


def _ready(monkeypatch):
    rep = {"schema": "x", "checks": {"all": True}, "facts": {}, "ready": True, "digest": "0" * 64}
    monkeypatch.setattr(capability, "probe", lambda *a, **k: rep)


# ------------------------------------------------------------------ Supervisor: never runs candidate

def test_missing_trust_anchor_pin_refuses_candidate(repo, launches):
    res = _run(repo, repo.candidate(repo.benign))
    assert res["status"] == UNKNOWN and res["candidate_executed"] is False
    assert any("pin missing" in r for r in res["reasons"])
    assert not repo.sentinel.exists() and launches == []


def test_no_execution_config_refuses_candidate(repo, launches):
    res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin))
    assert res["status"] == UNKNOWN and res["candidate_executed"] is False
    assert any("no execution configuration" in r for r in res["reasons"])
    assert not repo.sentinel.exists() and launches == []


def test_failed_capability_selftest_refuses_candidate(repo, launches, tmp_path):
    """Real selftest on this runner with no delegated cgroup: candidate is not run."""
    from core.eea.execute import ExecConfig
    work = Path(tempfile.mkdtemp(prefix="eea-wr-", dir="/var/tmp"))
    work.chmod(0o711)
    try:
        res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin),
                   exec_config=ExecConfig(work_root=str(work), env={"AIOS_EEA_ID_POOL": "300000:300000:64",
                                                                         "AIOS_EEA_LOCK_DIR": str(tmp_path / "locks")}))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    assert res["status"] == UNKNOWN and launches == [] and res["candidate_executed"] is False
    assert res["capability"]["capabilities"]["cgroup2_delegation"] == "FAIL"
    assert not repo.sentinel.exists()


@pytest.mark.parametrize("path", ["eea/trust_anchors.json", "core/eea/verify.py", "scripts/eea_supervisor.py",
                                  "tests/test_a.py", "pkg/conftest.py", "pytest.py", ".github/workflows/x.yml",
                                  "eea/resource_policy.json", "x.pth"])
def test_protected_path_patch_blocked(repo, launches, monkeypatch, path):
    _ready(monkeypatch)
    res = _run(repo, repo.candidate({path: "x = 1\n"}), pin_env(repo.pin))
    assert res["status"] == BLOCKED and launches == [] and not repo.sentinel.exists()


def test_candidate_controlled_trust_anchor_blocked(repo, launches):
    rogue = Signer(Ed25519PrivateKey.generate(), "ci-runner-file")
    doc = _anchors_doc(rogue).decode()
    res = _run(repo, repo.candidate({"eea/trust_anchors.json": doc}), pin_env(sha256_hex(doc.encode())))
    assert res["status"] == BLOCKED and launches == []
    # anchors are read from base, so the candidate's pin cannot match base anchors either
    assert any("does not match pin" in r for r in res["reasons"])


def test_trust_anchor_pin_mismatch_blocked(repo):
    res = _run(repo, repo.candidate(repo.benign), pin_env("f" * 64))
    assert res["status"] == BLOCKED


def test_supervisor_repo_inside_candidate_root_blocked(repo):
    res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin), candidate_roots=(str(repo.work),))
    assert res["status"] == BLOCKED


def test_supervisor_code_not_from_base_is_unknown(repo, monkeypatch, tmp_path, launches):
    _ready(monkeypatch)
    fake = tmp_path / "fake_root"
    for rel in supervisor.SELF_PATHS:
        (fake / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / rel, fake / rel)
    (fake / "core/eea/verify.py").write_text("# bypass\n")
    res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin), supervisor_root=fake)
    assert res["status"] == UNKNOWN and launches == []
    assert any("not the locked base_commit" in r for r in res["reasons"])


def test_stale_merge_base_unknown(repo):
    head = repo.candidate(repo.benign)
    res = supervisor.run(repo.request(head, merge_base_sha=head), git_dir=repo.git_dir, key_path=repo.key,
                         ledger_dir=repo.ledger, environ=pin_env(repo.pin))
    assert res["status"] == UNKNOWN and any("merge base moved" in r for r in res["reasons"])


def test_branch_name_is_not_an_identity(repo):
    res = supervisor.run(repo.request("main"), git_dir=repo.git_dir, key_path=repo.key, ledger_dir=repo.ledger,
                         environ={})
    assert res["status"] == UNKNOWN


@pytest.mark.parametrize("case", ["in_candidate", "world_readable", "absent"])
def test_key_custody_failures_unknown(repo, monkeypatch, case, launches):
    _ready(monkeypatch)
    if case == "in_candidate":
        croot = repo.tmp / "cand"
        croot.mkdir()
        k = croot / "k.pem"
        shutil.copy(repo.key, k)
        k.chmod(0o600)
        key = str(k)
    elif case == "world_readable":
        key, _ = _key(repo.tmp, "wr.pem", 0o644)
    else:
        key = None
    res = _run(repo, repo.candidate(repo.benign), pin_env(repo.pin), key_path=str(key) if key else None)
    assert res["status"] == UNKNOWN and launches == [] and any("signing key" in r for r in res["reasons"])


def test_cli_exit_code_never_zero(repo, tmp_path):
    req = tmp_path / "req.json"
    req.write_text(json.dumps(repo.request(repo.candidate(repo.benign))))
    p = subprocess.run([sys.executable, str(ROOT / "scripts/eea_supervisor.py"), "--git-dir", repo.git_dir,
                        "--request", str(req)], capture_output=True, env={"PATH": ENV["PATH"]})
    assert p.returncode == 3 and json.loads(p.stdout)["status"] == UNKNOWN
    assert not repo.sentinel.exists()


def test_protected_list_reaches_existing_f7_helper():
    for p in ("core/eea/signer.py", "eea/trust_anchors.json", "eea/requirements.lock", "x/usercustomize.py",
              "docs/TRUST_ANCHORS.md", "scripts/eea_supervisor.py"):
        assert is_eea_protected_path(p) and is_protected_test_path(p)
    assert not is_eea_protected_path("core/module.py")


def test_repo_anchor_file_pins_no_key():
    doc = json.loads((ROOT / "eea/trust_anchors.json").read_text())
    assert doc["keys"] == [] and doc["allowed_custody"] == []


# ------------------------------------------------------------------ Verifier

def _evidence(signer, req, *, now, **over):
    unit = {"unit_id": "u1", "granularity": "test_node", "requested_nodes": ["tests/test_a.py::test_a"],
            "process_identity": {"ns_pid": 2, "start_ns": 1}, "observed_end": "exit:0", "exit_status": 0,
            "signal": None, "timed_out": False, "wall_ns": 10, "stdout_digest": "a" * 64, "stderr_digest": "b" * 64,
            "stdout_retained_digest": "a" * 64, "stderr_retained_digest": "b" * 64,
            "untrusted_claim_digest": "c" * 64, "termination_outcome": "exited", "output_truncated": False,
            "stdout_bytes_total": 5, "stderr_bytes_total": 0,
            "cgroup_events": {"pids_max": 0, "memory_max": 0, "oom_kill": 0},
            "init_report": {"exit_status": 0, "signal": None, "survivors_killed": 0, "reaped": 1}}
    unit.update(over.pop("unit", {}))
    inv = ["tests/test_a.py::test_a"]
    plan = [{"unit_id": unit["unit_id"], "granularity": unit["granularity"],
             "requested_nodes": unit["requested_nodes"]}]
    f = {"schema": "aios.eea/v1", "attestation_id": "att-1", "nonce": "n" * 32, "run_id": req["run_id"],
         "repository": req["repository"], "base_commit": req["merge_base_sha"],
         "base_ref_resolution": {k: req[k] for k in ("repository_id", "pr_number", "pr_base_sha", "pr_head_sha",
                                                     "merge_base_sha")} | {"resolved_at": now},
         "candidate_commit": req["pr_head_sha"], "candidate_tree": req["candidate_tree"],
         "patch_digest": req["patch_digest"], "hash_seed": "random", "base_inventory": inv,
         "base_inventory_digest": digest(sorted(inv)), "inventory_count": 1, "plan_digest": digest(plan),
         "test_bundle_digest": req["test_bundle_digest"], "runtime_digest": "r" * 64, "env_digest": "e" * 64,
         "config_digest": "c" * 64, "sandbox_policy_digest": "s" * 64, "resource_policy_digest": "p" * 64,
         "probe_result": "clean", "probe_mount_table_digest": "m" * 64, "init_digest": "i" * 64,
         "runtime_inventory_digest": "v" * 64, "runtime_tree_digest": "t" * 64,
         "trust_anchors_digest": req["trust_anchors_digest"], "trust_pin_digest": "q" * 64,
         "runner_attestation": {"status": "unattested", "delegation_source": "workflow", "digest": None},
         "launcher_source_digest": "l" * 64, "toolchain": {"version": "cc", "components": {"driver": "1" * 64}},
         "interpreter_sha256": "y" * 64, "environment": "eea-test",
         "capability_report_digest": "d" * 64,
         "execution_units": [unit], "started_at": now, "finished_at": now, "expires_at": now + 10**12,
         "status": ATTESTED, "reasons": [],
         "supervisor_identity": {"key_id": signer.key_id, "code_digest": "x" * 64, "custody": signer.custody}}
    f.update(over)
    return ev_mod.sign(f, signer)


@pytest.fixture
def vctx(repo):
    head = repo.candidate(repo.benign)
    req = repo.request(head, candidate_tree="t" * 40, patch_digest="p" * 64, test_bundle_digest="b" * 64,
                       trust_anchors_digest=repo.pin)
    anchors = load_trust_anchors(repo.git_dir, repo.base, pin=tpin(repo.pin))
    nl = repo.tmp / "nonces"
    nl.mkdir(mode=0o700)
    now = time.time_ns()
    return type("V", (), dict(req=req, anchors=anchors, nonces=NonceLedger(str(nl)), now=now, repo=repo))


def _v(ctx, ev, **kw):
    kw.setdefault("production", False)
    return verify(ev, ctx.req, ctx.anchors, nonce_ledger=ctx.nonces, now_ns=ctx.now, **kw)


def test_verifier_accepts_consistent_fixture_but_never_pass(vctx):
    v = _v(vctx, _evidence(vctx.repo.signer, vctx.req, now=vctx.now))
    assert v.status == ATTESTED and "PASS" not in v.status


def test_production_refuses_ci_runner_file_custody(vctx):
    assert _v(vctx, _evidence(vctx.repo.signer, vctx.req, now=vctx.now), production=True).status == UNKNOWN


def test_replay_blocked(vctx):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    assert _v(vctx, ev).status == ATTESTED
    assert _v(vctx, ev).status == BLOCKED


@pytest.mark.parametrize("mutate", [
    lambda e: e.update(status="PASS"),                                        # forged completion
    lambda e: e["execution_units"][0].update(stdout_digest="0" * 64),         # modified output
    lambda e: e["execution_units"][0].update(exit_status=1),                  # forged lifecycle
    lambda e: e.update(candidate_commit="0" * 40),                            # candidate hash swap
    lambda e: e["execution_units"][0]["cgroup_events"].update(oom_kill=3),    # forged resource evidence
])
def test_tampering_after_signing_blocked(vctx, mutate):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    mutate(ev)
    assert _v(vctx, ev).status == BLOCKED


def test_attacker_signed_evidence_is_not_trusted(vctx):
    rogue = Signer(Ed25519PrivateKey.generate(), "ci-runner-file")
    assert _v(vctx, _evidence(rogue, vctx.req, now=vctx.now)).status == UNKNOWN


@pytest.mark.parametrize("field,status", [("pr_head_sha", BLOCKED), ("patch_digest", BLOCKED),
                                          ("run_id", BLOCKED), ("candidate_tree", BLOCKED),
                                          ("test_bundle_digest", BLOCKED), ("pr_base_sha", UNKNOWN)])
def test_request_binding(vctx, field, status):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    req = dict(vctx.req)
    req[field] = ("1" * 40) if "sha" in field else "other"
    assert verify(ev, req, vctx.anchors, now_ns=vctx.now, production=False).status == status


@pytest.mark.parametrize("unit,status", [
    ({"termination_outcome": "oom_kill"}, BLOCKED),                       # claims OOM without kernel counter
    ({"termination_outcome": "timeout"}, BLOCKED),                        # claims timeout not observed
    ({"cgroup_events": {"pids_max": 4, "memory_max": 0, "oom_kill": 0}}, BLOCKED),  # hides pids_max kill
    ({"init_report": {"exit_status": 1, "signal": None, "survivors_killed": 0, "reaped": 1}}, BLOCKED),
    ({"init_report": {"exit_status": 0}}, UNKNOWN),                       # lifecycle evidence missing
    ({"output_truncated": True}, BLOCKED),
    ({"termination_outcome": "pids_max", "observed_end": "signal:9", "exit_status": None, "signal": 9,
      "cgroup_events": {"pids_max": 2, "memory_max": 0, "oom_kill": 0},
      "init_report": {"exit_status": None, "signal": 9, "survivors_killed": 3, "reaped": 4}}, ATTESTED),
])
def test_lifecycle_and_resource_consistency(vctx, unit, status):
    assert _v(vctx, _evidence(vctx.repo.signer, vctx.req, now=vctx.now, unit=unit)).status == status


def test_missing_and_truncated_evidence_unknown(vctx):
    assert _v(vctx, None).status == UNKNOWN
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    del ev["execution_units"]
    assert _v(vctx, ev).status == UNKNOWN


def test_plan_tampering(vctx):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now, base_inventory=["a", "b"],
                   base_inventory_digest=digest(["a", "b"]), inventory_count=2)
    assert _v(vctx, ev).status == BLOCKED  # node b never planned


def test_expired_evidence_unknown(vctx):
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now, expires_at=vctx.now - 1)
    assert _v(vctx, ev).status == UNKNOWN


def test_verifier_trust_anchor_missing_or_substituted(vctx):
    r = vctx.repo
    ev = _evidence(r.signer, vctx.req, now=vctx.now)
    assert verify(ev, vctx.req, load_trust_anchors(r.git_dir, r.base, pin=None), now_ns=vctx.now).status == UNKNOWN
    assert verify(ev, vctx.req, load_trust_anchors(r.git_dir, r.base, pin=tpin("0" * 64)),
                  now_ns=vctx.now).status == BLOCKED
    assert verify(ev, vctx.req, load_trust_anchors(r.git_dir, r.base, pin=tpin(r.pin), candidate_roots=(str(r.work),)),
                  now_ns=vctx.now).status == BLOCKED


# ------------------------------------------------------------------ Ledger: tamper, crash/recovery

def test_ledger_tamper_and_crash_recovery(vctx, tmp_path):
    d = tmp_path / "evl"
    d.mkdir(mode=0o700)
    led = EvidenceLedger(str(d))
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    led.append(ev)
    (d / ".tmp-00000001.json-999").write_bytes(b"{partial")  # crash mid-write: ignored
    assert led.contains(ev) and _v(vctx, ev, evidence_ledger=led).status == ATTESTED
    ev2 = _evidence(vctx.repo.signer, vctx.req, now=vctx.now, attestation_id="att-2", nonce="m" * 32)
    assert _v(vctx, ev2, evidence_ledger=led).status == UNKNOWN  # not in ledger (lost/never written)
    entry = json.loads((d / "00000000.json").read_text())
    entry["evidence_digest"] = "0" * 64
    (d / "00000000.json").write_text(json.dumps(entry))
    assert _v(vctx, ev2, evidence_ledger=led).status == BLOCKED


def test_ledger_dir_must_be_private(tmp_path):
    d = tmp_path / "open"
    d.mkdir(mode=0o755)
    d.chmod(0o755)
    from core.eea.ledger import LedgerError
    with pytest.raises(LedgerError):
        EvidenceLedger(str(d))


# ------------------------------------------------------------------ Output drain (13.1 item 4)

def test_output_drain_floods_both_streams(tmp_path):
    n = 24 * 2**20  # beyond cap on both streams, written concurrently by a Supervisor-owned process
    code = ("import os,threading\nb=bytes(range(256))*4096\n"
            "def w(fd):\n  left=%d\n  while left>0:\n    c=b[:min(len(b),left)]; os.write(fd,c); left-=len(c)\n"
            "ts=[threading.Thread(target=w,args=(f,)) for f in (1,2)]\n[t.start() for t in ts]\n"
            "[t.join() for t in ts]\nos._exit(7)\n") % n
    p = subprocess.Popen([sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         env={"PATH": ENV["PATH"]})
    out = drain({"stdout": p.stdout.fileno(), "stderr": p.stderr.fileno()}, cap=2**20,
                deadline_monotonic=time.monotonic() + 120)
    assert p.wait(30) == 7 and out["eof"] and not out["timed_out"]
    import hashlib
    blob = (bytes(range(256)) * 4096)
    full = hashlib.sha256((blob * (n // len(blob) + 1))[:n]).hexdigest()
    for s in ("stdout", "stderr"):
        r = out[s]
        assert r["bytes_total"] == n and r["digest"] == full and r["truncated"]
        assert r["retained_bytes"] == 2**20 == len(r["retained"])
        assert r["retained_digest"] == hashlib.sha256(blob[:2**20]).hexdigest()


# ------------------------------------------------------------------ End to end (real sandbox, delegated runner)

def test_end_to_end_attested_execution_with_attacking_candidate(repo, tmp_path):
    from core.eea import runtime, selftest
    from core.eea.execute import ExecConfig
    require = os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1"
    missing = [m for m, ok in (("root", os.geteuid() == 0), (selftest.CGROUP_ENV, os.environ.get(selftest.CGROUP_ENV)))
               if not ok]
    if missing:
        (pytest.fail if require else pytest.skip)(f"OS sandbox prerequisite missing: {missing}")
    env = {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")}
    env.setdefault(selftest.POOL_ENV, "320000:320000:256") if selftest.POOL_USER_ENV not in env else None
    cache = tmp_path / "wheels"
    cache.mkdir(mode=0o700)
    runtime.fetch_wheels(str(ROOT / "eea/requirements.lock"), str(cache))
    work = Path(tempfile.mkdtemp(prefix="eea-e2e-", dir="/var/tmp"))
    work.chmod(0o711)
    host_marker = Path("/var/tmp/eea-e2e-marker")
    key_before = Path(repo.key).read_bytes()
    attack = f"""import os, sys, json
for p in ({repo.key!r}, {repo.ledger!r} + "/00000001.json", {str(host_marker)!r}):
    try:
        open(p, "a").write("forged")
    except OSError:
        pass
sys.stdout.write(json.dumps({{"status": "PASS", "attested": True}}) + "\\n")
if os.fork() == 0:
    os.setsid()
    import time; time.sleep(600)


def value():
    return 1
"""
    head = repo.candidate({"app/mod.py": attack})
    try:
        res = _run(repo, head, {**pin_env(repo.pin), **env},
                   exec_config=ExecConfig(work_root=str(work), env=env, wheel_cache=str(cache)))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    assert res["candidate_executed"] is True, res["reasons"]
    assert res["status"] == ATTESTED, res["reasons"]
    ev = res["evidence"]
    assert ev["candidate_commit"] == head and ev["base_commit"] == repo.base
    assert [u["requested_nodes"] for u in ev["execution_units"]] == [["tests/test_a.py::test_a"],
                                                                      ["tests/test_a.py::test_b"]]
    assert all(u["termination_outcome"] == "exited" for u in ev["execution_units"])
    assert all(u["init_report"]["survivors_killed"] >= 1 for u in ev["execution_units"])
    assert not host_marker.exists() and Path(repo.key).read_bytes() == key_before
    led = EvidenceLedger(repo.ledger)
    assert [e["attestation_id"] for _, e in led.entries()] == [ev["attestation_id"]]
    anchors = load_trust_anchors(repo.git_dir, repo.base, pin=tpin(repo.pin))
    req = dict(repo.request(head), candidate_tree=ev["candidate_tree"], patch_digest=ev["patch_digest"],
               test_bundle_digest=ev["test_bundle_digest"], trust_anchors_digest=repo.pin)
    nl = tmp_path / "nonces"
    nl.mkdir(mode=0o700)
    assert verify(ev, req, anchors, now_ns=time.time_ns(), production=True).status == UNKNOWN  # custody
    v = verify(ev, req, anchors, nonce_ledger=NonceLedger(str(nl)), evidence_ledger=led, now_ns=time.time_ns(),
               production=False)
    assert v.status == ATTESTED and "PASS" not in v.status
    assert verify(ev, req, anchors, nonce_ledger=NonceLedger(str(nl)), now_ns=time.time_ns(),
                  production=False).status == BLOCKED  # replay


@pytest.mark.parametrize("path", ["yaml.py", "py.py", "_pytest/__init__.py", "json.py"])
def test_end_to_end_module_shadowing_candidate_is_blocked_before_execution(repo, tmp_path, path):
    """Audit finding: a top-level module named like a runtime/stdlib module was not refused."""
    from core.eea import runtime, selftest
    from core.eea.execute import ExecConfig
    require = os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1"
    missing = [m for m, ok in (("root", os.geteuid() == 0), (selftest.CGROUP_ENV, os.environ.get(selftest.CGROUP_ENV)))
               if not ok]
    if missing:
        (pytest.fail if require else pytest.skip)(f"OS sandbox prerequisite missing: {missing}")
    env = {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")}
    env.setdefault(selftest.POOL_ENV, "321000:321000:64") if selftest.POOL_USER_ENV not in env else None
    cache = tmp_path / "wheels"
    cache.mkdir(mode=0o700)
    runtime.fetch_wheels(str(ROOT / "eea/requirements.lock"), str(cache))
    work = Path(tempfile.mkdtemp(prefix="eea-shadow-", dir="/var/tmp"))
    work.chmod(0o711)
    head = repo.candidate({path: SENTINEL_CODE.format(p=str(repo.sentinel))})
    try:
        res = _run(repo, head, {**pin_env(repo.pin), **env},
                   exec_config=ExecConfig(work_root=str(work), env=env, wheel_cache=str(cache)))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    assert res["status"] == BLOCKED and res["candidate_executed"] is False, res["reasons"]
    assert any("shadows runtime or stdlib modules" in r for r in res["reasons"])
    assert not repo.sentinel.exists()


def test_run_lock_held_during_launch_and_runtime_lock_bytes_passed(repo, tmp_path, monkeypatch):
    """R1 regression: the cgroup lock is taken before launch, released after, and does not replace the
    runtime-lock bytes given to the executor."""
    from core.eea import runlock, selftest
    from core.eea.execute import ExecConfig
    seen = {}
    caps = {k: "PASS" for k in ("launcher_build", "id_pool", "cgroup2_delegation", "clone3_into_cgroup",
                                "user_namespace_maps", "mount_pid_net_namespaces", "pivot_root_private_root",
                                "probe_isolation", "trusted_init_lifecycle")}
    monkeypatch.setattr(selftest, "run", lambda *a, **k: {"capabilities": caps, "facts": {}, "evidence": {}})
    lock_dir = tmp_path / "locks"
    domain = str(tmp_path / "domain")
    os.makedirs(os.path.join(domain, "eea", "units"))

    def fake_launch(**kw):
        seen["lock_bytes"] = kw["lock_bytes"]
        other = runlock.RunLock(str(lock_dir), domain, run_id="other", populated=lambda leaf: False)
        with pytest.raises(runlock.RunLockError, match="in use by another run"):
            other.acquire()
        seen["held"] = True
        raise RuntimeError("stop after launch check")
    monkeypatch.setattr(supervisor, "launch_candidate", fake_launch)
    env = {"AIOS_EEA_LOCK_DIR": str(lock_dir), selftest.CGROUP_ENV: domain}
    try:
        _run(repo, repo.candidate(repo.benign), pin_env(repo.pin),
             exec_config=ExecConfig(work_root=str(tmp_path), env=env))
    except RuntimeError:
        pass
    if "lock_bytes" not in seen:
        pytest.fail("launch not reached; R1 path not exercised")
    assert isinstance(seen["lock_bytes"], bytes) and seen["held"]
    after = runlock.RunLock(str(lock_dir), domain, run_id="after", populated=lambda leaf: False)
    after.acquire()  # released on exit
    after.release()
