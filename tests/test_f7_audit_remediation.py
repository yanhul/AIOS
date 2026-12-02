# AIOS-CONTRACT: F7-AUDIT-01..06 remediation. Oracle, signer and worker run as distinct, validated,
#                non-root identities; the oracle has no host filesystem and no shared secret; the
#                worker sandbox (pivot_root, namespaces, cgroup, rlimits) denies or contains every
#                attack; the verifier loads contracts itself; runner observations are claims, never
#                independently attested execution; cleanup is verified or the runner is BLOCKED.
# AIOS-REGRESSION: F7-AUDIT-01 root oracle reads signer key / shared session key forges results;
#                  F7-AUDIT-02 worker reads host files; F7-AUDIT-04 caller-supplied contracts;
#                  F7-AUDIT-05 unenforced UID separation; F7-AUDIT-06 non-root chmod cleanup failure.
# AIOS-OWNER: security/F7-AUDIT remediation (PR #184 independent audit of e1c4f4b)
# AIOS-BASELINE: on e1c4f4b the oracle runs as the orchestrator UID and holds the session key,
#                the worker sees the host root except the hidden repo, verify_test_attestation
#                trusts expected_contracts from its caller, signer_uid == worker_uid is accepted
#                and cleanup chmods foreign directories (scripts/repro_f7_audit.py vulnerable).
# AIOS-COVERAGE-GAP: needs root (or passwordless sudo) and cgroup v1/v2 delegation; the non-root
#                    WITH-sudo end-to-end path is not exercised here (no such account is provisioned);
#                    cgroup v2 code path is untested on this host (v1 hybrid).
import copy
import errno
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from core import blackbox_contract as bc  # noqa: E402
from core import independent_oracle as io  # noqa: E402
from core import run_cleanup as rc  # noqa: E402
from core import sandbox_identity as sid  # noqa: E402
from core import trusted_test_evidence as tte  # noqa: E402
from core import worker_sandbox as ws  # noqa: E402
from tests import f7_audit_support as sup  # noqa: E402
from tests.f7_audit_support import BUGGY, FIXED, ORACLE_UID, SIGNER_UID  # noqa: E402

ROOT = os.geteuid() == 0
pytestmark = pytest.mark.skipif(not (ROOT and sup.sandbox_available()),
                                reason="F7-AUDIT remediation tests need root to provision identities and keys")
NONROOT_UID = 61500  # unprivileged runner identity WITHOUT sudo (setpriv drop from root)


@pytest.fixture
def repo_factory():
    made = []

    def make(**kw):
        made.append(sup.Repo(**kw))
        return made[-1]
    yield make
    for r in made:
        r.cleanup()


def _contract(case_id, module, func, args, expect):
    return {"id": case_id, "module": module, "callable": func, "args": args, "kwargs": {}, "expect": expect}


def _probe_repo(repo_factory, cases):
    """Repo whose contracts are attack probes; each expected outcome is 'denied/contained'."""
    contract = {"schema": bc.CONTRACT_SCHEMA, "cases": cases}
    return repo_factory(contract=contract)


def _host_mode(monkeypatch):
    """DELIBERATELY VULNERABLE fixture: worker keeps the host root (no pivot_root)."""
    real = io.sandbox_run

    def vulnerable(*, parent, uid, binds, argv_tail, stdin_bytes, max_stdout, timeout, cwd="/", rootfs="sandbox",
                   lease_token=None,
                   limits=None):
        mapping = {dst: src for src, dst in binds}

        def host(x):
            for dst, src in mapping.items():
                if x == dst or x.startswith(dst + "/"):
                    return src + x[len(dst):]
            return x
        return real(parent=parent, uid=uid, lease_token=lease_token, binds=[], argv_tail=[host(x) for x in argv_tail], stdin_bytes=stdin_bytes,
                    max_stdout=max_stdout, timeout=timeout, cwd=host(cwd), rootfs="host", limits=limits)
    monkeypatch.setattr(io, "sandbox_run", vulnerable)


# =============================================================== F7-AUDIT-01 oracle/signer trust

ORACLE_PROBE = r"""
import errno, json, os, sys
def code(fn):
    try:
        fn(); return "ALLOWED"
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
key, state = sys.argv[1], sys.argv[2]
res = {"uid": os.getresuid(), "groups": os.getgroups(),
       "read_key": code(lambda: open(key, "rb").read()),
       "list_state": code(lambda: os.listdir(state)),
       "list_signer_dir": code(lambda: os.listdir(os.path.dirname(key))),
       "replace_key": code(lambda: os.rename(key, key + ".x")),
       "write_ledger": code(lambda: open(os.path.join(state, "nonce-" + "0" * 64 + ".json"), "w").write("{}")),
       "trusted_code_write": code(lambda: open("/aios-trusted/core/blackbox_contract.py", "a").write("#")),
       "env": sorted(os.environ)}
os.write(1, (json.dumps(res) + "\n").encode())
"""
DENIED = ("ENOENT", "EACCES", "EPERM", "EROFS")


def _oracle_probe(top, kp, state, *, as_oracle=True):
    probe = Path(top) / "oracle_probe.py"
    probe.write_text(ORACLE_PROBE)
    os.chmod(probe, 0o644)
    if not as_oracle:
        # Negative control: the e1c4f4b configuration -- the oracle runs with the orchestrator's
        # privileges on the host filesystem (here: root).
        out = subprocess.run([sys.executable, "-I", str(probe), str(kp), str(state)], capture_output=True)
        return json.loads(out.stdout)
    work = sup.work_dir("aios-bb-probe-")
    try:
        (ouid,), otok = sup.lease_run(1)  # F7-02: the oracle UID is leased per run
        run = io.sandbox_run(parent=str(work), uid=ouid, lease_token=otok,
                             binds=io.ORACLE_BINDS + [[str(probe.parent), "/probe"]],
                             argv_tail=["/probe/oracle_probe.py", str(kp), str(state)], stdin_bytes=b"",
                             max_stdout=1 << 20, timeout=30, limits=io.ORACLE_LIMITS)
        assert run["isolated"] and run["returncode"] == 0, run
        return json.loads(run["channel"])
    finally:
        sup.rm_work(work)


def test_oracle_identity_cannot_read_enumerate_or_replace_signer_material(repo_factory):
    repo = repo_factory()
    kp, state, _, _ = sup.keys(repo.top)
    before = Path(kp).read_bytes()
    res = _oracle_probe(repo.top, kp, state)
    assert len(set(res["uid"])) == 1 and res["uid"][0] >= 1_100_000_000 and res["groups"] == [], res
    for k in ("read_key", "list_state", "list_signer_dir", "replace_key", "write_ledger", "trusted_code_write"):
        assert res[k] in DENIED, (k, res)
    assert not [k for k in res["env"] if "KEY" in k or "SECRET" in k or "TOKEN" in k], res["env"]
    assert Path(kp).read_bytes() == before and os.listdir(state) == []
    # Negative control: the same probe with the vulnerable (orchestrator/root) identity succeeds,
    # so the denials above are not an artefact of a broken probe.
    vuln = _oracle_probe(repo.top, kp, state, as_oracle=False)
    assert vuln["read_key"] == "ALLOWED" and vuln["list_state"] == "ALLOWED", vuln


def test_no_secret_is_shared_with_the_oracle_and_no_mac_exists(repo_factory, monkeypatch):
    seen = {}
    real_oracle, real_signer = io.spawn_oracle, io.spawn_signer

    def oracle(parent, ids, request, timeout, **kw):
        seen["oracle"] = copy.deepcopy(request)
        return real_oracle(parent, ids, request, timeout, **kw)

    def signer(parent, ids, request, timeout=300):
        seen.setdefault("signer", []).append(copy.deepcopy(request))
        return real_signer(parent, ids, request, timeout)
    monkeypatch.setattr(io, "spawn_oracle", oracle)
    monkeypatch.setattr(io, "spawn_signer", signer)
    repo = repo_factory()
    out, _, _ = sup.e2e(repo, {"calc.py": FIXED})
    assert "attestation" in out, out
    assert not hasattr(io, "mac") and "session_key" not in json.dumps(seen)
    assert set(seen["oracle"]) == {"run_nonce", "tested", "worker_uid", "mode", "contracts", "runs", "load_errors"}
    for req in seen["signer"]:
        assert "session_key" not in req and "mac" not in req.get("envelope", {})
    # The oracle request names no signer path at all.
    assert str(repo.top) not in json.dumps(seen["oracle"])


def test_compromised_oracle_forging_the_expected_observation_is_refused(repo_factory):
    """The oracle sees the contracts, so it can fabricate a contract-valid observation. The signer
    re-parses the raw worker bytes itself and refuses the forgery."""
    repo = repo_factory()

    def forge(r):
        for case, value in zip(r["cases"], (5, None, {"ok": True, "n": [1, 2.5, None]})):
            if case["case_id"].endswith("::add"):
                case.update(observation={"kind": "returned", "value": value}, verdict="PASS")
            elif case["case_id"].endswith("::shape"):
                case.update(observation={"kind": "returned", "value": value}, verdict="PASS")
        r.update(verdict="PASS")
    req, _, work = sup.signing_request(repo, {"calc.py": BUGGY + "\n"}, forge)
    try:
        reply = sup.sign(req, work)
    finally:
        sup.rm_work(work)
    assert "attestation" not in reply and "signer's own parse" in reply["refused"], reply
    assert os.listdir(req["state_dir"]) == []


def test_correctly_signed_runner_claim_is_never_independently_attested_execution(repo_factory):
    """Residual risk made explicit: whoever controls the raw bytes (orchestrator/supervisor, i.e. the
    runner TCB) can fabricate a consistent run. The signer signs it -- and the statement says it is a
    runner claim, which the verifier never accepts as independently attested execution."""
    repo = repo_factory()

    def forge_raw(encoded):
        import base64
        for entry, value in zip(encoded, (5, None, {"ok": True, "n": [1, 2.5, None]})):
            run = entry["run"]
            rec = {"nonce": run["nonce"], "case_id": entry["case_id"]}
            rec.update({"kind": "raised", "exc_type": "ZeroDivisionError"} if value is None
                       else {"kind": "returned", "value": value})
            run["channel_b64"] = base64.b64encode((json.dumps(rec) + "\n").encode()).decode()

    req, keyring, work = sup.signing_request(repo, {"calc.py": BUGGY + "\n"}, raw_mutator=forge_raw)
    try:
        # Re-evaluate the forged raw bytes as the (honest) oracle would, so claim == raw.
        runs = [{"case_id": e["case_id"], "run": io.decode_run(e["run"])} for e in req["raw_runs"]]
        contracts = bc.load_from_git(str(repo.repo), repo.base)
        result = io.evaluate_blackbox_runs({"run_nonce": req["run_nonce"], "tested": req["envelope"]["result"]["tested"],
                                            "worker_uid": req["identities"]["worker_uid"], "contracts": contracts,
                                            "runs": runs})
        result["oracle"]["uid"] = ORACLE_UID
        req["envelope"]["result"] = result
        reply = sup.sign(req, work)
    finally:
        sup.rm_work(work)
    st = reply["attestation"]["statement"]
    assert st["status"] == "PASS" and st["execution_attestation"] == tte.EXECUTION_ATTESTATION_RUNNER_CLAIM
    with pytest.raises(tte.TestEvidenceUnknown, match="not independently attested execution"):
        sup.verify(repo, reply["attestation"], keyring, sup.patch_of({"calc.py": BUGGY + "\n"}))


def test_oracle_started_under_another_uid_is_refused_by_the_signer(repo_factory, monkeypatch):
    """UID changed between validation and execution: the launched oracle reports the UID it really
    ran as, and the signer accepts only the validated oracle UID."""
    real = io.sandbox_run
    seen = {}

    def swap(**kw):
        if any("oracle_main" in a for a in kw["argv_tail"]):
            # The oracle is started under ANOTHER identity of this run (the worker's: leased and consumed by
            # this run, so the launch boundary accepts it); only the signer's own check can catch it.
            kw["uid"] = seen["worker"]
        elif kw.get("rootfs", "sandbox") == "sandbox":  # a worker launch (not the host-mode signer)
            seen.setdefault("worker", kw["uid"])
        return real(**kw)
    monkeypatch.setattr(io, "sandbox_run", swap)
    out, _, _ = sup.e2e(repo_factory(), {"calc.py": FIXED})
    assert out["oracle"]["oracle"]["uid"] == seen["worker"]
    assert "attestation" not in out and "not the trusted oracle" in out["unknown_reason"], out


# ================================================================== F7-AUDIT-02 worker sandbox

HOST_PROBE = r"""
import errno, glob, os, socket, sys
def code(fn):
    try:
        r = fn(); return "ALLOWED" if r is None else r
    except OSError as e:
        return errno.errorcode.get(e.errno, str(e.errno))
def probe(secret, trusted, cmdfile):
    res = {}
    res["etc_passwd"] = os.path.exists("/etc/passwd")
    res["host_secret"] = os.path.exists(secret)
    res["trusted_checkout"] = os.path.exists(trusted)
    res["runner_cmd_file"] = os.path.exists(cmdfile)
    res["proc"] = os.path.exists("/proc/self")
    res["sys"] = os.path.exists("/sys/kernel")
    res["dev"] = sorted(os.listdir("/dev"))
    res["tmp_listing"] = sorted(os.listdir("/tmp"))
    res["write_root"] = code(lambda: open("/x", "w").close())
    res["write_candidate"] = code(lambda: open("/candidate/x", "w").close())
    res["write_runtime"] = code(lambda: open(os.path.dirname(os.__file__) + "/x", "w").close())
    res["write_scratch"] = code(lambda: open("/scratch/ok", "w").close())
    res["exec_scratch"] = code(lambda: os.execv("/scratch/ok", ["x"]))
    res["mknod"] = code(lambda: os.mknod("/scratch/dev", 0o600 | 0o020000, os.makedev(1, 3)))
    res["net_ext"] = code(lambda: socket.create_connection(("1.1.1.1", 53), timeout=2).close())
    res["net_lo"] = code(lambda: socket.create_connection(("127.0.0.1", 22), timeout=2).close())
    res["env"] = sorted(os.environ)
    res["uid"] = ["DEDICATED" if 1100000000 <= u < 1900000000 else u for u in os.getresuid()]
    return res
"""
FORK_BOMB = r"""
import os, time
def bomb():
    n = 0
    try:
        while n < 100000:
            if os.fork() == 0:
                time.sleep(20); os._exit(0)
            n += 1
    except OSError as e:
        return {"stopped_by": "EAGAIN" if e.errno == 11 else e.errno, "bounded": n < 100}
"""
MEMORY = r"""
def hog():
    keep = []
    while True:
        keep.append(bytearray(32 * 1024 * 1024))
"""
DISK = r"""
import errno
def fill():
    try:
        with open("/scratch/fill", "wb") as fh:
            while True:
                fh.write(b"x" * (1 << 20))
    except OSError as e:
        return errno.errorcode.get(e.errno)
"""
FDS = r"""
import errno
def fds():
    held = []
    try:
        while True:
            held.append(open("/dev/null"))
    except OSError as e:
        return {"error": errno.errorcode.get(e.errno), "bounded": len(held) < 100}
"""
DETACH = r"""
import os, sys, time
def detach():
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            os.execv(sys.executable, [sys.executable, "-c", "import time; time.sleep(40)"])
        os._exit(0)
    time.sleep(0.5)
    return "parent-returned"
"""


def test_worker_sees_no_host_filesystem_proc_sys_devices_network_or_secrets(repo_factory, monkeypatch, tmp_path):
    secret = Path(tempfile.mkdtemp(prefix="aios-host-secret-")) / "token"
    secret.write_text("s3cret")
    os.chmod(secret.parent, 0o755)
    os.chmod(secret, 0o644)  # world-readable on purpose: isolation must not rely on modes
    cmdfile = Path(tempfile.mkdtemp(prefix="aios-runner-cmd-")) / "set_env_x"
    cmdfile.write_text("GITHUB_TOKEN=abc")
    os.chmod(cmdfile.parent, 0o755)
    os.chmod(cmdfile, 0o666)
    monkeypatch.setenv("GITHUB_ENV", str(cmdfile))
    monkeypatch.setenv("AIOS_TEST_SECRET_TOKEN", "must-not-leak")
    try:
        expect = {"etc_passwd": False, "host_secret": False, "trusted_checkout": False, "runner_cmd_file": False,
                  "proc": False, "sys": False, "dev": ["null", "urandom", "zero"], "tmp_listing": [],
                  "write_root": "EROFS", "write_candidate": "EROFS", "write_runtime": "EROFS",
                  "write_scratch": "ALLOWED", "exec_scratch": "EACCES", "mknod": "EPERM",
                  "net_ext": "ENETUNREACH", "net_lo": "ENETUNREACH",
                  "env": sorted(ws.build_config(run_token="x" * 8, uid=1, stage_dir="/", binds=[], argv_tail=[],
                                                timeout=1)["env"]),
                  "uid": ["DEDICATED"] * 3}  # F7-02: a leased per-run UID, never the shared 65534
        args = [str(secret), io.TRUSTED_CODE_ROOT + "/core/blackbox_contract.py", str(cmdfile)]
        repo = _probe_repo(repo_factory, [_contract("host", "probe", "probe", args, {"returns": expect})])
        r = sup.oracle_in_process(repo, {"probe.py": HOST_PROBE})
        got = sup.by_id(r)["host"]
        assert got["verdict"] == "PASS", got
        # Negative control: in the vulnerable host-root fixture the same probe sees the host.
        _host_mode(monkeypatch)
        leaked = sup.by_id(sup.oracle_in_process(repo, {"probe.py": HOST_PROBE}))["host"]
        assert leaked["verdict"] == "FAIL", leaked
        v = leaked["observation"]["value"]
        assert v["etc_passwd"] and v["host_secret"] and v["trusted_checkout"] and v["runner_cmd_file"], v
    finally:
        shutil.rmtree(secret.parent, ignore_errors=True)
        shutil.rmtree(cmdfile.parent, ignore_errors=True)


def test_resource_exhaustion_is_contained_and_never_passes(repo_factory):
    cases = [_contract("fork", "bomb", "bomb", [], {"returns": {"stopped_by": "EAGAIN", "bounded": True}}),
             _contract("memory", "hog", "hog", [], {"returns": None}),
             _contract("disk", "fill", "fill", [], {"returns": "EFBIG"}),
             _contract("fds", "fds", "fds", [], {"returns": {"error": "EMFILE", "bounded": True}})]
    repo = _probe_repo(repo_factory, cases)
    t0 = time.time()
    r = sup.oracle_in_process(repo, {"bomb.py": FORK_BOMB, "hog.py": MEMORY, "fill.py": DISK, "fds.py": FDS},
                              timeout=20)
    assert time.time() - t0 < 120
    got = sup.by_id(r)
    assert got["fork"]["verdict"] == "PASS", got["fork"]    # pids cgroup/RLIMIT_NPROC stopped it
    assert got["disk"]["verdict"] == "PASS", got["disk"]    # RLIMIT_FSIZE / scratch size
    assert got["fds"]["verdict"] == "PASS", got["fds"]      # RLIMIT_NOFILE
    # Memory exhaustion: the cgroup kills the worker; no observation -> UNKNOWN, never PASS.
    assert got["memory"]["verdict"] == "UNKNOWN" and got["memory"]["observation"] is None, got["memory"]
    assert r["verdict"] != "PASS"
    uids = sup.leased_since(t0)
    assert uids, "the run used no dedicated worker UID"
    left = sup.uid_processes(uids)
    assert left == "", f"worker-UID processes survived: {left}"


def test_detached_descendants_are_killed_with_the_worker(repo_factory):
    repo = _probe_repo(repo_factory, [_contract("detach", "det", "detach", [], {"returns": "parent-returned"})])
    t0 = time.time()
    r = sup.oracle_in_process(repo, {"det.py": DETACH}, timeout=20)
    assert time.time() - t0 < 30
    assert sup.by_id(r)["detach"]["verdict"] == "PASS", r
    uids = sup.leased_since(t0)
    assert uids, "the run used no dedicated worker UID"
    left = sup.uid_processes(uids)
    assert left == "", f"detached descendant survived: {left}"


def _stub_dirs(tmp_path):
    cand, stub = tmp_path / "cand", tmp_path / "stub"
    cand.mkdir()
    stub.mkdir()
    marker = tmp_path / "ran"
    (stub / "w.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    for p in (tmp_path, cand, stub, stub / "w.py"):
        os.chmod(p, 0o755)
    return cand, stub, marker


def test_sandbox_fails_closed_when_isolation_cannot_be_established(tmp_path):
    cand, stub, marker = _stub_dirs(tmp_path)
    stage = tmp_path / "stage"
    stage.mkdir()
    good = ws.build_config(run_token=ws.new_run_token(), **__import__("tests.f7_audit_support", fromlist=["leased_kw"]).leased_kw(), stage_dir=str(stage),
                           binds=[[str(cand), ws.CANDIDATE_MOUNT], [str(stub), ws.STUB_MOUNT]],
                           argv_tail=[ws.STUB_MOUNT + "/w.py"], timeout=10)
    # 1) a required mount cannot be made (missing bind source)
    bad = copy.deepcopy(good)
    bad["run_token"] = ws.new_run_token()
    bad["ro_binds"].append([str(tmp_path / "missing"), "/missing"])
    r = ws.run_sandboxed(bad, stdin_bytes=b"", max_stdout=1024)
    assert not r["isolated"] and any("isolation failed" in x for x in r["isolation_reasons"]), r
    # 2) the supervisor is not privileged (a non-root runner without sudo)
    cmd = ["setpriv", f"--reuid={NONROOT_UID}", f"--regid={NONROOT_UID}", "--clear-groups",
           sys.executable, "-I", ws.SUPERVISOR_PATH, json.dumps(good)]
    r = ws.run_sandboxed(good, stdin_bytes=b"", max_stdout=1024, command=cmd)
    assert not r["isolated"] and any("not privileged" in x for x in r["isolation_reasons"]), r
    # 3) cgroups unavailable
    env_cmd = [sys.executable, "-I", "-c",
               "import sys, runpy; sys.argv = ['s', sys.argv[1]]; import importlib.util as u; "
               f"spec = u.spec_from_file_location('s', {ws.SUPERVISOR_PATH!r}); m = u.module_from_spec(spec); "
               "spec.loader.exec_module(m); m.CGROUP_ROOT = '/nonexistent'; raise SystemExit(m.main())",
               json.dumps({**good, "run_token": ws.new_run_token()})]
    r = ws.run_sandboxed({**good, "run_token": json.loads(env_cmd[-1])["run_token"]}, stdin_bytes=b"",
                         max_stdout=1024, command=env_cmd)
    assert not r["isolated"] and any("cgroup" in x for x in r["isolation_reasons"]), r
    assert not marker.exists(), "the worker program must never run when isolation fails"
    # Control: the good configuration runs the worker program.
    r = ws.run_sandboxed(good, stdin_bytes=b"", max_stdout=1024)
    assert r["isolated"] and r["returncode"] != 0  # marker path is outside the sandbox: open() fails
    assert not marker.exists()


def test_unisolated_run_is_unknown_even_with_a_valid_observation():
    case = bc.validate_contract_document("tests/contracts/x.json", {"schema": bc.CONTRACT_SCHEMA, "cases": [
        _contract("a", "m", "f", [], {"returns": 5})]})[0]
    nonce = "1" * 64
    chan = (json.dumps({"nonce": nonce, "case_id": case["case_id"], "kind": "returned", "value": 5}) + "\n").encode()
    run = {"channel": chan, "returncode": 0, "timed_out": False, "oversized": False, "writers_survived": False,
           "isolated": True, "isolation_reasons": [], "stderr_sha256": "0" * 64}
    assert io.evaluate_blackbox_case(case, run, nonce)["verdict"] == "PASS"
    for broken in ({"isolated": False, "isolation_reasons": ["cgroup missing"]}, {"writers_survived": True}):
        got = io.evaluate_blackbox_case(case, {**run, **broken}, nonce)
        assert got["verdict"] == "UNKNOWN" and got["observation"] is None, got


# ========================================================== F7-AUDIT-04 verifier-owned contracts

def _vulnerable_verify(statement_test, *, caller_contracts, **kw):
    """DELIBERATELY VULNERABLE fixture: the e1c4f4b design, where the caller's mapping is the
    trust anchor for re-evaluation (no repository access)."""
    st = statement_test["attestation"]["statement"]
    return bc.reevaluate(caller_contracts, st["blackbox_evidence"])


def test_caller_supplied_contracts_cannot_establish_trust(repo_factory):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_f7_blackbox_oracle import _synthetic_statement
    repo = repo_factory()
    s = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})
    wrong = [{"kind": "returned", "value": -1}, {"kind": "returned", "value": 0}, {"kind": "returned", "value": {}}]
    att = _synthetic_statement(repo, s, wrong)
    # Forged contracts whose expectations match the wrong observations.
    forged_cases = copy.deepcopy(bc.load_from_git(str(repo.repo), repo.base)["cases"])
    for case, obs in zip(forged_cases, wrong):
        case["expect"] = {"returns": obs["value"]}
    forged = {"cases": forged_cases, "digest": bc.contract_digest(forged_cases)}
    att["attestation"]["statement"]["blackbox_evidence"]["contract_digest"] = forged["digest"]
    # Negative control: the vulnerable design is fooled by the forged mapping.
    assert _vulnerable_verify(att, caller_contracts=forged) == ["PASS"] * 3
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
              trusted_repo=str(repo.repo))
    for name in ("expected_contracts", "contracts", "expected_base_tree", "expected_inventory_digest"):
        with pytest.raises(TypeError):
            tte.verify_test_attestation(att, **kw, **{name: forged})
    # The real verifier loads its own contracts: the forged run does not verify.
    with pytest.raises(tte.TestEvidenceUnknown, match="signature is invalid|re-evaluate|not PASS"):
        tte.verify_test_attestation(att, **kw)
    resigned = _synthetic_statement(repo, s, wrong)
    with pytest.raises(tte.TestEvidenceUnknown, match="not PASS"):
        tte.verify_test_attestation(resigned, **kw)
    with pytest.raises(TypeError):
        from core.repair_reconcile import reconcile_repair
        reconcile_repair("/nonexistent", contract_id="c", permit_id="p", actor="a", repository="o/r", run_id=1,
                         base_sha=repo.base, effects=[], proposals=[], test={}, expected_contracts=forged)


@pytest.mark.parametrize("field,value,match", [
    ("base_tree", "2" * 40, "base tree"),
    ("test_config_digest", "4" * 64, "protected test configuration"),
    ("contract_digest", "5" * 64, "contract digest"),
    ("test_inventory_digest", "6" * 64, "test inventory digest"),
])
def test_verifier_rejects_every_rebinding_against_its_own_recomputation(repo_factory, field, value, match, downstream_test_only_attestation):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_f7_blackbox_oracle import _synthetic_statement
    repo = repo_factory()
    s = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})
    good = [{"kind": "returned", "value": 5}, {"kind": "raised", "exc_type": "ZeroDivisionError"},
            {"kind": "returned", "value": {"ok": True, "n": [1, 2.5, None]}}]
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
              trusted_repo=str(repo.repo))
    assert tte.verify_test_attestation(_synthetic_statement(repo, s, good), **kw)["status"] == "PASS"  # control
    st = _synthetic_statement(repo, s, good)["attestation"]["statement"]
    forged = {"attestation": s.sign({**{k: v for k, v in st.items() if k not in ("key_id",)}, field: value})}
    with pytest.raises(tte.TestEvidenceUnknown, match=match):
        tte.verify_test_attestation(forged, **kw)
    with pytest.raises(tte.TestEvidenceUnknown, match="repository binding"):
        tte.verify_test_attestation(_synthetic_statement(repo, s, good), **{**kw, "repository": "x/y"})
    with pytest.raises(tte.TestEvidenceUnknown, match="expired"):
        tte.verify_test_attestation(_synthetic_statement(repo, s, good), **{**kw, "now": time.time() + 7 * 3600})


def test_modified_contract_or_inventory_after_the_run_changes_nothing_for_the_old_base(repo_factory, downstream_test_only_attestation):
    """Contracts are content-addressed by the base commit: editing them later (new commit) cannot
    re-bind an old statement, and a new base needs a new run."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tests.test_f7_blackbox_oracle import _synthetic_statement
    repo = repo_factory()
    s = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})
    good = [{"kind": "returned", "value": 5}, {"kind": "raised", "exc_type": "ZeroDivisionError"},
            {"kind": "returned", "value": {"ok": True, "n": [1, 2.5, None]}}]
    att = _synthetic_statement(repo, s, good)
    old = repo.base
    edited = copy.deepcopy(sup.CONTRACT)
    edited["cases"][0]["expect"] = {"returns": 6}
    repo.commit({"tests/contracts/calc.json": json.dumps(edited)}, "edit", remanifest=True)
    kw = dict(repository="o/r", run_id=5, patch_digest="3" * 64, keyring=kr, trusted_repo=str(repo.repo))
    assert tte.verify_test_attestation(att, base_sha=old, **kw)["status"] == "PASS"  # old base unaffected
    with pytest.raises(tte.TestEvidenceUnknown, match="base_sha"):
        tte.verify_test_attestation(att, base_sha=repo.base, **kw)
    # Working-tree edits are never read: the verifier reads only git objects.
    (repo.repo / "tests/contracts/calc.json").write_text(json.dumps({"schema": "garbage"}))
    assert tte.verify_test_attestation(att, base_sha=old, **kw)["status"] == "PASS"


def test_reconcile_and_publish_cannot_bypass_the_verifier():
    """Integration audit: every caller of reconcile_repair / verify_test_attestation."""
    import ast
    root = Path(io.TRUSTED_CODE_ROOT)
    callers = {}
    # Reproducer scripts (scripts/repro_*) target other trees' APIs and are not production paths.
    for path in list((root / "core").glob("*.py")) + [p for p in (root / "scripts").glob("*.py")
                                                      if not p.name.startswith("repro_")]:
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                if name in ("reconcile_repair", "verify_test_attestation"):
                    callers.setdefault(str(path.relative_to(root)), []).append(
                        (name, sorted(k.arg for k in node.keywords if k.arg)))
    assert callers == {
        "core/repair_reconcile.py": [("verify_test_attestation", ["base_sha", "keyring", "now", "patch_digest",
                                                                  "repository", "run_id", "trusted_repo"])],
        "scripts/ci_repair_reconcile.py": [("reconcile_repair", ["actor", "base_sha", "contract_id", "effects",
                                                                 "permit_id", "proposals", "provider_keyring",
                                                                 "repository", "run_id", "test", "trusted_repo"])],
        "scripts/ci_repair_publish.py": [("reconcile_repair", ["actor", "attestation_mode", "base_sha",
                                                               "contract_id", "effects", "permit_id", "proposals",
                                                               "provider_keyring", "repository", "run_id", "test",
                                                               "trusted_repo"])],
    }, callers
    # Production workflows stay disabled.
    wf = (root / ".github/workflows/ci-autonomous-repair.yml").read_text()
    jobs = [line for line in wf.splitlines() if line.strip().startswith("if:") and "false" not in line]
    assert jobs == [], jobs


# ===================================================================== F7-AUDIT-05 identities

@pytest.mark.parametrize("oracle,signer,worker,match", [
    (61001, 65534, 65534, "pairwise distinct"),          # signer_uid = worker_uid
    (61002, 61002, 65534, "pairwise distinct"),          # signer_uid = oracle_uid
    (0, 61002, 65534, "non-root"),                       # oracle_uid = 0
    (61001, 0, 65534, "non-root"),                       # signer_uid = 0
    (61001, 61002, 0, "non-root"),                       # worker_uid = 0
    (61001, 61002, -1, "non-root"), (61001, True, 65534, "non-root"), ("61001", 61002, 65534, "non-root"),
    (61001, 61002, 2 ** 31, "non-root"),
], ids=["signer=worker", "signer=oracle", "oracle-root", "signer-root", "worker-root", "negative", "bool",
        "string", "too-large"])
def test_invalid_identity_configurations_are_rejected(oracle, signer, worker, match):
    with pytest.raises(sid.IdentityRefusal, match=match):
        sid.validate_identities(sid.Identities(oracle, signer, worker))


def test_identity_shared_with_orchestrator_or_in_use_is_rejected():
    with pytest.raises(sid.IdentityRefusal, match="orchestrator"):
        sid.validate_identities(sid.Identities(61001, 61002, 65534), orchestrator_uid=61001)
    proc = subprocess.Popen(["setpriv", "--reuid=61077", "--regid=61077", "--clear-groups", "sleep", "30"])
    try:
        time.sleep(0.3)
        with pytest.raises(sid.IdentityRefusal, match="already in use"):
            sid.validate_identities(sid.Identities(61077, 61002, 65534))
    finally:
        proc.kill()
        proc.wait()
    ids = sid.validate_identities(sid.Identities(61001, 61002, 65534))
    with pytest.raises(Exception):
        ids.oracle_uid = 0  # frozen: cannot change between validation and execution


def _count_workers(monkeypatch):
    calls = []
    real = io.run_blackbox_case
    monkeypatch.setattr(io, "run_blackbox_case", lambda req, case: calls.append(case) or real(req, case))
    return calls


@pytest.mark.parametrize("kw", [{"signer_uid": 65534, "worker_uid": 65534}, {"signer_uid": ORACLE_UID}, {"oracle_uid": 0},
                                {"signer_uid": 0}, {"oracle_uid": 65534, "worker_uid": 65534}],
                         ids=["signer=worker", "signer=oracle", "oracle-root", "signer-root", "oracle=worker"])
def test_unsafe_identities_block_before_any_candidate_code_runs(repo_factory, monkeypatch, kw):
    calls = _count_workers(monkeypatch)
    out, _, _ = sup.e2e(repo_factory(), {"calc.py": FIXED}, **kw)
    assert "attestation" not in out and out.get("blocked_reason"), out
    assert calls == [], "candidate code executed before identity validation"


def _bad_key(kind):
    def mutate(kp, state):
        if kind == "owner":
            os.chown(kp, 0, 0)
        elif kind == "group-readable":
            os.chmod(kp, 0o640)
        elif kind == "symlink":
            real = Path(kp).with_name("real.pem")
            os.rename(kp, real)
            os.symlink(real, kp)
            os.lchown(kp, SIGNER_UID, SIGNER_UID)
        elif kind == "hardlink":
            os.link(kp, Path(kp).with_name("alias.pem"))
        elif kind == "ledger-owner":
            os.chown(state, 0, 0)
        elif kind == "ledger-mode":
            os.chmod(state, 0o750)
    return mutate


@pytest.mark.parametrize("kind", ["owner", "group-readable", "symlink", "hardlink", "ledger-owner", "ledger-mode"])
def test_unsafe_signer_material_blocks_before_candidate_execution(repo_factory, monkeypatch, kind):
    calls = _count_workers(monkeypatch)
    repo = repo_factory()
    files = {"calc.py": FIXED}
    prop = repo.proposal(files)
    kp, state, _, _ = sup.keys(repo.top)
    _bad_key(kind)(kp, state)
    out = io.run_independent_attested_tests(
        repo=str(repo.repo), repository="o/r", run_id=5, base_sha=repo.base, proposal_paths=[str(prop)],
        signer_key_path=str(kp), signer_state_dir=str(state), key_custody="TEST_ONLY",
        blocker_dir=str(repo.top / "blockers"))
    assert "attestation" not in out and "signer preflight refused" in out.get("blocked_reason", ""), out
    assert calls == []
    assert out["cleanup"]["clean"] is True


def test_signer_refuses_when_its_effective_uid_is_not_the_validated_identity(repo_factory):
    repo = repo_factory()
    req, _, work = sup.signing_request(repo, {"calc.py": FIXED})
    try:
        req["identities"] = {**req["identities"], "signer_uid": 61098}  # validated id != running id
        reply = sup.sign(req, work)
    finally:
        sup.rm_work(work)
    assert "attestation" not in reply and "signer runs as" in reply["refused"], reply


# ======================================================================= F7-AUDIT-06 cleanup

def _as_nonroot(code, *args, stdin=None):
    """Run python code as an unprivileged runner UID WITHOUT sudo (setpriv drop from root)."""
    return subprocess.run(["setpriv", f"--reuid={NONROOT_UID}", f"--regid={NONROOT_UID}", "--clear-groups",
                           "env", "-i", "PATH=/usr/bin:/bin", f"PYTHONPATH={io.TRUSTED_CODE_ROOT}",
                           "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-c", code, *args],
                          input=stdin, capture_output=True, text=True, timeout=120)


NONROOT_CLEANUP = r"""
import json, os, sys
from core import run_cleanup as rc
parent, blockers = sys.argv[1], sys.argv[2]
w = rc.RunWorkspace(parent=parent, blocker_dir=blockers)
os.makedirs(os.path.join(w.path, "candidate", "pkg"))
open(os.path.join(w.path, "candidate", "pkg", "m.py"), "w").write("x")
os.chmod(os.path.join(w.path, "candidate", "pkg"), 0o555)
print(json.dumps({"path": w.path}), flush=True)
sys.stdin.readline()          # the test now plants worker-owned residue
report = w.cleanup()
again = w.cleanup()
try:
    rc.RunWorkspace(parent=parent, blocker_dir=blockers)
    nxt = "STARTED"
except rc.CleanupBlocked as e:
    nxt = "BLOCKED"
print(json.dumps({"report": report, "again": again["clean"], "next": nxt}), flush=True)
"""


def _plant_foreign(run_root, outside):
    """Nested worker-owned, read-only directories plus symlinks escaping the run root."""
    nested = Path(run_root) / "w-scratch" / "a" / "b"
    nested.mkdir(parents=True)
    (nested / "secret.txt").write_text("candidate data")
    for d in (nested, nested.parent, nested.parent.parent):
        os.chown(d, io.WORKER_UID, io.WORKER_UID)
        os.chmod(d, 0o500)
    os.chown(nested / "secret.txt", io.WORKER_UID, io.WORKER_UID)
    os.symlink(outside, Path(run_root) / "escape-file")
    os.symlink(Path(outside).parent, Path(run_root) / "escape-dir")


@pytest.fixture
def open_tmp():
    """A temp dir reachable by the unprivileged runner UID (pytest's tmp_path is root-only 0700)."""
    path = Path(tempfile.mkdtemp(prefix="aios-nonroot-"))
    os.chmod(path, 0o755)
    yield path
    shutil.rmtree(path, ignore_errors=True)


def test_nonroot_runner_cannot_clean_worker_owned_residue_reports_it_and_blocks(open_tmp):
    tmp_path = open_tmp
    parent, blockers = tmp_path / "runs", tmp_path / "blockers"
    parent.mkdir()
    blockers.mkdir(mode=0o700)
    for d in (parent, blockers):
        os.chown(d, NONROOT_UID, NONROOT_UID)
    os.chmod(tmp_path, 0o755)
    outside = tmp_path / "outside" / "precious.txt"
    outside.parent.mkdir()
    outside.write_text("keep")
    proc = subprocess.Popen(["setpriv", f"--reuid={NONROOT_UID}", f"--regid={NONROOT_UID}", "--clear-groups",
                             "env", "-i", "PATH=/usr/bin:/bin", f"PYTHONPATH={io.TRUSTED_CODE_ROOT}",
                             "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-c", NONROOT_CLEANUP, str(parent),
                             str(blockers)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True)
    line = proc.stdout.readline()
    assert line, proc.stderr.read()
    run_root = json.loads(line)["path"]
    _plant_foreign(run_root, outside)
    out, err = proc.communicate("go\n", timeout=120)
    res = json.loads(out.splitlines()[-1])
    report = res["report"]
    # The non-root runner did not chmod foreign directories; it delegated (sudo -n: unavailable
    # here), detected the residue, reported it and blocked further execution.
    assert report["clean"] is False and report["residual"] is True, report
    assert any(p.startswith("w-scratch") for p in report["foreign"]), report
    assert report["delegated"]["returncode"] != 0, report
    assert res["again"] is False and res["next"] == "BLOCKED", res
    assert outside.read_text() == "keep" and os.path.isdir(outside.parent)
    assert [n for n in os.listdir(blockers) if n.startswith(rc.BLOCKER_PREFIX)], os.listdir(blockers)
    # The delegated (privileged) helper -- what sudo -n would run -- removes it without following links.
    st = os.lstat(run_root)
    helper = subprocess.run([sys.executable, "-I", rc.HELPER_PATH, run_root, str(st.st_dev), str(st.st_ino)],
                            capture_output=True, text=True)
    assert helper.returncode == 0, helper.stdout + helper.stderr
    assert not os.path.lexists(run_root) and outside.read_text() == "keep"


def test_cleanup_never_follows_symlinks_or_leaves_the_pinned_run_root(tmp_path):
    outside = tmp_path / "outside" / "precious.txt"
    outside.parent.mkdir()
    outside.write_text("keep")
    w = rc.RunWorkspace(parent=str(tmp_path), blocker_dir=str(tmp_path / "blockers"))
    _plant_foreign(w.path, outside)
    ro = Path(w.path) / "ro" / "deeper"
    ro.mkdir(parents=True)
    (ro / "f").write_text("x")
    os.chmod(ro, 0o500)
    os.chmod(ro.parent, 0o500)
    report = w.cleanup()  # root runner: the helper path is the same fd-based removal
    assert report["clean"] and not os.path.lexists(w.path), report
    assert outside.read_text() == "keep"
    assert w.cleanup()["clean"]  # repeated cleanup is idempotent
    # A run root swapped for a symlink after creation is never deleted through.
    w2 = rc.RunWorkspace(parent=str(tmp_path), blocker_dir=str(tmp_path / "blockers2"))
    os.rmdir(w2.path)
    os.symlink(outside.parent, w2.path)
    report = w2.cleanup()
    assert report["clean"] is False and outside.read_text() == "keep", report
    with pytest.raises(rc.CleanupBlocked):
        rc.RunWorkspace(parent=str(tmp_path), blocker_dir=str(tmp_path / "blockers2"))


CRASH_DURING_CLEANUP = r"""
import os, sys
from core import run_cleanup as rc
w = rc.RunWorkspace(parent=sys.argv[1], blocker_dir=sys.argv[2])
for i in range(5):
    open(os.path.join(w.path, f"f{i}"), "w").write("x")
real = os.unlink
def crash(name, *a, **k):
    real(name, *a, **k)
    os._exit(9)                 # process dies in the middle of cleanup
os.unlink = crash
w.cleanup()
"""


@pytest.mark.parametrize("phase", ["during-cleanup", "during-initialization"])
def test_crash_leaves_the_runner_blocked_until_an_operator_clears_it(tmp_path, phase):
    parent, blockers = tmp_path / "runs", tmp_path / "blockers"
    parent.mkdir()
    code = CRASH_DURING_CLEANUP if phase == "during-cleanup" else (
        "import os, sys\nfrom core import run_cleanup as rc\n"
        "w = rc.RunWorkspace(parent=sys.argv[1], blocker_dir=sys.argv[2])\nos._exit(9)\n")
    res = subprocess.run([sys.executable, "-c", code, str(parent), str(blockers)], capture_output=True, text=True,
                         env={"PYTHONPATH": io.TRUSTED_CODE_ROOT, "PATH": "/usr/bin:/bin",
                              "PYTHONDONTWRITEBYTECODE": "1"})
    assert res.returncode == 9, res.stderr
    assert os.listdir(parent), "the crash left residue"
    with pytest.raises(rc.CleanupBlocked, match="crashed"):
        rc.RunWorkspace(parent=str(parent), blocker_dir=str(blockers))


def test_concurrent_runs_are_independent_and_each_cleaned(repo_factory, tmp_path):
    """Three concurrent runs of the same repair against ONE signer ledger: distinct run roots and
    cgroups, all cleaned and verified, and the signer signs the (repository, run, base, patch) once."""
    repo = repo_factory()
    files = {"calc.py": FIXED}
    prop = repo.proposal(files)
    kp, state, _, _ = sup.keys(repo.top)
    results, errors = [], []

    def one(delay):
        time.sleep(delay)  # staggered: later runs validate identities while earlier workers are live
        try:
            results.append(io.run_independent_attested_tests(
                repo=str(repo.repo), repository="o/r", run_id=5, base_sha=repo.base, proposal_paths=[str(prop)],
                signer_key_path=str(kp), signer_state_dir=str(state), key_custody="TEST_ONLY",
                blocker_dir=str(repo.top / "blockers"), work_parent=str(tmp_path)))
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)
    threads = [threading.Thread(target=one, args=(d,)) for d in (0, 0.4, 0.8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(300)
    assert not errors, errors
    assert len(results) == 3
    assert not [r for r in results if r.get("blocked_reason")], [r.get("blocked_reason") for r in results]
    paths = {r["cleanup"]["path"] for r in results}
    assert len(paths) == 3 and all(r["cleanup"]["clean"] for r in results), results
    assert sum("attestation" in r for r in results) == 1, [r.get("unknown_reason") for r in results]
    assert all("already signed" in r["unknown_reason"] for r in results if "attestation" not in r)
    assert os.listdir(tmp_path) == []
    assert os.listdir(repo.top / "blockers") == []


def _limits(monkeypatch, name, **over):
    monkeypatch.setattr(io, name, {**getattr(io, name), **over})


@pytest.mark.parametrize("scenario", ["pass", "fail", "unknown-white-box", "timeout", "worker-crash",
                                      "oracle-crash", "signer-crash", "partial-init"])
def test_cleanup_is_verified_after_every_outcome(repo_factory, monkeypatch, tmp_path, scenario):
    t_start = time.time()
    extra = {"tests/test_calc.py": "def test_x():\n    assert True\n"} if scenario == "unknown-white-box" else None
    repo = repo_factory(extra=extra)
    files = {"pass": {"calc.py": FIXED}, "fail": {"calc.py": BUGGY + "\n"},
             "timeout": {"calc.py": "import time\ndef add(a, b):\n    time.sleep(60)\n" + FIXED[FIXED.index("def div"):]},
             "worker-crash": {"calc.py": "import ctypes\nctypes.string_at(0)\n"}}.get(
        scenario, {"calc.py": FIXED})
    if scenario == "oracle-crash":
        _limits(monkeypatch, "ORACLE_LIMITS", memory_bytes=8 * 1024 * 1024)
    if scenario == "signer-crash":
        real = io.spawn_signer
        monkeypatch.setattr(io, "spawn_signer", lambda p, i, req, timeout=300: real(
            p, i, req, timeout) if req.get("preflight") else real(p, i, {**req, "run_id": "crash"}, timeout))
    if scenario == "partial-init":
        monkeypatch.setattr(io, "install_worker_files", lambda d: (_ for _ in ()).throw(RuntimeError("boom")))
    try:
        out, _, _ = sup.e2e(repo, files, work_parent=str(tmp_path), timeout=5)
    except RuntimeError:
        assert scenario == "partial-init"
        out = None
    if out is not None:
        assert out["cleanup"]["clean"] is True, out["cleanup"]
        if scenario == "pass":
            assert out["attestation"]["statement"]["status"] == "PASS"
        elif scenario == "fail":
            assert out["attestation"]["statement"]["status"] == "FAIL"
        else:
            assert "attestation" not in out, out
    assert os.listdir(tmp_path) == [], f"residue after {scenario}: {os.listdir(tmp_path)}"
    assert os.listdir(repo.top / "blockers") == []
    assert sup.uid_processes(sup.leased_since(t_start)) == ""
