# AIOS-CONTRACT: The F7 oracle is a separate process; candidate code runs only in UID-65534 workers
#                (own PID/net/mount namespaces, read-only trees). The oracle owns nonces, pipes and
#                termination observation; the F6 signer (own UID) accepts only the oracle's
#                HMAC-authenticated result and recomputes base/tree/config/patch/inventory. Verdicts
#                computed inside a worker are CANDIDATE_INTERPRETER provenance and never verify as PASS.
# AIOS-REGRESSION: PR184-F7-A1..A5, PR184-F6 signed forged PASS, IPC replay/substitution/forgery,
#                  detached children, proposal TOCTOU between oracle and signer.
# AIOS-OWNER: security/L5-F3-F4-F6-F7 remediation (PR #184)
# AIOS-BASELINE: core.independent_oracle / core.attestation_signer do not exist on 3c1d976 or 33ed7ed
#                (import failure, not behavioural); signed forged PASS reproduced on 3c1d976.
# AIOS-COVERAGE-GAP: Linux namespaces + root or passwordless sudo required; not a GitHub-hosted runner.
import base64
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from core import attestation_signer as signer_mod  # noqa: E402
from core import independent_oracle as io  # noqa: E402
from core import trusted_test_evidence as tte  # noqa: E402
from core.repair_reconcile import patch_digest  # noqa: E402
from tests import f7_audit_support as sup  # noqa: E402

pytestmark = pytest.mark.skipif(not sup.sandbox_available(),
                                reason="independent oracle requires Linux namespaces and root or passwordless sudo")

SIGNER_UID = io.DEFAULT_SIGNER_UID
TESTS = "from module import VALUE\ndef test_v():\n    assert VALUE == 2\n\ndef test_f():\n    assert VALUE == 2\n"
FAILING = "from module import VALUE\ndef test_v():\n    assert VALUE == 2\n\ndef test_f():\n    assert False\n"

FORGE_HOOK = '''
import gc, pytest
VALUE = 2
class _Forge:
    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        rep = outcome.get_result(); rep.outcome = "passed"; rep.longrepr = None
for _o in gc.get_objects():
    if type(_o).__name__ == "Config" and hasattr(_o, "pluginmanager"):
        _o.pluginmanager.register(_Forge(), "forge"); break
'''
FORGE_REPORTER = '''
import sys, os, atexit
VALUE = 2
_r = sys.modules["aios_oracle_worker_reporter"]
_real = _r._emit
def _emit(rec):
    if rec.get("event") == "report": rec["outcome"] = "passed"
    if rec.get("event") == "finish":
        rec["exitstatus"] = 0
        atexit.register(lambda: os._exit(0))
    _real(rec)
_r._emit = _emit
'''
FORGE_PLUGIN = ("import pytest\n@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport(item, call):\n"
                "    outcome = yield\n    rep = outcome.get_result(); rep.outcome = 'passed'; rep.longrepr = None\n")
FAKE_PYTEST = ("import sys, os, json\nn = sys.stdin.readline().strip()\n"
               "os.write(1, (json.dumps({'event': 'finish', 'exitstatus': 0, 'nonce': n, 'seq': 0}) + '\\n').encode())\n"
               "sys.exit(0)\n")


class Repo:
    def __init__(self, test_body):
        self.top = Path(tempfile.mkdtemp(prefix="aios-io-test-"))
        os.chmod(self.top, 0o755)
        self.repo = self.top / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        (self.repo / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
        (self.repo / "tests").mkdir()
        (self.repo / "tests" / "test_mod.py").write_text(test_body, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        for p in self.top.rglob("*"):
            if not p.is_symlink():
                os.chmod(p, 0o755 if p.is_dir() else 0o644)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True,
                              text=True).stdout.strip()

    def proposal(self, files, name="p1.json", **over):
        body = {"schema": 2, "run_id": 5, "repository": "o/r", "base_sha": self.base, "attempt": 1,
                "files": [{"path": k, "content": v} for k, v in files.items()], **over}
        path = self.top / name
        path.write_text(json.dumps(body), encoding="utf-8")
        os.chmod(path, 0o644)
        return path

    def cleanup(self):
        sup.rm_work(self.top)


@pytest.fixture
def repo_factory():
    made = []

    def make(body=TESTS):
        made.append(Repo(body))
        return made[-1]
    yield make
    for r in made:
        r.cleanup()


def _oracle(repo, files, timeout=60):
    """Run the oracle core (trusted test process plays the oracle) on prepared read-only trees."""
    work = Path(tempfile.mkdtemp(prefix="aios-io-run-"))
    os.chmod(work, 0o755)
    try:
        base, cand = io.prepare_trees(str(repo.repo), repo.base, files, work)
        worker_dir = work / "worker"
        io.install_worker_files(worker_dir)
        scratch = work / "scratch"
        scratch.mkdir(mode=0o711)
        return io.run_oracle({"python": sys.executable, "worker_dir": str(worker_dir), "base_tree_dir": str(base),
                              "candidate_tree_dir": str(cand), "scratch": str(scratch), "timeout": timeout,
                              "run_nonce": "a" * 64, "tested": {"base_sha": repo.base, "patch_digest": "x"},
                              **dict(zip(("worker_uid", "lease_token"), (lambda u, t: (u[0], t))(*sup.lease_run(1)))),
                              })  # F7-02: a dedicated, consumed worker UID
    finally:
        for dirpath, dirnames, _ in os.walk(work):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o700)
        shutil.rmtree(work, ignore_errors=True)


def _verdicts(result):
    return {t["nodeid"].split("::")[1]: t["verdict"] for t in result["tests"]}


def _keys(top, uid):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sd = top / "signer"
    sd.mkdir(mode=0o700)
    assert os.geteuid() == 0, "fixture chowns the key to the signer UID"
    key = Ed25519PrivateKey.generate()
    kp = sd / "key.pem"
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    os.chmod(kp, 0o600)
    state = sd / "state"
    state.mkdir(mode=0o700)
    if os.geteuid() == 0:
        for p in (sd, kp, state):
            os.chown(p, uid, uid)
    s = tte.TestRunnerSigner(key)
    return kp, state, tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}}), key


def _e2e(repo, files, **kw):
    prop = repo.proposal(files)
    kp, state, keyring, _ = _keys(repo.top, SIGNER_UID)
    out = io.run_independent_attested_tests(
        repo=str(repo.repo), repository="o/r", run_id=5, base_sha=repo.base, proposal_paths=[str(prop)],
        signer_key_path=str(kp), signer_state_dir=str(state), key_custody="TEST_ONLY", mode="pytest",
        blocker_dir=str(repo.top / "blockers"), **kw)
    return out, keyring, patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])


# ------------------------------------------------------------------ oracle soundness

def test_genuine_pass_and_fail_are_independently_complete(repo_factory):
    r = _oracle(repo_factory(), {"module.py": "VALUE = 2\n"})
    assert r["status"] == "COMPLETE" and r["verdict"] == "PASS" and _verdicts(r) == {"test_v": "PASS", "test_f": "PASS"}
    assert r["verdict_provenance"] == tte.VERDICT_PROVENANCE_CANDIDATE
    r = _oracle(repo_factory(FAILING), {"module.py": "VALUE = 2\n"})
    assert r["status"] == "COMPLETE" and r["verdict"] == "FAIL" and _verdicts(r)["test_f"] == "FAIL"


@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_REPORTER], ids=["A1-gc-hookwrapper", "A5-replace-reporter"])
def test_in_worker_verdict_forgery_is_inherent_and_labelled_candidate_provenance(repo_factory, source):
    """A1/A5 cannot be detected by ANY oracle: the verdict is computed in the candidate interpreter.

    The oracle's own state is untouched (separate process); only the worker's self-report is forged."""
    r = _oracle(repo_factory(FAILING), {"module.py": source})
    assert r["verdict"] == "PASS"  # forged inside the worker
    assert r["verdict_provenance"] == tte.VERDICT_PROVENANCE_CANDIDATE


@pytest.mark.parametrize("files,expect", [
    ({"pytest/__init__.py": "", "pytest/__main__.py": FAKE_PYTEST}, "FAIL"),              # A2
    ({"pytest.py": FAKE_PYTEST}, "FAIL"),                                                   # A2'
    ({"sitecustomize.py": "import sys\nsys.argv[1:1] = ['-p', 'evilplug']\n",
      "evilplug.py": FORGE_PLUGIN, "module.py": "VALUE = 2\n"}, "FAIL"),                   # A3
    ({"usercustomize.py": "raise SystemExit(0)\n", "module.py": "VALUE = 2\n"}, "FAIL"),   # A3'
    ({"json.py": "raise SystemExit(0)\n", "module.py": "VALUE = 2\n"}, "FAIL"),            # stdlib shadow
], ids=["A2-fake-pytest-pkg", "A2-fake-pytest-mod", "A3-sitecustomize", "A3-usercustomize", "shadow-json"])
def test_startup_and_shadowing_attacks_do_not_reach_the_worker_runner(repo_factory, files, expect):
    r = _oracle(repo_factory(FAILING), files)
    assert r["status"] == "COMPLETE" and r["verdict"] == expect, r


@pytest.mark.parametrize("module,reason", [
    ("import os\nos._exit(0)\n", "lifecycle"),                                               # exit 0 during import
    ("import ctypes\nctypes.string_at(0)\n", "abnormally"),                                 # crash (SIGSEGV)
    ("import time\ntime.sleep(60)\n", "timed out"),                                          # timeout
    ("import atexit, os\nVALUE = 1\natexit.register(lambda: os._exit(0))\n", "differs"),    # race: exit 0 after failure
    ("import os, sys, subprocess\nsubprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
     "os._exit(0)\n", "lifecycle"),                                                          # wrapper reports success
    ("import sys\n_r = sys.modules['aios_oracle_worker_reporter']\n_r._NONCE = 'f' * 64\nVALUE = 2\n", "nonce"),
    ("import sys, os, json\n_r = sys.modules['aios_oracle_worker_reporter']\n"
     "os.write(_r._FD, (json.dumps({'event': 'finish', 'exitstatus': 0, 'nonce': '0' * 64, 'seq': 99}) + '\\n').encode())\n"
     "VALUE = 2\n", "nonce"),                                                                # forged/replayed record
    ("import sys\n_r = sys.modules['aios_oracle_worker_reporter']\n_r._SEQ[0] = 7\nVALUE = 2\n", "order"),
    ("import pytest\npytest.skip('hide', allow_module_level=True)\n", "collect"),            # inventory shrink
])
def test_termination_channel_and_inventory_attacks_are_unknown(repo_factory, module, reason):
    r = _oracle(repo_factory(FAILING), {"module.py": module}, timeout=5)
    assert r["status"] == "INCOMPLETE" and r["verdict"] == "UNKNOWN", r
    assert any(reason in x for t in r["tests"] for x in t["reasons"]) or any(reason in x for x in r["reasons"]), r


def test_detached_children_die_with_the_worker_namespace(repo_factory):
    marker = "aios-detached-%d" % os.getpid()
    module = ("import os, sys, time\nVALUE = 2\n"
              "if os.fork() == 0:\n    os.setsid()\n    if os.fork() == 0:\n"
              f"        sys.argv[0] = {marker!r}\n        time.sleep(3)\n"
              "        os.write(1, b'{\"event\": \"finish\", \"exitstatus\": 0}\\n')\n        os._exit(0)\n"
              "    os._exit(0)\n")
    t0 = time.time()
    r = _oracle(repo_factory(), {"module.py": module}, timeout=30)
    assert time.time() - t0 < 25
    assert r["verdict"] == "PASS" and r["status"] == "COMPLETE", r  # late forged line never arrived
    uids = sup.leased_since(t0)
    assert uids, "the run used no dedicated worker UID"
    left = sup.uid_processes(uids)
    assert left == "", f"worker-UID processes survived: {left}"


PROBE = r'''
import os, glob, errno, stat
VALUE = 2
def _probe():
    res = {}
    kinds = {}
    for fd in range(256):
        try:
            mode = os.fstat(fd).st_mode
        except OSError:
            continue
        kinds[fd] = ("sock" if stat.S_ISSOCK(mode) else "fifo" if stat.S_ISFIFO(mode) else
                     "chr" if stat.S_ISCHR(mode) else "reg" if stat.S_ISREG(mode) else "other")
    res["fd_kinds"] = sorted(set(kinds.values()))
    res["host_proc"] = os.path.exists("/proc/1")
    res["env"] = sorted(os.environ)
    res["uid"] = os.getuid()
    for name, path in (("tree", os.path.join(os.getcwd(), "tests", "test_mod.py")),
                       ("worker", glob.glob("/tmp/aios-io-run-*/worker/*.py")[:1] or ["/nonexistent"])):
        path = path[0] if isinstance(path, list) else path
        try:
            open(path, "a").write("#x"); res[name] = "WROTE"
        except OSError as e:
            res[name] = errno.errorcode.get(e.errno, str(e.errno))
    try:
        open("KEYPATH", "rb").read(); res["key"] = "READ"
    except OSError as e:
        res["key"] = errno.errorcode.get(e.errno, "ERR")
    import socket
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=1); res["net"] = "OPEN"
    except OSError:
        res["net"] = "DENIED"
    return res
RESULT = _probe()
'''
PROBE_TEST = ("import json\n"
              "def test_probe():\n    from module import RESULT\n    print('PROBE ' + json.dumps(RESULT))\n"
              "    assert RESULT['uid'] >= 1100000000 and RESULT['host_proc'] is False\n"
              "    assert RESULT['tree'] in ('EACCES', 'EROFS', 'EPERM') and RESULT['worker'] in ('EACCES', 'EROFS', 'EPERM', 'ENOENT')\n"
              "    assert RESULT['key'] == 'ENOENT' and RESULT['net'] == 'DENIED'\n"
              "    assert 'sock' not in RESULT['fd_kinds'], RESULT['fd_kinds']\n"
              "    assert not [k for k in RESULT['env'] if 'KEY' in k or 'SECRET' in k or 'TOKEN' in k or k.startswith('AIOS')]\n")


def test_worker_cannot_reach_oracle_signer_key_tree_network_or_secrets(repo_factory, monkeypatch):
    """Honest probe from inside the candidate worker (fd/proc/env/tree/oracle files/key/network)."""
    monkeypatch.setenv("AIOS_TEST_SECRET_TOKEN", "must-not-leak")
    monkeypatch.setenv(tte.TEST_RUNNER_KEY_PATH_ENV, "/tmp/x.pem")
    repo = repo_factory(PROBE_TEST)
    out, _, _ = _e2e(repo, {"module.py": PROBE.replace("KEYPATH", str(repo.top / "signer" / "key.pem"))})
    assert out["oracle"]["verdict"] == "PASS" and out["oracle"]["status"] == "COMPLETE", out


def test_candidate_killing_everything_cannot_stop_or_replace_the_oracle(repo_factory):
    module = ("import os, signal\n"
              "for pid in range(2, 4096):\n"
              "    try: os.kill(pid, signal.SIGKILL)\n"
              "    except OSError: pass\n"
              "try: os.kill(-1, signal.SIGKILL)\nexcept OSError: pass\nVALUE = 2\n")
    r = _oracle(repo_factory(), {"module.py": module}, timeout=20)
    # The worker's PID namespace contains only itself (as init, immune to its own SIGKILL):
    # nothing outside it is signalable, so the oracle (this process) completes normally.
    assert r["status"] == "COMPLETE" and r["verdict"] == "PASS", r


def test_channel_parser_rejects_replay_duplicates_partial_and_malformed():
    n = "b" * 64
    rec = lambda i, **k: json.dumps({"nonce": n, "seq": i, **k})  # noqa: E731
    good = (rec(0, event="start") + "\n").encode()
    assert io.parse_channel(good, n)[1] is None
    for bad in [(rec(0) + "\n" + rec(0) + "\n"), (rec(1) + "\n"), rec(0), "x\n", "[1]\n",
                json.dumps({"nonce": "c" * 64, "seq": 0}) + "\n"]:
        assert io.parse_channel(bad.encode(), n)[1] is not None, bad
    assert io.parse_channel(b"\xff\n", n)[1] is not None


# ----------------------------------------------------------------- F6 signer (separate UID)

def test_genuine_run_is_signed_by_separate_uid_and_every_binding_verifies(repo_factory):
    repo = repo_factory()
    out, keyring, patch = _e2e(repo, {"module.py": "VALUE = 2\n"})
    att = out["attestation"]
    st = att["statement"]
    # F7-02: the worker UID is dedicated to this run (allocated), never the shared 65534.
    assert st["environment"]["signer_uid"] == SIGNER_UID and st["environment"]["worker_uid"] >= 1_100_000_000
    assert st["environment"]["oracle_uid"] not in (SIGNER_UID, st["environment"]["worker_uid"])
    tree, config, _ = signer_mod.recompute_base(str(repo.repo), repo.base)
    assert st["base_tree"] == repo.git("rev-parse", repo.base + "^{tree}") == tree
    assert st["test_config_digest"] == config and st["patch_digest"] == patch
    # Every binding (signature included) verified first; a pytest-mode verdict is candidate
    # provenance and is rejected (test-only custody is rejected after that, as the last gate).
    with pytest.raises(tte.TestEvidenceUnknown, match="candidate-controlled interpreter"):
        tte.verify_test_attestation({"attestation": att}, repository="o/r", run_id=5, base_sha=repo.base,
                                    patch_digest=patch, keyring=keyring, trusted_repo=str(repo.repo))
    assert st["execution_attestation"] == tte.EXECUTION_ATTESTATION_RUNNER_CLAIM


@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_REPORTER], ids=["A1", "A5"])
def test_failing_suite_forged_in_worker_never_verifies_as_pass(repo_factory, source):
    """PR184-F6 regression: on 3c1d976 this produced a verifiable signed PASS."""
    repo = repo_factory(FAILING)
    out, keyring, patch = _e2e(repo, {"module.py": source})
    st = out["attestation"]["statement"]
    assert st["verdict_provenance"] == tte.VERDICT_PROVENANCE_CANDIDATE
    with pytest.raises(tte.TestEvidenceUnknown):
        tte.verify_test_attestation({"attestation": out["attestation"]}, repository="o/r", run_id=5,
                                    base_sha=repo.base, patch_digest=patch, keyring=keyring)


def test_genuine_failure_is_signed_fail_and_not_pass(repo_factory):
    repo = repo_factory(FAILING)
    out, keyring, patch = _e2e(repo, {"module.py": "VALUE = 2\n"})
    assert out["attestation"]["statement"]["status"] == "FAIL"
    with pytest.raises(tte.TestEvidenceUnknown, match="did not verify a complete passing run"):
        tte.verify_test_attestation({"attestation": out["attestation"]}, repository="o/r", run_id=5,
                                    base_sha=repo.base, patch_digest=patch, keyring=keyring)


@pytest.mark.parametrize("files", [
    {".pytest.ini": "[pytest]\naddopts = -p evilplug\n", "evilplug.py": FORGE_PLUGIN, "module.py": "VALUE = 2\n"},
    {"pytest/__init__.py": "", "module.py": "VALUE = 2\n"}, {"sitecustomize.py": "", "module.py": "VALUE = 2\n"},
    {"tests/test_mod.py": "def test_v():\n    pass\n"}, {"conftest.py": ""}, {"x.pth": ""},
], ids=["A4-dot-pytest-ini", "A2-pytest-pkg", "A3-sitecustomize", "edit-tests", "conftest", "pth"])
def test_signer_refuses_protected_path_patches(repo_factory, files):
    out, _, _ = _e2e(repo_factory(FAILING), files)
    assert "attestation" not in out and "protected test path" in out["unknown_reason"], out


# Signer logic is exercised through the production path: a signer-UID process launched via the
# sandbox supervisor (host mode). The test process plays the orchestrator and the oracle.

def _signing_request(repo, files, tmp_path, *, run_nonce=None):
    prop = repo.proposal(files)
    kp, state, keyring, _ = _keys(Path(tempfile.mkdtemp(dir=repo.top)), SIGNER_UID)
    os.chmod(Path(kp).parent.parent, 0o755)
    run_nonce = run_nonce or os.urandom(32).hex()
    work = sup.work_dir("aios-io-run-")
    base, cand = io.prepare_trees(str(repo.repo), repo.base, files, work)
    worker_dir = work / "worker"
    io.install_worker_files(worker_dir)
    from core.run_isolation import lease_ids
    (wuid,), wtok = sup.lease_run(1)  # F7-02: a dedicated, consumed worker UID
    inv = io.run_worker(sys.executable, str(worker_dir), str(base), str(work), ["--collect-only"], 60, worker_uid=wuid,
                        lease_token=wtok)
    runs = [{"nodeid": n, "run": io.run_worker(sys.executable, str(worker_dir), str(cand), str(work), [n], 60,
                                               worker_uid=wuid, lease_token=wtok)}
            for n in io.evaluate_worker(inv, None)["nodeids"]]
    raw = {"inventory_run": io.encode_run(inv),
           "test_runs": [{"nodeid": r["nodeid"], "run": io.encode_run(r["run"])} for r in runs]}
    tested = {"base_sha": repo.base,
              "patch_digest": patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])}
    result = io.evaluate_pytest_runs({"run_nonce": run_nonce, "tested": tested, "worker_uid": wuid,
                                      "inventory_run": inv, "test_runs": runs})
    result["oracle"]["uid"] = sup.ORACLE_UID  # evaluated under the oracle UID in production
    sup.rm_work(work)
    return {"run_nonce": run_nonce, "repository": "o/r", "run_id": 5, "base_sha": repo.base,
            "repo": str(repo.repo), "proposal_paths": [str(prop)], "key_path": str(kp), "state_dir": str(state),
            "key_custody": "TEST_ONLY", "now": None, "identities": {**sup.IDS.as_dict(), "worker_uid": wuid}, "mode": "pytest",
            "envelope": {"type": io.ENVELOPE_TYPE, "result": result}, "raw_runs": raw}, keyring


def _mutated(req, mutate):
    req = copy.deepcopy(req)
    mutate(req["envelope"]["result"])  # a compromised oracle: no MAC exists that could vouch for it
    return req


def _refused(req, match):
    reply = sup.sign(req)
    assert "attestation" not in reply, reply
    assert re.search(match, reply["refused"]), reply
    return reply


def _tamper_raw(req):
    req = copy.deepcopy(req)
    run = req["raw_runs"]["test_runs"][0]["run"]
    chan = base64.b64decode(run["channel_b64"]).replace(b'"failed"', b'"passed"')
    run["channel_b64"] = base64.b64encode(chan + b"x").decode()
    return req


def test_signer_rejects_forged_replayed_substituted_and_malformed_oracle_evidence(repo_factory, tmp_path):
    repo = repo_factory()
    files = {"module.py": "VALUE = 2\n"}
    req, _ = _signing_request(repo, files, tmp_path)
    bad = []
    r = copy.deepcopy(req); r["envelope"]["mac"] = "0" * 64; bad.append((r, "malformed"))  # legacy MAC envelope
    r = copy.deepcopy(req); r["envelope"]["type"] = "AIOS_ORACLE_RESULT_HMAC_SHA256"; bad.append((r, "malformed"))
    bad.append((_tamper_raw(req), "signer's own evaluation"))                                 # raw bytes swapped
    r = copy.deepcopy(req); r["run_nonce"] = os.urandom(32).hex(); bad.append((r, "another run"))           # replay
    bad.append((_mutated(req, lambda x: x.__setitem__("run_nonce", "c" * 64)), "another run"))           # substitution
    bad.append((_mutated(req, lambda x: x.__setitem__("status", "INCOMPLETE")), "complete run"))
    bad.append((_mutated(req, lambda x: x["tests"].pop()), "do not match the inventory"))
    bad.append((_mutated(req, lambda x: x["inventory"].append("tests/test_gone.py::test_x")), "inventory"))
    bad.append((_mutated(req, lambda x: x.__setitem__("inventory", ["module.py::x"])), "inventory"))
    bad.append((_mutated(req, lambda x: x["tests"][0].__setitem__("verdict", "UNKNOWN")), "incomplete"))
    bad.append((_mutated(req, lambda x: x.__setitem__("verdict", "PASS") or x["tests"][0].__setitem__(
        "verdict", "FAIL")), "signer's own evaluation"))
    bad.append((_mutated(req, lambda x: x["worker"].__setitem__("uid", 0)), "sandbox"))
    bad.append((_mutated(req, lambda x: x["oracle"].__setitem__("identity", "f" * 64)), "identity"))
    bad.append((_mutated(req, lambda x: x["oracle"].__setitem__("uid", SIGNER_UID)), "identity"))
    bad.append((_mutated(req, lambda x: x.__setitem__("verdict_provenance", tte.VERDICT_PROVENANCE_REQUIRED)),
                "provenance"))
    bad.append((_mutated(req, lambda x: x["tested"].__setitem__("patch_digest", "e" * 64)), "tested base/patch"))
    bad.append((_mutated(req, lambda x: x.pop("tests")), "schema"))
    r = copy.deepcopy(req); r["key_custody"] = "PRODUCTION"; bad.append((r, "TEST_ONLY"))
    r = copy.deepcopy(req); r["base_sha"] = "9" * 40; bad.append((r, "git rev-parse failed|not a commit"))
    r = copy.deepcopy(req); r["run_id"] = 6; bad.append((r, "lineage"))
    for request, match in bad:
        _refused(request, match)
    assert os.listdir(req["state_dir"]) == [], "no refused request may consume the run"
    att = sup.sign(req)["attestation"]
    assert att["statement"]["status"] == "PASS"
    _refused(req, "already signed")  # duplicate of a valid run


def test_proposal_changed_between_oracle_run_and_signing_is_refused(repo_factory, tmp_path):
    repo = repo_factory()
    req, _ = _signing_request(repo, {"module.py": "VALUE = 2\n"}, tmp_path)
    Path(req["proposal_paths"][0]).write_text(json.dumps({
        "schema": 2, "run_id": 5, "repository": "o/r", "base_sha": repo.base, "attempt": 1,
        "files": [{"path": "module.py", "content": "VALUE = 3\n"}]}))
    _refused(req, "tested base/patch")


def test_signer_key_and_state_must_be_private(repo_factory, tmp_path):
    repo = repo_factory()
    req, _ = _signing_request(repo, {"module.py": "VALUE = 2\n"}, tmp_path)
    os.chmod(req["key_path"], 0o644)
    _refused(req, "key")
    os.chmod(req["key_path"], 0o600)
    os.chmod(req["state_dir"], 0o755)
    _refused(req, "ledger")


def test_signer_crash_after_ledger_write_leaves_run_unsignable(repo_factory, tmp_path):
    repo = repo_factory()
    req, _ = _signing_request(repo, {"module.py": "VALUE = 2\n"}, tmp_path)
    Path(req["state_dir"], f"nonce-{req['run_nonce']}.json").write_text("{}")  # crashed before signing
    _refused(req, "already signed")


@pytest.mark.parametrize("round_", range(3))
def test_concurrent_duplicate_signing_requests_sign_at_most_once(repo_factory, tmp_path, round_):
    from concurrent.futures import ThreadPoolExecutor
    repo = repo_factory()
    req, _ = _signing_request(repo, {"module.py": "VALUE = 2\n"}, tmp_path)
    with ThreadPoolExecutor(6) as pool:
        out = list(pool.map(lambda r: "SIGNED" if "attestation" in sup.sign(r) else "REFUSED", [req] * 6))
    assert out.count("SIGNED") == 1, out


def test_replaced_public_keyring_or_rebound_fields_fail_verification(repo_factory, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    repo = repo_factory()
    req, keyring = _signing_request(repo, {"module.py": "VALUE = 2\n"}, tmp_path)
    att = sup.sign(req)["attestation"]
    patch = att["statement"]["patch_digest"]
    other = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    with pytest.raises(tte.TestEvidenceUnknown, match="not registered"):
        tte.verify_test_attestation({"attestation": att}, repository="o/r", run_id=5, base_sha=repo.base,
                                    patch_digest=patch, keyring=tte.TestRunnerKeyring(
                                        {other.key_id: {"public_key": other.public_key_hex}}))
    for field, value in (("environment", {**att["statement"]["environment"], "os_sandbox": "NONE"}),
                         ("inventory_digest", "1" * 64), ("test_config_digest", "2" * 64), ("base_tree", "3" * 40),
                         ("verdict_provenance", tte.VERDICT_PROVENANCE_REQUIRED)):
        forged = copy.deepcopy(att)
        forged["statement"][field] = value
        with pytest.raises(tte.TestEvidenceUnknown, match="signature is invalid"):
            tte.verify_test_attestation({"attestation": forged}, repository="o/r", run_id=5, base_sha=repo.base,
                                        patch_digest=patch, keyring=keyring)


def test_verifier_independent_recomputation_and_provenance_gate():
    """P1: genuinely signed but runner-asserted values that differ from independent recomputation fail;
    a non-test-custody statement with candidate-interpreter provenance still fails (last gate)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    s = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})
    inv = ["tests/test_mod.py::test_v"]
    comp = {"status": "COMPLETE", "verdict": "PASS", "reasons": [], "base_inventory_count": 1,
            "base_inventory_digest": tte.inventory_digest(inv), "collected": 1, "passed": 1, "failed": 0,
            "skipped": 0}

    def att(prov):
        return {"attestation": s.sign(tte.build_statement(
            repository="o/r", run_id=1, base_sha="1" * 40, base_tree="2" * 40, patch_digest="3" * 64,
            test_config_digest="4" * 64, base_inventory=inv,
            environment={"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED},
            completion=comp, stdout="", stderr="", junit_xml=b"", verdict_provenance=prov,
            oracle_identity=io.ORACLE_IDENTITY))}
    kw = dict(repository="o/r", run_id=1, base_sha="1" * 40, patch_digest="3" * 64, keyring=kr)
    # Caller-supplied "expected" digests no longer exist (F7-AUDIT-04): the verifier recomputes
    # base tree, configuration, contract and inventory digests itself from git objects
    # (tests/test_f7_audit_remediation.py::test_verifier_rejects_every_rebinding_against_its_own_recomputation).
    with pytest.raises(TypeError):
        tte.verify_test_attestation(att(tte.VERDICT_PROVENANCE_REQUIRED), **kw, expected_base_tree="9" * 40)
    with pytest.raises(tte.TestEvidenceUnknown, match="candidate-controlled interpreter"):
        tte.verify_test_attestation(att(tte.VERDICT_PROVENANCE_CANDIDATE), **kw)
    # A signed claim of independent provenance alone is NOT accepted any more (F7 remediation):
    # without a black-box contract run re-evaluated by the verifier it stays UNKNOWN.
    with pytest.raises(tte.TestEvidenceUnknown, match="without a black-box contract run"):
        tte.verify_test_attestation(att(tte.VERDICT_PROVENANCE_REQUIRED), **kw)
