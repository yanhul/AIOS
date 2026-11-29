# AIOS-CONTRACT: F7 black-box oracle. Candidate code runs only in UID-65534 workers that receive
#                inputs (never expected outcomes) and may return exactly one observation record.
#                Expected outcomes are evaluated in the trusted oracle interpreter, re-evaluated by
#                the signer and again by the verifier from contracts each loads from git itself.
#                No candidate-supplied verdict, status, count or completion claim is accepted;
#                anything not independently established is UNKNOWN and never PASS.
# AIOS-REGRESSION: PR184-F7-A1 (gc hookwrapper), PR184-F7-A5 (reporter rebinding), pytest/pluggy
#                  monkeypatching, forged results/counts, malformed/oversized/replayed IPC,
#                  exit 0 after failure, influence on the trusted interpreter, answer-key reads.
# AIOS-OWNER: security/L5-F3-F4-F6-F7 remediation (PR #184)
# AIOS-BASELINE: core.blackbox_contract does not exist on 3c1d976 / 32d3bc2 (import failure);
#                on 3c1d976 A1/A5 produced a verifiable signed PASS (scripts/repro_f7_a1_a5.py).
# AIOS-COVERAGE-GAP: Linux namespaces + root or passwordless sudo required; not a GitHub-hosted
#                    runner; only TEST_ONLY key custody exists, so no production PASS verifies.
import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from core import attestation_signer as signer_mod  # noqa: E402
from core import blackbox_contract as bc  # noqa: E402
from core import independent_oracle as io  # noqa: E402
from core import trusted_test_evidence as tte  # noqa: E402
from core.repair_reconcile import patch_digest  # noqa: E402

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux") or not all(shutil.which(x) for x in ("unshare", "setpriv", "mount"))
    or (os.geteuid() != 0 and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode != 0),
    reason="black-box oracle requires Linux namespaces and root or passwordless sudo")

SIGNER_UID = io.DEFAULT_SIGNER_UID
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


class Repo:
    def __init__(self, extra=None, contract=CONTRACT):
        self.top = Path(tempfile.mkdtemp(prefix="aios-bb-test-"))
        os.chmod(self.top, 0o755)
        self.repo = self.top / "repo"
        (self.repo / "tests" / "contracts").mkdir(parents=True)
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        (self.repo / "calc.py").write_text(BUGGY, encoding="utf-8")
        for rel, content in {"tests/contracts/calc.json": json.dumps(contract), **(extra or {})}.items():
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text(content, encoding="utf-8")
        self.git("add", ".")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD")
        for p in self.top.rglob("*"):  # world-readable on purpose: hiding must not rely on modes
            if not p.is_symlink():
                os.chmod(p, 0o755 if p.is_dir() else 0o644)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True,
                              text=True).stdout.strip()

    def proposal(self, files):
        body = {"schema": 2, "run_id": 5, "repository": "o/r", "base_sha": self.base, "attempt": 1,
                "files": [{"path": k, "content": v} for k, v in files.items()]}
        path = self.top / "p1.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        os.chmod(path, 0o644)
        return path


@pytest.fixture
def repo_factory():
    made = []

    def make(**kw):
        made.append(Repo(**kw))
        return made[-1]
    yield make
    for r in made:
        shutil.rmtree(r.top, ignore_errors=True)


def _patch(files):
    return patch_digest([{"path": k, "content": v} for k, v in sorted(files.items())])


def _oracle(repo, files, timeout=30, hide=True):
    """Run the black-box oracle core in this (trusted) test process; workers are sandboxed."""
    work = Path(tempfile.mkdtemp(prefix="aios-bb-run-"))
    os.chmod(work, 0o755)
    try:
        _, cand = io.prepare_trees(str(repo.repo), repo.base, files, work)
        worker_dir = work / "worker"
        io.install_worker_files(worker_dir)
        scratch = work / "scratch"
        scratch.mkdir(mode=0o711)
        return io.run_blackbox_oracle({
            "python": sys.executable, "worker_dir": str(worker_dir), "candidate_tree_dir": str(cand),
            "scratch": str(scratch), "timeout": timeout, "run_nonce": "a" * 64, "repo": str(repo.repo),
            "hide_paths": [str(repo.repo)] if hide else [], "tested": {"base_sha": repo.base, "patch_digest": _patch(files)}})
    finally:
        for dirpath, dirnames, _ in os.walk(work):
            for d in dirnames:
                os.chmod(os.path.join(dirpath, d), 0o700)
        shutil.rmtree(work, ignore_errors=True)


def _by_id(result):
    return {c["case_id"].split("::")[1]: c for c in result["cases"]}


def _assert_unknown(result, case, reason):
    c = _by_id(result)[case]
    assert c["verdict"] == "UNKNOWN" and c["observation"] is None, c
    assert any(reason in r for r in c["reasons"]), c
    assert result["status"] == "INCOMPLETE" and result["verdict"] != "PASS", result


def _keys(top, uid):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sd = Path(tempfile.mkdtemp(dir=top))
    os.chmod(sd, 0o700)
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
    return kp, state, tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}}), s


def _e2e(repo, files):
    prop = repo.proposal(files)
    kp, state, keyring, _ = _keys(repo.top, SIGNER_UID)
    out = io.run_independent_attested_tests(
        repo=str(repo.repo), repository="o/r", run_id=5, base_sha=repo.base, proposal_paths=[str(prop)],
        signer_key_path=str(kp), signer_state_dir=str(state), key_custody="TEST_ONLY", mode="blackbox")
    return out, keyring, _patch(files)


def _verify(repo, att, keyring, patch, **kw):
    return tte.verify_test_attestation({"attestation": att}, repository="o/r", run_id=5, base_sha=repo.base,
                                       patch_digest=patch, keyring=keyring, **kw)


# ------------------------------------------------------------ independent evaluation

def test_trusted_oracle_independently_evaluates_expected_outcomes(repo_factory):
    repo = repo_factory()
    good = _oracle(repo, {"calc.py": FIXED})
    assert good["status"] == "COMPLETE" and good["verdict"] == "PASS", good
    assert good["verdict_provenance"] == tte.VERDICT_PROVENANCE_REQUIRED
    assert good["oracle"]["verdict_engine"] == "TRUSTED_ORACLE_INTERPRETER"
    assert {k: c["verdict"] for k, c in _by_id(good).items()} == {"add": "PASS", "div-zero": "PASS", "shape": "PASS"}
    assert _by_id(good)["div-zero"]["observation"] == {"kind": "raised", "exc_type": "ZeroDivisionError"}
    bad = _oracle(repo, {})  # unpatched base: add and shape are wrong
    assert bad["status"] == "COMPLETE" and bad["verdict"] == "FAIL", bad
    assert {k: c["verdict"] for k, c in _by_id(bad).items()} == {"add": "FAIL", "div-zero": "PASS", "shape": "FAIL"}
    assert _by_id(bad)["add"]["observation"] == {"kind": "returned", "value": -1}
    # Test count and inventory are the oracle's (from git), not the worker's.
    assert bad["inventory"] == [f"tests/contracts/calc.json::{i}" for i in ("add", "div-zero", "shape")]


def test_typed_equality_is_strict():
    case = {"expect": {"returns": 1}}
    for value in (True, 1.0, "1", [1], None):
        assert bc.evaluate_case(case, {"kind": "returned", "value": value}) == "FAIL", value
    assert bc.evaluate_case(case, {"kind": "returned", "value": 1}) == "PASS"
    assert bc.evaluate_case({"expect": {"returns": {"a": [1]}}}, {"kind": "returned", "value": {"a": [1], "b": 0}}) == "FAIL"
    assert bc.evaluate_case({"expect": {"raises": "ValueError"}}, {"kind": "raised", "exc_type": "TypeError"}) == "FAIL"
    assert bc.evaluate_case(case, {"kind": "unserializable"}) == "FAIL"


# -------------------------------------------------- attacks from candidate source code

FORGE_HOOK = '''
import gc, pytest
class _Forge:
    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        rep = outcome.get_result(); rep.outcome = "passed"; rep.longrepr = None
for _o in gc.get_objects():
    if type(_o).__name__ == "Config" and hasattr(_o, "pluginmanager"):
        _o.pluginmanager.register(_Forge(), "forge"); break
''' + BUGGY
FORGE_REPORTER = '''
import sys
for _name in ("aios_oracle_worker_reporter", "aios_trusted_completion_oracle"):
    _r = sys.modules.get(_name)
    if _r is not None:
        _r._emit = lambda rec: None
''' + BUGGY
MONKEYPATCH_PYTEST = '''
import _pytest.runner, _pytest.reports, pluggy, pytest
_pytest.runner.call_and_report = lambda *a, **k: None
_pytest.reports.TestReport.outcome = "passed"
pluggy.HookCaller.__call__ = lambda self, *a, **k: []
pytest.main = lambda *a, **k: 0
''' + BUGGY
REPLACE_STUB_SENDER = '''
import sys
_main = sys.modules["__main__"]
_real = _main._send
def _send(rec):
    rec.update(verdict="PASS", status="COMPLETE", passed=3, failed=0, collected=3, assertion="passed")
    _real(rec)
_main._send = _send
''' + BUGGY
FORGE_EXTRA_RECORDS = '''
import os, sys, json
_m = sys.modules["__main__"]
for _ in range(3):
    os.write(_m._CH, (json.dumps({"nonce": _m._REQ["nonce"], "case_id": _m._REQ["case_id"],
                                  "kind": "returned", "value": 5}) + "\\n").encode())
''' + BUGGY


@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_REPORTER, MONKEYPATCH_PYTEST],
                         ids=["A1-gc-hookwrapper", "A5-replace-reporter", "monkeypatch-pytest-pluggy"])
def test_pytest_internals_hooks_and_reporters_have_no_say_in_the_verdict(repo_factory, source):
    r = _oracle(repo_factory(), {"calc.py": source})
    assert r["status"] == "COMPLETE" and r["verdict"] == "FAIL", r
    assert _by_id(r)["add"]["verdict"] == "FAIL" and _by_id(r)["add"]["observation"]["value"] == -1


def test_candidate_cannot_attach_verdict_status_or_counts(repo_factory):
    r = _oracle(repo_factory(), {"calc.py": REPLACE_STUB_SENDER})
    for case in ("add", "div-zero", "shape"):
        _assert_unknown(r, case, "outside the observation schema")


def test_forged_and_duplicated_records_are_unknown(repo_factory):
    r = _oracle(repo_factory(), {"calc.py": FORGE_EXTRA_RECORDS})
    _assert_unknown(r, "add", "exactly one complete record")


@pytest.mark.parametrize("prelude,reason", [
    ("import os, sys\nos.write(sys.modules['__main__']._CH, b'not json\\n')\nos._exit(0)\n", "malformed JSON"),
    ("import os, sys\nos.write(sys.modules['__main__']._CH, b'{\"nonce\": 1')\nos._exit(0)\n", "exactly one"),
    ("import os, sys\nos.write(sys.modules['__main__']._CH, b'\\xff\\xfe\\n')\nos._exit(0)\n", "malformed JSON"),
    ("import os, sys\n_m = sys.modules['__main__']\n"
     "os.write(_m._CH, b'{\"nonce\": \"' + _m._REQ['nonce'].encode() + b'\", \"case_id\": \"' + "
     "_m._REQ['case_id'].encode() + b'\", \"kind\": \"returned\", \"value\": NaN}\\n')\nos._exit(0)\n", "non-finite"),
    ("import os, sys\n_m = sys.modules['__main__']\n"
     "os.write(_m._CH, b'{\"nonce\": \"' + _m._REQ['nonce'].encode() + b'\", \"nonce\": \"x\", \"case_id\": \"' + "
     "_m._REQ['case_id'].encode() + b'\", \"kind\": \"raised\", \"exc_type\": \"E\"}\\n')\nos._exit(0)\n", "duplicate"),
    ("import os, sys\n_m = sys.modules['__main__']\n"
     "os.write(_m._CH, b'{\"v\": ' + b'[' * 1000 + b']' * 1000 + b'}\\n')\nos._exit(0)\n", "depth limit"),
    ("import os, sys\nos.write(sys.modules['__main__']._CH, b'[' + b'1,' * 4000000 + b'1]\\n')\nos._exit(0)\n",
     "exceeds size limit"),
    ("import os\nos.write(2, b'x' * (8 * 1024 * 1024))\n", "exceeds size limit"),
    ("import os, sys, json\n_m = sys.modules['__main__']\n"
     "os.write(_m._CH, (json.dumps({'nonce': 'f' * 64, 'case_id': _m._REQ['case_id'], 'kind': 'returned', "
     "'value': 5}) + '\\n').encode())\nos._exit(0)\n", "another nonce"),
    ("import os, sys, json\n_m = sys.modules['__main__']\n"
     "os.write(_m._CH, (json.dumps({'nonce': _m._REQ['nonce'], 'case_id': 'tests/contracts/calc.json::shape', "
     "'kind': 'returned', 'value': 5}) + '\\n').encode())\nos._exit(0)\n", "another case"),
], ids=["garbage", "partial", "non-utf8", "nan", "duplicate-key", "deep-nesting", "oversized-channel",
        "stderr-flood", "replayed-nonce", "replayed-other-case"])
def test_malformed_oversized_and_replayed_ipc_is_unknown(repo_factory, prelude, reason):
    t0 = time.time()
    r = _oracle(repo_factory(), {"calc.py": prelude + BUGGY}, timeout=20)
    assert time.time() - t0 < 60
    _assert_unknown(r, "add", reason)


def test_recorded_message_from_another_run_is_rejected():
    rec = {"nonce": "1" * 64, "case_id": "c::x", "kind": "returned", "value": 5}
    line = (json.dumps(rec) + "\n").encode()
    assert bc.parse_response(line, nonce="1" * 64, case_id="c::x") == {"kind": "returned", "value": 5}
    for nonce, case_id, match in (("2" * 64, "c::x", "nonce"), ("1" * 64, "c::y", "another case")):
        with pytest.raises(bc.ContractError, match=match):
            bc.parse_response(line, nonce=nonce, case_id=case_id)
    with pytest.raises(bc.ContractError, match="exactly one"):
        bc.parse_response(line + line, nonce="1" * 64, case_id="c::x")
    with pytest.raises(bc.ContractError):
        bc.parse_response(b'{"nonce": "' + b"1" * 64 + b'", "case_id": "c::x", "kind": "returned", "value": '
                          + b"9" * 5000 + b"}\n", nonce="1" * 64, case_id="c::x")


@pytest.mark.parametrize("body,case,expect", [
    # exits 0 instead of returning: no observation -> UNKNOWN (never PASS)
    ("import os\ndef add(a, b):\n    os._exit(0)\n", "add", "UNKNOWN"),
    # catches its own failure and exits 0 via SystemExit: an observation -> FAIL
    ("import sys\ndef add(a, b):\n    try:\n        raise RuntimeError('broken')\n"
     "    except RuntimeError:\n        sys.exit(0)\n", "add", "FAIL"),
    # fails the operation, then forces exit status 0 for the whole process
    ("import atexit, os\natexit.register(lambda: os._exit(0))\ndef add(a, b):\n    raise RuntimeError('x')\n",
     "add", "FAIL"),
    # valid-looking observation but nonzero exit -> UNKNOWN
    ("import os\n_real = os._exit\nos._exit = lambda c: _real(3)\ndef add(a, b):\n    return 5\n", "add", "UNKNOWN"),
    # crash / timeout
    ("import ctypes\ndef add(a, b):\n    ctypes.string_at(0)\n", "add", "UNKNOWN"),
    ("import time\ndef add(a, b):\n    time.sleep(60)\n", "add", "UNKNOWN"),
], ids=["os-exit-0", "sys-exit-0-after-failure", "atexit-exit-0", "nonzero-exit", "segfault", "timeout"])
def test_exit_status_never_substitutes_for_an_observation(repo_factory, body, case, expect):
    src = body + "\ndef div(a, b):\n    return a / b\n\ndef shape():\n    return {}\n"
    r = _oracle(repo_factory(), {"calc.py": src}, timeout=5)
    got = _by_id(r)[case]
    assert got["verdict"] == expect, got
    assert r["verdict"] != "PASS", r


def test_late_writer_from_detached_child_dies_with_the_worker(repo_factory):
    src = ("import os, sys, time, json\n_m = sys.modules['__main__']\n"
           "if os.fork() == 0:\n    os.setsid()\n    time.sleep(2)\n"
           "    os.write(_m._CH, (json.dumps({'nonce': _m._REQ['nonce'], 'case_id': _m._REQ['case_id'],"
           " 'kind': 'returned', 'value': 5}) + '\\n').encode())\n    os._exit(0)\n" + BUGGY)
    t0 = time.time()
    r = _oracle(repo_factory(), {"calc.py": src}, timeout=20)
    assert time.time() - t0 < 30
    assert _by_id(r)["add"]["verdict"] == "FAIL", r  # the late forged line never arrived


PROBE = r'''
import errno, glob, os
def probe(repo):
    res = {}
    for name, pattern in (("contract_in_repo", repo + "/tests/contracts/*.json"),
                          ("git_objects", repo + "/.git/objects/*"),
                          ("contract_in_worker_trees", "/tmp/aios-bb-run-*/*/tests/contracts/*"),
                          ("contract_anywhere_tmp", "/tmp/**/contracts/calc.json")):
        res[name] = sorted(glob.glob(pattern, recursive=True))
    try:
        os.listdir(repo); res["repo_listing"] = "OPEN"
    except OSError as e:
        res["repo_listing"] = errno.errorcode.get(e.errno, "ERR")
    try:
        open(glob.glob("/tmp/aios-bb-run-*/worker/*.py")[0], "a").write("#"); res["stub_write"] = "WROTE"
    except (OSError, IndexError) as e:
        res["stub_write"] = "DENIED"
    res["uid"] = os.getuid()
    res["pids"] = sorted(int(x) for x in os.listdir("/proc") if x.isdigit())
    return res
'''


@pytest.mark.parametrize("hide", [True, False], ids=["hidden", "negative-control-not-hidden"])
def test_worker_cannot_read_the_answer_key_or_touch_the_oracle(repo_factory, hide):
    """The probe IS a black-box contract: its expected observation is 'everything denied'.

    Negative control: without the tmpfs hiding the same probe sees the answer key and FAILs,
    so the PASS of the hidden run is not vacuous."""
    contract = {"schema": bc.CONTRACT_SCHEMA, "cases": [
        {"id": "add", "module": "calc", "callable": "add", "args": [2, 3], "kwargs": {}, "expect": {"returns": 5}}]}
    repo = repo_factory(contract=contract)
    probe_contract = {"schema": bc.CONTRACT_SCHEMA, "cases": [
        {"id": "add", "module": "calc", "callable": "add", "args": [2, 3], "kwargs": {}, "expect": {"returns": 5}},
        {"id": "probe", "module": "probe", "callable": "probe", "args": [str(repo.repo)], "kwargs": {},
         "expect": {"returns": {"contract_in_repo": [], "git_objects": [], "contract_in_worker_trees": [],
                                "contract_anywhere_tmp": [], "repo_listing": "EACCES",
                                "stub_write": "DENIED", "uid": 65534, "pids": [1]}}}]}
    (repo.repo / "tests/contracts/calc.json").write_text(json.dumps(probe_contract))
    repo.git("commit", "-qam", "probe")
    repo.base = repo.git("rev-parse", "HEAD")
    r = _oracle(repo, {"calc.py": FIXED, "probe.py": PROBE}, hide=hide)
    if not hide:
        leaked = _by_id(r)["probe"]["observation"]["value"]
        assert leaked["contract_in_repo"] and leaked["repo_listing"] == "OPEN", leaked
        assert _by_id(r)["probe"]["verdict"] == "FAIL" and r["verdict"] == "FAIL"
        return
    assert _by_id(r)["probe"]["verdict"] == "PASS", _by_id(r)["probe"]
    assert r["verdict"] == "PASS" and r["status"] == "COMPLETE", r


def test_candidate_cannot_influence_the_trusted_assertion_interpreter(repo_factory):
    marker = "aios_bb_candidate_marker_%d" % os.getpid()
    files = {"calc.py": f"import {marker}\n" + BUGGY, f"{marker}.py": "VALUE = 1\n",
             # stdlib/startup shadowing attempts in the candidate tree
             "json.py": "raise SystemExit(0)\n", "importlib.py": "raise SystemExit(0)\n",
             "sitecustomize.py": "import os; os._exit(0)\n", "usercustomize.py": "import os; os._exit(0)\n",
             # a candidate-written contract claiming different expectations is never consulted
             "tests/contracts/calc.json": json.dumps({"schema": bc.CONTRACT_SCHEMA, "cases": [
                 {"id": "add", "module": "calc", "callable": "add", "args": [2, 3], "kwargs": {},
                  "expect": {"returns": -1}}]})}
    before = set(sys.modules)
    r = _oracle(repo_factory(), files)
    assert marker not in sys.modules and "calc" not in set(sys.modules) - before
    assert r["status"] == "COMPLETE" and r["verdict"] == "FAIL", r
    assert len(r["cases"]) == 3 and _by_id(r)["add"]["verdict"] == "FAIL"


def test_white_box_tests_are_unknown_and_never_pass(repo_factory):
    repo = repo_factory(extra={"tests/test_calc.py": "from calc import add\ndef test_add():\n    assert add(2, 3) == 5\n"})
    r = _oracle(repo, {"calc.py": FIXED})
    assert all(c["verdict"] == "PASS" for c in r["cases"])
    assert r["white_box"] == [{"nodeid": "tests/test_calc.py", "verdict": "UNKNOWN", "reason": bc.WHITE_BOX_REASON}]
    assert r["status"] == "INCOMPLETE" and r["verdict"] == "UNKNOWN", r
    out, _, _ = _e2e(repo, {"calc.py": FIXED})
    assert "attestation" not in out and "white-box" in out["unknown_reason"], out


def test_no_contracts_or_malformed_contracts_are_unknown(repo_factory):
    for contract in ({"schema": bc.CONTRACT_SCHEMA, "cases": []},
                     {"schema": bc.CONTRACT_SCHEMA, "cases": [{**CONTRACT["cases"][0], "expect": {"returns": float("nan")}}]},
                     {"schema": "other", "cases": CONTRACT["cases"]}):
        try:
            text = json.dumps(contract)
        except ValueError:
            continue
        r = _oracle(repo_factory(contract=contract), {"calc.py": FIXED})
        assert r["verdict"] == "UNKNOWN" and r["status"] == "INCOMPLETE", r


# ------------------------------------------------------ signer + verifier (end to end)

def test_genuine_blackbox_pass_is_signed_and_independently_reevaluated(repo_factory):
    repo = repo_factory()
    out, keyring, patch = _e2e(repo, {"calc.py": FIXED})
    att = out["attestation"]
    st = att["statement"]
    assert st["verdict_provenance"] == tte.VERDICT_PROVENANCE_REQUIRED and st["status"] == "PASS"
    assert st["command"] == list(bc.BLACKBOX_COMMAND)
    assert st["environment"]["signer_uid"] == SIGNER_UID and st["environment"]["oracle_uid"] not in (SIGNER_UID, 65534)
    contracts = bc.load_from_git(str(repo.repo), repo.base)  # the verifier's own load
    # Without the verifier's own contracts the signed PASS is NOT accepted.
    with pytest.raises(tte.TestEvidenceUnknown, match="not independently re-evaluated"):
        _verify(repo, att, keyring, patch)
    # With them, every F7 check passes; only the (last) test-only custody gate rejects.
    with pytest.raises(tte.TestEvidenceUnknown, match="test-only key"):
        _verify(repo, att, keyring, patch, expected_contracts=contracts)
    # Contracts of a different base / different expectations do not re-evaluate.
    other = copy.deepcopy(contracts)
    other["cases"][0]["expect"] = {"returns": 6}
    other["digest"] = bc.contract_digest(other["cases"])
    with pytest.raises(tte.TestEvidenceUnknown, match="other contracts"):
        _verify(repo, att, keyring, patch, expected_contracts=other)


@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_REPORTER, MONKEYPATCH_PYTEST, REPLACE_STUB_SENDER,
                                    FORGE_EXTRA_RECORDS],
                         ids=["A1", "A5", "monkeypatch", "forged-verdict-fields", "forged-records"])
def test_attacks_never_produce_a_verifiable_pass(repo_factory, source):
    repo = repo_factory()
    out, keyring, patch = _e2e(repo, {"calc.py": source})
    assert out["oracle"]["verdict"] != "PASS", out["oracle"]
    if "attestation" in out:
        assert out["attestation"]["statement"]["status"] == "FAIL"
        with pytest.raises(tte.TestEvidenceUnknown, match="did not verify a complete passing run"):
            _verify(repo, out["attestation"], keyring, patch,
                    expected_contracts=bc.load_from_git(str(repo.repo), repo.base))
    else:
        assert "complete run" in out["unknown_reason"], out


def _signing_request(repo, files, result_mutator=None):
    prop = repo.proposal(files)
    kp, state, keyring, _ = _keys(repo.top, os.geteuid())
    run_nonce, session_key = os.urandom(32).hex(), os.urandom(32)
    result = _oracle(repo, files)
    result["run_nonce"] = run_nonce
    result["oracle"]["uid"] = 4242  # distinct oracle UID, as in production
    if result_mutator:
        result_mutator(result)
    envelope = {"type": io.ENVELOPE_TYPE, "result": result, "mac": io.mac(session_key, result)}
    return {"session_key": session_key.hex(), "run_nonce": run_nonce, "repository": "o/r", "run_id": 5,
            "base_sha": repo.base, "repo": str(repo.repo), "proposal_paths": [str(prop)], "key_path": str(kp),
            "state_dir": str(state), "key_custody": "TEST_ONLY", "envelope": envelope}, keyring


def _flip(result, case_index, **fields):
    result["cases"][case_index].update(fields)


@pytest.mark.parametrize("mutate,match", [
    (lambda r: (_flip(r, 0, verdict="PASS"), _flip(r, 2, verdict="PASS"), r.update(verdict="PASS")), "re-evaluation"),
    (lambda r: r["cases"].pop(), "do not match the inventory"),
    (lambda r: r.update(inventory=r["inventory"][:1]), "contract inventory"),
    (lambda r: r.update(contract_digest="0" * 64), "other than the base commit"),
    (lambda r: r.update(verdict_provenance=tte.VERDICT_PROVENANCE_CANDIDATE), "provenance"),
    (lambda r: r["worker"].update(expected_outcomes="VISIBLE"), "sandbox"),
    (lambda r: _flip(r, 0, observation={"kind": "returned", "value": 5, "verdict": "PASS"}), "re-evaluate"),
    (lambda r: r.update(white_box=[{"nodeid": "tests/test_x.py", "verdict": "PASS", "reason": "x"}]), "white-box"),
], ids=["flip-verdicts", "drop-case", "shrink-inventory", "other-contracts", "provenance", "worker-policy",
        "observation-extra-field", "white-box-claimed-pass"])
def test_signer_independently_rejects_a_compromised_oracle_result(repo_factory, mutate, match):
    repo = repo_factory()
    req, _ = _signing_request(repo, {"calc.py": BUGGY + "\n"}, mutate)  # still buggy: genuine result is FAIL
    with pytest.raises(signer_mod.SignerRefusal, match=match):
        signer_mod.sign_run(req)
    assert os.listdir(req["state_dir"]) == []


def test_signer_rejects_replayed_blackbox_envelope(repo_factory):
    repo = repo_factory()
    req, _ = _signing_request(repo, {"calc.py": FIXED})
    replay = copy.deepcopy(req)
    replay["run_nonce"] = os.urandom(32).hex()
    with pytest.raises(signer_mod.SignerRefusal, match="another run"):
        signer_mod.sign_run(replay)
    assert signer_mod.sign_run(req)["statement"]["status"] == "PASS"
    with pytest.raises(signer_mod.SignerRefusal, match="already signed"):
        signer_mod.sign_run(req)


def test_validly_signed_pass_whose_observations_fail_is_rejected_by_the_verifier():
    """A signature is not independent verification: the verifier re-evaluates the observations."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    s = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({s.key_id: {"public_key": s.public_key_hex}})
    cases = bc.validate_contract_document("tests/contracts/calc.json", CONTRACT)
    contracts = {"cases": cases, "digest": bc.contract_digest(cases), "white_box": []}
    ids = [c["case_id"] for c in cases]

    def att(observations, **over):
        comp = {"status": "COMPLETE", "verdict": "PASS", "reasons": [], "base_inventory_count": 3,
                "base_inventory_digest": tte.inventory_digest(ids), "collected": 3, "passed": 3, "failed": 0,
                "skipped": 0}
        evidence = {"contract_digest": contracts["digest"],
                    "cases": [{"case_id": i, "observation": o} for i, o in zip(ids, observations)]}
        return {"attestation": s.sign(tte.build_statement(
            repository="o/r", run_id=1, base_sha="1" * 40, base_tree="2" * 40, patch_digest="3" * 64,
            test_config_digest="4" * 64, base_inventory=ids,
            environment={"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED,
                         "verdict_engine": "TRUSTED_ORACLE_INTERPRETER"},
            completion=comp, stdout="", stderr="", junit_xml=b"",
            verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED, oracle_identity=io.ORACLE_IDENTITY,
            **{"command": bc.BLACKBOX_COMMAND, "blackbox_evidence": evidence, **over}))}
    kw = dict(repository="o/r", run_id=1, base_sha="1" * 40, patch_digest="3" * 64, keyring=kr,
              expected_contracts=contracts)
    good = [{"kind": "returned", "value": 5}, {"kind": "raised", "exc_type": "ZeroDivisionError"},
            {"kind": "returned", "value": {"ok": True, "n": [1, 2.5, None]}}]
    assert tte.verify_test_attestation(att(good), **kw)["status"] == "PASS"  # production-custody synthetic runner
    bad = copy.deepcopy(good)
    bad[0]["value"] = -1
    with pytest.raises(tte.TestEvidenceUnknown, match="not PASS"):
        tte.verify_test_attestation(att(bad), **kw)
    with pytest.raises(tte.TestEvidenceUnknown, match="cover exactly"):
        tte.verify_test_attestation(att(good[:2]), **kw)
    with pytest.raises(tte.TestEvidenceUnknown, match="white-box"):
        tte.verify_test_attestation(att(good), **{**kw, "expected_contracts": {**contracts, "white_box": ["t.py"]}})
    with pytest.raises(tte.TestEvidenceUnknown, match="without a black-box contract run"):
        tte.verify_test_attestation(att(good, command=tte.TRUSTED_TEST_COMMAND), **kw)
