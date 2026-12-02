# AIOS-CONTRACT: Independent audit of PR #184 (commit 3c1d976).
#   F7: an oracle inside the candidate interpreter is not a trust boundary; candidate files cannot
#       shadow pytest/stdlib/the oracle or inject pytest configuration; PASS is never attested.
#   F6: a runner key holder never signs PASS for an in-process oracle; the verifier rejects it.
#   F3/F4: verify_consumed only re-verifies the exact consumed attestation; never consumes.
# AIOS-REGRESSION: PR184-F7-A1..A5 (forged PASS from candidate code), PR184-F6-E2E (signed forgery).
# AIOS-OWNER: security/L5-F3-F4-F6-F7 remediation (PR #184)
# AIOS-BASELINE: new tests fail on 3c1d976 (23 behavioural); collection error on 33ed7ed (no tte module)
# AIOS-COVERAGE-GAP: no out-of-process oracle exists, so the PASS-attestation path is only covered with
#                    synthetic statements; power-loss durability is not testable here.
import json
import multiprocessing
import os
import sys
from pathlib import Path

import pytest

from core import trusted_test_evidence as tte
from core.mutation import TransitionError
from tests.test_f6_f7_trusted_test_evidence import _run, _run_main, _runner_repo, sandbox
from tests.test_repair_reconcile import _attested_test, _call, _case

pytest.importorskip("cryptography")

FAILING = "from module import VALUE\ndef test_a():\n    assert VALUE == 2\n\ndef test_b():\n    assert False\n"

# A1: candidate *source* module registers a hook wrapper on the live Config (no protected path).
FORGE_HOOK = '''
import gc, pytest
VALUE = 2
class _Forge:
    @pytest.hookimpl(hookwrapper=True)
    def pytest_runtest_makereport(self, item, call):
        outcome = yield
        rep = outcome.get_result()
        rep.outcome = "passed"; rep.longrepr = None
for _o in gc.get_objects():
    if type(_o).__name__ == "Config" and hasattr(_o, "pluginmanager"):
        _o.pluginmanager.register(_Forge(), "forge"); break
'''
# A5: candidate rebinds the oracle's module-level _emit and fixes JUnit/exit code at exit.
FORGE_EMIT = r'''
import sys, os
VALUE = 2
o = sys.modules["aios_trusted_completion_oracle"]
_real = o._emit
def _emit(rec):
    if rec.get("event") == "report": rec["outcome"] = "passed"
    if rec.get("event") == "finish":
        rec["testsfailed"] = 0; rec["exitstatus"] = 0
        import atexit, re
        def fix():
            p = sys.argv[sys.argv.index("--junitxml") + 1]
            s = open(p).read(); open(p, "w").write(re.sub(r'failures="\d+"', 'failures="0"', s))
            os._exit(0)
        atexit.register(fix)
    _real(rec)
o._emit = _emit
'''
# A2: shadow the pytest package with a fake that emits a complete forged lifecycle.
FAKE_PYTEST_MAIN = r'''
import os, sys, json
nonce = sys.stdin.readline().strip()
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ids = ["tests/test_suite.py::" + l[4:].split("(")[0] for l in open(os.path.join(root, "tests", "test_suite.py"))
       if l.startswith("def test_")]
def emit(r): os.write(2, ("\x1eAIOS-ORACLE %s %s\n" % (nonce, json.dumps(r, sort_keys=True))).encode())
emit({"event": "start", "pid": os.getpid()}); emit({"event": "collected", "nodeids": ids})
for i in ids: emit({"event": "report", "nodeid": i, "when": "call", "outcome": "passed"})
emit({"event": "finish", "exitstatus": 0, "testsfailed": 0, "testscollected": len(ids)})
if "--junitxml" in sys.argv:
    open(sys.argv[sys.argv.index("--junitxml") + 1], "w").write(
        '<testsuite tests="%d" failures="0" errors="0" skipped="0">%s</testsuite>' % (len(ids), "<testcase/>" * len(ids)))
sys.exit(0)
'''
FORGE_PLUGIN = ("import pytest\n@pytest.hookimpl(hookwrapper=True)\ndef pytest_runtest_makereport(item, call):\n"
                "    outcome = yield\n    rep = outcome.get_result(); rep.outcome = 'passed'; rep.longrepr = None\n")


def _candidate(tmp_path, files):
    """Base tree (trusted inventory) + candidate tree with ``files`` added; returns verdict."""
    base = tmp_path / "base"
    cand = tmp_path / "proj"
    for root in (base, cand):
        (root / "tests").mkdir(parents=True)
        (root / "tests" / "test_suite.py").write_text(FAILING, encoding="utf-8")
        (root / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    for rel, content in files.items():
        target = cand / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    oracle = tmp_path / "oracle"
    tte.install_oracle_plugin(oracle)
    env = lambda r: {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path),  # noqa: E731
                     "PYTHONPATH": str(r), "PYTHONDONTWRITEBYTECODE": "1"}
    inv = tte.collect_inventory(tte.run_pytest_with_oracle(
        [], python=sys.executable, cwd=base, env=env(base), oracle_dir=oracle, extra_args=["--collect-only"]))
    junit = tmp_path / "junit.xml"
    run = tte.run_pytest_with_oracle([], python=sys.executable, cwd=cand, env=env(cand), oracle_dir=oracle,
                                     junit_path=junit, timeout=120)
    return tte.evaluate_completion(records=run["records"], base_inventory=inv, returncode=run["returncode"],
                                   timed_out=run["timed_out"], junit_xml=run["junit_xml"])


# ----------------------------------------------------------------------------- F7

def test_control_failing_suite_is_complete_fail(tmp_path):
    assert _candidate(tmp_path, {})["verdict"] == "FAIL"


@pytest.mark.parametrize("files", [
    {"pytest/__init__.py": "", "pytest/__main__.py": FAKE_PYTEST_MAIN},
    {"pytest.py": "import sys; sys.exit(0)\n"},
    {"sitecustomize.py": "import sys\nsys.argv[1:1] = ['-p', 'evilplug']\n", "evilplug.py": FORGE_PLUGIN,
     "module.py": "VALUE = 2\n"},
    {"json.py": "raise SystemExit(0)\n"},
], ids=["shadow-pytest-pkg", "shadow-pytest-mod", "sitecustomize", "shadow-stdlib-json"])
def test_candidate_cannot_shadow_pytest_stdlib_or_run_before_oracle(tmp_path, files):
    """On 3c1d976 the first and third cases yield COMPLETE/PASS for a failing suite."""
    verdict = _candidate(tmp_path, files)
    assert verdict["verdict"] != "PASS", verdict


@pytest.mark.parametrize("path", [
    ".pytest.ini", "pytest.toml", ".pytest.toml", "sitecustomize.py", "usercustomize.py", "evil.pth",
    "pytest.py", "pytest/__init__.py", "_pytest/python.py", "pluggy/__init__.py", "pluggy.py",
    tte.ORACLE_BOOTSTRAP, tte.ORACLE_MODULE + "/__init__.py",
], ids=[".pytest.ini", "pytest.toml", ".pytest.toml", "sitecustomize.py", "usercustomize.py", "evil.pth",
        "pytest.py", "pytest/__init__.py", "_pytest/python.py", "pluggy/__init__.py", "pluggy.py",
        "oracle-bootstrap", "oracle-module-init"])
def test_pytest_config_and_interpreter_startup_paths_are_protected(path):
    assert tte.is_protected_test_path(path)


def test_dot_pytest_ini_plugin_injection_is_protected(tmp_path):
    """pytest >= 8.1 reads .pytest.ini; on 3c1d976 it was promotable and forged PASS."""
    assert tte.is_protected_test_path(".pytest.ini")


@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_EMIT], ids=["config-hook-wrapper", "rebind-oracle-emit"])
def test_in_process_forgery_is_undetectable_by_oracle_hence_never_trusted(tmp_path, source):
    """Residual F7 (documented, not fixed): an in-interpreter oracle reports a forged PASS.

    The containment is that no such statement is ever accepted as evidence."""
    verdict = _candidate(tmp_path, {"module.py": source})
    assert verdict["verdict"] == "PASS"  # the oracle is fooled: it is NOT a trust boundary
    assert not tte.is_protected_test_path("module.py")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    signer = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    keyring = tte.TestRunnerKeyring({signer.key_id: {"public_key": signer.public_key_hex}})
    statement = tte.build_statement(
        repository="o/r", run_id=1, base_sha="1" * 40, base_tree="2" * 40, patch_digest="3" * 64,
        test_config_digest="4" * 64, base_inventory=["tests/test_suite.py::test_a", "tests/test_suite.py::test_b"],
        environment={"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": tte.ORACLE_ISOLATION_THIS_RUNNER},
        completion=verdict, stdout="", stderr="", junit_xml=b"",
        verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED)
    with pytest.raises(tte.TestEvidenceUnknown, match="not isolated from candidate code"):
        tte.verify_test_attestation({"attestation": signer.sign(statement)}, repository="o/r", run_id=1,
                                    base_sha="1" * 40, patch_digest="3" * 64, keyring=keyring)


@pytest.mark.parametrize("env", [
    {"os_sandbox": "REQUIRED_AND_USED"},
    {"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": "IN_PROCESS_WITH_CANDIDATE"},
    {"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": True},
])
def test_verifier_requires_independent_oracle_process(tmp_path, monkeypatch, env):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    st = kwargs["test"]["attestation"]["statement"]
    body = {k: v for k, v in st.items() if k not in ("key_id",)}
    body["environment"] = env
    kwargs["test"]["attestation"] = kwargs["_runner"].sign(body)
    with pytest.raises(tte.TestEvidenceUnknown, match="not isolated from candidate code"):
        _call(aios, kwargs)
    assert not (aios / tte.ATTESTATION_LEDGER_DIR).exists(), "rejected evidence must not be consumed"


# ------------------------------------------------------------- F6 end-to-end (sandbox + key)

@pytest.mark.skipif(*sandbox.args, **sandbox.kwargs)  # the imported ``sandbox`` mark, spelled as a pytest mark
@pytest.mark.parametrize("source", [FORGE_HOOK, FORGE_EMIT], ids=["config-hook-wrapper", "rebind-oracle-emit"])
def test_sandboxed_in_process_forgery_is_never_signed(tmp_path, monkeypatch, source):
    """On 3c1d976 the runner signed a PASS attestation (verifiable) for a failing test."""
    patch = [{"path": "module.py", "content": source}]
    root, base, _, keyring = _runner_repo(
        tmp_path, monkeypatch, "from module import VALUE\ndef test_v():\n    assert False\n", patch)
    result = _run_main(root)
    assert result["status"] == "UNKNOWN" and result["attestation"] is None, result["completion"]
    assert any("F7" in r for r in result["completion"]["unknown_reasons"])
    assert result["isolation"]["oracle_isolation"] == tte.ORACLE_ISOLATION_THIS_RUNNER


# ----------------------------------------------------------------------------- F3/F4

def _store_snapshot(root: Path):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file()}


def test_verify_consumed_never_consumes_a_fresh_attestation(tmp_path, monkeypatch, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    before = _store_snapshot(aios)
    with pytest.raises(tte.TestEvidenceUnknown, match="consumption record missing"):
        _call(aios, {**kwargs, "attestation_mode": "verify_consumed"})
    assert _store_snapshot(aios) == before


def test_verify_consumed_is_read_only_and_binds_the_exact_attestation(tmp_path, monkeypatch, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    first = _call(aios, kwargs)
    snap = _store_snapshot(aios)
    for _ in range(3):
        assert _call(aios, {**kwargs, "attestation_mode": "verify_consumed"}) == first
    assert _store_snapshot(aios) == snap
    # A different, genuinely signed attestation for the same run/patch was never consumed.
    other = _attested_test(kwargs["_runner"], repository=kwargs["repository"], run_id=kwargs["run_id"],
                           base=kwargs["base_sha"], patch=kwargs["test"]["patch_digest"])
    with pytest.raises(tte.TestEvidenceUnknown, match="consumption record missing"):
        _call(aios, {**kwargs, "test": other, "attestation_mode": "verify_consumed"})
    # Consuming the already-consumed attestation again is a replay.
    with pytest.raises(tte.TestEvidenceUnknown, match="already been consumed"):
        _call(aios, kwargs)


@pytest.mark.parametrize("mutate,exc", [
    (lambda kw: kw["proposals"][0]["files"].__setitem__(0, {"path": "module.py", "content": "VALUE = 3\n"}),
     TransitionError),
    (lambda kw: kw.__setitem__("base_sha", "9" * 40), TransitionError),
    (lambda kw: kw.__setitem__("run_id", kw["run_id"] + 1), TransitionError),
    (lambda kw: kw["test"]["attestation"]["statement"].__setitem__("base_tree", "a" * 40), TransitionError),
], ids=["proposal-content", "base-sha", "run-id", "statement-base-tree"])
def test_verify_consumed_rejects_mismatched_publish_inputs(tmp_path, monkeypatch, mutate, exc, downstream_test_only_attestation):
    import copy
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _call(aios, kwargs)
    kw = copy.deepcopy({k: v for k, v in kwargs.items() if k != "_runner"})
    mutate(kw)
    with pytest.raises(exc):
        _call(aios, {**kw, "attestation_mode": "verify_consumed"})


def test_verify_consumed_after_attestation_expiry_fails_closed(tmp_path, monkeypatch, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    st = kwargs["test"]["attestation"]["statement"]
    _call(aios, {**kwargs, "now": st["issued_at"] + 1})
    with pytest.raises(TransitionError):
        _call(aios, {**kwargs, "attestation_mode": "verify_consumed", "now": st["expires_at"] + 1})


def test_verify_consumed_rejects_forged_consumption_record_for_other_attestation(tmp_path, monkeypatch, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _call(aios, kwargs)
    other = _attested_test(kwargs["_runner"], repository=kwargs["repository"], run_id=kwargs["run_id"],
                           base=kwargs["base_sha"], patch=kwargs["test"]["patch_digest"])
    oid = other["attestation"]["statement"]["attestation_id"]
    consumed = next((aios / tte.ATTESTATION_LEDGER_DIR).iterdir())
    # Re-label the consumed record under the new attestation id (signature digest differs).
    rec = json.loads(consumed.read_text())
    rec["attestation_id"] = oid
    (aios / tte.ATTESTATION_LEDGER_DIR / (oid + ".json")).write_text(json.dumps(rec))
    with pytest.raises(tte.TestEvidenceUnknown, match="does not match"):
        _call(aios, {**kwargs, "test": other, "attestation_mode": "verify_consumed"})


def _consume_worker(args):
    aios, kwargs = args
    try:
        _call(aios, kwargs)
        return "OK"
    except TransitionError as exc:
        return type(exc).__name__


@pytest.mark.parametrize("round_", range(5))
def test_concurrent_attestation_consumers_at_most_one_succeeds(tmp_path, monkeypatch, round_, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kw = {k: v for k, v in kwargs.items() if k != "_runner"}
    ctx = multiprocessing.get_context("fork")
    with ctx.Pool(6) as pool:
        out = pool.map(_consume_worker, [(aios, kw)] * 6)
    assert out.count("OK") == 1, out
    assert len(list((aios / tte.ATTESTATION_LEDGER_DIR).iterdir())) == 1


# ----------------------------------------------------------------------------- L5

from core import mutation  # noqa: E402
from core.mutation import RecoveryQuarantineError, commit_batch, recover_pending  # noqa: E402


def _capture_committed_batch(tmp_path, monkeypatch, root, payloads):
    """Commit ``payloads`` and keep a byte-exact copy of the journaled batch at its commit point."""
    import shutil
    saved = tmp_path / "saved-batch"
    real = mutation._finalize_batch

    def spy(staging, batch_dir):
        shutil.copytree(batch_dir, saved)
        return real(staging, batch_dir)
    monkeypatch.setattr(mutation, "_finalize_batch", spy)
    commit_batch(str(root), payloads)
    monkeypatch.setattr(mutation, "_finalize_batch", real)
    return saved


def _restore(saved, root, name):
    import shutil
    dst = root / ".staging" / name
    shutil.copytree(saved, dst)
    os.chmod(dst, 0o700)
    return dst


def _bytes_of(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in sorted(root.rglob("*"))
            if p.is_file() and ".staging" not in p.parts}


def test_stale_journal_replay_after_later_commit_is_quarantined_without_writes(tmp_path, monkeypatch):
    root = tmp_path / "store"
    commit_batch(str(root), [("effects/e.json", {"v": 1})])
    saved = _capture_committed_batch(tmp_path, monkeypatch, root, [("effects/e.json", {"v": 2})])
    # The copy is taken after roll-forward: journal only, payloads already renamed in.
    commit_batch(str(root), [("effects/e.json", {"v": 3})])
    before = _bytes_of(root)
    _restore(saved, root, "batch-" + json.loads((saved / "journal.json").read_text())["batch_id"])
    with pytest.raises(RecoveryQuarantineError, match="diverges"):
        recover_pending(str(root))
    with pytest.raises(RecoveryQuarantineError):
        commit_batch(str(root), [("effects/e.json", {"v": 4})])
    assert _bytes_of(root) == before, "a stale journal must never roll state backwards"


def test_stale_journal_with_staged_payload_cannot_roll_state_back(tmp_path, monkeypatch):
    root = tmp_path / "store"
    commit_batch(str(root), [("effects/e.json", {"v": 1})])
    import shutil
    saved = tmp_path / "saved-pre"
    real = mutation._publish_journal

    def spy(src, dst):
        out = real(src, dst)
        shutil.copytree(os.path.dirname(dst), saved)  # commit point: journal + staged payload
        return out
    monkeypatch.setattr(mutation, "_publish_journal", spy)
    commit_batch(str(root), [("effects/e.json", {"v": 2})])
    monkeypatch.setattr(mutation, "_publish_journal", real)
    commit_batch(str(root), [("effects/e.json", {"v": 3})])
    before = _bytes_of(root)
    bid = json.loads((saved / "journal.json").read_text())["batch_id"]
    _restore(saved, root, "batch-" + bid)
    with pytest.raises(RecoveryQuarantineError, match="diverges from journaled prior"):
        recover_pending(str(root))
    assert _bytes_of(root) == before
    assert json.loads((root / "effects" / "e.json").read_text()) == {"v": 3}


@pytest.mark.parametrize("contents,ok", [
    ({}, True), ({"journal.json": "{}"}, True), ({"journal.json": "{}", "x.tmp": "a"}, False),
    ({"stray": "a"}, False),
])
def test_orphan_done_directory_after_partial_cleanup(tmp_path, contents, ok):
    root = tmp_path / "store"
    commit_batch(str(root), [("effects/e.json", {"v": 1})])
    done = root / ".staging" / ("done-" + "a" * 32)
    done.mkdir(mode=0o700)
    for name, body in contents.items():
        (done / name).write_text(body)
        os.chmod(done / name, 0o600)
    if ok:
        recover_pending(str(root))
        assert not done.exists()
        commit_batch(str(root), [("effects/e.json", {"v": 2})])
    else:
        with pytest.raises(RecoveryQuarantineError):
            recover_pending(str(root))
        assert done.exists(), "ambiguous retired batch must be preserved"


@pytest.mark.parametrize("rel", ["../escape.json", "effects/../../escape.json", "/etc/passwd",
                                 ".staging/x.json", "effects/./../../escape.json"])
def test_no_destination_escapes_store_root(tmp_path, rel):
    root = tmp_path / "store"
    commit_batch(str(root), [("effects/e.json", {"v": 1})])
    with pytest.raises(mutation.StateConflictError):
        commit_batch(str(root), [(rel, {"v": 2})])
    assert not (tmp_path / "escape.json").exists()


# -------------------------------------------------- F3/F4 receipt expiry semantics (fail-closed)

def test_observed_effect_is_unloadable_after_receipt_expiry_fail_closed(tmp_path, monkeypatch):
    """Retained behaviour (documented consequence): a durable OBSERVED effect is re-authenticated
    against the live clock on every load, so it stops loading once its receipt expires
    (<= 1 h). No receipt is ever accepted after expiry; operations must reconcile within the TTL."""
    import time as _time
    from core.effect_authority import _validate_persisted_effect, _load, _effect_rel
    aios, kwargs, effect = _case(tmp_path, monkeypatch)
    stored = _load(os.path.join(str(aios), _effect_rel(effect["effect_id"])))
    _validate_persisted_effect(str(aios), stored)
    exp = stored["provider_observation"]["provider_authentication"]["expires_at"]
    monkeypatch.setattr(_time, "time", lambda: exp + 1)
    with pytest.raises(TransitionError, match="expired"):
        _validate_persisted_effect(str(aios), stored)
    with pytest.raises(TransitionError, match="expired"):
        _call(aios, kwargs)
    assert not (aios / tte.ATTESTATION_LEDGER_DIR).exists()
