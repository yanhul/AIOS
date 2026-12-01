# AIOS-CONTRACT: the downstream test seam (tests/downstream_seam.py) cannot produce F7-01 PASS: the real
#                verifier still rejects self-attestation; every binding is rejected BEFORE the seam; the
#                seam cannot be activated outside a pytest test item or in a repair/publish environment;
#                production code never imports it; nothing produced under it is accepted as trusted
#                execution evidence afterwards.
# AIOS-REGRESSION: owner decision (option 1) for the 22 downstream tests made red by F7-RT-01.
# AIOS-OWNER: security/F7 runtime audit of PR #184
# AIOS-BASELINE: the seam does not exist at 4b0652d; production verifier unchanged since 4b0652d.
# AIOS-COVERAGE-GAP: F7-01 itself stays BLOCKED (no independent execution-attestation trust anchor).
import ast
import copy
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import trusted_test_evidence as tte
from tests import downstream_seam as seam
from tests.f7_audit_support import Repo
from tests.test_f7_rt01_self_attestation import GOOD, _statement

ROOT = Path(__file__).resolve().parent.parent
REAL_VERIFY = tte.verify_test_attestation  # bound at import, before any test installs the seam


@pytest.fixture
def case():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    repo = Repo()
    runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({runner.key_id: {"public_key": runner.public_key_hex}})
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
              trusted_repo=str(repo.repo))
    yield SimpleNamespace(repo=repo, runner=runner, kw=kw, att=_statement(repo, runner, GOOD))
    repo.cleanup()


def _resign(signer, att, **fields):
    st = copy.deepcopy(att["attestation"]["statement"])
    st.update(fields)
    st.pop("key_id")
    return {"attestation": signer.sign(st)}


# --- 1. self-attestation still cannot obtain production PASS ----------------------------------

def test_production_verifier_rejects_self_attestation(case):
    assert not getattr(tte.verify_test_attestation, "__aios_downstream_seam__", False)
    with pytest.raises(tte.TestEvidenceUnknown, match=r"self-asserted by the runner key.*\(F7-RT-01\)"):
        tte.verify_test_attestation(case.att, **case.kw)


def test_seam_is_labelled_downstream_test_only_and_is_not_f7_pass(case, downstream_test_only_attestation, request):
    out = tte.verify_test_attestation(case.att, **case.kw)
    assert out == case.att["attestation"]["statement"]  # the signed statement, nothing added
    assert downstream_test_only_attestation == [out["attestation_id"]]
    assert ("evidence_class", seam.DOWNSTREAM_TEST_ONLY) in request.node.user_properties
    assert tte.verify_test_attestation.evidence_class == seam.DOWNSTREAM_TEST_ONLY
    # The real verifier, still reachable, rejects the very same input.
    with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-RT-01\)"):
        REAL_VERIFY(case.att, **case.kw)


# --- 2. every binding is rejected before the seam ---------------------------------------------

STATEMENT_TAMPER = {
    "base-tree": ({"base_tree": "f" * 40}, "base tree"),
    "protected-config": ({"test_config_digest": "4" * 64}, "protected test configuration"),
    "contract-digest": ({"contract_digest": "0" * 64}, "contract digest"),
    "test-inventory": ({"test_inventory_digest": "0" * 64}, "test inventory digest"),
    "case-inventory": ({"inventory_digest": "1" * 64}, "complete passing run"),
    "oracle-identity": ({"oracle_plugin_sha256": "2" * 64}, "oracle plugin"),
    "runner-claim": ({"execution_attestation": tte.EXECUTION_ATTESTATION_RUNNER_CLAIM}, r"\(F7-AUDIT-01\)"),
    "not-sandboxed": ({"environment": {"os_sandbox": "NO"}}, "not isolated"),
    "expired-window": ({"expires_at": 1.0, "issued_at": 0.5}, "expired"),
}


@pytest.mark.parametrize("name", sorted(STATEMENT_TAMPER))
def test_invalid_signed_bindings_are_rejected_before_the_seam(case, downstream_test_only_attestation, name):
    fields, match = STATEMENT_TAMPER[name]
    with pytest.raises(tte.TestEvidenceUnknown, match=match) as exc:
        tte.verify_test_attestation(_resign(case.runner, case.att, **fields), **case.kw)
    assert seam.SEAM_GATE not in str(exc.value)
    assert downstream_test_only_attestation == []


def test_invalid_call_bindings_signature_key_and_observations_are_rejected_before_the_seam(
        case, downstream_test_only_attestation):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    bad = copy.deepcopy(GOOD)
    bad[0]["value"] = -1
    tampered = copy.deepcopy(case.att)
    tampered["attestation"]["statement"]["patch_digest"] = "9" * 64
    stranger = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    foreign_key, failing = _statement(case.repo, stranger, GOOD), _statement(case.repo, case.runner, bad)
    other_base = case.repo.commit({"calc.py": "def add(a, b):\n    return a + b\n"})  # after: statements bind the old base
    attempts = [
        (case.att, {"base_sha": other_base}, "base_sha binding"),
        (case.att, {"patch_digest": "9" * 64}, "patch_digest binding"),
        (case.att, {"repository": "x/y"}, "repository binding"),
        (case.att, {"run_id": 6}, "run_id binding"),
        (case.att, {"now": time.time() + 7 * 3600}, "expired"),
        (case.att, {"trusted_repo": None}, "no trusted repository"),
        (tampered, {}, "signature is invalid"),
        (foreign_key, {}, "not registered"),
        (failing, {}, "not PASS"),
    ]
    for att, over, match in attempts:
        with pytest.raises(tte.TestEvidenceUnknown, match=match) as exc:
            tte.verify_test_attestation(att, **{**case.kw, **over})
        assert seam.SEAM_GATE not in str(exc.value), match
    assert downstream_test_only_attestation == []


# --- 3. the seam cannot be activated in production or publish paths ----------------------------

def _fake_request(path):
    return SimpleNamespace(node=SimpleNamespace(path=Path(path), user_properties=[]))


def test_seam_refuses_repair_publish_environment(monkeypatch, request):
    for var in ("AIOS_REPAIR_RUN_ID", "AIOS_REPAIR_TRUSTED_REPO", "AIOS_REPAIR_AUTHORITY_DIR"):
        with monkeypatch.context() as m:
            m.setenv(var, "1")
            with pytest.raises(seam.SeamRefused, match="repair/publish environment"):
                seam.install(m, request)
    assert tte.verify_test_attestation is REAL_VERIFY


def test_seam_refuses_outside_pytest_and_outside_tests(monkeypatch, request):
    with monkeypatch.context() as m:
        m.delenv("PYTEST_CURRENT_TEST")
        with pytest.raises(seam.SeamRefused, match="inside a running pytest test"):
            seam.install(m, request)
    with pytest.raises(seam.SeamRefused, match="under tests/"):
        seam.install(monkeypatch, _fake_request(ROOT / "core" / "repair_reconcile.py"))
    with pytest.raises(seam.SeamRefused, match="pytest test item"):
        seam.install(monkeypatch, SimpleNamespace(node=None))
    assert tte.verify_test_attestation is REAL_VERIFY


def test_seam_cannot_be_installed_twice(downstream_test_only_attestation, monkeypatch, request):
    with pytest.raises(seam.SeamRefused, match="already installed"):
        seam.install(monkeypatch, request)


def test_seam_cannot_be_activated_from_a_plain_python_process():
    code = ("import sys; sys.path.insert(0, %r)\n"
            "from types import SimpleNamespace\n"
            "import pytest\n"
            "from tests import downstream_seam as s\n"
            "req = SimpleNamespace(node=SimpleNamespace(path=s._TESTS_DIR / 'x.py', user_properties=[]))\n"
            "try:\n    s.install(pytest.MonkeyPatch(), req)\nexcept s.SeamRefused as e:\n    print('REFUSED', e)\n"
            "else:\n    print('INSTALLED')\n") % str(ROOT)
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_CURRENT_TEST"}
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=ROOT)
    assert p.stdout.startswith("REFUSED"), p.stdout + p.stderr


# Audit tooling that only rewrites the seam's TEXT to run mutation tests; it never imports it (the AST
# import check below still applies to it).
AUDIT_TOOLING = {"scripts/f7_runtime_mutation.py"}
PRODUCTION_DIRS = ("core", "scripts", "cli", "adapters", "capabilities", "contracts", "models", "policies",
                   "projects", "research", "external")


def test_production_code_never_imports_or_names_the_seam():
    offenders = []
    files = [ROOT / "aios.py"] + [p for d in PRODUCTION_DIRS if (ROOT / d).is_dir() for p in (ROOT / d).rglob("*.py")]
    for path in files:
        src = path.read_text(encoding="utf-8", errors="replace")
        named = "downstream_seam" in src or "DOWNSTREAM_TEST_ONLY" in src or "__aios_downstream_seam__" in src
        if named and str(path.relative_to(ROOT)) not in AUDIT_TOOLING:
            offenders.append(str(path.relative_to(ROOT)))
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            if any(n == "tests" or n.startswith("tests.") for n in names):
                offenders.append(f"{path.relative_to(ROOT)} imports {names}")
    workflows = ROOT / ".github"
    if workflows.is_dir():
        for path in workflows.rglob("*.y*ml"):
            if "downstream_seam" in path.read_text(encoding="utf-8", errors="replace"):
                offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []


def test_a_separate_process_runs_the_real_verifier_while_the_seam_is_active(case, downstream_test_only_attestation,
                                                                             tmp_path):
    """CI publish / reconcile run as separate processes: an active seam in this process does not reach them."""
    assert tte.verify_test_attestation(case.att, **case.kw)["status"] == "PASS"  # seam (this process only)
    (tmp_path / "att.json").write_text(json.dumps(case.att))
    kw = {k: v for k, v in case.kw.items() if k != "keyring"}
    code = ("import json, os, sys; sys.path.insert(0, %r)\n"
            "from core import trusted_test_evidence as tte\n"
            "att = json.load(open(%r)); kr = tte.TestRunnerKeyring(json.loads(os.environ['KR']))\n"
            "try:\n    tte.verify_test_attestation(att, keyring=kr, **json.loads(os.environ['KW']))\n    print('PASS')\n"
            "except tte.TestEvidenceUnknown as e:\n    print('UNKNOWN', e)\n") % (str(ROOT), str(tmp_path / "att.json"))
    env = {**os.environ, "KW": json.dumps(kw),
           "KR": json.dumps({case.runner.key_id: {"public_key": case.runner.public_key_hex}})}
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=ROOT)
    assert p.stdout.startswith("UNKNOWN") and "(F7-RT-01)" in p.stdout, p.stdout + p.stderr


# --- 4. nothing produced under the seam is consumable as trusted execution evidence ------------

def test_records_produced_under_the_seam_are_not_trusted_evidence_afterwards(tmp_path, monkeypatch, request):
    from tests.test_repair_reconcile import _call, _case
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    with pytest.MonkeyPatch.context() as m:
        hits = seam.install(m, request)
        result = _call(aios, kwargs)  # downstream logic runs and consumes the attestation
        assert result["status"] == "RECONCILED" and hits == [result["attestation_id"]]
    assert tte.verify_test_attestation is REAL_VERIFY  # seam reverted
    ledger = list((aios / tte.ATTESTATION_LEDGER_DIR).iterdir())
    assert len(ledger) == 1  # the consumption record exists ...
    # ... but neither the publish re-check nor a fresh reconcile accept it as trusted evidence.
    with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-RT-01\)"):
        _call(aios, {**kwargs, "attestation_mode": "verify_consumed"})
    with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-RT-01\)"):
        _call(aios, kwargs)
    # The seam's return value is the signed statement, not a new attestation: feeding it back is UNKNOWN.
    with pytest.raises(tte.TestEvidenceUnknown):
        REAL_VERIFY({"attestation": {"type": tte.ATTESTATION_TYPE, "statement": {**result, "seam": True},
                                     "signature": "0" * 128}},
                    repository=kwargs["repository"], run_id=kwargs["run_id"], base_sha=kwargs["base_sha"],
                    patch_digest="3" * 64, trusted_repo=kwargs.get("trusted_repo"))


def test_context_heuristics_are_not_a_security_boundary(tmp_path):
    """A same-process caller can forge pytest markers; seam guards are test hygiene only."""
    code = (
        "from pathlib import Path\n"
        "import os, sys; ROOT = Path(%r); sys.path.insert(0, str(ROOT))\n"
        "os.environ['PYTEST_CURRENT_TEST'] = 'forged::test_context (call)'\n"
        "import pytest\n"
        "from types import SimpleNamespace\n"
        "import importlib.util\n"
        "spec = importlib.util.spec_from_file_location('downstream_seam', ROOT / 'tests' / 'downstream_seam.py')\n"
        "s = importlib.util.module_from_spec(spec); spec.loader.exec_module(s)\n"
        "from core import trusted_test_evidence as tte\n"
        "mp = pytest.MonkeyPatch()\n"
        "req = SimpleNamespace(node=SimpleNamespace(path=Path(s._TESTS_DIR / 'forged_test.py'), user_properties=[]))\n"
        "s.install(mp, req)\n"
        "assert getattr(tte.verify_test_attestation, '__aios_downstream_seam__', False)\n"
        "mp.undo()\n"
        "print('EXPECTED_LIMITATION_CONFIRMED')\n"
    ) % str(ROOT)
    env = {k: v for k, v in os.environ.items() if not k.startswith("AIOS_REPAIR_")}
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, cwd=ROOT)
    assert p.returncode == 0 and p.stdout.strip() == "EXPECTED_LIMITATION_CONFIRMED", p.stdout + p.stderr


def test_mutation_apply_rolls_back_when_a_later_anchor_is_missing(tmp_path, monkeypatch):
    import runpy
    tool = runpy.run_path(str(ROOT / "scripts" / "f7_runtime_mutation.py"), run_name="f7_mutation_test")
    first = tmp_path / "first.py"
    second = tmp_path / "second.py"
    first.write_text("alpha = 1\\n")
    second.write_text("beta = 2\\n")
    tool["apply"].__globals__["ROOT"] = tmp_path
    with pytest.raises(RuntimeError, match="anchor not unique/absent"):
        tool["apply"]([("first.py", "alpha = 1", "alpha = 9"),
                       ("second.py", "missing = 0", "missing = 1")])
    assert first.read_text() == "alpha = 1\\n"
    assert second.read_text() == "beta = 2\\n"
