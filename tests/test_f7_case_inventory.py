# AIOS-CONTRACT: F7-03 case-level inventory. The verifier derives every runtime node, including each
#                parametrized case, from the trusted base blobs (ast only, no import/execution); the
#                committed manifest must equal that derivation field by field; constructs whose ids are
#                not determined by source are UNKNOWN (never guessed) and make verification UNKNOWN;
#                inherited test methods fail closed; the derivation equals real pytest collection.
# AIOS-REGRESSION: F7-03 (inventory listed 963 base ids; 489 parametrized runtime nodes were not
#                  individually accounted; tests inherited from a local class were silently omitted).
# AIOS-OWNER: security/F7 independent verification (claude/f7-hardening-verification-aios-07x2ap)
# AIOS-BASELINE: at 6cd6561 the manifest has no case fields and static_test_ids omits inherited tests.
# AIOS-COVERAGE-GAP: cases computed at import time, custom decorators, fixture params, class-level or
#                    pytestmark parametrization and duplicate ids are UNKNOWN by design.
import copy
import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from core import blackbox_contract as bc
from core import static_case_ids as sc
from tests.f7_audit_support import CONTRACT, manifest_for

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_test_inventory as bti  # noqa: E402

PARAM_TEST = textwrap.dedent('''\
    import pytest

    @pytest.mark.parametrize("x", [1, 2, 3])
    def test_p(x):
        assert x

    def test_plain():
        pass
    ''')


def _files(test_src=PARAM_TEST, extra=None):
    files = {"calc.py": "def add(a, b):\n    return a + b\n", "tests/contracts/calc.json": json.dumps(CONTRACT),
             "tests/test_mod.py": test_src, **(extra or {})}
    files[bc.INVENTORY_PATH] = json.dumps(manifest_for(files))
    return files


def _load(files):
    return bc.load_tree({k: v.encode() if isinstance(v, str) else v for k, v in files.items()})


def _tamper(files, fn):
    m = json.loads(files[bc.INVENTORY_PATH])
    fn(m)
    return {**files, bc.INVENTORY_PATH: json.dumps(m)}


def _entry(m, tid):
    return next(e for e in m["tests"] if e["id"] == tid)


def _derive(src, path="tests/test_x.py"):
    ids = bc.static_test_ids(path, src.encode())
    return sc.static_test_cases(path, src.encode(), ids)


# --- 1. every case is bound to the trusted source ------------------------------------------------

def test_manifest_cases_equal_the_verifiers_own_derivation():
    inv = _load(_files())["inventory"]
    assert inv["unknown_cases"] == []
    assert inv["counts"]["runtime_nodes_static_verified"] == 4
    m = json.loads(_files()[bc.INVENTORY_PATH])
    assert [c["node_id"] for c in _entry(m, "tests/test_mod.py::test_p")["cases"]] == [
        "tests/test_mod.py::test_p[1]", "tests/test_mod.py::test_p[2]", "tests/test_mod.py::test_p[3]"]


EXPLICIT_IDS_TEST = PARAM_TEST.replace('[1, 2, 3])', '[1, 2, 3], ids=["a", "b", "c"])')


@pytest.mark.parametrize("change", ["add-case", "remove-case", "change-param-id", "modify-value-keep-explicit-id"])
def test_source_change_without_manifest_change_is_rejected(change):
    """The manifest was built for the old source; the trusted source now has other cases or values."""
    files = _files(EXPLICIT_IDS_TEST if change == "modify-value-keep-explicit-id" else PARAM_TEST)
    new = {"add-case": PARAM_TEST.replace("[1, 2, 3]", "[1, 2, 3, 4]"),
           "remove-case": PARAM_TEST.replace("[1, 2, 3]", "[1, 2]"),
           "change-param-id": EXPLICIT_IDS_TEST,
           # same node ids, different parameter value: bound through the source digest
           "modify-value-keep-explicit-id": EXPLICIT_IDS_TEST.replace("[1, 2, 3]", "[1, 2, 99]")}[change]
    with pytest.raises(bc.ContractError, match="another source|cases differ"):
        _load({**files, "tests/test_mod.py": new})


HIDE = {
    "drop-case": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"].pop(), "cases differ"),
    "add-fake-case": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"].append(
        {"case_id": "9", "node_id": "tests/test_mod.py::test_p[9]", "class": "WHITE_BOX_NOT_CONVERTIBLE"}),
        "cases differ"),
    "rename-case": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"][0].update(
        case_id="one", node_id="tests/test_mod.py::test_p[one]"), "cases differ"),
    "duplicate-node": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"].__setitem__(
        1, dict(_entry(m, "tests/test_mod.py::test_p")["cases"][0])), "cases differ"),
    "downgrade-case-class": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"][0].update(
        {"class": "NOT_REQUIRED_WITH_JUSTIFICATION"}), "classified differently"),
    "forge-source-digest": (lambda m: _entry(m, "tests/test_mod.py::test_p").update(source_sha256="0" * 64),
                            "another source"),
    "claim-unknown": (lambda m: _entry(m, "tests/test_mod.py::test_p").update(
        case_status="UNKNOWN", unknown_reason="x", cases=[]), "case status differs"),
    "forge-provenance": (lambda m: m["collection"].update(method="RUNTIME_PYTEST"), "provenance"),
    "forge-config-digest": (lambda m: m["collection"].update(collection_config_digest="0" * 64), "provenance"),
    "forge-case-digest": (lambda m: m.update(case_inventory_digest="0" * 64), "case inventory digest"),
    "extra-case-field": (lambda m: _entry(m, "tests/test_mod.py::test_p")["cases"][0].update(note="x"),
                         "case schema"),
    "v1-manifest": (lambda m: [m.pop("collection"), m.pop("case_inventory_digest")], "schema mismatch"),
}


@pytest.mark.parametrize("name", sorted(HIDE))
def test_manifest_cannot_hide_forge_or_reclassify_cases(name):
    fn, match = HIDE[name]
    with pytest.raises(bc.ContractError, match=match):
        _load(_tamper(_files(), fn))


def test_marking_a_derivable_test_unknown_or_an_unknown_test_verified_is_rejected():
    src = PARAM_TEST.replace("[1, 2, 3]", "[make()]") + "\ndef make():\n    return 1\n"
    files = _files(src)
    assert _load(files)["inventory"]["unknown_cases"] == ["tests/test_mod.py::test_p"]

    def claim_verified(m):
        e = _entry(m, "tests/test_mod.py::test_p")
        e.update(case_status="STATIC_VERIFIED", unknown_reason=None,
                 cases=[{"case_id": "1", "node_id": "tests/test_mod.py::test_p[1]", "class": e["class"]}])
    with pytest.raises(bc.ContractError, match="case status differs"):
        _load(_tamper(files, claim_verified))


# --- 2. constructs whose ids are not determined by source are UNKNOWN --------------------------

UNKNOWN_SOURCES = {
    "import-time-value": ('import os\n@pytest.mark.parametrize("x", [os.getcwd()])\ndef test_a(x): pass\n',
                          "computed at import time"),
    "environment-dependent": ('import os\n@pytest.mark.parametrize("x", [os.environ.get("AIOS_X", "a")])\n'
                              'def test_a(x): pass\n', "computed at import time"),
    "platform-dependent": ('import sys\n@pytest.mark.parametrize("x", [sys.platform])\ndef test_a(x): pass\n',
                           "computed at import time"),
    "list-mutated-at-import": ('CASES = [1, 2]\nCASES.append(3)\n'
                               '@pytest.mark.parametrize("x", CASES)\ndef test_a(x): pass\n',
                               "not bound exactly once|may be mutated"),
    "list-mutated-in-helper": ('CASES = [1, 2]\ndef grow():\n    CASES.append(3)\ngrow()\n'
                               '@pytest.mark.parametrize("x", CASES)\ndef test_a(x): pass\n', "may be mutated"),
    "list-aliased": ('CASES = [1, 2]\nALIAS = CASES\n@pytest.mark.parametrize("x", CASES)\ndef test_a(x): pass\n',
                     "may be mutated"),
    "list-rebound": ('CASES = [1]\nCASES = [1, 2]\n@pytest.mark.parametrize("x", CASES)\ndef test_a(x): pass\n',
                     "not bound exactly once"),
    "global-rebind": ('CASES = [1]\ndef f():\n    global CASES\n    CASES = [2]\n'
                      '@pytest.mark.parametrize("x", CASES)\ndef test_a(x): pass\n', "not bound exactly once"),
    # pytest >= 9.2 replaces a str value over 100 chars by argname+index (or a digest, per ini); older pytest
    # keeps the full value. Version-dependent ids are UNKNOWN, never guessed.
    "long-string-value": ('@pytest.mark.parametrize("x", ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "short"])\ndef test_a(x): pass\n',
                          "depends on the pytest version"),
    "duplicate-ids": ('@pytest.mark.parametrize("x", [1, 1])\ndef test_a(x): pass\n', "duplicate parameter ids"),
    "callable-ids": ('def idf(v): return str(v)\n@pytest.mark.parametrize("x", [1, 2], ids=idf)\n'
                     'def test_a(x): pass\n', "ids is not a literal list"),
    "custom-decorator": ('def deco(f): return f\n@deco\n@pytest.mark.parametrize("x", [1])\ndef test_a(x): pass\n',
                         "may change collection"),
    "pytestmark-parametrize": ('pytestmark = pytest.mark.parametrize("x", [1, 2])\ndef test_a(x): pass\n',
                               "pytestmark"),
    "class-level-parametrize": ('@pytest.mark.parametrize("x", [1, 2])\nclass TestC:\n'
                                '    def test_a(self, x): pass\n', "class-level parametrize"),
    "fixture-params": ('@pytest.fixture(params=[1, 2])\ndef f(request): return request.param\n'
                       'def test_a(f): pass\n', "fixture with params"),
    "empty-argvalues": ('@pytest.mark.parametrize("x", [])\ndef test_a(x): pass\n', "empty argvalues"),
    "float-overflow": ('@pytest.mark.parametrize("x", [1e308 * 10])\ndef test_a(x): pass\n',
                       "computed at import time"),
    "f-string-value": ('N = 3\n@pytest.mark.parametrize("x", [f"v{N}"])\ndef test_a(x): pass\n',
                       "computed at import time"),
    "imported-value": ('from os import sep\n@pytest.mark.parametrize("x", [sep])\ndef test_a(x): pass\n',
                       "computed at import time"),
    "decorated-def-value": ('import functools\n@functools.lru_cache\ndef g(): pass\n'
                            '@pytest.mark.parametrize("x", [g])\ndef test_a(x): pass\n', "computed at import time"),
}


@pytest.mark.parametrize("name", sorted(UNKNOWN_SOURCES))
def test_non_derivable_parametrization_is_unknown_not_guessed(name):
    src, reason = UNKNOWN_SOURCES[name]
    out = _derive("import pytest\n" + src)
    status, why, cases = out["tests/test_x.py::test_a"] if "tests/test_x.py::test_a" in out else \
        out["tests/test_x.py::TestC::test_a"]
    assert (status, cases) == (sc.UNKNOWN, []) and why
    import re
    assert re.search(reason, why), why


def test_parametrized_conftest_fixture_makes_cases_in_scope_unknown():
    conftest = "import pytest\n@pytest.fixture(params=[1, 2])\ndef f(request):\n    return request.param\n"
    inv = _load(_files(extra={"tests/conftest.py": conftest}))["inventory"]
    assert sorted(inv["unknown_cases"]) == ["tests/test_mod.py::test_p", "tests/test_mod.py::test_plain"]


def test_pytest_configuration_makes_every_case_unknown():
    files = _files(extra={"pytest.ini": "[pytest]\nmarkers =\n    slow: slow\n"})
    inv = _load(files)["inventory"]
    assert set(inv["unknown_cases"]) == {"tests/test_mod.py::test_p", "tests/test_mod.py::test_plain"}


def test_collection_hook_still_makes_the_whole_inventory_unknown():
    src = PARAM_TEST + "\ndef pytest_generate_tests(metafunc):\n    pass\n"
    with pytest.raises(bc.ContractError, match="collection hook pytest_generate_tests"):
        _load({**_files(), "tests/test_mod.py": src})


@pytest.mark.parametrize("src", [
    "class TestA:\n    def test_a(self): pass\nclass TestB(TestA):\n    pass\n",
    "import unittest\nclass Base(unittest.TestCase):\n    def test_u(self): pass\nclass Sub(Base):\n    pass\n",
], ids=["pytest-class", "unittest-class"])
def test_inherited_test_methods_fail_closed(src):
    """pytest collects TestB::test_a / Sub::test_u; the static inventory used to omit them silently."""
    with pytest.raises(bc.ContractError, match="inherits test methods"):
        bc.static_test_ids("tests/test_x.py", src.encode())


# --- 3. the static derivation equals real pytest collection ------------------------------------

SUPPORTED = textwrap.dedent('''\
    import pytest

    NAN, INF = float("nan"), float("inf")
    ROWS = {"b-key": 1, "a-key": 2}
    BASE = ["x", "y"]

    def helper():
        return 1

    class Marker:
        pass

    @pytest.mark.parametrize("v", [1, 2.5, -3, None, True, False, 1j, NAN, INF, -INF])
    def test_numbers(v):
        pass

    @pytest.mark.parametrize("v", ["plain", "tab\\there", "caf\\u00e9", "new\\nline", "sp ace", "a/b::c", b"by\\xfe"])
    def test_strings(v):
        pass

    @pytest.mark.parametrize("v", [helper, Marker, lambda: 1, [1, 2], {"k": 1}, (1, 2), {3}])
    def test_objects(v):
        pass

    @pytest.mark.parametrize("a, b", [(1, "x"), pytest.param(2, "y", id="explicit"), ("0" * 3, [1])])
    @pytest.mark.parametrize("c", range(2))
    def test_stacked(a, b, c):
        pass

    T0 = 1_000_000.0

    @pytest.mark.parametrize("now,label", [(T0 + 10_000, "late"), (T0 - 3600, "early"), (T0 * 0.5, "half"), (3 - 5, "neg")])
    def test_float_arithmetic(now, label):
        pass

    @pytest.mark.parametrize("v", [object(), lambda: 2], ids=["obj", "fn"])
    def test_explicit_ids_over_runtime_values(v):
        pass

    @pytest.mark.parametrize("k", sorted(ROWS))
    def test_sorted_dict_keys(k):
        pass

    @pytest.mark.parametrize("v", BASE + ["z"], ids=["one", None, "three"])
    def test_ids_and_concat(v):
        pass

    @pytest.mark.parametrize(("p", "q"), [[1, 2], [3, 4]], indirect=False)
    def test_list_rows(p, q):
        pass

    class TestGroup:
        @pytest.mark.parametrize("v", ["m1", "m2"])
        @pytest.mark.skipif(False, reason="x")
        def test_method(self, v):
            pass

    async def test_async_plain():
        pass
    ''')


def test_static_case_ids_equal_real_pytest_collection(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_supported.py").write_text(SUPPORTED, encoding="utf-8")
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": str(tmp_path),
           "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider",
                        "tests/test_supported.py"], cwd=tmp_path, capture_output=True, text=True, env=env)
    runtime = sorted(line.strip() for line in p.stdout.splitlines() if "::" in line)
    assert runtime, p.stdout + p.stderr
    src = SUPPORTED.encode()
    ids = bc.static_test_ids("tests/test_supported.py", src)
    derived = sc.static_test_cases("tests/test_supported.py", src, ids)
    unknown = {t: why for t, (st, why, _) in derived.items() if st != sc.STATIC_VERIFIED}
    assert unknown == {}
    static = sorted(sc.node_id(t, c) for t, (_, _, cases) in derived.items() for c in cases)
    assert static == runtime


def test_real_repository_every_runtime_node_is_verified_or_under_an_unknown_test():
    """Cross-check (not a trust source): real collection of this tree vs the committed case inventory."""
    files = bti.tracked_files()
    inv = bc.load_tree(files)["inventory"]
    manifest = json.loads(files[bc.INVENTORY_PATH])
    verified = {c["node_id"] for e in manifest["tests"] if e["case_status"] == sc.STATIC_VERIFIED for c in e["cases"]}
    unknown = set(inv["unknown_cases"])
    env = {"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/nonexistent",
           "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    # The quiet terminal reporter truncates long parametrized node IDs. Capture
    # pytest's actual session.items instead of parsing its human-readable output.
    collector = (
        "import json, pytest\n"
        "class Capture:\n"
        " def pytest_collection_finish(self, session):\n"
        "  print('AIOS_NODE_IDS_JSON=' + json.dumps([item.nodeid for item in session.items]))\n"
        "raise SystemExit(pytest.main(['--collect-only', '-q', '-p', 'no:cacheprovider'], plugins=[Capture()]))\n"
    )
    p = subprocess.run([sys.executable, "-B", "-c", collector], cwd=ROOT,
                       capture_output=True, text=True, env=env)
    marker = next((line for line in p.stdout.splitlines() if line.startswith("AIOS_NODE_IDS_JSON=")), None)
    assert p.returncode == 0 and marker is not None, p.stdout[-2000:] + p.stderr[-2000:]
    runtime_list = json.loads(marker.split("=", 1)[1])
    runtime = set(runtime_list)
    assert runtime and len(runtime) == len(runtime_list)  # nonempty, no duplicate nodes
    assert verified <= runtime, sorted(verified - runtime)[:10]  # nothing invented
    under_unknown = {n for n in runtime if n.split("[", 1)[0] in unknown}
    assert runtime - verified == under_unknown, sorted(runtime - verified - under_unknown)[:10]  # nothing hidden
    assert inv["counts"]["runtime_nodes_static_verified"] == len(verified)
    assert inv["counts"]["tests_with_unknown_cases"] == len(unknown)


def test_environment_does_not_change_the_derived_inventory(monkeypatch):
    """The derivation reads only blobs: environment variables and platform cannot change it."""
    files = {k: v.encode() for k, v in _files(UNKNOWN_SOURCES["environment-dependent"][0].join(
        ["import pytest\n", ""])).items()}
    first = bc.load_tree(files)["inventory"]
    monkeypatch.setenv("AIOS_X", "b")
    monkeypatch.setattr(sys, "platform", "win32")
    assert bc.load_tree(files)["inventory"] == first
    assert first["unknown_cases"] == ["tests/test_mod.py::test_a"]


# --- 4. consumers refuse UNKNOWN cases ---------------------------------------------------------

def test_verifier_refuses_attestation_when_a_case_is_unknown():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from core import trusted_test_evidence as tte
    from tests.f7_audit_support import Repo
    from tests.test_f7_rt01_self_attestation import GOOD, _statement
    src = 'import os\nimport pytest\n\n@pytest.mark.parametrize("x", [os.sep])\ndef test_env(x):\n    pass\n'
    probe = Repo()
    case_ids = [c["case_id"] for c in bc.load_from_git(str(probe.repo), probe.base)["cases"]]
    probe.cleanup()
    tid = "tests/test_env.py::test_env"
    repo = Repo(extra={"tests/test_env.py": src},
                classes={tid: ("BLACK_BOX_CONVERTIBLE", True, case_ids, "converted (test fixture)")})
    try:
        inv = bc.load_from_git(str(repo.repo), repo.base)["inventory"]
        assert inv["unknown_tests"] == [] and inv["unknown_cases"] == [tid]
        runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
        kr = tte.TestRunnerKeyring({runner.key_id: {"public_key": runner.public_key_hex}})
        with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-03\)"):
            tte.verify_test_attestation(_statement(repo, runner, GOOD), repository="o/r", run_id=5,
                                        base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
                                        trusted_repo=str(repo.repo))
    finally:
        repo.cleanup()


def test_inventory_result_without_case_derivation_is_unknown_to_the_verifier(monkeypatch):
    """A contracts mapping lacking ``unknown_cases`` (not derived) must not be read as 'no unknown cases'."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from core import trusted_test_evidence as tte
    from tests.f7_audit_support import Repo
    from tests.test_f7_rt01_self_attestation import GOOD, _statement
    repo = Repo()
    try:
        runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
        kr = tte.TestRunnerKeyring({runner.key_id: {"public_key": runner.public_key_hex}})
        att = _statement(repo, runner, GOOD)
        kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
                  trusted_repo=str(repo.repo))
        with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-RT-01\)"):  # control: reaches the final gate
            tte.verify_test_attestation(att, **kw)
        real = bc.load_from_git

        def without_case_field(*a, **k):
            out = real(*a, **k)
            out["inventory"].pop("unknown_cases")
            return out
        monkeypatch.setattr(bc, "load_from_git", without_case_field)
        with pytest.raises(tte.TestEvidenceUnknown, match=r"\(F7-03\)"):
            tte.verify_test_attestation(att, **kw)
    finally:
        repo.cleanup()
