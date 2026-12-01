import json, subprocess, sys, os, tempfile
sys.path.insert(0, "/home/user/AIOS")
from core import blackbox_contract as bc
from tests.f7_audit_support import Repo, CONTRACT

def runtime_ids(repo, rel):
    p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", rel],
                       cwd=repo, capture_output=True, text=True)
    return sorted(l for l in p.stdout.splitlines() if "::" in l)

res = {}
src = {
 "dyn_if": "import os\nif True:\n    def test_hidden():\n        assert False\n",
 "dyn_assign": "def _mk():\n    def t():\n        assert False\n    return t\ntest_generated = _mk()\n",
 "dyn_globals": "for i in range(2):\n    globals()[f'test_g{i}'] = lambda: None\n",
 "unittest_alias": "import unittest as u\nclass Base(u.TestCase):\n    pass\nclass Checks(Base):\n    def test_x(self):\n        self.assertTrue(False)\n",
 "generate_tests": "def pytest_generate_tests(metafunc):\n    pass\ndef test_ok():\n    pass\n",
}
for name, code in src.items():
    r = Repo()
    try:
        r.commit({f"tests/test_{name}.py": code})  # manifest of the attacker-shaped base: static view only
        try:
            static = bc.static_test_ids(f"tests/test_{name}.py", code.encode())
        except bc.ContractError as e:
            static = f"ContractError: {e}"
        try:
            loaded = bc.load_from_git(str(r.repo), r.base); verdict = "LOADED"
        except bc.ContractError as e:
            verdict = f"ContractError: {e}"
        rt = runtime_ids(r.repo, f"tests/test_{name}.py")
        res[name] = {"static_ids": static, "runtime_ids": rt, "load_from_git": verdict,
                     "result": "FAIL" if set(rt) - set(static) and verdict == "LOADED" else "PASS"}
    finally:
        r.cleanup()
# conftest hook deselects a test: static inventory still lists it, runtime does not run it
conf = "def pytest_collection_modifyitems(config, items):\n    items[:] = [i for i in items if 'sec' not in i.name]\n"
r = Repo(extra={"tests/test_sec.py": "def test_sec_guard():\n    assert True\n"})
try:
    r.commit({"tests/conftest.py": conf})
    try:
        bc.load_from_git(str(r.repo), r.base); verdict = "LOADED"
    except bc.ContractError as e:
        verdict = f"ContractError: {e}"
    rt = runtime_ids(r.repo, "tests")
    res["conftest_deselect"] = {"runtime_ids": rt, "load_from_git": verdict,
                                "result": "FAIL" if verdict == "LOADED" and not any("sec" in x for x in rt) else "PASS"}
finally:
    r.cleanup()
# F7-04: replace ref substitutes the base tree while base_sha stays the same
r = Repo()
try:
    a = r.base
    a_tree = r.git("rev-parse", a + "^{tree}")
    c2 = dict(CONTRACT); c2 = json.loads(json.dumps(CONTRACT)); c2["cases"][0]["expect"] = {"returns": -1}
    b = r.commit({"tests/contracts/calc.json": json.dumps(c2)}, remanifest=True)
    r.git("replace", a, b)
    try:
        loaded = bc.load_from_git(str(r.repo), a)
        from core.attestation_signer import recompute_base
        tree, _, _ = recompute_base(str(r.repo), a)
        res["replace_ref_base_substitution"] = {
            "base_sha": a, "true_tree": a_tree, "verifier_base_tree": loaded["base_tree"], "signer_tree": tree,
            "add_expect_loaded": [c["expect"] for c in loaded["cases"] if c["case_id"].endswith("add")],
            "result": "FAIL" if loaded["base_tree"] != a_tree else "PASS"}
    except Exception as e:
        res["replace_ref_base_substitution"] = {"result": "PASS", "rejected": f"{type(e).__name__}: {e}"}
finally:
    r.cleanup()
print(json.dumps(res, indent=1))
