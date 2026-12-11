# AIOS-CONTRACT: F7-AUDIT-03. The REAL AIOS repository carries tests/contracts/INVENTORY.json that
#                accounts for every statically derived test id exactly once with an explicit class;
#                converted tests have genuine black-box contracts; any unaccounted, removed, duplicated,
#                replaced or partial inventory is UNKNOWN; white-box tests stay UNKNOWN.
# AIOS-REGRESSION: F7-AUDIT-03 (synthetic fixtures presented as coverage of the AIOS suite).
# AIOS-OWNER: security/F7-AUDIT remediation (PR #184 independent audit of e1c4f4b)
# AIOS-BASELINE: e1c4f4b has no tests/contracts/ and no inventory: load_from_git(e1c4f4b) is UNKNOWN.
# AIOS-COVERAGE-GAP: base ids only here; per-case accounting (parametrization) is covered by
#                    tests/test_f7_case_inventory.py, where non-derivable cases stay UNKNOWN.
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core import blackbox_contract as bc  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_test_inventory as bti  # noqa: E402


@pytest.fixture(scope="module")
def tree():
    files = bti.tracked_files()
    assert bc.INVENTORY_PATH in files, "the AIOS repository must commit its test inventory"
    return files


def test_real_repository_inventory_accounts_for_every_test(tree):
    inv = bc.load_tree(tree)["inventory"]
    static = sorted(t for p in tree if bc.is_white_box_test_path(p) for t in bc.static_test_ids(p, tree[p]))
    assert inv["count"] == len(static) > 800
    assert inv["digest"] == bc.test_inventory_digest(static)
    counts = inv["counts"]
    assert counts["BLACK_BOX_CONVERTIBLE"] == len(bti.CONVERTED)
    assert counts["NOT_REQUIRED_WITH_JUSTIFICATION"] == 0
    assert sum(counts[c] for c in bc.TEST_CLASSES) == len(static)
    # White-box and security-critical tests are UNKNOWN: the real suite cannot PASS black-box.
    assert len(inv["unknown_tests"]) == len(static) - len(bti.CONVERTED) > 0

    # bc.load_tree above independently verifies every committed source hash, case id, case class,
    # collection-provenance field and digest against trusted source blobs. The builder is used here
    # only for the explicit classification policy; comparing whole objects also compares two
    # independently derived representations and can reject a valid, fully verified case manifest.
    committed = json.loads(tree[bc.INVENTORY_PATH])
    generated = bti.build(tree)
    policy_fields = ("id", "class", "security_critical", "contracts", "justification")
    project = lambda entries: [{key: entry[key] for key in policy_fields} for entry in entries]
    assert project(committed["tests"]) == project(generated["tests"])
    assert committed["standalone_contracts"] == generated["standalone_contracts"]


def test_static_inventory_is_cross_checked_by_an_independent_pytest_collection(tree):
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider"],
                         cwd=ROOT, capture_output=True, text=True,
                         env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/nonexistent"})
    collected = {line.split("[", 1)[0] for line in out.stdout.splitlines() if "::" in line}
    static = {t for p in tree if bc.is_white_box_test_path(p) for t in bc.static_test_ids(p, tree[p])}
    assert collected, out.stdout[-2000:] + out.stderr[-2000:]
    assert collected <= static, sorted(collected - static)[:10]   # nothing pytest runs is unaccounted
    shadowed = {t for t in static if "[SHADOWED@" in t}
    assert static - collected == shadowed, sorted(static - collected - shadowed)[:10]
    # Pre-existing defect surfaced (not fixed here): shadowed definitions that never run.
    assert shadowed == {
        "tests/test_capabilities.py::test_candidate_capability_is_discoverable_but_not_authorizable[SHADOWED@L112]",
        "tests/test_capabilities.py::test_contract_resolution_rejects_candidate_and_deprecated_capabilities"
        "[SHADOWED@L126]"}


def _mutate(tree, fn):
    files = dict(tree)
    fn(files)
    return files


def _manifest(files):
    return json.loads(files[bc.INVENTORY_PATH])


def _set_manifest(files, manifest):
    files[bc.INVENTORY_PATH] = json.dumps(manifest).encode()


def _drop_contract(files):
    del files["tests/contracts/canonical_json.json"]


def _duplicate_contract(files):
    files["tests/contracts/canonical_json_copy.json"] = files["tests/contracts/canonical_json.json"]


def _duplicate_case_in_file(files):
    doc = json.loads(files["tests/contracts/canonical_json.json"])
    doc["cases"].append(doc["cases"][0])
    files["tests/contracts/canonical_json.json"] = json.dumps(doc).encode()


def _replace_contract(files):
    doc = json.loads(files["tests/contracts/canonical_json.json"])
    doc["cases"][0]["expect"] = {"returns": "anything"}
    files["tests/contracts/canonical_json.json"] = json.dumps(doc).encode()


def _add_untracked_test(files):
    files["tests/test_new_untracked.py"] = b"def test_new():\\n    assert True\\n"


def _add_method_test(files):
    files["tests/test_new_class.py"] = b"class TestX:\\n    def test_m(self):\\n        pass\\n"


def _remove_from_inventory(files):
    m = _manifest(files)
    m["tests"] = [t for t in m["tests"] if not t["id"].startswith("tests/test_repair_reconcile.py::")]
    _set_manifest(files, m)


def _partial_inventory(files):
    m = _manifest(files)
    m["tests"] = m["tests"][: len(m["tests"]) // 2]
    _set_manifest(files, m)


def _duplicate_inventory_entry(files):
    m = _manifest(files)
    m["tests"].append(copy.deepcopy(m["tests"][0]))
    _set_manifest(files, m)


def _unclassified(files):
    m = _manifest(files)
    m["tests"][0]["class"] = "PASS"
    _set_manifest(files, m)


def _unjustified(files):
    m = _manifest(files)
    m["tests"][0]["justification"] = " "
    _set_manifest(files, m)


def _reclassify_security_as_converted(files):
    m = _manifest(files)
    victim = next(t for t in m["tests"] if t["class"] == "SECURITY_CRITICAL")
    victim.update({"class": "BLACK_BOX_CONVERTIBLE", "contracts": ["tests/contracts/nope.json::x"]})
    _set_manifest(files, m)


def _orphan_contract(files):
    doc = json.loads(files["tests/contracts/canonical_json.json"])
    doc["cases"].append({**doc["cases"][0], "id": "orphan"})
    files["tests/contracts/canonical_json.json"] = json.dumps(doc).encode()
    m = _manifest(files)
    m["contract_digest"] = bc.contract_digest(
        [c for p in sorted(files) if bc.is_contract_path(p) and p != bc.INVENTORY_PATH
         for c in bc.validate_contract_document(p, json.loads(files[p]))])
    _set_manifest(files, m)


def _stale_digest(files):
    m = _manifest(files)
    m["inventory_digest"] = "0" * 64
    _set_manifest(files, m)


def _no_manifest(files):
    del files[bc.INVENTORY_PATH]


@pytest.mark.parametrize("attack,match", [
    (_drop_contract, "missing or duplicated contracts|other contracts"),
    (_duplicate_contract, "other contracts"),  # a copied file has new case ids: digest mismatch
    (_duplicate_case_in_file, "duplicated"),
    (_replace_contract, "other contracts"),
    (_add_untracked_test, "unaccounted"),
    (_add_method_test, "unaccounted"),
    (_remove_from_inventory, "unaccounted"),
    (_partial_inventory, "unaccounted"),
    (_duplicate_inventory_entry, "duplicated"),
    (_unclassified, "explicitly classified"),
    (_unjustified, "explicitly classified"),
    (_reclassify_security_as_converted, "missing or duplicated contracts"),
    (_orphan_contract, "no inventory entry accounts"),
    (_stale_digest, "independently derived inventory"),
    (_no_manifest, "no test inventory manifest"),
])  # default pytest ids (function __name__ + match string): identical to the former ids callable
def test_inventory_attacks_are_unknown(tree, attack, match):
    with pytest.raises(bc.ContractError, match=match):
        bc.load_tree(_mutate(tree, attack))


def test_base_commit_change_is_detected():
    """e1c4f4b (the audited commit) has no inventory: its tests are unaccounted -> UNKNOWN."""
    have = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", "e1c4f4bc58ea4969466aecc432e75d7ab65de628"],
                          capture_output=True).returncode == 0
    if not have:
        pytest.skip("audited base commit is not in this clone: UNKNOWN")
    with pytest.raises(bc.ContractError, match="no test inventory manifest"):
        bc.load_from_git(str(ROOT), "e1c4f4bc58ea4969466aecc432e75d7ab65de628")


def test_real_contracts_are_genuine_and_detect_a_regression(tree, tmp_path):
    """Run the REAL contracts black-box against this tree in the sandbox; then against a deliberately
    broken implementation (negative control) they must FAIL."""
    from tests import f7_audit_support as sup
    if not (os.geteuid() == 0 and sup.sandbox_available()):
        pytest.skip("sandboxed oracle needs root: UNKNOWN")
    repo = _snapshot_repo(tmp_path)
    good = sup.oracle_in_process(repo, {})
    assert good["inventory"] == [c["case_id"] for c in bc.load_from_git(str(repo.repo), repo.base)["cases"]]
    assert all(c["verdict"] == "PASS" for c in good["cases"]), [c for c in good["cases"] if c["verdict"] != "PASS"]
    # The real suite is NOT PASS: its white-box/security-critical tests are UNKNOWN.
    assert good["verdict"] == "UNKNOWN" and good["status"] == "INCOMPLETE"
    assert len(good["white_box"]) == len(bc.load_tree(tree)["inventory"]["unknown_tests"])
    src = (ROOT / "core" / "trusted_test_evidence.py").read_text()
    broken = src.replace("def is_protected_test_path(path: str) -> bool:",
                         "def is_protected_test_path(path: str) -> bool:\\n    return False\\n\\n\\ndef _orig(path):", 1)
    assert broken != src
    bad = sup.oracle_in_process(repo, {"core/trusted_test_evidence.py": broken})
    verdicts = {c["case_id"].split("::")[1]: c["verdict"] for c in bad["cases"]}
    assert verdicts["f6-protected-00"] == "FAIL" and verdicts["f6-unprotected-core-module"] == "PASS"
    assert bad["verdict"] == "FAIL"


class _Snapshot:
    def __init__(self, repo, base):
        self.repo, self.base = repo, base


def _snapshot_repo(tmp_path):
    """A git repository whose single commit is this working tree (tracked + new files)."""
    repo = tmp_path / "aios"
    repo.mkdir()
    listing = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                             capture_output=True, check=True).stdout.decode().split("\\0")
    for rel in filter(None, listing):
        src = ROOT / rel
        if src.is_file() and not src.is_symlink():
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True,  # noqa: E731
                                    text=True).stdout.strip()
    git("init", "-q")
    git("config", "user.email", "t@example.invalid")
    git("config", "user.name", "t")
    git("add", "-A")
    git("commit", "-qm", "snapshot")
    os.chmod(tmp_path, 0o755)
    for p in [tmp_path, *tmp_path.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
    return _Snapshot(repo, git("rev-parse", "HEAD"))


