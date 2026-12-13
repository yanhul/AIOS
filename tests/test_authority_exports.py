"""Regression test: core.authority.__all__ must not be shadowed by a duplicate definition."""
import ast
from pathlib import Path


def test_authority_has_single_all_and_exports_lifecycle_and_signer_apis():
    src = (Path(__file__).resolve().parents[1] / "core" / "authority.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    all_assignments = [
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets)
    ]
    assert len(all_assignments) == 1, f"expected 1 __all__ assignment, found {len(all_assignments)}"

    import core.authority as authority

    expected = {
        "AUTHORITY_ATTESTATION_SECRET_ENV",
        "register_process_signer",
        "persist_contract",
        "persist_permit",
        "persist_attestation",
        "load_contract",
        "load_permit",
        "load_attestation",
        "load_permit_lifecycle",
        "revoke_permit",
        "authorize",
    }
    assert set(authority.__all__) == expected
    assert len(authority.__all__) == len(expected)
    for name in expected:
        assert hasattr(authority, name), f"missing exported symbol: {name}"


def test_authority_star_import_exposes_revocation_and_signer():
    ns = {}
    exec("from core.authority import *", ns)
    for name in ("register_process_signer", "load_permit_lifecycle", "revoke_permit"):
        assert name in ns, f"{name} missing from star import"
