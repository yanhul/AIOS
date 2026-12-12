#!/usr/bin/env python3
"""Build or check tests/contracts/INVENTORY.json (F7-AUDIT-03).

The inventory is derived statically (``ast``, no import, no execution) from the
tracked test files by ``core.blackbox_contract.static_test_ids``; every test id
is listed explicitly with a classification and a justification.

Classification policy (explicit, reviewable; nothing is omitted):

* BLACK_BOX_CONVERTIBLE: the test's semantics are pure JSON-in/JSON-out
  assertions with literal expected values, reproduced 1:1 as contract cases in
  tests/contracts/*.json (CONVERTED below). The expected values are copied
  from the test's own assertions, not from running the implementation.
* SECURITY_CRITICAL: a white-box test (imports and drives the implementation
  in-process) that guards an authority/evidence/receipt/key/sandbox/durability
  invariant (file patterns in SECURITY_PATTERNS, plus shadowed definitions of
  security-relevant tests). Not convertible: its verdict stays UNKNOWN.
* WHITE_BOX_NOT_CONVERTIBLE: every other test (fixtures, filesystem,
  monkeypatching, subprocesses, non-JSON values): UNKNOWN.
* NOT_REQUIRED_WITH_JUSTIFICATION: currently unused. No test is excluded.

Usage: ``python scripts/build_test_inventory.py --write`` or ``--check`` (exit 1 on drift).
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import blackbox_contract as bc  # noqa: E402

CONVERTED = {
    "tests/test_audit_p2_nonfinite_timestamps.py::test_canonical_json_unchanged_for_finite_values": (
        False, ["tests/contracts/canonical_json.json::finite-values-unchanged"]),
    "tests/test_f6_f7_trusted_test_evidence.py::test_protected_test_paths": (
        True, [f"tests/contracts/protected_test_paths.json::f6-protected-{i:02d}" for i in range(10)]
        + ["tests/contracts/protected_test_paths.json::f6-unprotected-core-module"]),
    "tests/test_audit_pr184_independent.py::test_pytest_config_and_interpreter_startup_paths_are_protected": (
        True, [f"tests/contracts/protected_test_paths.json::pr184-startup-{i:02d}" for i in range(13)]),
    "tests/test_audit_pr184_independent.py::test_dot_pytest_ini_plugin_injection_is_protected": (
        True, ["tests/contracts/protected_test_paths.json::pr184-dot-pytest-ini"]),    # B13: permit/contract binding and permit attestation, reproduced 1:1 as black-box cases.
    "tests/test_m6_contract.py::TestM6Contract::test_contract_identity_is_deterministic": (
        True, ["tests/contracts/permit_binding.json::m6-identity-deterministic", "tests/contracts/permit_binding.json::m6-identity-deterministic-copy"]),
    "tests/test_m6_contract.py::TestM6Contract::test_permit_binds_to_contract": (
        True, ["tests/contracts/permit_binding.json::m6-permit-issued", "tests/contracts/permit_binding.json::m6-permit-binds"]),
    "tests/test_m6_contract.py::TestM6Contract::test_capability_escalation_fails": (
        True, ["tests/contracts/permit_binding.json::m6-permit-issued", "tests/contracts/permit_binding.json::m6-capability-escalation"]),
    "tests/test_m6_contract.py::TestM6Contract::test_policy_change_invalidates_permit": (
        True, ["tests/contracts/permit_binding.json::m6-permit-issued", "tests/contracts/permit_binding.json::m6-policy-change"]),
    "tests/test_m6_contract.py::TestM6Contract::test_terminal_conditions_are_contract_data": (
        True, ["tests/contracts/permit_binding.json::m6-identity-deterministic", "tests/contracts/permit_binding.json::m6-terminal-states-in-identity"]),
    "tests/test_attestation.py::test_attestation_binds_external_permit": (
        True, ["tests/contracts/permit_binding.json::att-permit-issued", "tests/contracts/permit_binding.json::att-issued", "tests/contracts/permit_binding.json::att-verifies", "tests/contracts/permit_binding.json::att-forged-permit-id",
               "tests/contracts/permit_binding.json::att-wrong-secret"]),
}
SECURITY_PATTERNS = ("audit", "authority", "attestation", "receipt", "test_f3_", "test_f6_", "test_f7_", "test_l5_",
                     "key_isolation", "effect", "gateway", "reconcile", "trusted_tests", "permit", "durab", "wal",
                     "journal", "uncommitted", "evidence_gate", "mutation_proof", "absorption_verifier",
                     "autonomous_repair", "repair_agent", "try_", "minimind_runner", "capabilit")


def tracked_files() -> dict[str, bytes]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         capture_output=True, check=True).stdout
    files = {}
    for rel in out.decode().split("\0"):
        if rel and (bc.is_contract_path(rel) or bc.is_white_box_test_path(rel)
                    or bc.is_collection_config_path(rel)) and (ROOT / rel).is_file():
            files[rel] = (ROOT / rel).read_bytes()
    return files


def classify(tid: str) -> dict:
    path = tid.split("::", 1)[0]
    name = Path(path).name
    if tid in CONVERTED:
        crit, cases = CONVERTED[tid]
        return {"id": tid, "class": "BLACK_BOX_CONVERTIBLE", "security_critical": crit, "contracts": cases,
                "justification": "pure JSON-in/JSON-out assertions with literal expected values; reproduced "
                                 "1:1 as black-box contract cases"}
    if "[SHADOWED@" in tid:
        return {"id": tid, "class": "SECURITY_CRITICAL", "security_critical": True, "contracts": [],
                "justification": "SHADOWED: redefined later in the same module, so pytest never executes this "
                                 "definition; its intended check is unverified (pre-existing defect): UNKNOWN"}
    if any(p in name for p in SECURITY_PATTERNS):
        return {"id": tid, "class": "SECURITY_CRITICAL", "security_critical": True, "contracts": [],
                "justification": "white-box security regression (imports and drives the implementation "
                                 "in-process); not representable as a black-box contract: UNKNOWN"}
    return {"id": tid, "class": "WHITE_BOX_NOT_CONVERTIBLE", "security_critical": False, "contracts": [],
            "justification": "white-box test (in-process imports, fixtures, filesystem, monkeypatching or "
                             "non-JSON values); not representable as a black-box contract: UNKNOWN"}


def build(files: dict[str, bytes]) -> dict:
    # The audit suite may have imported this script earlier from another checkout.
    # Resolve the contract module at call time so the builder and verifier use the
    # same already-loaded module (and therefore the same inventory schema).
    from core import blackbox_contract as current_bc
    bc = current_bc
    cases = []
    for path in sorted(p for p in files if bc.is_contract_path(p) and p != bc.INVENTORY_PATH):
        cases.extend(bc.validate_contract_document(path, bc.strict_loads(files[path], max_bytes=bc.MAX_CONTRACT_BYTES)))
    ids = sorted(t for p in files if bc.is_white_box_test_path(p) for t in bc.static_test_ids(p, files[p]))
    tests = [classify(t) for t in ids]
    covered = {c for t in tests for c in t["contracts"]}
    return bc.with_case_inventory(
        {"schema": bc.INVENTORY_SCHEMA, "inventory_digest": bc.test_inventory_digest(ids),
         "contract_digest": bc.contract_digest(cases),
         "standalone_contracts": sorted(c["case_id"] for c in cases if c["case_id"] not in covered),
         "tests": tests}, files)


def render(manifest: dict) -> str:
    return json.dumps(manifest, indent=1, sort_keys=True) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = ap.parse_args()
    files = tracked_files()
    manifest = build(files)
    target = ROOT / bc.INVENTORY_PATH
    files[bc.INVENTORY_PATH] = render(manifest).encode()
    summary = bc.load_tree(files)["inventory"]  # full verification of what would be committed
    if args.write:
        target.write_text(render(manifest), encoding="utf-8")
    elif not target.exists() or target.read_text(encoding="utf-8") != render(manifest):
        print(json.dumps({"inventory": "DRIFT", "hint": "run scripts/build_test_inventory.py --write"}))
        return 1
    print(json.dumps({"inventory": "OK", "digest": summary["digest"], "count": summary["count"],
                      "counts": summary["counts"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
