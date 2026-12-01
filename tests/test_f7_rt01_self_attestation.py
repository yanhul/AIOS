# AIOS-CONTRACT: F7-RT-01. A runner key cannot self-assert independent execution: a statement signed by
#                a registered runner key that claims INDEPENDENTLY_ATTESTED (and any custody string) is
#                UNKNOWN; every earlier verifier gate still fires first.
# AIOS-REGRESSION: F7-RT-01 (0cb0e35: such a statement verified PASS with no worker executed).
# AIOS-OWNER: security/F7 runtime audit of PR #184 @ 0cb0e35
# AIOS-BASELINE: fails on 0cb0e35 (docs/evidence/f7-runtime/adversarial_results.json).
# AIOS-COVERAGE-GAP: no independent execution-attestation trust anchor exists; PASS is unreachable.
import copy

import pytest

from core import blackbox_contract as bc
from core import independent_oracle as io
from core import trusted_test_evidence as tte
from tests.f7_audit_support import Repo

GOOD = [{"kind": "returned", "value": 5}, {"kind": "raised", "exc_type": "ZeroDivisionError"},
        {"kind": "returned", "value": {"ok": True, "n": [1, 2.5, None]}}]


@pytest.fixture
def repo():
    r = Repo()
    yield r
    r.cleanup()


def _statement(repo, signer, obs, *, custody="PRODUCTION", attestation=tte.EXECUTION_ATTESTATION_REQUIRED):
    from core.attestation_signer import recompute_base
    contracts = bc.load_from_git(str(repo.repo), repo.base)
    ids = [c["case_id"] for c in contracts["cases"]]
    tree, cfg, _ = recompute_base(str(repo.repo), repo.base)
    comp = {"status": "COMPLETE", "verdict": "PASS", "reasons": [], "base_inventory_count": len(ids),
            "base_inventory_digest": tte.inventory_digest(ids), "collected": len(ids), "passed": len(ids),
            "failed": 0, "skipped": 0}
    env = {"os_sandbox": "REQUIRED_AND_USED", "oracle_isolation": tte.ORACLE_ISOLATION_REQUIRED,
           "verdict_engine": "TRUSTED_ORACLE_INTERPRETER", "key_custody": custody}
    return {"attestation": signer.sign(tte.build_statement(
        repository="o/r", run_id=5, base_sha=repo.base, base_tree=tree, patch_digest="3" * 64,
        test_config_digest=cfg, base_inventory=ids, environment=env, completion=comp, stdout="", stderr="",
        junit_xml=b"", verdict_provenance=tte.VERDICT_PROVENANCE_REQUIRED, oracle_identity=io.ORACLE_IDENTITY,
        command=bc.BLACKBOX_COMMAND, contract_digest=contracts["digest"],
        test_inventory_digest=contracts["inventory"]["digest"], execution_attestation=attestation,
        blackbox_evidence={"contract_digest": contracts["digest"],
                           "cases": [{"case_id": i, "observation": o} for i, o in zip(ids, obs)]}))}


# --- F7-RT-01 -----------------------------------------------------------------------------------

@pytest.mark.parametrize("custody", ["PRODUCTION", "HSM", "SYNTHETIC_PRODUCTION"])
def test_runner_key_cannot_self_assert_independent_execution(repo, custody):
    """No worker ran; the runner key signs INDEPENDENTLY_ATTESTED + non-test custody. Must stay UNKNOWN,
    and the rejection must be the final gate (every other binding verified first)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    runner = tte.TestRunnerSigner(Ed25519PrivateKey.generate())
    kr = tte.TestRunnerKeyring({runner.key_id: {"public_key": runner.public_key_hex}})
    kw = dict(repository="o/r", run_id=5, base_sha=repo.base, patch_digest="3" * 64, keyring=kr,
              trusted_repo=str(repo.repo))
    with pytest.raises(tte.TestEvidenceUnknown, match="self-asserted by the runner key"):
        tte.verify_test_attestation(_statement(repo, runner, GOOD, custody=custody), **kw)
    # Earlier gates still fire first (the final gate is not masking them).
    bad = copy.deepcopy(GOOD)
    bad[0]["value"] = -1
    with pytest.raises(tte.TestEvidenceUnknown, match="not PASS"):
        tte.verify_test_attestation(_statement(repo, runner, bad, custody=custody), **kw)
    with pytest.raises(tte.TestEvidenceUnknown, match="not independently attested execution"):
        tte.verify_test_attestation(_statement(repo, runner, GOOD, attestation=tte.EXECUTION_ATTESTATION_RUNNER_CLAIM),
                                    **kw)


