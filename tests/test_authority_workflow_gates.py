from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_autonomous_repair_blocks_before_try_provider_proposal():
    workflow = (ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    assert "authority_boundary_preflight:" in workflow
    assert "needs: authority_boundary_preflight" in workflow
    assert workflow.index("authority_boundary_preflight:") < workflow.index("propose1:")
    assert workflow.index("needs: authority_boundary_preflight") < workflow.index("Dispatch bounded proposal request to TRY")
    assert "AIOS_AUTHORITY_ATTESTATION_SECRET" not in workflow


def test_product_crash_recovery_job_is_gated_until_authority_is_deployed():
    workflow = (ROOT / ".github/workflows/product-e2e.yml").read_text(encoding="utf-8")
    assert "durable-authority-preflight:" in workflow
    assert "needs: durable-authority-preflight" in workflow
    assert workflow.index("durable-authority-preflight:") < workflow.index("durable-crash-recovery:")
