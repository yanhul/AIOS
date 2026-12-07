import pytest

from scripts import product_e2e_durable_crash_recovery as product_e2e


def test_product_e2e_crash_harness_blocks_before_temp_state_without_service(monkeypatch):
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SOCKET", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_UID", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    with pytest.raises(SystemExit, match="absolute Unix socket"):
        product_e2e.main()
