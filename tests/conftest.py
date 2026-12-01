import pytest

from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
from core.provider_authority import PROVIDER_SIGNING_KEYS_ENV
from core.provider_ed25519 import ED25519_KEYRING_ENV
from tests.provider_keys import ED25519_PUBLIC_KEYRING_JSON, KEYRING_JSON as PROVIDER_KEYRING_JSON, SIGNING_KEYS_JSON
from tests.retry_issuers import KEYRING_JSON


@pytest.fixture(autouse=True)
def _deployment_trust_anchors(monkeypatch):
    """Simulate deployment-supplied trust anchors (never stored in AIOS state)."""
    monkeypatch.setenv(RETRY_KEYRING_ENV, KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_KEYRING_ENV, PROVIDER_KEYRING_JSON)
    monkeypatch.setenv(PROVIDER_SIGNING_KEYS_ENV, SIGNING_KEYS_JSON)
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "unit-test-authority-secret-32")
    monkeypatch.setenv("AIOS_EVIDENCE_SIGNING_SECRET", "unit-test-evidence-secret-32")
    if ED25519_PUBLIC_KEYRING_JSON is not None:
        monkeypatch.setenv(ED25519_KEYRING_ENV, ED25519_PUBLIC_KEYRING_JSON)


@pytest.fixture(autouse=True)
def _isolate_absorption_artifacts(tmp_path, monkeypatch):
    """Keep pytest and nested pytest runs from writing into tracked research artifacts."""
    outputs = (
        "AIOS_ABSORPTION_OUT",
        "AIOS_ABSORPTION_VERIFY",
        "AIOS_ABSORPTION_EXECUTOR_OUT",
        "AIOS_ABSORPTION_VERIFY_OUT",
        "AIOS_ABSORPTION_PROMOTION_OUT",
        "AIOS_ABSORPTION_RUNTIME_PROOF_OUT",
        "AIOS_ABSORPTION_REPAIR_OUT",
        "AIOS_ABSORPTION_OUTCOME",
    )
    for name in outputs:
        monkeypatch.setenv(name, str(tmp_path / (name.lower() + ".json")))


@pytest.fixture
def downstream_test_only_attestation(monkeypatch, request):
    """Isolated downstream test seam (tests/downstream_seam.py). Outcomes are DOWNSTREAM_TEST_ONLY,
    never F7-01 PASS: the real verifier runs every binding; only its final F7-RT-01 rejection is
    converted, so the logic below the verifier can be unit-tested."""
    from tests.downstream_seam import install
    return install(monkeypatch, request)
