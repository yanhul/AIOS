import os

import pytest

from core.effect_authority import PROVIDER_KEYRING_ENV, RETRY_KEYRING_ENV
from core import authority
from core import authority_service
from core.authority_service import AuthorityService, PROTOCOL
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
    # Test-only in-process authority service. Production still requires Unix
    # socket IPC; the seam is injected by pytest and is never selected by env.
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", public_key)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", "/tmp/aios-test-authority.sock")
    def _test_issue(aios_dir, socket_path, contract, request_id):
        # Test-only in-process transport seam. The service still performs
        # policy/capability validation, derives the permit, signs it, and
        # commits the complete issuance bundle to the test authority tree.
        from core.capabilities import CapabilityRegistry
        from core.policy_registry import resolve_policy
        policy = resolve_policy(aios_dir, contract["policy_digest"])
        registry = CapabilityRegistry.load(aios_dir)
        service = AuthorityService(aios_dir, private_key, 65534, {os.getuid()}, {
            os.getuid(): {
                "actors": [contract["actor"]],
                "scopes": [contract["scope"]],
                "policy_digests": [contract["policy_digest"]],
                "capabilities": list(contract["capabilities"]),
                "allowed_effects": list(contract["allowed_effects"]),
                "evidence_required": list(contract["evidence_required"]),
                "terminal_states": list(contract["terminal_states"]),
                "max_attempts": contract["max_attempts"],
            }
        })
        response = service.handle(os.getuid(), {
            "protocol": PROTOCOL, "request_id": request_id,
            "operation": "ISSUE_EXECUTION_PERMIT", "contract": contract,
        })
        if response.get("status") != "ISSUED":
            raise RuntimeError("test authority rejected issuance")
        return response
    monkeypatch.setattr(authority, "_request_execution_permit", _test_issue)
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
