import json
import os
import pytest

from core.authority_service import (
    AuthorityService, AuthorityServiceError, PROTOCOL,
    verify_permit_attestation, _no_duplicate_pairs,
)

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:
    Ed25519PrivateKey = None


def test_duplicate_json_keys_rejected():
    with pytest.raises(ValueError, match="duplicate"):
        json.loads('{"x":1,"x":2}', object_pairs_hook=_no_duplicate_pairs)


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_worker_uid_must_differ_from_authority_uid():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="differ"):
        AuthorityService("/tmp/aios", key, os.getuid(), {os.getuid()})


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_domain_api_rejects_generic_sign_and_unknown_fields():
    key = Ed25519PrivateKey.generate()
    service = AuthorityService("/tmp/aios", key, 0, {1000})
    with pytest.raises(AuthorityServiceError, match="schema"):
        service.handle(1000, {"protocol": PROTOCOL, "request_id": "r",
                              "operation": "SIGN", "permit_id": "p", "payload": "arbitrary"})
    with pytest.raises(AuthorityServiceError, match="not authorized"):
        service.handle(1001, {"protocol": PROTOCOL, "request_id": "r",
                              "operation": "ATTEST_EXECUTION_PERMIT", "permit_id": "p"})


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
@pytest.mark.parametrize("permit_id", ["../escape", "/tmp/escape", "PT-" + "A" * 64, "PT-" + "0" * 63])
def test_service_rejects_noncanonical_permit_ids_before_state_access(permit_id):
    key = Ed25519PrivateKey.generate()
    service = AuthorityService("/tmp/aios", key, 0, {1000})
    with pytest.raises(AuthorityServiceError, match="invalid request"):
        service.handle(1000, {
            "protocol": PROTOCOL,
            "request_id": "request-1",
            "operation": "ATTEST_EXECUTION_PERMIT",
            "permit_id": permit_id,
        })


def test_daemon_cli_passes_explicit_uid_and_path_configuration(monkeypatch):
    import core.authority_service as module

    captured = {}
    def fake_run_server(**kwargs):
        captured.update(kwargs)

    monkeypatch.setattr(module, "run_server", fake_run_server)
    assert module.main([
        "--aios-dir", "/srv/aios-authority",
        "--socket", "/run/aios-authority.sock",
        "--private-key", "/etc/aios-authority/ed25519.pem",
        "--authority-uid", "991",
        "--worker-uid", "1000",
        "--worker-uid", "1001",
    ]) == 0
    assert captured == {
        "aios_dir": "/srv/aios-authority",
        "socket_path": "/run/aios-authority.sock",
        "private_key_path": "/etc/aios-authority/ed25519.pem",
        "authority_uid": 991,
        "allowed_worker_uids": {1000, 1001},
    }
