import json
import os
import pytest
from concurrent.futures import ThreadPoolExecutor

from core.capabilities import Capability, CapabilityRegistry
from core.policy_registry import persist_policy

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
@pytest.mark.parametrize("request_id", ["", "../escape", "x" * 129, "contains space"])
def test_service_rejects_noncanonical_request_ids_before_state_access(request_id):
    key = Ed25519PrivateKey.generate()
    service = AuthorityService("/tmp/aios", key, 0, {1000})
    with pytest.raises(AuthorityServiceError, match="invalid request"):
        service.handle(1000, {
            "protocol": PROTOCOL,
            "request_id": request_id,
            "operation": "ISSUE_EXECUTION_PERMIT",
            "contract": {},
        })


def _service_fixture(tmp_path):
    state = str(tmp_path / "authority-state")
    (tmp_path / "authority-state").mkdir()
    registry = CapabilityRegistry()
    registry.register(Capability("read", "1", "test", "test", status="ACTIVE"))
    registry.persist(state, "service-fixture")
    policy_digest = persist_policy(state, {
        "policy_type": "GOVERNING_POLICY",
        "name": "service-fixture",
        "terminal_states": ["SUCCESS", "FAILURE"],
    })
    contract = {
        "contract_type": "EXECUTION_CONTRACT",
        "task_id": "R5B-SERVICE-TEST",
        "scope": "repo:AIOS",
        "actor": "worker",
        "capabilities": ["read@1"],
        "input_digest": "sha256:input",
        "allowed_effects": ["read"],
        "evidence_required": ["verification"],
        "max_attempts": 2,
        "terminal_states": ["SUCCESS", "FAILURE"],
        "policy_digest": policy_digest,
    }
    key = Ed25519PrivateKey.generate()
    issuer_policy = {1000: {
        "actors": ["worker"],
        "scopes": ["repo:AIOS"],
        "policy_digests": [policy_digest],
        "capabilities": ["read@1"],
        "allowed_effects": ["read"],
        "evidence_required": ["verification"],
        "terminal_states": ["SUCCESS", "FAILURE"],
        "max_attempts": 2,
    }}
    service = AuthorityService(state, key, 0, {1000}, issuer_policy)
    request = {
        "protocol": PROTOCOL,
        "request_id": "request-issuance-001",
        "operation": "ISSUE_EXECUTION_PERMIT",
        "contract": contract,
    }
    return state, service, request, contract


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_service_owns_contract_and_permit_issuance_atomically(tmp_path):
    import os
    state, service, request, contract = _service_fixture(tmp_path)
    result = service.handle(1000, request)
    assert result["status"] == "ISSUED"
    assert result["contract"] == contract
    assert result["permit"]["contract_id"]
    assert result["attestation"]["permit_id"] == result["permit"]["permit_id"]
    assert result["replayed"] is False
    assert os.path.isfile(os.path.join(
        state, "authority", "contracts", result["permit"]["contract_id"] + ".json"))
    assert os.path.isfile(os.path.join(
        state, "authority", "permits", result["permit"]["permit_id"] + ".json"))
    assert os.path.isfile(os.path.join(
        state, "authority", "attestations_ed25519", result["permit"]["permit_id"] + ".json"))
    assert len(list((tmp_path / "authority-state" / "authority" / "issuance_requests").glob("*.json"))) == 1
    assert len(list((tmp_path / "authority-state" / "authority" / "issuance_audit").glob("*.json"))) == 1


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_contract_outside_worker_allowlist_is_rejected_before_any_authority_write(tmp_path):
    import os
    state, service, request, _ = _service_fixture(tmp_path)
    changed = dict(request["contract"])
    changed["actor"] = "untrusted-actor"
    with pytest.raises(AuthorityServiceError, match="exceeds service-owned"):
        service.handle(1000, {**request, "contract": changed})
    assert not (tmp_path / "authority-state" / "authority" / "issuance_requests").exists()
    assert not (tmp_path / "authority-state" / "authority" / "permits").exists()


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_service_replay_returns_original_bundle_and_rejects_changed_body(tmp_path):
    state, service, request, contract = _service_fixture(tmp_path)
    first = service.handle(1000, request)
    replay = service.handle(1000, request)
    assert replay["replayed"] is True
    assert replay["permit"] == first["permit"]
    assert replay["attestation"] == first["attestation"]
    changed = dict(contract)
    changed["task_id"] = "R5B-ALTERED-REPLAY"
    with pytest.raises(AuthorityServiceError, match="different content"):
        service.handle(1000, {**request, "contract": changed})


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_commit_then_lost_response_replays_committed_bundle(tmp_path, monkeypatch):
    import core.authority_service as module
    state, service, request, _ = _service_fixture(tmp_path)
    real_commit = module.commit_authority_batch
    calls = {"count": 0}
    def commit_then_disconnect(aios_dir, payloads):
        result = real_commit(aios_dir, payloads)
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated response loss after durable commit")
        return result
    monkeypatch.setattr(module, "commit_authority_batch", commit_then_disconnect)
    with pytest.raises(RuntimeError, match="response loss"):
        service.handle(1000, request)
    replay = service.handle(1000, request)
    assert replay["status"] == "ISSUED"
    assert replay["replayed"] is True
    assert calls["count"] == 1


@pytest.mark.skipif(Ed25519PrivateKey is None, reason="cryptography unavailable")
def test_concurrent_duplicate_issuance_serializes_to_one_ledger_entry(tmp_path):
    import os
    state, service, request, _ = _service_fixture(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: service.handle(1000, request), range(8)))
    assert len({r["permit"]["permit_id"] for r in results}) == 1
    assert sum(not r["replayed"] for r in results) == 1
    assert len(list((tmp_path / "authority-state" / "authority" / "issuance_requests").glob("*.json"))) == 1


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
        "--issuer-policy", "/etc/aios-authority/issuer-policy.json",
        "--authority-uid", "991",
        "--worker-uid", "1000",
        "--worker-uid", "1001",
    ]) == 0
    assert captured == {
        "aios_dir": "/srv/aios-authority",
        "socket_path": "/run/aios-authority.sock",
        "private_key_path": "/etc/aios-authority/ed25519.pem",
        "issuer_policy_path": "/etc/aios-authority/issuer-policy.json",
        "authority_uid": 991,
        "allowed_worker_uids": {1000, 1001},
    }
