import json
import os
import socket
import stat

import pytest

from scripts import ci_repair_apply_attempt as repair


def _configure_endpoint(monkeypatch, path, authority_uid):
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", str(path))
    monkeypatch.setenv("AIOS_AUTHORITY_UID", str(authority_uid))
    monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "ab" * 32)
    monkeypatch.setattr(os, "getuid", lambda: authority_uid + 1)


def test_authority_preflight_rejects_legacy_mode_even_if_secret_is_present(monkeypatch):
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_MODE", "legacy-hmac")
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "legacy-secret-that-must-not-be-used")
    with pytest.raises(SystemExit, match="legacy or unsupported"):
        repair._require_independent_authority()


def test_authority_preflight_requires_absolute_socket_path(monkeypatch):
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", "relative.sock")
    with pytest.raises(SystemExit, match="absolute Unix socket"):
        repair._require_independent_authority()


def test_authority_preflight_rejects_regular_file_as_socket(tmp_path, monkeypatch):
    path = tmp_path / "not-a-socket"
    path.write_text("not a socket", encoding="utf-8")
    _configure_endpoint(monkeypatch, path, os.stat(path).st_uid)
    with pytest.raises(SystemExit, match="socket type or owner"):
        repair._require_independent_authority()


def test_authority_preflight_rejects_socket_owned_by_wrong_uid(tmp_path, monkeypatch):
    path = tmp_path / "authority.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))
        _configure_endpoint(monkeypatch, path, os.stat(path).st_uid + 10)
        with pytest.raises(SystemExit, match="socket type or owner"):
            repair._require_independent_authority()
    finally:
        server.close()


def test_authority_preflight_rejects_malformed_public_key(tmp_path, monkeypatch):
    path = tmp_path / "authority.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))
        os.chmod(path, 0o660)
        server.listen(1)
        uid = os.stat(path).st_uid
        _configure_endpoint(monkeypatch, path, uid)
        monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "ab" * 31 + " ")
        with pytest.raises(SystemExit, match="exactly 32-byte hex"):
            repair._require_independent_authority()
    finally:
        server.close()


def test_authority_preflight_rejects_socket_without_listening_daemon(tmp_path, monkeypatch):
    path = tmp_path / "authority.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))
        os.chmod(path, 0o660)
        uid = os.stat(path).st_uid
        _configure_endpoint(monkeypatch, path, uid)
        with pytest.raises(SystemExit, match="not accepting IPC"):
            repair._require_independent_authority()
    finally:
        server.close()


def test_authority_preflight_requires_live_dedicated_authority_socket(tmp_path, monkeypatch):
    path = tmp_path / "authority.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))
        os.chmod(path, 0o660)
        server.listen(1)
        uid = os.stat(path).st_uid
        _configure_endpoint(monkeypatch, path, uid)
        assert repair._require_independent_authority() is None
        assert stat.S_ISSOCK(os.stat(path, follow_symlinks=False).st_mode)
    finally:
        server.close()


def test_authority_caller_blocks_before_creating_state_without_service(tmp_path, monkeypatch):
    root = tmp_path / "authority-state"
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SOCKET", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_UID", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_SECRET", raising=False)
    with pytest.raises(SystemExit, match="absolute Unix socket"):
        repair.authority(root, "test-worker", 1, "a" * 40, "owner/repo")
    assert not root.exists()



def test_main_blocks_before_creating_authority_state_without_service(tmp_path, monkeypatch):
    base = "a" * 40
    proposal_path = tmp_path / "proposal.json"
    proposal_path.write_text(json.dumps({
        "schema": 2,
        "base_sha": base,
        "run_id": 7,
        "repository": "owner/repo",
        "attempt": 1,
        "files": [{"path": "README.md", "content": "candidate"}],
    }), encoding="utf-8")
    authority_dir = tmp_path / "authority-state"
    monkeypatch.setenv("AIOS_REPAIR_SHA", base)
    monkeypatch.setenv("AIOS_REPAIR_RUN_ID", "7")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("AIOS_REPAIR_PROPOSALS", str(proposal_path))
    monkeypatch.setenv("AIOS_REPAIR_AUTHORITY_DIR", str(authority_dir))
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SOCKET", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_UID", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    monkeypatch.setattr(repair, "git", lambda *args: base)

    with pytest.raises(SystemExit, match="absolute Unix socket"):
        repair.main()
    assert not authority_dir.exists()


def test_authority_uses_service_issued_contract_identity_without_local_persist(tmp_path, monkeypatch):
    captured = {}
    class Registry:
        def register(self, capability):
            captured["capability"] = capability
        def persist(self, root, actor):
            captured["registry_actor"] = actor

    monkeypatch.setattr(repair, "_require_independent_authority", lambda: None)
    monkeypatch.setattr(repair, "CapabilityRegistry", Registry)
    monkeypatch.setattr(repair, "persist_policy", lambda root, policy: "sha256:" + "a" * 64)

    def issue(root, contract, issuer):
        captured["root"] = root
        captured["contract"] = dict(contract)
        captured["issuer_hint"] = issuer
        return {"contract_id": "CT-service-issued", "permit_id": "PT-service-issued"}

    monkeypatch.setattr(repair, "persist_permit", issue)
    monkeypatch.setattr(repair, "authorize", lambda root, cid, pid: captured.update(
        authorized=(root, cid, pid)))

    result = repair.authority(tmp_path / "worker-cache", "ci-repair", 7, "b" * 40, "owner/repo")

    assert result == ("CT-service-issued", "PT-service-issued")
    assert captured["contract"]["task_id"] == "ci-repair-ci-repair-7"
    assert "contract_id" not in captured["contract"]
    assert "record_type" not in captured["contract"]
    assert captured["issuer_hint"] == "ci-repair-authority"
    assert captured["authorized"] == (
        str(tmp_path / "worker-cache"), "CT-service-issued", "PT-service-issued")
    assert not hasattr(repair, "persist_contract")
