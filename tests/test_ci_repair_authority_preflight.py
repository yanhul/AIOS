import socket

import pytest

from scripts.ci_repair_apply_attempt import _require_independent_authority


def test_authority_preflight_rejects_legacy_mode_even_if_secret_is_present(monkeypatch):
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_MODE", "legacy-hmac")
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "legacy-secret-that-must-not-be-used")
    with pytest.raises(SystemExit, match="legacy or unsupported"):
        _require_independent_authority()


def test_authority_preflight_requires_absolute_socket_path(monkeypatch):
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", "relative.sock")
    monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "00" * 32)
    with pytest.raises(SystemExit, match="absolute Unix socket"):
        _require_independent_authority()


def test_authority_preflight_rejects_regular_file_as_socket(tmp_path, monkeypatch):
    path = tmp_path / "not-a-socket"
    path.write_text("not a socket", encoding="utf-8")
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", str(path))
    monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "00" * 32)
    with pytest.raises(SystemExit, match="does not identify a Unix socket"):
        _require_independent_authority()


def test_authority_preflight_accepts_socket_and_32_byte_public_key(tmp_path, monkeypatch):
    path = tmp_path / "authority.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(str(path))
        monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
        monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", str(path))
        monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "ab" * 32)
        assert _require_independent_authority() is None
    finally:
        server.close()
