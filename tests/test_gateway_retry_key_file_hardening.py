"""Adversarial tests for the Gateway retry private-key file boundary.

These tests intentionally require the production root-owned key-file policy.
They skip when the test process cannot create root-owned fixtures.
"""
import os
import tempfile

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.gateway_retry_permit import GatewayRetryPermitSigner


pytestmark = pytest.mark.skipif(
    os.geteuid() != 0,
    reason="root-owned key-file boundary tests require a root test process",
)


def _key_file(directory, mode=0o600):
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    path = os.path.join(directory, "retry-ed25519.pem")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        os.write(fd, pem)
    finally:
        os.close(fd)
    os.chmod(path, mode)
    return path


def test_root_owned_private_key_is_loaded_from_opened_inode():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        path = _key_file(directory)
        signer = GatewayRetryPermitSigner.from_env(
            {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": path}
        )
        assert signer.key_id.startswith("ed25519:")
        assert len(signer.public_key_hex) == 64


def test_symlink_key_is_rejected():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        real = _key_file(directory)
        link = os.path.join(directory, "key-link.pem")
        os.symlink(real, link)
        with pytest.raises(ValueError, match="symlink-free"):
            GatewayRetryPermitSigner.from_env(
                {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": link}
            )


def test_group_or_world_accessible_key_is_rejected():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        path = _key_file(directory, 0o644)
        with pytest.raises(ValueError, match="mode"):
            GatewayRetryPermitSigner.from_env(
                {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": path}
            )


def test_hard_linked_private_key_is_rejected():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        path = _key_file(directory)
        os.link(path, os.path.join(directory, "second-name.pem"))
        with pytest.raises(ValueError, match="hard links"):
            GatewayRetryPermitSigner.from_env(
                {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": path}
            )


def test_non_regular_key_file_is_rejected_without_blocking():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        path = os.path.join(directory, "fifo")
        os.mkfifo(path, 0o600)
        with pytest.raises(ValueError, match="regular file"):
            GatewayRetryPermitSigner.from_env(
                {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": path}
            )


def test_group_writable_parent_directory_is_rejected():
    with tempfile.TemporaryDirectory(dir="/root") as directory:
        path = _key_file(directory)
        os.chmod(directory, 0o770)
        with pytest.raises(ValueError, match="ancestors"):
            GatewayRetryPermitSigner.from_env(
                {"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": path}
            )
