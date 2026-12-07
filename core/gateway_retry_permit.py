"""AIOS-only Ed25519 signer for one exact Harness Gateway retry attempt."""
from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Mapping

from .mutation import canonical_json

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError:  # no signing fallback; Gateway retry remains disabled
    serialization = Ed25519PrivateKey = None

PERMIT_TYPE = "AIOS_GATEWAY_RETRY_PERMIT_V1"
PERMIT_FIELDS = (
    "type", "permit_id", "key_id", "algorithm", "effect_id", "contract_id", "authority_ref",
    "actor", "issuer", "retry_authorization_id", "ticket_id", "target_sha",
    "prior_gateway_attempt_id", "prior_fence", "prior_gateway_receipt_digest",
    "operation_receipt_digest", "reconciliation_evidence_digest", "reconciliation_outcome",
    "decision_id", "next_attempt_number", "next_attempt_id", "next_fence", "nonce",
    "issued_at", "expires_at",
)


class GatewayRetryPermitSigner:
    """Deployment-held Ed25519 private key; only the public key goes to Gateway."""

    def __init__(self, private_key, key_id=None):
        if Ed25519PrivateKey is None or not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("Ed25519 private key unavailable")
        self._private_key = private_key
        raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_key_hex = raw.hex()
        expected_id = "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]
        if key_id is not None and key_id != expected_id:
            raise ValueError("Gateway retry permit key_id does not match private key")
        self.key_id = expected_id

    @staticmethod
    def _read_root_owned_private_key(path):
        """Open and validate the exact root-owned inode that will be read."""
        if not isinstance(path, str) or not path or not os.path.isabs(path):
            raise ValueError("AIOS Gateway retry key path must be absolute")
        if os.path.normpath(path) != path or os.path.realpath(path) != path:
            raise ValueError("AIOS Gateway retry key path must be canonical and symlink-free")
        components = path.split("/")[1:]
        if not components or any(part in {"", ".", ".."} for part in components):
            raise ValueError("AIOS Gateway retry key path is invalid")
        name = components.pop()
        directory_flags = (os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) |
                           getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
        file_flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) |
                      getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0))
        if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
            raise ValueError("AIOS Gateway retry key loading requires O_NOFOLLOW and O_DIRECTORY")
        dir_fd = os.open("/", directory_flags)
        fd = None
        try:
            for component in components:
                next_fd = os.open(component, directory_flags, dir_fd=dir_fd)
                current_info = os.fstat(next_fd)
                if (not stat.S_ISDIR(current_info.st_mode) or current_info.st_uid != 0
                        or stat.S_IMODE(current_info.st_mode) & 0o022):
                    os.close(next_fd)
                    raise ValueError("AIOS Gateway retry key ancestors must be root-owned and not group/world writable")
                os.close(dir_fd)
                dir_fd = next_fd
            fd = os.open(name, file_flags, dir_fd=dir_fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("AIOS Gateway retry key must be a regular file")
            if info.st_uid != 0:
                raise ValueError("AIOS Gateway retry key must be root-owned")
            if stat.S_IMODE(info.st_mode) not in {0o400, 0o600}:
                raise ValueError("AIOS Gateway retry key mode must be 0400 or 0600")
            if info.st_nlink != 1:
                raise ValueError("AIOS Gateway retry key must not have hard links")
            if info.st_size <= 0 or info.st_size > 16384:
                raise ValueError("AIOS Gateway retry key size is invalid")
            with os.fdopen(fd, "rb", closefd=True) as stream:
                fd = None
                return stream.read(16385)
        finally:
            if fd is not None:
                os.close(fd)
            os.close(dir_fd)

    @classmethod
    def from_env(cls, environ=None):
        env = os.environ if environ is None else environ
        path = env.get("AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE", "")
        if not path:
            raise ValueError("AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE is not configured")
        if serialization is None:
            raise ValueError("cryptography Ed25519 support unavailable")
        pem = cls._read_root_owned_private_key(path)
        if len(pem) > 16384:
            raise ValueError("AIOS Gateway retry key size is invalid")
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except (TypeError, ValueError) as exc:
            raise ValueError("AIOS Gateway retry private-key file is invalid") from exc
        return cls(key)

    def verify(self, permit: Mapping[str, object]) -> bool:
        if not isinstance(permit, Mapping) or set(permit) != set(PERMIT_FIELDS) | {"signature"}:
            return False
        body = {key: permit[key] for key in PERMIT_FIELDS}
        if body.get("key_id") != self.key_id or body.get("algorithm") != "Ed25519" or body.get("type") != PERMIT_TYPE:
            return False
        try:
            self._private_key.public_key().verify(bytes.fromhex(permit["signature"]), canonical_json(body).encode("utf-8"))
        except Exception:
            return False
        return True

    def sign(self, fields: Mapping[str, object]) -> dict:
        if not isinstance(fields, Mapping) or set(fields) != set(PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}:
            raise ValueError("Gateway retry permit fields mismatch")
        body = {"type": PERMIT_TYPE, "permit_id": "GRP-" + __import__("secrets").token_hex(16),
                "key_id": self.key_id, "algorithm": "Ed25519", **dict(fields)}
        signature = self._private_key.sign(canonical_json(body).encode("utf-8")).hex()
        return {**body, "signature": signature}


__all__ = ["GatewayRetryPermitSigner", "PERMIT_TYPE", "PERMIT_FIELDS"]
