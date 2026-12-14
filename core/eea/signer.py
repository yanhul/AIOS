"""Ed25519 signing key held by the runner UID, outside every sandbox root (design section 10).

Custody recorded as ``ci-runner-file``. This is NOT production custody (no HSM/KMS/signer service).
"""
from __future__ import annotations

import hashlib
import os
import stat

from . import SIGNING_DOMAIN
from .canonical import canonical_bytes

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:  # pragma: no cover
    InvalidSignature = serialization = Ed25519PrivateKey = Ed25519PublicKey = None

CUSTODY_CI_RUNNER_FILE = "ci-runner-file"


class CustodyError(RuntimeError):
    """The key cannot be used: absent, exposed, or reachable by the candidate. Result: UNKNOWN."""


def key_id_for(public_key_hex: str) -> str:
    return "ed25519:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:32]


def _inside(path, roots):
    real = os.path.realpath(path)
    return any(real == os.path.realpath(r) or real.startswith(os.path.realpath(r).rstrip("/") + "/")
               for r in roots)


def check_key_custody(key_path: str | None, *, forbidden_roots=()) -> None:
    if Ed25519PrivateKey is None:
        raise CustodyError("cryptography not installed")
    if not key_path:
        raise CustodyError("no signing key configured")
    if _inside(key_path, forbidden_roots):
        raise CustodyError("signing key is inside a candidate/sandbox/workspace root")
    try:
        st = os.lstat(key_path)
    except OSError as exc:
        raise CustodyError(f"signing key not readable: {exc.strerror}") from None
    if not stat.S_ISREG(st.st_mode):
        raise CustodyError("signing key is not a regular file")
    if st.st_mode & 0o077:
        raise CustodyError("signing key mode is not 0600")
    if st.st_uid != os.geteuid():
        raise CustodyError("signing key not owned by the runner UID")
    parent = os.lstat(os.path.dirname(os.path.realpath(key_path)) or ".")
    if parent.st_mode & 0o022:
        raise CustodyError("signing key directory is group/world writable")


class Signer:
    def __init__(self, private_key, custody: str):
        self._key = private_key
        raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_key_hex = raw.hex()
        self.key_id = key_id_for(self.public_key_hex)
        self.custody = custody

    def __repr__(self):
        return f"Signer(key_id={self.key_id!r}, custody={self.custody!r})"

    @classmethod
    def from_runner_file(cls, key_path: str, *, forbidden_roots=()) -> "Signer":
        check_key_custody(key_path, forbidden_roots=forbidden_roots)
        with open(key_path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise CustodyError("signing key is not Ed25519")
        return cls(key, CUSTODY_CI_RUNNER_FILE)

    def sign(self, unsigned_evidence: dict) -> str:
        return self._key.sign(SIGNING_DOMAIN + canonical_bytes(unsigned_evidence)).hex()


def verify_signature(public_key_hex: str, unsigned_evidence: dict, signature_hex: str,
                     domain: bytes = SIGNING_DOMAIN) -> bool:
    if Ed25519PublicKey is None:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), domain + canonical_bytes(unsigned_evidence))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
