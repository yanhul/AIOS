"""L5 persistence adapter for L6 authority/effect transitions.

This module owns the storage mechanics only. It does not authorize a command,
validate a permit, select a provider, or decide whether an effect may move.
L6 supplies already-validated records and an optional compare-and-swap
precondition; this adapter commits the complete batch through the shared
journaled mutation primitive.
"""
from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import os
import re
import secrets
from typing import Any, Protocol

from .mutation import StateConflictError, _read_bound_file, canonical_json
from .mutation import commit_batch as _commit_batch
from .mutation import recover_pending as _recover_pending

Precondition = Callable[[str], None]
Payload = tuple[str, Any]


class AuthorityStore(Protocol):
    """Minimal L5 contract consumed by L6 command handlers."""

    def commit(self, payloads: Sequence[Payload], *,
               precondition: Precondition | None = None) -> list[str]:
        """Atomically persist all records or raise without partial commit."""
        ...

    def recover(self) -> None:
        """Recover journaled commits before a read/transition."""
        ...


class FileAuthorityStore:
    """Single-tree file-backed L5 adapter using AIOS's journaled commit engine.

    Trust boundary: this adapter adds no independent trust anchor of its own.
    Integrity of its records rests on (a) the L5 journal protocol, (b) the
    store owner's UID/permission boundary enforced by ``core.mutation`` and
    (c) for authority decisions, signatures whose verification keys live
    outside the store (provider keyrings, optional pinned store identity).
    """

    def __init__(self, aios_dir: str | os.PathLike[str]):
        path = os.fspath(aios_dir)
        if not isinstance(path, str) or not path.strip():
            raise ValueError("aios_dir must be a non-empty path")
        self.aios_dir = path

    def commit(self, payloads: Sequence[Payload], *,
               precondition: Precondition | None = None) -> list[str]:
        if not isinstance(payloads, (list, tuple)) or not payloads:
            raise ValueError("authority commit requires a non-empty payload batch")
        return _commit_batch(self.aios_dir, payloads, precondition=precondition)

    def recover(self) -> None:
        _recover_pending(self.aios_dir)

    def identity(self, *, create: bool = False) -> str:
        return load_store_identity(self.aios_dir, create=create)


# --- Store identity (F3/F4 cross-store replay binding) ----------------------
#
# Every authority store has a random, immutable identity created once under
# the mutation lock. Effects persist it and provider receipts sign over it, so
# a receipt minted for store A can never verify in store B. A deployment may
# additionally pin the expected identity out-of-band via
# ``AIOS_AUTHORITY_STORE_ID``; when set, it is an anchor independent of the
# store contents and any mismatch fails closed. Without the pin the identity
# file is only as trustworthy as the store's owner UID (same-UID/root
# tampering is outside the threat model).

STORE_IDENTITY_REL = os.path.join("authority", "store_identity.json")
STORE_ID_ENV = "AIOS_AUTHORITY_STORE_ID"
STORE_ID_RE = re.compile(r"AS-[0-9a-f]{32}\Z")
_IDENTITY_TYPE = "AUTHORITY_STORE_IDENTITY"


class StoreIdentityError(StateConflictError):
    """The authority store identity is missing, malformed or not the pinned one."""


def _pinned_store_id(environ=None):
    value = (os.environ if environ is None else environ).get(STORE_ID_ENV)
    if value is None or value == "":
        return None
    if not STORE_ID_RE.fullmatch(value):
        raise StoreIdentityError(f"{STORE_ID_ENV} is malformed")
    return value


def _read_identity(aios_dir):
    path = os.path.join(os.fspath(aios_dir), STORE_IDENTITY_REL)
    if not os.path.lexists(path):
        return None
    data, _ = _read_bound_file(path, "authority store identity")
    try:
        record = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise StoreIdentityError(f"authority store identity is unreadable: {exc}") from exc
    if (not isinstance(record, dict) or set(record) != {"record_type", "store_id"}
            or record["record_type"] != _IDENTITY_TYPE
            or not isinstance(record["store_id"], str) or not STORE_ID_RE.fullmatch(record["store_id"])
            or data != (canonical_json(record) + "\n").encode("utf-8")):
        raise StoreIdentityError("authority store identity is malformed")
    return record["store_id"]


def load_store_identity(aios_dir, *, create=False, environ=None) -> str:
    """Return this store's identity; optionally create it exactly once."""
    pinned = _pinned_store_id(environ)
    current = _read_identity(aios_dir)
    if current is None and create:
        new_id = pinned or ("AS-" + secrets.token_hex(16))
        record = {"record_type": _IDENTITY_TYPE, "store_id": new_id}

        def _absent(root):
            if os.path.lexists(os.path.join(root, STORE_IDENTITY_REL)):
                raise StoreIdentityError("authority store identity already exists")
        try:
            _commit_batch(os.fspath(aios_dir), [(STORE_IDENTITY_REL, record)], precondition=_absent)
        except StoreIdentityError:
            pass  # lost a creation race; re-read the winner below
        current = _read_identity(aios_dir)
    if current is None:
        raise StoreIdentityError("authority store has no identity; refusing store-bound authority")
    if pinned is not None and current != pinned:
        raise StoreIdentityError("authority store identity does not match the deployment-pinned identity")
    return current


def commit_authority_batch(aios_dir: str, payloads: Sequence[Payload],
                           precondition: Precondition | None = None) -> list[str]:
    """Compatibility entry point: L6 command -> L5 atomic batch commit."""
    return FileAuthorityStore(aios_dir).commit(payloads, precondition=precondition)


def recover_authority_store(aios_dir: str) -> None:
    """Compatibility entry point for L5 journal recovery."""
    FileAuthorityStore(aios_dir).recover()


__all__ = [
    "AuthorityStore", "FileAuthorityStore", "STORE_ID_ENV", "STORE_IDENTITY_REL",
    "StoreIdentityError", "load_store_identity",
    "commit_authority_batch", "recover_authority_store",
]
