"""Append-only evidence ledger and verifier nonce ledger (runner-owned, outside every sandbox root).

Entry write: temp file, fsync, link() (atomic, fails if the name exists), fsync dir. A crash leaves
only a temp file, never a partial entry; so a malformed or chain-broken entry is tampering: BLOCKED.

Threat model note (P0-3):
A local-directory NonceLedger detects directory/permission/corruption faults (failing closed with
LedgerError(UNKNOWN) or LedgerError(BLOCKED)), and serializes concurrent writes via flock + O_EXCL
temp files. However, a local filesystem directory CANNOT by itself detect external filesystem
snapshot rollback or full-directory replacement; production deployments MUST back replay state with
an independent transactional store or externally witnessed monotonic checkpoint.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat

from . import BLOCKED, UNKNOWN
from .canonical import CanonicalError, canonical_bytes, digest, sha256_hex

GENESIS = "0" * 64


class LedgerError(RuntimeError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def _check_dir(path, forbidden_roots=()):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise LedgerError(UNKNOWN, f"ledger directory unavailable: {exc.strerror or exc}") from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise LedgerError(UNKNOWN, "ledger directory not runner-owned 0700")
    real = os.path.realpath(path)
    for r in forbidden_roots:
        rr = os.path.realpath(r)
        if real == rr or real.startswith(rr.rstrip("/") + "/"):
            raise LedgerError(UNKNOWN, "ledger directory inside a candidate/sandbox root")


def _write_excl(dirpath, name, data: bytes):
    tmp = os.path.join(dirpath, f".tmp-{name}-{os.getpid()}-{secrets.token_hex(4)}")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError as exc:
        raise LedgerError(UNKNOWN, f"ledger write failed: {exc.strerror or exc}") from None
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"ledger write failed: {exc.strerror or exc}") from None
    finally:
        os.close(fd)
    try:
        os.link(tmp, os.path.join(dirpath, name))
    except FileExistsError:
        raise
    except OSError as exc:
        raise LedgerError(UNKNOWN, f"ledger link failed: {exc.strerror or exc}") from None
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass
    try:
        dfd = os.open(dirpath, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError as exc:
        raise LedgerError(UNKNOWN, f"ledger directory fsync failed: {exc.strerror or exc}") from None


class EvidenceLedger:
    def __init__(self, path, forbidden_roots=()):
        _check_dir(path, forbidden_roots)
        self.path = path
        self.forbidden_roots = tuple(forbidden_roots)

    def entries(self):
        """Verify the chain. Returns [(seq, entry)]. Leftover temp files are ignored (crash)."""
        _check_dir(self.path, self.forbidden_roots)
        try:
            names = sorted(n for n in os.listdir(self.path) if not n.startswith(".tmp-"))
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"ledger unreadable: {exc.strerror or exc}") from None
        out, prev = [], GENESIS
        for i, name in enumerate(names):
            if name != f"{i:08d}.json":
                raise LedgerError(BLOCKED, f"ledger sequence broken at {name}")
            try:
                with open(os.path.join(self.path, name), "rb") as fh:
                    raw = fh.read()
            except OSError as exc:
                raise LedgerError(UNKNOWN, f"ledger entry {name} unreadable: {exc.strerror or exc}") from None
            try:
                entry = json.loads(raw)
                body = {k: entry[k] for k in ("seq", "prev", "evidence_digest", "attestation_id")}
            except (ValueError, KeyError, TypeError):
                raise LedgerError(BLOCKED, f"ledger entry {name} malformed") from None
            if raw != canonical_bytes(entry) or entry.get("entry_digest") != digest(body) \
                    or body["prev"] != prev or body["seq"] != i:
                raise LedgerError(BLOCKED, f"ledger entry {name} modified")
            prev = entry["entry_digest"]
            out.append((i, entry))
        return out

    def append(self, evidence: dict) -> dict:
        existing = self.entries()
        prev = existing[-1][1]["entry_digest"] if existing else GENESIS
        body = {"seq": len(existing), "prev": prev, "evidence_digest": sha256_hex(canonical_bytes(evidence)),
                "attestation_id": evidence["attestation_id"]}
        entry = dict(body, entry_digest=digest(body))
        _write_excl(self.path, f"{body['seq']:08d}.json", canonical_bytes(entry))
        return entry

    def contains(self, evidence: dict) -> bool:
        d = sha256_hex(canonical_bytes(evidence))
        return any(e["evidence_digest"] == d and e["attestation_id"] == evidence.get("attestation_id")
                   for _, e in self.entries())


_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def safe_name(name) -> bool:
    """Ledger entry names come from evidence or requests: never a path (no '/', no leading dot)."""
    return isinstance(name, str) and bool(_SAFE_NAME.match(name))


class NonceLedger:
    """Verifier-owned: a nonce can be consumed once.

    Each entry stores canonical JSON ``{"nonce": <nonce>, "digest": sha256(nonce)}`` so entry
    corruption or symlink substitution is detected and fails closed with LedgerError.
    """

    # A local directory cannot detect a consistent snapshot/backup restore or entry deletion (R1): never
    # rollback-protected. A production verifier requires a ledger backend that is; none exists yet.
    rollback_protected = False

    def __init__(self, path, forbidden_roots=()):
        _check_dir(path, forbidden_roots)
        self.path = path
        self.forbidden_roots = tuple(forbidden_roots)

    def _name(self, nonce):
        if not safe_name(nonce):
            raise LedgerError(BLOCKED, "nonce is not a safe ledger entry name")
        return nonce

    def _entry_bytes(self, nonce: str) -> bytes:
        return canonical_bytes({"nonce": nonce, "digest": sha256_hex(nonce.encode("utf-8"))})

    def _verify_existing(self, entry_path: str, nonce: str) -> bool:
        try:
            st = os.lstat(entry_path)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger stat failed: {exc.strerror or exc}") from None
        if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise LedgerError(BLOCKED, "nonce ledger entry is not a regular file")
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(entry_path, flags)
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger entry unreadable: {exc.strerror or exc}") from None
        try:
            raw = os.read(fd, 4096)
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger entry read failed: {exc.strerror or exc}") from None
        finally:
            os.close(fd)
        if raw != self._entry_bytes(nonce):
            raise LedgerError(BLOCKED, "nonce ledger entry corrupted or modified")
        return True

    def consumed(self, nonce: str) -> bool:
        _check_dir(self.path, self.forbidden_roots)
        name = self._name(nonce)
        return self._verify_existing(os.path.join(self.path, name), name)

    def consume(self, nonce: str) -> bool:
        _check_dir(self.path, self.forbidden_roots)
        name = self._name(nonce)
        entry_path = os.path.join(self.path, name)
        lock_path = os.path.join(self.path, ".tmp-ledger.lock")
        try:
            lfd = os.open(lock_path, os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600)
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger lock failed: {exc.strerror or exc}") from None
        try:
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX)
            except OSError as exc:
                raise LedgerError(UNKNOWN, f"nonce ledger flock failed: {exc.strerror or exc}") from None
            if self._verify_existing(entry_path, name):
                return False
            try:
                _write_excl(self.path, name, self._entry_bytes(name))
                return True
            except FileExistsError:
                self._verify_existing(entry_path, name)
                return False
        except (CanonicalError, OSError) as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger storage error: {exc}") from None
        finally:
            try:
                fcntl.flock(lfd, fcntl.LOCK_UN)
            except OSError:
                pass
            os.close(lfd)
