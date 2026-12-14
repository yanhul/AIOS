"""Append-only evidence ledger and verifier nonce ledger (runner-owned, outside every sandbox root).

Entry write: temp file, fsync, link() (atomic, fails if the name exists), fsync dir. A crash leaves
only a temp file, never a partial entry; so a malformed or chain-broken entry is tampering: BLOCKED.

Nonce ledger (findings A1/A3, docs/F7_EEA_NONCE_LEDGER_REMEDIATION.md): a hash chain of consumed nonces
plus an optional external high-water mark (``HighWaterMark``). The chain detects deleted, modified or
reordered entries. It cannot detect a consistent rollback of the whole directory (snapshot/backup
restore, tail truncation): only a high-water mark kept in an independent trust domain can. A ledger
without one reports ``rollback_protected = False`` and a production verifier returns UNKNOWN.
Every storage failure is a ``LedgerError``: never a raw OSError.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import secrets
import stat

from . import BLOCKED, UNKNOWN
from .canonical import canonical_bytes, digest, sha256_hex

GENESIS = "0" * 64


class LedgerError(RuntimeError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def _check_dir(path, forbidden_roots=()):
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise LedgerError(UNKNOWN, f"ledger directory unavailable: {exc.strerror}") from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise LedgerError(UNKNOWN, "ledger directory not runner-owned 0700")
    real = os.path.realpath(path)
    for r in forbidden_roots:
        rr = os.path.realpath(r)
        if real == rr or real.startswith(rr.rstrip("/") + "/"):
            raise LedgerError(UNKNOWN, "ledger directory inside a candidate/sandbox root")


def _write_excl(dirpath, name, data: bytes):
    # random suffix: a temp file left by a killed writer (same PID reused) cannot block a later write
    tmp = os.path.join(dirpath, f".tmp-{name}-{os.getpid()}-{secrets.token_hex(8)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.link(tmp, os.path.join(dirpath, name))
    finally:
        os.unlink(tmp)
    dfd = os.open(dirpath, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class EvidenceLedger:
    def __init__(self, path, forbidden_roots=()):
        _check_dir(path, forbidden_roots)
        self.path = path

    def entries(self):
        """Verify the chain. Returns [(seq, entry)]. Leftover temp files are ignored (crash)."""
        names = sorted(n for n in os.listdir(self.path) if not n.startswith(".tmp-"))
        out, prev = [], GENESIS
        for i, name in enumerate(names):
            if name != f"{i:08d}.json":
                raise LedgerError(BLOCKED, f"ledger sequence broken at {name}")
            with open(os.path.join(self.path, name), "rb") as fh:
                raw = fh.read()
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


class HighWaterMark:
    """Contract for the independent high-water mark of a nonce ledger (or of trust-pin sequences).

    ``read()`` returns ``None`` (never advanced) or ``(seq, digest)``; ``compare_and_set(expected, new)``
    atomically replaces ``expected`` with ``new`` and returns False if the stored value differs. Both
    raise on unavailability. ``independent`` must be True only for a store outside the trust domain
    that can be rolled back together with the ledger (e.g. a different service with its own monotonic
    guarantee). Code cannot prove independence: it is deployment evidence. No production
    implementation exists in this repository."""
    independent = False

    def read(self):  # pragma: no cover - interface
        raise NotImplementedError

    def compare_and_set(self, expected, new) -> bool:  # pragma: no cover - interface
        raise NotImplementedError


_ENTRY = re.compile(r"^[0-9]{8}\.nonce$")


class NonceLedger:
    """Verifier-owned: a nonce can be consumed once.

    Layout: ``NNNNNNNN.nonce`` entries ``{seq, prev, nonce, entry_digest}`` (canonical JSON, hash
    chained), ``.lock`` (flock, serializes consumers; released by the kernel if the holder is killed),
    ``.tmp-*`` (crash leftovers, ignored). Any other name, a gap, a broken link or a duplicate nonce
    is tampering: BLOCKED. I/O failure: UNKNOWN. A committed entry whose high-water mark advance is
    not confirmed: UNKNOWN (outcome uncertain; the nonce stays consumed, no blind retry)."""

    def __init__(self, path, forbidden_roots=(), high_water: HighWaterMark | None = None):
        _check_dir(path, forbidden_roots)
        self.path = path
        self.high_water = high_water

    @property
    def rollback_protected(self) -> bool:
        return self.high_water is not None and getattr(self.high_water, "independent", False) is True

    def _name(self, nonce):
        if not safe_name(nonce):
            raise LedgerError(BLOCKED, "nonce is not a safe ledger entry name")
        return nonce

    def _chain(self):
        """Validate the whole chain. Returns (entries, nonces)."""
        try:
            names = sorted(n for n in os.listdir(self.path) if not n.startswith("."))
            entries = []
            for i, name in enumerate(names):
                if not _ENTRY.match(name) or name != f"{i:08d}.nonce":
                    raise LedgerError(BLOCKED, f"nonce ledger sequence broken at {name}")
                with open(os.path.join(self.path, name), "rb") as fh:
                    entries.append((name, fh.read(4097)))
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger unreadable: {exc.strerror}") from None
        out, seen, prev = [], set(), GENESIS
        for i, (name, raw) in enumerate(entries):
            try:
                e = json.loads(raw)
                body = {k: e[k] for k in ("seq", "prev", "nonce")}
            except (ValueError, KeyError, TypeError):
                raise LedgerError(BLOCKED, f"nonce ledger entry {name} malformed") from None
            if raw != canonical_bytes(e) or e.get("entry_digest") != digest(body) or body["seq"] != i \
                    or body["prev"] != prev or body["nonce"] in seen:
                raise LedgerError(BLOCKED, f"nonce ledger entry {name} modified or duplicated")
            seen.add(body["nonce"])
            prev = e["entry_digest"]
            out.append(e)
        return out, seen

    def _high_water(self, entries):
        """Compare the chain head with the independent mark. Returns the mark, or raises."""
        if self.high_water is None:
            return None
        try:
            hw = self.high_water.read()
        except Exception as exc:  # noqa: BLE001 - any backend failure is "unavailable", reported with its type
            raise LedgerError(UNKNOWN, f"high-water mark unavailable ({type(exc).__name__})") from None
        if hw is None:
            if entries:
                raise LedgerError(BLOCKED, "nonce ledger has entries but the high-water mark was never set")
            return None
        if not (isinstance(hw, (tuple, list)) and len(hw) == 2 and type(hw[0]) is int):
            raise LedgerError(UNKNOWN, "high-water mark malformed")
        seq, dig = hw
        if seq >= len(entries):
            raise LedgerError(BLOCKED, f"nonce ledger rolled back: head {len(entries) - 1} < high-water mark {seq}")
        if entries[seq]["entry_digest"] != dig:
            raise LedgerError(BLOCKED, f"nonce ledger entry {seq} differs from the high-water mark (rewritten)")
        if len(entries) - 1 > seq + 1:
            raise LedgerError(BLOCKED, "nonce ledger is more than one entry ahead of the high-water mark")
        return (seq, dig)

    def consumed(self, nonce: str) -> bool:
        name = self._name(nonce)
        entries, seen = self._chain()
        self._high_water(entries)
        return name in seen

    def consume(self, nonce: str) -> bool:
        name = self._name(nonce)
        try:
            lfd = os.open(os.path.join(self.path, ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                          0o600)
        except OSError as exc:
            raise LedgerError(UNKNOWN, f"nonce ledger lock unavailable: {exc.strerror}") from None
        try:
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX)
            except OSError as exc:
                raise LedgerError(UNKNOWN, f"nonce ledger lock failed: {exc.strerror}") from None
            entries, seen = self._chain()
            hw = self._high_water(entries)
            if hw is not None and len(entries) - 1 == hw[0] + 1:
                self._advance(hw, entries[-1])  # roll forward a commit whose mark advance was interrupted
                hw = (entries[-1]["seq"], entries[-1]["entry_digest"])
            if name in seen:
                return False
            body = {"seq": len(entries), "prev": entries[-1]["entry_digest"] if entries else GENESIS,
                    "nonce": name}
            entry = dict(body, entry_digest=digest(body))
            try:
                _write_excl(self.path, f"{body['seq']:08d}.nonce", canonical_bytes(entry))
            except OSError as exc:
                if os.path.exists(os.path.join(self.path, f"{body['seq']:08d}.nonce")):
                    raise LedgerError(UNKNOWN, "nonce ledger commit outcome uncertain") from None
                raise LedgerError(UNKNOWN, f"nonce ledger write failed: {exc.strerror}") from None
            if self.high_water is not None:
                self._advance(hw, entry)
            return True
        finally:
            os.close(lfd)

    def _advance(self, expected, entry):
        try:
            ok = self.high_water.compare_and_set(expected, (entry["seq"], entry["entry_digest"]))
        except Exception as exc:  # noqa: BLE001 - backend failure: outcome unknown, never retried blindly
            raise LedgerError(UNKNOWN, f"high-water mark advance uncertain ({type(exc).__name__})") from None
        if ok is not True:
            raise LedgerError(BLOCKED, "high-water mark changed concurrently (forked or restored ledger)")
