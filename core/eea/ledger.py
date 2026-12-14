"""Append-only evidence ledger and verifier nonce ledger (runner-owned, outside every sandbox root).

Entry write: temp file, fsync, link() (atomic, fails if the name exists), fsync dir. A crash leaves
only a temp file, never a partial entry; so a malformed or chain-broken entry is tampering: BLOCKED.
"""
from __future__ import annotations

import json
import os
import re
import stat

from . import BLOCKED, UNKNOWN
from .canonical import canonical_bytes, digest, sha256_hex

GENESIS = "0" * 64


class LedgerError(RuntimeError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def _check_dir(path, forbidden_roots=()):
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise LedgerError(UNKNOWN, "ledger directory not runner-owned 0700")
    real = os.path.realpath(path)
    for r in forbidden_roots:
        rr = os.path.realpath(r)
        if real == rr or real.startswith(rr.rstrip("/") + "/"):
            raise LedgerError(UNKNOWN, "ledger directory inside a candidate/sandbox root")


def _write_excl(dirpath, name, data: bytes):
    tmp = os.path.join(dirpath, f".tmp-{name}-{os.getpid()}")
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


class NonceLedger:
    """Verifier-owned: a nonce can be consumed once."""

    def __init__(self, path, forbidden_roots=()):
        _check_dir(path, forbidden_roots)
        self.path = path

    def _name(self, nonce):
        if not safe_name(nonce):
            raise LedgerError(BLOCKED, "nonce is not a safe ledger entry name")
        return nonce

    def consumed(self, nonce: str) -> bool:
        return os.path.exists(os.path.join(self.path, self._name(nonce)))

    def consume(self, nonce: str) -> bool:
        try:
            _write_excl(self.path, self._name(nonce), b"consumed\n")
            return True
        except FileExistsError:
            return False
