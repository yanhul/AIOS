"""F3-2: durable write-ahead ledger for provider signing grants.

Standalone module (not wired into any production grant path yet; the grant FD code
lives in PR #200, which is out of scope). It answers one question for an integrator:
"may provider P receive a signing grant now?" and records enough, durably and before
the fact, that a crash, a failed close or a failed write can never make a grant vanish.

Lifecycle (contract REMEDIATION_CONTRACTS Part C / A2):

1. ``recover()`` must run once per process before any grant. Every ``GRANT_INTENT``
   without ``GRANT_CLOSED`` whose owner process is not provably alive becomes a durable
   ``PROVIDER_KEY_SUSPECT`` latch, and its effect is handed to the integrator's
   ``mark_effect_unknown`` callback (then recorded as ``EFFECT_MARKED_UNKNOWN``).
2. ``begin_grant()`` takes the cross-process lock, refuses if the provider is suspect,
   and persists ``GRANT_INTENT`` (O_EXCL create, fsync file, fsync dir) BEFORE returning.
   If the intent cannot be persisted, no grant handle exists.
3. ``close_grant()`` closes the FD exactly once (never retried, never probed by number)
   and persists ``GRANT_CLOSED`` or ``GRANT_CLOSE_UNKNOWN`` + ``PROVIDER_KEY_SUSPECT``.
4. A latch is cleared only by ``OPERATOR_RECONCILIATION`` signed (Ed25519) by a pinned
   operator key, bound to the exact suspect grants and naming a new key id that differs
   from every suspect key. Time, restart, ``OBSERVED_SUCCESS`` or file deletion never
   clear it.
5. Any failure to persist intent, close outcome, latch or recovery taints the process:
   every later grant is refused and the caller must exit with ``EXIT_LEDGER_TAINTED``,
   which a supervisor must not auto-restart (see ``should_auto_restart``).

Tamper evidence: records are hash-chained; the chain head is mirrored to a second
directory (``anchor_dir``). A missing record, truncated tail, edited record or missing
anchor taints the ledger. Deleting BOTH the ledger and the anchor is not detectable by a
same-UID process; that needs an independent authority store (infra-dependent, DEFERRED).
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import secrets
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

EXIT_LEDGER_TAINTED = 86
SCHEMA = "aios.provider_grant_ledger.v1"
_KINDS = frozenset({
    "GRANT_INTENT", "GRANT_CLOSED", "GRANT_CLOSE_UNKNOWN", "PROVIDER_KEY_SUSPECT",
    "EFFECT_MARKED_UNKNOWN", "OPERATOR_RECONCILIATION", "RECOVERY_COMPLETED",
})
_PROCESS_TAINT: dict[str, str] = {}


def should_auto_restart(exit_code: int) -> bool:
    """Supervisor policy: a tainted ledger exit must never be restarted automatically."""
    return exit_code != EXIT_LEDGER_TAINTED


class GrantLedgerError(RuntimeError):
    pass


class GrantRefused(GrantLedgerError):
    pass


class LedgerTainted(GrantLedgerError):
    exit_code = EXIT_LEDGER_TAINTED


class GrantCloseUnknown(GrantLedgerError):
    def __init__(self, message: str, *, fields: Mapping[str, object]):
        super().__init__(message)
        self.fields = dict(fields)


@dataclass(frozen=True)
class GrantHandle:
    grant_id: str
    provider: str
    key_id: str
    effect_id: str
    attempt_id: str


def _canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _strict_loads(raw: bytes) -> dict:
    def hook(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key {k!r}")
            out[k] = v
        return out

    def no_const(name):
        raise ValueError(f"non-finite number {name}")

    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=hook, parse_constant=no_const)
    if not isinstance(obj, dict):
        raise ValueError("record is not an object")
    return obj


def _boot_id() -> str:
    try:
        return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
    except OSError:
        return "unknown"


def _start_time(pid: int) -> str | None:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii", errors="replace")
        return stat.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _owner_alive(rec: Mapping[str, object]) -> bool:
    """True only if the exact owner process (boot, pid, start time) still runs."""
    if not sys.platform.startswith("linux"):
        return False
    pid = rec.get("pid")
    if not isinstance(pid, int) or rec.get("boot_id") != _boot_id() or rec.get("boot_id") == "unknown":
        return False
    start = _start_time(pid)
    return start is not None and start == rec.get("pid_start_time")


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _ed25519_verify(public_key: bytes, signature_hex: str, message: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        sig = bytes.fromhex(signature_hex)
        Ed25519PublicKey.from_public_bytes(public_key).verify(sig, message)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def reconciliation_message(body: Mapping[str, object]) -> bytes:
    """Bytes an operator signs for OPERATOR_RECONCILIATION (everything but the signature)."""
    return _canonical({"schema": SCHEMA, "purpose": "operator_reconciliation", **body})


class ProviderGrantLedger:
    def __init__(self, ledger_dir: str | os.PathLike[str], anchor_dir: str | os.PathLike[str], *,
                 operator_public_keys: Mapping[str, bytes]):
        self.dir = Path(ledger_dir).resolve()
        self.records_dir = self.dir / "records"
        self.anchor_dir = Path(anchor_dir).resolve()
        if self.anchor_dir == self.dir or self.dir in self.anchor_dir.parents or self.anchor_dir in self.dir.parents:
            raise GrantLedgerError("anchor_dir must be a separate location from ledger_dir")
        if not operator_public_keys:
            raise GrantLedgerError("at least one pinned operator public key is required")
        for op, key in operator_public_keys.items():
            if not isinstance(op, str) or not op or not isinstance(key, bytes) or len(key) != 32:
                raise GrantLedgerError("operator keys must map id -> 32-byte Ed25519 public key")
        self._operators = dict(operator_public_keys)
        self._recovered = False
        self._mark_effect_unknown: Callable[[str, str, Mapping[str, object]], None] | None = None
        self._closed_handles: set[str] = set()
        for d in (self.records_dir, self.anchor_dir):
            d.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._key = str(self.dir)

    # ----- taint -----------------------------------------------------------
    @property
    def tainted(self) -> str | None:
        return _PROCESS_TAINT.get(self._key) or _PROCESS_TAINT.get("*")

    def _taint(self, reason: str) -> LedgerTainted:
        _PROCESS_TAINT.setdefault(self._key, reason)
        return LedgerTainted(f"provider grant ledger tainted: {reason}")

    def _require_usable(self) -> None:
        if self.tainted:
            raise LedgerTainted(f"provider grant ledger tainted: {self.tainted}")

    # ----- storage ---------------------------------------------------------
    def _lock(self):
        fd = os.open(self.dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @staticmethod
    def _unlock(fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _load(self) -> list[dict]:
        names = sorted(os.listdir(self.records_dir))
        records: list[dict] = []
        prev = "0" * 64
        for i, name in enumerate(names):
            if name != f"{i + 1:012d}.json":
                raise self._taint(f"record sequence gap or foreign file at {name!r}")
            raw = (self.records_dir / name).read_bytes()
            try:
                rec = _strict_loads(raw)
            except ValueError as exc:
                raise self._taint(f"unreadable record {name}: {exc}") from exc
            body = {k: v for k, v in rec.items() if k != "digest"}
            if (rec.get("schema") != SCHEMA or rec.get("seq") != i + 1 or rec.get("prev") != prev
                    or rec.get("kind") not in _KINDS
                    or rec.get("digest") != hashlib.sha256(_canonical(body)).hexdigest()):
                raise self._taint(f"record {name} fails chain verification")
            records.append(rec)
            prev = rec["digest"]
        anchor = self._read_anchor()
        if anchor is None:
            if records:
                raise self._taint("ledger records exist but the anchor is missing")
        else:
            seq, digest = anchor
            if seq != len(records) or (seq and records[-1]["digest"] != digest):
                raise self._taint(f"anchor head {seq} does not match ledger head {len(records)}")
        return records

    def _read_anchor(self) -> tuple[int, str] | None:
        path = self.anchor_dir / "HEAD"
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            return None
        try:
            obj = _strict_loads(raw)
            seq, digest = obj["seq"], obj["digest"]
            if set(obj) != {"seq", "digest", "ledger"} or not isinstance(seq, int) or not isinstance(digest, str) \
                    or obj["ledger"] != str(self.dir):
                raise ValueError("bad anchor")
        except (ValueError, KeyError) as exc:
            raise self._taint(f"anchor unreadable: {exc}") from exc
        return seq, digest

    def _append(self, records: list[dict], kind: str, fields: Mapping[str, object]) -> dict:
        body = {"schema": SCHEMA, "seq": len(records) + 1,
                "prev": records[-1]["digest"] if records else "0" * 64,
                "kind": kind, "at": time.time(), **fields}
        rec = {**body, "digest": hashlib.sha256(_canonical(body)).hexdigest()}
        data = _canonical(rec)
        path = self.records_dir / f"{rec['seq']:012d}.json"
        created = False
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    view = view[n:]
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(self.records_dir)
            self._write_anchor(rec["seq"], rec["digest"])
        except OSError as exc:
            if created:
                try:
                    path.unlink()
                    _fsync_dir(self.records_dir)
                except OSError:
                    pass
            raise exc
        records.append(rec)
        return rec

    def _write_anchor(self, seq: int, digest: str) -> None:
        tmp = self.anchor_dir / f".HEAD.{os.getpid()}.{secrets.token_hex(4)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, _canonical({"seq": seq, "digest": digest, "ledger": str(self.dir)}))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.anchor_dir / "HEAD")
        _fsync_dir(self.anchor_dir)

    # ----- state -----------------------------------------------------------
    @staticmethod
    def _state(records: list[dict]) -> dict:
        intents: dict[str, dict] = {}
        closed: set[str] = set()
        suspects: dict[str, dict] = {}          # grant_id -> suspect record (unreconciled)
        marked: set[tuple[str, str]] = set()
        reconciled_grants: set[str] = set()
        for r in records:
            k = r["kind"]
            if k == "GRANT_INTENT":
                intents[r["grant_id"]] = r
            elif k == "GRANT_CLOSED":
                closed.add(r["grant_id"])
            elif k == "PROVIDER_KEY_SUSPECT":
                suspects[r["grant_id"]] = r
            elif k == "EFFECT_MARKED_UNKNOWN":
                marked.add((r["effect_id"], r["attempt_id"]))
            elif k == "OPERATOR_RECONCILIATION":
                for gid in r["grant_ids"]:
                    reconciled_grants.add(gid)
        return {"intents": intents, "closed": closed, "suspects": suspects, "marked": marked,
                "reconciled": reconciled_grants}

    def _open_intents(self, st: dict) -> list[dict]:
        return [r for gid, r in st["intents"].items() if gid not in st["closed"] and gid not in st["suspects"]]

    def _suspect_grants(self, st: dict, provider: str) -> list[dict]:
        return [r for gid, r in st["suspects"].items()
                if r["provider"] == provider and gid not in st["reconciled"]]

    # ----- API -------------------------------------------------------------
    def recover(self, mark_effect_unknown: Callable[[str, str, Mapping[str, object]], None]) -> dict:
        """Startup recovery; must complete before ``begin_grant`` is accepted."""
        self._require_usable()
        fd = self._lock()
        try:
            try:
                records = self._load()
                st = self._state(records)
                latched = []
                for intent in self._open_intents(st):
                    if _owner_alive(intent):
                        continue
                    self._append(records, "PROVIDER_KEY_SUSPECT", {
                        "grant_id": intent["grant_id"], "provider": intent["provider"],
                        "key_id": intent["key_id"], "effect_id": intent["effect_id"],
                        "attempt_id": intent["attempt_id"], "reason": "orphan_grant_intent"})
                    latched.append(intent["grant_id"])
                st = self._state(records)
                marked = []
                for gid, sus in st["suspects"].items():
                    key = (sus["effect_id"], sus["attempt_id"])
                    if gid in st["reconciled"] or key in st["marked"]:
                        continue
                    reason = {"reason": "provider_key_suspect", "grant_id": gid,
                              "grant_fd_close_status": "UNKNOWN" if sus["reason"] != "close_failed" else "FAILED",
                              "grant_fd_close_error": sus.get("error"), "provider": sus["provider"],
                              "key_id": sus["key_id"]}
                    mark_effect_unknown(sus["effect_id"], sus["attempt_id"], reason)
                    self._append(records, "EFFECT_MARKED_UNKNOWN", {
                        "effect_id": sus["effect_id"], "attempt_id": sus["attempt_id"], **reason})
                    st["marked"].add(key)
                    marked.append(key)
                self._append(records, "RECOVERY_COMPLETED", {"pid": os.getpid(), "boot_id": _boot_id()})
            except LedgerTainted:
                raise
            except Exception as exc:
                raise self._taint(f"recovery failed: {type(exc).__name__}: {exc}") from exc
        finally:
            self._unlock(fd)
        self._recovered = True
        self._mark_effect_unknown = mark_effect_unknown
        return {"latched_grants": latched, "effects_marked_unknown": marked}

    def begin_grant(self, *, provider: str, key_id: str, effect_id: str, attempt_id: str) -> GrantHandle:
        self._require_usable()
        if not self._recovered:
            raise GrantRefused("startup recovery has not completed in this process")
        for name, value in (("provider", provider), ("key_id", key_id), ("effect_id", effect_id),
                            ("attempt_id", attempt_id)):
            if not isinstance(value, str) or not value or len(value) > 256:
                raise GrantRefused(f"invalid {name}")
        fd = self._lock()
        try:
            records = self._load()
            st = self._state(records)
            orphans = [r for r in self._open_intents(st) if r["provider"] == provider and not _owner_alive(r)]
            if orphans:
                self._latch_orphans(records, orphans)
                raise GrantRefused(f"provider {provider!r} has orphan grant intents; latched PROVIDER_KEY_SUSPECT")
            if self._suspect_grants(st, provider):
                raise GrantRefused(f"provider {provider!r} is latched PROVIDER_KEY_SUSPECT")
            grant_id = "grant-" + secrets.token_hex(16)
            try:
                self._append(records, "GRANT_INTENT", {
                    "grant_id": grant_id, "provider": provider, "key_id": key_id, "effect_id": effect_id,
                    "attempt_id": attempt_id, "pid": os.getpid(), "boot_id": _boot_id(),
                    "pid_start_time": _start_time(os.getpid())})
            except OSError as exc:
                raise GrantRefused(f"grant intent not durable, no grant issued: {exc}") from exc
        finally:
            self._unlock(fd)
        return GrantHandle(grant_id, provider, key_id, effect_id, attempt_id)

    def _latch_orphans(self, records: list[dict], orphans: list[dict]) -> None:
        try:
            for intent in orphans:
                fields = {"grant_id": intent["grant_id"], "provider": intent["provider"],
                          "key_id": intent["key_id"], "effect_id": intent["effect_id"],
                          "attempt_id": intent["attempt_id"]}
                self._append(records, "PROVIDER_KEY_SUSPECT", {**fields, "reason": "orphan_grant_intent"})
                reason = {"reason": "provider_key_suspect", "grant_id": intent["grant_id"],
                          "grant_fd_close_status": "UNKNOWN", "grant_fd_close_error": None,
                          "provider": intent["provider"], "key_id": intent["key_id"]}
                if self._mark_effect_unknown is None:
                    raise GrantLedgerError("no effect-unknown callback registered")
                self._mark_effect_unknown(intent["effect_id"], intent["attempt_id"], reason)
                self._append(records, "EFFECT_MARKED_UNKNOWN", {
                    "effect_id": intent["effect_id"], "attempt_id": intent["attempt_id"], **reason})
        except Exception as exc:
            raise self._taint(f"could not latch orphan grant intent: {type(exc).__name__}: {exc}") from exc

    def close_grant(self, handle: GrantHandle, fd: int) -> None:
        """Close the granted FD exactly once and persist the outcome."""
        if handle.grant_id in self._closed_handles:
            raise GrantLedgerError("grant already closed or close already attempted; never retry by fd number")
        self._closed_handles.add(handle.grant_id)
        close_error: OSError | None = None
        try:
            os.close(fd)
        except OSError as exc:
            close_error = exc
        lock = self._lock()
        try:
            try:
                records = self._load()
                if close_error is None:
                    self._append(records, "GRANT_CLOSED", {"grant_id": handle.grant_id})
                    return
                fields = {"grant_id": handle.grant_id, "provider": handle.provider, "key_id": handle.key_id,
                          "effect_id": handle.effect_id, "attempt_id": handle.attempt_id,
                          "error": f"{type(close_error).__name__}: {close_error}"}
                self._append(records, "GRANT_CLOSE_UNKNOWN", fields)
                self._append(records, "PROVIDER_KEY_SUSPECT", {**fields, "reason": "close_failed"})
            except LedgerTainted:
                raise
            except OSError as exc:
                raise self._taint(f"could not persist close outcome for {handle.grant_id}: {exc}") from exc
        finally:
            self._unlock(lock)
        raise GrantCloseUnknown("grant FD close failed; provider key latched suspect", fields={
            "grant_id": handle.grant_id, "grant_fd_close_status": "FAILED",
            "grant_fd_close_error": fields["error"], "provider": handle.provider})

    def provider_status(self, provider: str) -> dict:
        records = self._load()
        st = self._state(records)
        sus = self._suspect_grants(st, provider)
        return {"provider": provider, "suspect": bool(sus) or bool(self.tainted),
                "suspect_grants": sorted(r["grant_id"] for r in sus),
                "suspect_key_ids": sorted({r["key_id"] for r in sus}), "tainted": self.tainted}

    def effect_key_suspicion(self, effect_id: str, attempt_id: str) -> dict | None:
        """Suspicion attached to an effect attempt. OBSERVED_* outcomes never clear it."""
        for r in reversed(self._load()):
            if r["kind"] == "PROVIDER_KEY_SUSPECT" and r["effect_id"] == effect_id and r["attempt_id"] == attempt_id:
                return {"grant_id": r["grant_id"], "provider": r["provider"], "key_id": r["key_id"],
                        "reason": r["reason"]}
        return None

    def reconcile(self, *, provider: str, grant_ids: list[str], old_key_ids: list[str], new_key_id: str,
                  evidence_ref: str, operator: str, signature_hex: str) -> dict:
        self._require_usable()
        if operator not in self._operators:
            raise GrantRefused("operator is not pinned")
        if not isinstance(evidence_ref, str) or not evidence_ref.strip():
            raise GrantRefused("reconciliation needs an evidence reference")
        fd = self._lock()
        try:
            records = self._load()
            st = self._state(records)
            sus = self._suspect_grants(st, provider)
            if not sus:
                raise GrantRefused("provider has no unreconciled suspicion")
            if sorted(grant_ids) != sorted(r["grant_id"] for r in sus):
                raise GrantRefused("reconciliation must name exactly the suspect grants")
            suspect_keys = sorted({r["key_id"] for r in sus})
            if sorted(set(old_key_ids)) != suspect_keys:
                raise GrantRefused("old_key_ids must equal the suspect key ids")
            known_keys = {r["key_id"] for r in st["intents"].values() if r["provider"] == provider}
            if not isinstance(new_key_id, str) or not new_key_id or new_key_id in known_keys:
                raise GrantRefused("new_key_id must be a key never granted for this provider")
            body = {"provider": provider, "grant_ids": sorted(grant_ids), "old_key_ids": suspect_keys,
                    "new_key_id": new_key_id, "evidence_ref": evidence_ref, "operator": operator,
                    "ledger_head": records[-1]["digest"]}
            if not _ed25519_verify(self._operators[operator], signature_hex, reconciliation_message(body)):
                raise GrantRefused("reconciliation signature does not verify against the pinned operator key")
            try:
                self._append(records, "OPERATOR_RECONCILIATION", {**body, "signature": signature_hex})
            except OSError as exc:
                raise self._taint(f"could not persist reconciliation: {exc}") from exc
            return body
        finally:
            self._unlock(fd)

    def reconciliation_body(self, provider: str, new_key_id: str, evidence_ref: str, operator: str) -> dict:
        """Helper for operators/tools: the exact body to sign for the current suspicion."""
        records = self._load()
        sus = self._suspect_grants(self._state(records), provider)
        return {"provider": provider, "grant_ids": sorted(r["grant_id"] for r in sus),
                "old_key_ids": sorted({r["key_id"] for r in sus}), "new_key_id": new_key_id,
                "evidence_ref": evidence_ref, "operator": operator, "ledger_head": records[-1]["digest"]}


__all__ = ["EXIT_LEDGER_TAINTED", "GrantCloseUnknown", "GrantHandle", "GrantLedgerError", "GrantRefused",
           "LedgerTainted", "ProviderGrantLedger", "reconciliation_message", "should_auto_restart"]
