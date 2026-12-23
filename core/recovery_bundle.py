"""D8b r3 protocol v4.2 (A): durable recovery bundle Q for terminal transitions.

A terminal pending point at the anchor can never be aborted (that would erase
a veto). If the process dies after the anchor accepted a terminal ``prepare``
but before the local WAL record was written (crash point K2), recovery needs
the exact record the anchor bound. Q holds it.

Q is NOT an authority store. It decides nothing and grants nothing:

* the L6 terminal decision must already be durable and must equal Q's copy
  byte for byte (Q never writes or replaces an L6 decision);
* the anchor's pending point already commits to every digest Q carries (state
  digest, WAL target head, terminal decision digest), so Q can only complete
  the one transition the anchor holds;
* a missing, corrupt, foreign or replayed Q fails closed (``RecoveryBundleError``),
  which the anchor layer turns into AnchorStuck: BLOCKED, pending kept, operator
  path required.

Q is written and fsynced (file and directory) BEFORE the anchor prepare and is
removed after the anchor confirm. Layout: ``<aios_dir>/recovery/<execution_id>.json``.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from typing import Any, Mapping

RECOVERY_DIR = "recovery"
BUNDLE_TYPE = "AIOS_RECOVERY_BUNDLE"
BUNDLE_VERSION = 1
_DOMAIN = b"AIOS-RECOVERY-BUNDLE\x00v1\x00"
_FIELDS = {"type", "v", "store_id", "execution_id", "source_point", "pending", "wal_record", "wal_identity",
           "wal_head", "decision", "decision_digest", "attestation", "evidence_bundle_digest", "bundle_digest"}
_MAX_BYTES = 1 << 20


class RecoveryBundleError(RuntimeError):
    """Q is missing, unreadable, malformed or does not bind the anchored transition."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def bundle_digest(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + _canonical({k: v for k, v in body.items() if k != "bundle_digest"})).hexdigest()


def _strict(raw: bytes) -> Any:
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError(f"duplicate key {key!r}")
            out[key] = value
        return out

    def constant(name):
        raise ValueError(f"non-finite number {name}")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def _dir(aios_dir: str, *, create: bool) -> str:
    path = os.path.join(aios_dir, RECOVERY_DIR)
    if create:
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        else:
            _fsync_dir(aios_dir)
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return path
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise RecoveryBundleError("recovery directory is not a private directory of the runtime")
    return path


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def bundle_path(aios_dir: str, execution_id: str) -> str:
    return os.path.join(aios_dir, RECOVERY_DIR, execution_id + ".json")


def build_bundle(*, store_id: str, execution_id: str, source_point: Mapping[str, Any],
                 pending: Mapping[str, Any], wal_record: Mapping[str, Any], decision: Mapping[str, Any],
                 decision_digest: str, attestation: Mapping[str, Any] | None = None) -> dict:
    verification = decision.get("caller_verification") if isinstance(decision, Mapping) else None
    evidence = verification.get("evidence_digest") if isinstance(verification, Mapping) else None
    body = {"type": BUNDLE_TYPE, "v": BUNDLE_VERSION, "store_id": store_id, "execution_id": execution_id,
            "source_point": dict(source_point), "pending": {k: v for k, v in pending.items() if k != "prepared_at"},
            "wal_record": dict(wal_record),
            "wal_identity": {"wal_id": wal_record["wal_id"], "generation": wal_record["generation"]},
            "wal_head": wal_record["checksum"], "decision": dict(decision), "decision_digest": decision_digest,
            # M2 attestation is not implemented in this increment: the field is
            # bound (null) so a later attestation cannot be spliced in silently.
            "attestation": dict(attestation) if attestation is not None else None,
            "evidence_bundle_digest": evidence}
    body["bundle_digest"] = bundle_digest(body)
    return body


def write_bundle(aios_dir: str, bundle: Mapping[str, Any]) -> None:
    """Persist Q atomically and durably (temp file fsync, rename, dir fsync)."""
    directory = _dir(aios_dir, create=True)
    final = os.path.join(directory, bundle["execution_id"] + ".json")
    tmp = final + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        data = _canonical(dict(bundle))
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, final)
    _fsync_dir(directory)


def load_bundle(aios_dir: str, execution_id: str) -> dict:
    path = bundle_path(aios_dir, execution_id)
    _dir(aios_dir, create=False)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        raise RecoveryBundleError("recovery bundle is missing") from None
    except OSError as exc:
        raise RecoveryBundleError(f"recovery bundle is unreadable: {exc}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077 \
                or st.st_size > _MAX_BYTES:
            raise RecoveryBundleError("recovery bundle is not a private regular file")
        raw = os.read(fd, _MAX_BYTES + 1)
    finally:
        os.close(fd)
    try:
        bundle = _strict(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        raise RecoveryBundleError(f"recovery bundle is corrupt: {exc}") from None
    if not isinstance(bundle, dict) or set(bundle) != _FIELDS or bundle["type"] != BUNDLE_TYPE \
            or bundle["v"] != BUNDLE_VERSION:
        raise RecoveryBundleError("recovery bundle fields are invalid")
    if bundle["bundle_digest"] != bundle_digest(bundle):
        raise RecoveryBundleError("recovery bundle digest does not match its contents")
    return bundle


def delete_bundle(aios_dir: str, execution_id: str) -> None:
    path = bundle_path(aios_dir, execution_id)
    try:
        os.unlink(path)
    except FileNotFoundError:
        return
    _fsync_dir(os.path.dirname(path))


def verify_bundle(bundle: Mapping[str, Any], *, store_id: str, execution_id: str, record: Mapping[str, Any],
                  decision_on_disk: Mapping[str, Any] | None, record_checksum, state_digest, decision_digest) -> None:
    """Q must bind exactly the transition the anchor holds as pending.

    ``record_checksum``, ``state_digest`` and ``decision_digest`` are the
    caller's canonical functions (WAL v2 checksum, anchored state digest, L6
    decision digest), passed in to avoid an import cycle.
    """
    committed, pending = record["committed"], record["pending"]
    if pending is None or pending["terminal_status"] is None:
        raise RecoveryBundleError("the anchor holds no terminal pending point")
    if bundle["store_id"] != store_id or bundle["execution_id"] != execution_id:
        raise RecoveryBundleError("recovery bundle belongs to another store or execution")
    if bundle["source_point"] != committed:
        raise RecoveryBundleError("recovery bundle was made from another anchored point (replayed or stale)")
    if bundle["pending"] != {k: v for k, v in pending.items() if k != "prepared_at"}:
        raise RecoveryBundleError("recovery bundle does not match the anchored pending point")
    wal = bundle["wal_record"]
    if not isinstance(wal, Mapping) or record_checksum(wal) != wal.get("checksum") \
            or wal.get("checksum") != pending["target_wal_head"] or bundle["wal_head"] != wal.get("checksum") \
            or wal.get("sequence") != pending["target_wal_sequence"] \
            or (wal.get("wal_id"), wal.get("generation")) != (pending["target_wal_id"], pending["target_generation"]) \
            or bundle["wal_identity"] != {"wal_id": wal.get("wal_id"), "generation": wal.get("generation")}:
        raise RecoveryBundleError("recovery bundle WAL record is not the anchored WAL target")
    payload = wal.get("payload")
    if not isinstance(payload, Mapping) or state_digest(payload.get("state")) != pending["digest"]:
        raise RecoveryBundleError("recovery bundle state is not the anchored pending state")
    if decision_digest(bundle["decision"]) != bundle["decision_digest"] \
            or bundle["decision_digest"] != pending["terminal_decision_digest"] \
            or bundle["decision"].get("status") != pending["terminal_status"]:
        raise RecoveryBundleError("recovery bundle decision is not the anchored terminal decision")
    if decision_on_disk is None:
        raise RecoveryBundleError("the L6 terminal decision is missing; recovery never recreates it")
    if dict(decision_on_disk) != bundle["decision"]:
        raise RecoveryBundleError("the L6 terminal decision differs from the one bound in the recovery bundle")
    verification = bundle["decision"].get("caller_verification")
    expected = verification.get("evidence_digest") if isinstance(verification, Mapping) else None
    if bundle["evidence_bundle_digest"] != expected:
        raise RecoveryBundleError("recovery bundle evidence digest does not match the decision")


__all__ = ["RECOVERY_DIR", "RecoveryBundleError", "build_bundle", "bundle_digest", "bundle_path", "delete_bundle",
           "load_bundle", "verify_bundle", "write_bundle"]
