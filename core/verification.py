"""AIOS-native verification records (M2).

A verification record is AIOS's own machine-checkable statement:

    "AIOS verification determined OUTCOME for subject S based on
     evidence refs R, resolved against persisted AIOS state."

It is fundamentally separate from imported RX50 register text:

- An imported entity's ``status`` string (e.g. the literal text "VERIFIED"
  in an RX50 register) is SOURCE data. It is never treated as AIOS
  verification state and never modified by this module.
- The record's ``outcome`` is computed at creation time by resolving
  evidence references against entities actually persisted under
  ``.aios/evidence/`` — independently of the subject. Evidence is never
  inferred from filenames, never copied in, and ``"verified": true``-style
  fields are not trusted.
- Outcome rule: VERIFIED requires at least one evidence reference AND every
  reference resolving to a persisted EVIDENCE entity. Anything else is
  UNSUPPORTED (with unresolved refs listed). A verifier cannot manufacture
  evidence; missing evidence can never yield VERIFIED.

Records are APPEND-ONLY attempts: no transition table exists (Phase 6).
Re-verification creates a new record. Modifying an existing record is
rejected by the shared engine as an undefined transition. Every record is
committed through the single shared atomic kernel (core.mutation.commit_batch)
together with its paired auditable event, so the M1.5 invariants
(actor mandatory, deterministic identity, crash-safe commit, replay
idempotency) hold unchanged.

Stdlib only. Never writes outside ``<aios_dir>``. Never touches RX50.
"""

import datetime
import hashlib
import json
import os

from .mutation import (
    MutationError,
    TransitionError,
    _entity_relpath,
    _load_existing,
    _open_and_read_verified,
    _open_parent_and_root_fds,
    _require_actor,
    _require_committed_event as _require_entity_event,
    canonical_json,
    commit_batch,
    event_identity,
    validate_entity,
)
from .repo_paths import (
    _require_posix_dirfd_primitives,
    _traverse_dir_fds,
    path_exists_contained,
)

__all__ = [
    "VerificationError",
    "OUTCOME_VERIFIED",
    "OUTCOME_UNSUPPORTED",
    "AUTHORITY",
    "apply_verification",
    "load_verifications",
]

OUTCOME_VERIFIED = "VERIFIED"
OUTCOME_UNSUPPORTED = "UNSUPPORTED"
AUTHORITY = "AIOS_VERIFICATION"

_VERIFICATION_DIR = "verifications"
_SUBJECT_FAMILIES = {
    "REQUIREMENT", "DECISION", "EVIDENCE", "ISSUE", "GATE", "CONTRADICTION", "OBSERVATION", "CLAIM",
}
_EVIDENCE_ID_PREFIX = "EV-"


class VerificationError(MutationError):
    """Raised when a verification request violates its contract."""


def _validate_refs(evidence_refs):
    if not isinstance(evidence_refs, list):
        raise VerificationError(
            f"evidence_refs must be a list, got {type(evidence_refs).__name__}")
    norm = []
    for pos, ref in enumerate(evidence_refs):
        if (not isinstance(ref, (list, tuple)) or len(ref) != 2
                or not all(isinstance(p, str) for p in ref)):
            raise VerificationError(
                f"evidence_refs[{pos}] must be [family, id] strings")
        family, eid = ref
        if family != "EVIDENCE":
            raise VerificationError(
                f"evidence_refs[{pos}]: family must be 'EVIDENCE', got {family!r}")
        if not eid.startswith(_EVIDENCE_ID_PREFIX) or len(eid) <= len(_EVIDENCE_ID_PREFIX):
            raise VerificationError(
                f"evidence_refs[{pos}]: id {eid!r} is not an EV- id")
        norm.append([family, eid])
    return norm


def resolve_evidence(aios_dir, evidence_refs, *, root_fd=None, root_real=None):
    """Resolve evidence from one verified root, optionally supplied by a caller."""
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative verification containment is not supported on Windows")

    resolved, unresolved = [], []
    cache = {}
    seen_ids = set()
    duplicate_ids = set()
    owns_root = root_fd is None
    parent_fd = None

    if owns_root:
        try:
            parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
                aios_dir, create=False
            )
        except FileNotFoundError:
            parent_fd = -1
            root_fd = -1

    if root_fd >= 0:
        try:
            try:
                evidence_fd = _traverse_dir_fds(root_fd, root_real, ("evidence",), create=False)
            except FileNotFoundError:
                evidence_fd = -1
            if evidence_fd >= 0:
                try:
                    for fn in os.listdir(evidence_fd):
                        if not fn.endswith(".json"):
                            continue
                        try:
                            raw = _open_and_read_verified(evidence_fd, fn, root_real)
                            ent = json.loads(raw.decode("utf-8"))
                        except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                            continue
                        if not isinstance(ent, dict) or ent.get("entity_type") != "EVIDENCE":
                            continue
                        eid = ent.get("entity_id")
                        if isinstance(eid, str) and eid in seen_ids:
                            duplicate_ids.add(eid)
                            cache.pop(eid, None)
                            continue
                        if isinstance(eid, str):
                            seen_ids.add(eid)
                        try:
                            validate_entity(ent)
                            expected_fn = os.path.basename(_entity_relpath(ent))
                            if fn != expected_fn:
                                raise MutationError(
                                    f"EVIDENCE {eid} is not stored at its canonical path"
                                )
                            _require_entity_event(
                                aios_dir, ent, root_fd=root_fd, root_real=root_real
                            )
                        except (MutationError, OSError, json.JSONDecodeError):
                            continue
                        cache[eid] = ent
                finally:
                    os.close(evidence_fd)
        finally:
            if owns_root:
                os.close(root_fd)
                os.close(parent_fd)

    if duplicate_ids:
        unresolved.extend([["EVIDENCE", eid] for eid in sorted(duplicate_ids)])
    for family, eid in evidence_refs:
        if eid in duplicate_ids:
            continue
        ent = cache.get(eid)
        if ent is None:
            unresolved.append([family, eid])
        else:
            resolved.append(ent)
    return resolved, unresolved


def verification_identity(record):
    """Deterministic record identity: SHA-256 over canonical logical fields
    (volatile fields excluded, full digest)."""
    logical = {k: v for k, v in record.items()
               if k not in ("created_at", "identity", "verification_id")}
    return hashlib.sha256(canonical_json(logical).encode("utf-8")).hexdigest()


def _verification_relpath(verification_id):
    return os.path.join(_VERIFICATION_DIR, verification_id + ".json")


def _require_committed_event(aios_dir, record, *, root_fd=None, root_real=None):
    """Require the paired event beneath the same verified root as its record."""
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative verification containment is not supported on Windows")
    owns_root = root_fd is None
    parent_fd = None
    if owns_root:
        try:
            parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
                aios_dir, create=False
            )
        except FileNotFoundError:
            raise TransitionError(
                f"verification record {record['verification_id']} has no matching integrity-bound "
                "audit event; state was tampered with or predates M2")

    verification_id = record["verification_id"]
    expected_event = {
        "kind": "mutation",
        "action": "verification.recorded",
        "actor": record["verifier"],
        "verification_id": verification_id,
        "record_type": "VERIFICATION",
        "subject_type": record["subject_type"],
        "subject_id": record["subject_id"],
        "outcome": record["outcome"],
        "evidence_refs": record["evidence_refs"],
        "authority": record["authority"],
    }
    expected_event_id = event_identity(expected_event)

    try:
        try:
            events_fd = _traverse_dir_fds(root_fd, root_real, ("events",), create=False)
        except FileNotFoundError:
            events_fd = -1
        if events_fd >= 0:
            try:
                for fn in sorted(os.listdir(events_fd)):
                    if not fn.endswith(".json"):
                        continue
                    try:
                        raw = _open_and_read_verified(events_fd, fn, root_real)
                        ev = json.loads(raw.decode("utf-8"))
                    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if not isinstance(ev, dict):
                        continue
                    if ev.get("kind") != "mutation" or ev.get("action") != "verification.recorded":
                        continue
                    if ev.get("verification_id") != verification_id:
                        continue
                    if ev.get("event_id") != expected_event_id:
                        continue
                    name_parts = os.path.basename(fn).split("-", 2)
                    if (
                        len(name_parts) != 3
                        or name_parts[0] != "EVT"
                        or len(name_parts[1]) != 16
                        or name_parts[1][8] != "T"
                        or name_parts[1][15] != "Z"
                        or not (name_parts[1][:8] + name_parts[1][9:15]).isdigit()
                        or name_parts[2] != f"{expected_event_id}.json"
                    ):
                        continue
                    timestamp_utc = ev.get("timestamp_utc")
                    try:
                        parsed_timestamp = datetime.datetime.strptime(
                            timestamp_utc, "%Y-%m-%dT%H:%M:%SZ"
                        )
                    except (TypeError, ValueError):
                        continue
                    if parsed_timestamp.strftime("%Y%m%dT%H%M%SZ") != name_parts[1]:
                        continue
                    return
            finally:
                os.close(events_fd)
    finally:
        if owns_root:
            os.close(root_fd)
            os.close(parent_fd)
    raise TransitionError(
        f"verification record {verification_id} has no matching integrity-bound "
        "audit event; state was tampered with or predates M2")


def load_verifications(aios_dir):
    """Load only integrity-bound persisted verification records.

    A verification file is authoritative only when its self-derived identity
    matches verification_id/identity and its paired mutation event still exists.
    Duplicate verification identities fail closed rather than being silently
    overwritten by directory iteration order.
    """
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative verification containment is not supported on Windows")

    out = {}
    try:
        parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
            aios_dir, create=False
        )
    except FileNotFoundError:
        return out

    try:
        try:
            vdir_fd = _traverse_dir_fds(root_fd, root_real, (_VERIFICATION_DIR,), create=False)
        except FileNotFoundError:
            return out
        try:
            for fn in sorted(os.listdir(vdir_fd)):
                if not fn.endswith(".json"):
                    continue
                try:
                    raw = _open_and_read_verified(vdir_fd, fn, root_real)
                    rec = json.loads(raw.decode("utf-8"))
                except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                    raise TransitionError(
                        f"invalid persisted verification record {fn!r}"
                    ) from exc

                if not isinstance(rec, dict):
                    raise TransitionError(
                        f"invalid persisted verification record {fn!r}: expected object"
                    )
                verification_id = rec.get("verification_id")
                identity = rec.get("identity")
                if (not isinstance(verification_id, str)
                        or not verification_id.startswith("VF-")
                        or not isinstance(identity, str)):
                    raise TransitionError(
                        f"invalid persisted verification record {fn!r}: missing identity"
                    )
                expected_identity = verification_identity(rec)
                if identity != expected_identity or verification_id != "VF-" + expected_identity:
                    raise TransitionError(
                        f"verification record {verification_id!r} has invalid identity"
                    )
                if verification_id in out:
                    raise TransitionError(
                        f"duplicate persisted verification identity {verification_id!r}"
                    )
                _require_committed_event(aios_dir, rec, root_fd=root_fd, root_real=root_real)
                out[verification_id] = rec
        finally:
            os.close(vdir_fd)
    finally:
        os.close(root_fd)
        os.close(parent_fd)
    return out


def apply_verification(aios_dir, subject_type, subject_id, evidence_refs,
                       verifier, reason=""):
    """Create one append-only verification attempt, atomically, with its
    paired audit event. Returns the persisted record summary.
    """
    _require_actor(verifier)
    if subject_type not in _SUBJECT_FAMILIES:
        raise VerificationError(
            f"subject_type {subject_type!r} is not an imported entity family")
    if not isinstance(subject_id, str) or not subject_id.strip():
        raise VerificationError("subject_id must be a non-empty string")
    refs = _validate_refs(evidence_refs)
    if not isinstance(reason, str):
        raise VerificationError("reason must be a string")

    resolved, unresolved = resolve_evidence(aios_dir, refs)
    evidence_snapshot = canonical_json({
        "resolved": resolved,
        "unresolved": unresolved,
    })
    if refs and not unresolved:
        outcome = OUTCOME_VERIFIED
        detail = (f"all {len(refs)} evidence reference(s) resolve to "
                  f"persisted EVIDENCE entities")
    else:
        outcome = OUTCOME_UNSUPPORTED
        if not refs:
            detail = "no evidence references supplied; VERIFIED is impossible"
        else:
            detail = f"unresolved evidence references: {unresolved}"
    if reason:
        detail = f"{detail}; reason: {reason}"

    record = {
        "record_type": "VERIFICATION",
        "subject_type": subject_type,
        "subject_id": subject_id,
        "evidence_refs": refs,
        "resolved_evidence_ids": [ent["entity_id"] for ent in resolved],
        "unresolved_refs": unresolved,
        "outcome": outcome,
        "detail": detail,
        "verifier": verifier,
        "authority": AUTHORITY,
    }
    identity = verification_identity(record)
    record["verification_id"] = "VF-" + identity
    record["identity"] = identity

    rel_dest = _verification_relpath(record["verification_id"])
    try:
        parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
            aios_dir, create=False
        )
    except FileNotFoundError:
        root_fd = -1
        parent_fd = None
    if root_fd >= 0:
        try:
            try:
                vdir_fd = _traverse_dir_fds(
                    root_fd, root_real, (_VERIFICATION_DIR,), create=False
                )
            except FileNotFoundError:
                vdir_fd = -1
            exists = False
            if vdir_fd >= 0:
                try:
                    try:
                        st = os.stat(
                            record["verification_id"] + ".json",
                            dir_fd=vdir_fd,
                            follow_symlinks=False,
                        )
                    except FileNotFoundError:
                        st = None
                    if st is not None:
                        import stat
                        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                            raise TransitionError("verification record path is not a regular file")
                        exists = True
                finally:
                    os.close(vdir_fd)
            if exists:
                replay_resolved, replay_unresolved = resolve_evidence(
                    aios_dir, refs, root_fd=root_fd, root_real=root_real
                )
                replay_snapshot = canonical_json({
                    "resolved": replay_resolved,
                    "unresolved": replay_unresolved,
                })
                if replay_snapshot != evidence_snapshot:
                    raise TransitionError(
                        "evidence store changed during verification replay; refusing to accept"
                    )
                existing = _load_existing(
                    aios_dir, rel_dest, root_fd=root_fd, root_real=root_real
                )
                if canonical_json(existing) == canonical_json(record):
                    _require_committed_event(
                        aios_dir, record, root_fd=root_fd, root_real=root_real
                    )
                    return {"outcome": outcome, "verification_id": record["verification_id"],
                            "replayed": True, "event_file": None}
                raise TransitionError(
                    f"undefined transition for verification {record['verification_id']}: "
                    "an attempt record with this identity already exists with "
                    "different content. Verification records are append-only; "
                    "issue a new attempt instead.")
        finally:
            os.close(root_fd)
            os.close(parent_fd)

    event = {
        "kind": "mutation",
        "action": "verification.recorded",
        "actor": verifier,
        "verification_id": record["verification_id"],
        "record_type": "VERIFICATION",
        "subject_type": subject_type,
        "subject_id": subject_id,
        "outcome": outcome,
        "evidence_refs": refs,
        "authority": AUTHORITY,
    }
    rel_event = os.path.join(
        "events",
        "EVT-%s-%s.json" % (
            datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"),
            event_identity(event)))
    def _verify_evidence_snapshot(root_fd, root_real):
        # Re-resolve against the exact root descriptor that commit_batch will
        # write through. A root-path replacement between initial resolution
        # and commit must not mix evidence from one store with a record in another.
        current_resolved, current_unresolved = resolve_evidence(
            aios_dir, refs, root_fd=root_fd, root_real=root_real
        )
        current_snapshot = canonical_json({
            "resolved": current_resolved,
            "unresolved": current_unresolved,
        })
        if current_snapshot != evidence_snapshot:
            raise TransitionError(
                "evidence store changed during verification; refusing to persist"
            )

    commit_batch(aios_dir, [
        (rel_dest, record),
        (rel_event, {**event, "timestamp_utc": datetime.datetime.now(
            datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "event_id": event_identity(event)}),
    ], root_precondition=_verify_evidence_snapshot)
    return {"outcome": outcome, "verification_id": record["verification_id"],
            "replayed": False, "event_file": os.path.basename(rel_event)}
