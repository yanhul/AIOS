"""Authoritative AIOS state mutation boundary (M1.5, L5 durability).

L5 durability / threat model (see docs/SECURITY_L5_F3_F4_F6_F7.md):

- Supported: POSIX filesystems honouring file and directory fsync, rename(2)
  atomicity and flock(2). Other platforms are rejected (DurabilityError).
- Protocol: payload temp files are written and fsynced; the journal is
  written to a temp name, fsynced and atomically renamed (commit point),
  then the batch directory is fsynced; each rename into place is followed by
  an fsync of the destination parent; the journal unlink and batch rmdir are
  each followed by a parent fsync. Every fsync failure is fatal.
- Recovery validates the whole journal (schema, batch identity, canonical
  bytes, confinement, prior/new digests, inode/device bindings) before any
  write and only then rolls forward. Anything ambiguous raises
  RecoveryQuarantineError and is preserved (UNKNOWN), never deleted.
- Out of scope: an attacker with the store owner's UID or root (they can
  rewrite any file and any digest stored beside it), and power loss on
  storage that lies about fsync. Digests here detect corruption and
  protocol violations; they are NOT an independent authenticity anchor.

The mutation lock is an flock on the store root directory inode; every AIOS state mutation produced by the application MUST pass through
``apply_mutations``. There is deliberately no other supported way to write
entity or audit-event files.

Enforcement provided by this module (and nothing more):

- Entity contracts: required fields, types, ID formats, structural status
  rules. Unknown entity types and malformed entities fail loudly.
- Transition legality: creation of a new entity is allowed; byte-identical
  replay is allowed; ANY other change to an existing entity is rejected as
  an UNDEFINED transition. This repository contains no evidence defining
  status-transition rules between RX50 statuses (they are free-form prose),
  so none are invented here (see docs/ROADMAP.md M2).
- Actor identity: mandatory, recorded in every event.
- Deterministic event identity: SHA-256 over the canonicalized event values
  (full digest, timestamps excluded from identity).
- Atomicity: staged temp files -> write-ahead journal -> atomic renames ->
  journal removal, with roll-forward recovery (``recover_pending``) invoked
  at the start of every mutation.

Not provided by this module (explicitly out of scope for M1.5): agents,
policy, gates, verification, contradiction resolution, concurrency control
beyond single-process atomic commit, OS-level protection of the RX50 tree.

Stdlib only. Never writes outside ``<aios_dir>``.
"""

import datetime
import hashlib
import json
import os
import re
import stat
import uuid

from . import state as state_layout

__all__ = [
    "MutationError",
    "ActorError",
    "ContractError",
    "TransitionError",
    "StateConflictError",
    "validate_entity",
    "canonical_json",
    "event_identity",
    "apply_mutations",
    "recover_pending",
]

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class MutationError(Exception):
    """Base class for mutation-boundary failures."""


class ActorError(MutationError):
    """Raised when the actor identity is missing or malformed."""


class ContractError(MutationError):
    """Raised when an entity violates its type contract."""


class TransitionError(MutationError):
    """Raised when a proposed transition has no defined rule."""


class StateConflictError(MutationError):
    """Raised when on-disk state contradicts the mutation being applied."""


# ---------------------------------------------------------------------------
# Entity contracts (M1.5)
#
# Field set and ID patterns are taken verbatim from core/importer.py
# (_make_entity and the per-register ID regexes). Statuses in RX50 registers
# are free-form prose owned by RX50 (docs/STATE_MODEL.md: AIOS reflects, never
# supersedes), therefore status validation is STRUCTURAL only; inventing a
# closed vocabulary here would fabricate semantics that no repository
# evidence supports.
# ---------------------------------------------------------------------------

_ENTITY_CONTRACTS = {
    "REQUIREMENT": re.compile(r"R-\d+"),
    "DECISION": re.compile(r"D-\d+"),
    "EVIDENCE": re.compile(r"EV-\d+"),
    "ISSUE": re.compile(r"OI-\d+"),
    "GATE": re.compile(r"G\d+"),
    "CONTRADICTION": re.compile(r"C-\d+"),
}

_REQUIRED_FIELDS = {
    "entity_type",
    "entity_id",
    "statement",
    "status",
    "source_file",
    "source_line",
    "source_text",
    "classification",
    "imported_at",
    "snapshot_id",
}

_TIMESTAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_STATUS_MAX_LEN = 512


def _reject(entity_index, message):
    raise ContractError(f"entity[{entity_index}]: {message}")


def validate_entity(entity):
    """Validate one entity against its contract. Returns the entity unchanged.

    Raises ContractError on any violation. Storage keeps user-supplied values
    verbatim; validation never coerces.
    """
    if not isinstance(entity, dict):
        raise ContractError(f"entity must be a dict, got {type(entity).__name__}")

    idx = entity.get("entity_id", "<missing-id>")
    etype = entity.get("entity_type")
    if etype not in _ENTITY_CONTRACTS:
        raise ContractError(
            f"entity {idx!r}: unknown entity_type {etype!r}; "
            f"known types: {sorted(_ENTITY_CONTRACTS)}"
        )
    i = f"{etype}:{idx}"

    missing = _REQUIRED_FIELDS - set(entity)
    if missing:
        _reject(i, f"missing required fields: {sorted(missing)}")
    extra = set(entity) - _REQUIRED_FIELDS
    if extra:
        _reject(i, f"unexpected fields not in contract: {sorted(extra)}")

    for field in ("entity_id", "statement", "status", "source_file",
                  "source_text", "classification", "imported_at", "snapshot_id"):
        if not isinstance(entity[field], str):
            _reject(i, f"field {field!r} must be str, got {type(entity[field]).__name__}")

    if not entity["entity_id"].strip():
        _reject(i, "entity_id is empty")
    if not _ENTITY_CONTRACTS[etype].fullmatch(entity["entity_id"]):
        _reject(i, f"entity_id {entity['entity_id']!r} does not match "
                   f"{etype} ID pattern {_ENTITY_CONTRACTS[etype].pattern!r}")
    if entity["classification"] != etype:
        _reject(i, f"classification {entity['classification']!r} != entity_type {etype!r}")
    if not entity["statement"].strip():
        _reject(i, "statement is empty")
    if not entity["source_file"].strip():
        _reject(i, "source_file is empty")
    if not entity["source_text"].strip():
        _reject(i, "source_text is empty")
    if not _TIMESTAMP_RE.fullmatch(entity["imported_at"]):
        _reject(i, f"imported_at {entity['imported_at']!r} is not ISO-8601 UTC "
                   f"(YYYY-MM-DDTHH:MM:SSZ)")
    if not entity["snapshot_id"].strip():
        _reject(i, "snapshot_id is empty")

    line = entity["source_line"]
    if isinstance(line, bool) or not isinstance(line, int) or line <= 0:
        _reject(i, f"source_line must be a positive int, got {line!r}")

    status = entity["status"]
    if not status.strip():
        _reject(i, "status is empty")
    if len(status) > _STATUS_MAX_LEN:
        _reject(i, f"status exceeds {_STATUS_MAX_LEN} chars")
    if re.search(r"[\r\n\t]", status):
        _reject(i, "status contains control characters (newline/tab)")
    if "|" in status:
        _reject(i, "status contains '|' (table-cell corruption)")

    return entity


# ---------------------------------------------------------------------------
# Canonicalization + deterministic event identity
# ---------------------------------------------------------------------------

def canonical_json(obj):
    """Deterministic JSON serialization (sorted keys, tight separators).

    Non-finite floats (NaN/Infinity) are not valid JSON and have no canonical
    form; they are rejected (ValueError) so they can never be signed or hashed.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def event_identity(event):
    """Content-derived event identifier: SHA-256 hex over canonicalized event
    VALUES with volatile fields excluded.

    Volatile fields (timestamp_utc) are excluded so the same logical event
    committed at a different wall-clock time yields the same identity. The
    full 64-hex digest is used; no truncation, no Python hash().
    """
    logical = {k: v for k, v in event.items() if k != "timestamp_utc"}
    return hashlib.sha256(canonical_json(logical).encode("utf-8")).hexdigest()


def _utc_ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _utc_iso():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Staging / atomic commit helpers
# ---------------------------------------------------------------------------

# Indirections kept module-level so failure/crash-injection tests can patch
# the actual durability boundary without mocking assertions.
_replace = os.replace
_publish_journal = os.replace
_fsync = os.fsync
_unlink = os.unlink
_rmdir = os.rmdir
_mkdir = os.mkdir


class DurabilityError(StateConflictError):
    """A durability step required by the L5 protocol failed or is unsupported.

    Never treated as success: the operation aborts and any journaled batch is
    left in place for roll-forward recovery.
    """


class RecoveryQuarantineError(StateConflictError):
    """Pending L5 state is ambiguous; it is preserved and the store is blocked."""


def _fsync_file(fh):
    fh.flush()
    try:
        _fsync(fh.fileno())
    except OSError as exc:
        raise DurabilityError(f"file fsync failed: {exc}") from exc


def _fsync_dir(path):
    """Durably persist directory entries of ``path``. Failure is fatal.

    Directory fsync is part of the L5 durability protocol (create, rename,
    unlink, rmdir). A platform/filesystem that cannot open or fsync a
    directory cannot provide the guarantee, so the operation fails closed.
    """
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DurabilityError(f"cannot open directory for fsync: {path}: {exc}") from exc
    try:
        _fsync(fd)
    except OSError as exc:
        raise DurabilityError(f"directory fsync failed: {path}: {exc}") from exc
    finally:
        os.close(fd)


def _mkdir_durable(path):
    """Create a private directory and durably record it in its parent."""
    _mkdir(path, 0o700)
    _fsync_dir(path)
    _fsync_dir(os.path.dirname(path))


def _require_supported_platform():
    if os.name != "posix" or not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise DurabilityError(
            "L5 authority store requires POSIX directory fsync, O_NOFOLLOW and "
            "O_DIRECTORY; this platform cannot provide the durability protocol")


def _ensure_state_dirs_durable(aios_dir):
    """Create the store root and standard state dirs, fsyncing each parent."""
    root = os.path.abspath(aios_dir)
    if os.path.lexists(root) and os.path.islink(root):
        raise StateConflictError("authority store root must not be a symlink")
    missing = []
    cursor = root
    while not os.path.lexists(cursor):
        missing.append(cursor)
        parent = os.path.dirname(cursor)
        if parent == cursor:
            break
        cursor = parent
    for path in reversed(missing):
        try:
            _mkdir_durable(path)
        except FileExistsError:
            pass
    _assert_safe_directory(root, "authority store root")
    for name in state_layout.STATE_DIRS:
        path = os.path.join(root, name)
        if os.path.lexists(path):
            _assert_safe_directory(path, "authority state directory")
            continue
        try:
            _mkdir_durable(path)
        except FileExistsError:
            pass
        _assert_safe_directory(path, "authority state directory")


def _mutation_lock_path(aios_dir):
    return os.path.join(os.path.dirname(aios_dir), ".aios.mutation.lock")


def _assert_safe_directory(path, label):
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise StateConflictError(f"{label} is unavailable: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise StateConflictError(f"{label} is not a real directory")
    if os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise StateConflictError(f"{label} ownership or write permissions are unsafe")
    return info


def _assert_regular_file(path, label):
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise StateConflictError(f"{label} is unavailable: {exc}") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise StateConflictError(f"{label} is not a single-link regular file")
    if os.name != "nt" and (info.st_uid != os.geteuid() or info.st_mode & 0o022):
        raise StateConflictError(f"{label} ownership or permissions are unsafe")
    return info


def _read_bound_file(path, label):
    """Read a regular file without following symlinks; return (bytes, (dev, ino))."""
    _assert_regular_file(path, label)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise StateConflictError(f"{label} cannot be opened safely: {exc}") from exc
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StateConflictError(f"{label} is not a single-link regular file")
        data = fh.read()
    return data, (info.st_dev, info.st_ino)


def _safe_destination(aios_dir, rel_dest):
    if not isinstance(rel_dest, str) or not rel_dest or os.path.isabs(rel_dest):
        raise StateConflictError("mutation destination must be a non-empty relative path")
    normalized = os.path.normpath(rel_dest)
    if normalized in (".", "..") or normalized.startswith(".." + os.sep):
        raise StateConflictError("mutation destination escapes the authority store")
    if normalized.split(os.sep)[0] == ".staging":
        raise StateConflictError("mutation destination targets the reserved staging directory")
    root = os.path.realpath(aios_dir)
    dest = os.path.abspath(os.path.join(aios_dir, normalized))
    if os.path.commonpath((root, dest)) != root or dest == root:
        raise StateConflictError("mutation destination escapes the authority store")
    return dest


def _ensure_safe_parent(aios_dir, parent, create=True):
    root = os.path.abspath(aios_dir)
    relative = os.path.relpath(parent, root)
    current = root
    if relative == ".":
        return
    for component in relative.split(os.sep):
        if component in ("", ".", ".."):
            raise StateConflictError("mutation destination parent is unsafe")
        current = os.path.join(current, component)
        if os.path.lexists(current):
            _assert_safe_directory(current, "mutation destination parent")
        elif create:
            _mkdir_durable(current)
            _assert_safe_directory(current, "new mutation destination parent")
        else:
            raise StateConflictError("mutation destination parent is missing")


class _MutationLock:
    """Exclusive lock without adding metadata files to the audited state tree."""
    def __init__(self, aios_dir):
        self.aios_dir = os.path.abspath(os.fspath(aios_dir))
        self.fd = None

    def __enter__(self):
        _require_supported_platform()
        if os.path.lexists(self.aios_dir) and os.path.islink(self.aios_dir):
            raise StateConflictError("authority store root must not be a symlink")
        _ensure_state_dirs_durable(self.aios_dir)
        _assert_safe_directory(self.aios_dir, "authority store root")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        try:
            self.fd = os.open(self.aios_dir, flags)
            info = os.fstat(self.fd)
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_mode & 0o022):
                raise StateConflictError("authority store lock directory inode is unsafe")
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_EX)
            # Bind the lock to the inode currently at the root path: a root
            # swapped while waiting for the lock must not be mutated.
            now = os.lstat(self.aios_dir)
            if (now.st_dev, now.st_ino) != (info.st_dev, info.st_ino):
                raise StateConflictError("authority store root was replaced while locking")
        except OSError as exc:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            raise StateConflictError(f"cannot safely lock authority store directory: {exc}") from exc
        except StateConflictError:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            import fcntl
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
            self.fd = None
        return False


def _write_staged(path, payload_bytes):
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(payload_bytes)
        _fsync_file(fh)


def _digest_bytes(payload_bytes):
    return hashlib.sha256(payload_bytes).hexdigest()


def _entity_relpath(entity):
    target = state_layout.ENTITY_TO_DIR.get(entity["entity_type"])
    fname = re.sub(r"[^A-Za-z0-9_.-]", "_", entity["entity_id"]) + ".json"
    return os.path.join(target, fname)


def _event_relpath(event):
    fname = f"EVT-{_utc_ts()}-{event_identity(event)}.json"
    return os.path.join("events", fname)


# ---------------------------------------------------------------------------
# Roll-forward recovery
# ---------------------------------------------------------------------------

_JOURNAL_NAME = "journal.json"
_JOURNAL_TMP_NAME = "journal.json.partial"
_JOURNAL_VERSION = 2
_BATCH_ID_RE = re.compile(r"batch-([0-9a-f]{32})\Z")
_DONE_ID_RE = re.compile(r"done-[0-9a-f]{32}\Z")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}\Z")
_TEMP_RE = re.compile(r"[0-9a-f]{32}\.tmp\Z")


def _quarantine(message):
    raise RecoveryQuarantineError(
        f"{message}; pending L5 state preserved for operator review (UNKNOWN)")


def _validate_journal(aios_dir, batch_dir, batch_id, journal_path):
    """Phase 1: validate the complete journal and every op before any write."""
    data, _ident = _read_bound_file(journal_path, "authority journal")
    try:
        journal = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        _quarantine(f"authority journal is unreadable: {exc}")
    if (not isinstance(journal, dict)
            or set(journal) != {"version", "batch_id", "ops"}
            or journal.get("version") != _JOURNAL_VERSION
            or journal.get("batch_id") != batch_id
            or not isinstance(journal.get("ops"), list) or not journal["ops"]):
        _quarantine("authority journal schema or batch identity is invalid")
    if data != canonical_json(journal).encode("utf-8"):
        _quarantine("authority journal is not canonical")

    root = os.path.realpath(aios_dir)
    root_dev = os.lstat(root).st_dev
    seen_destinations, seen_tmps, plan = set(), set(), []
    for op in journal["ops"]:
        if not isinstance(op, dict) or set(op) != {"tmp", "dest", "digest", "prior"}:
            _quarantine("authority journal operation schema is invalid")
        tmp_name = os.path.basename(op["tmp"]) if isinstance(op["tmp"], str) else ""
        if not _TEMP_RE.fullmatch(tmp_name):
            _quarantine("authority journal temporary name is invalid")
        tmp = os.path.join(batch_dir, tmp_name)
        if os.path.abspath(op["tmp"]) != os.path.abspath(tmp):
            _quarantine("authority journal temporary path escapes its batch")
        if tmp in seen_tmps:
            _quarantine("authority journal contains duplicate temporary files")
        seen_tmps.add(tmp)
        dest = op["dest"]
        if not isinstance(dest, str) or not os.path.isabs(dest):
            _quarantine("authority journal destination is not absolute")
        dest = os.path.abspath(dest)
        if os.path.commonpath((root, dest)) != root or dest == root:
            _quarantine("authority journal destination escapes the store")
        rel = os.path.relpath(dest, root)
        if rel.split(os.sep)[0] == ".staging":
            _quarantine("authority journal destination targets the staging directory")
        if dest in seen_destinations:
            _quarantine("authority journal contains duplicate destinations")
        seen_destinations.add(dest)
        if not isinstance(op["digest"], str) or not _DIGEST_RE.fullmatch(op["digest"]):
            _quarantine("authority journal digest is malformed")
        prior = op["prior"]
        if prior is not None and (not isinstance(prior, str) or not _DIGEST_RE.fullmatch(prior)):
            _quarantine("authority journal prior digest is malformed")
        try:
            _ensure_safe_parent(aios_dir, os.path.dirname(dest), create=False)
        except StateConflictError as exc:
            _quarantine(f"authority journal destination parent is unsafe: {exc}")

        tmp_ident = None
        if os.path.lexists(tmp):
            payload, tmp_ident = _read_bound_file(tmp, "authority staged payload")
            if _digest_bytes(payload) != op["digest"]:
                _quarantine("authority staged payload digest mismatch")
            if tmp_ident[0] != root_dev:
                _quarantine("authority staged payload is on a different device")
        dest_digest = None
        if os.path.lexists(dest):
            dest_bytes, _ = _read_bound_file(dest, "authority committed payload")
            dest_digest = _digest_bytes(dest_bytes)
        if tmp_ident is not None:
            # Not yet renamed: destination must still be exactly its prior state.
            if dest_digest != prior and dest_digest != op["digest"]:
                _quarantine(f"destination diverges from journaled prior state: {dest}")
            plan.append((tmp, dest, tmp_ident))
        elif dest_digest == op["digest"]:
            plan.append((None, dest, None))  # already rolled forward
        elif dest_digest is None:
            _quarantine(f"journal op unrecoverable (temp and dest both missing): {dest}")
        else:
            _quarantine(f"committed file diverges from journal: {dest}")
    expected_entries = {_JOURNAL_NAME} | {os.path.basename(t) for t, _d, _i in plan if t}
    for entry in os.listdir(batch_dir):
        if entry not in expected_entries:
            _quarantine(f"authority journal batch contains unexpected entry: {entry!r}")
    return plan


def _roll_forward(aios_dir, batch_dir, plan):
    """Phase 2: idempotent roll-forward of a fully validated journal."""
    for tmp, dest, ident in plan:
        if tmp is None:
            continue
        info = _assert_regular_file(tmp, "authority staged payload")
        if (info.st_dev, info.st_ino) != ident:
            _quarantine("authority staged payload inode changed during recovery")
        parent = os.path.dirname(dest)
        _ensure_safe_parent(aios_dir, parent, create=False)
        if os.path.lexists(dest):
            _assert_regular_file(dest, "authority committed payload")
        _replace(tmp, dest)
        _fsync_dir(parent)
    _fsync_dir(batch_dir)


def _finalize_batch(staging, batch_dir):
    """Retire a fully rolled-forward batch without creating ambiguity.

    The batch directory is first atomically renamed to ``done-<id>`` so that
    an empty or journal-less ``batch-<id>`` can only ever mean "crashed before
    the commit point". Cleanup of ``done-<id>`` is then safe at any step.
    """
    name = os.path.basename(batch_dir)
    match = _BATCH_ID_RE.fullmatch(name)
    if match is None:
        raise StateConflictError("cannot finalize unexpected batch directory")
    done_dir = os.path.join(staging, "done-" + match.group(1))
    _replace(batch_dir, done_dir)
    _fsync_dir(staging)
    _cleanup_done(staging, done_dir)


def _cleanup_done(staging, done_dir):
    _assert_safe_directory(done_dir, "retired authority batch")
    entries = os.listdir(done_dir)
    if any(entry != _JOURNAL_NAME for entry in entries):
        _quarantine(f"retired authority batch contains unexpected entries: {sorted(entries)!r}")
    if entries:
        _assert_regular_file(os.path.join(done_dir, _JOURNAL_NAME), "retired authority journal")
        _unlink(os.path.join(done_dir, _JOURNAL_NAME))
        _fsync_dir(done_dir)
    _rmdir(done_dir)
    _fsync_dir(staging)


def _recover_pending_unlocked(aios_dir):
    """Roll forward only a complete, confined, structurally valid journal.

    Orphan staging directories are ambiguous transaction evidence. Preserve
    them and stop; never silently delete them as if recovery succeeded.
    """
    staging = os.path.join(aios_dir, ".staging")
    if not os.path.lexists(staging):
        return
    _assert_safe_directory(staging, "authority staging directory")
    for entry in sorted(os.listdir(staging)):
        if _DONE_ID_RE.fullmatch(entry):
            _cleanup_done(staging, os.path.join(staging, entry))
            continue
        match = _BATCH_ID_RE.fullmatch(entry)
        if match is None:
            _quarantine(f"unexpected authority staging entry: {entry!r}")
        batch_id = match.group(1)
        batch_dir = os.path.join(staging, entry)
        _assert_safe_directory(batch_dir, "authority journal batch")
        journal_path = os.path.join(batch_dir, _JOURNAL_NAME)
        if not os.path.lexists(journal_path):
            _quarantine(f"orphan authority batch has no journal: {entry}")
        plan = _validate_journal(aios_dir, batch_dir, batch_id, journal_path)
        _roll_forward(aios_dir, batch_dir, plan)
        _finalize_batch(staging, batch_dir)


def recover_pending(aios_dir):
    """Recover pending journal batches under the shared mutation lock."""
    with _MutationLock(aios_dir):
        _recover_pending_unlocked(aios_dir)


# ---------------------------------------------------------------------------
# Operator-invoked forensic abort of a provably uncommitted batch (L5 availability)
# ---------------------------------------------------------------------------
#
# Automatic recovery never discards a journal-less batch (it quarantines the
# store). Under the protocol's fsync assumption such a batch never reached the
# commit point: destinations are renamed only after ``journal.json`` is
# durable, and ``journal.json`` is removed only after ``batch-`` -> ``done-``.
# That assumption is exactly what power-loss testing has NOT verified, so the
# decision stays with an operator. ``abort_uncommitted_batch`` moves the batch,
# with a digest manifest, OUT of the store into ``<store>.l5-quarantine/``;
# nothing is deleted. Anything other than private, single-link payload temps
# and an optional partial journal is AMBIGUOUS and refused.

BATCH_COMMITTED = "COMMITTED_JOURNAL_PRESENT"
BATCH_UNCOMMITTED = "UNCOMMITTED_NO_JOURNAL"
BATCH_AMBIGUOUS = "AMBIGUOUS"


def _quarantine_root(aios_dir):
    root = os.path.abspath(aios_dir)
    return os.path.join(os.path.dirname(root), os.path.basename(root) + ".l5-quarantine")


def classify_pending_batches(aios_dir):
    """Return ``{batch_name: classification}`` without modifying anything."""
    staging = os.path.join(os.path.abspath(aios_dir), ".staging")
    out = {}
    if not os.path.lexists(staging):
        return out
    _assert_safe_directory(staging, "authority staging directory")
    for entry in sorted(os.listdir(staging)):
        if _DONE_ID_RE.fullmatch(entry):
            continue
        batch_dir = os.path.join(staging, entry)
        if _BATCH_ID_RE.fullmatch(entry) is None:
            out[entry] = BATCH_AMBIGUOUS
            continue
        try:
            _assert_safe_directory(batch_dir, "authority journal batch")
            names = os.listdir(batch_dir)
            if _JOURNAL_NAME in names:
                out[entry] = BATCH_COMMITTED
                continue
            for name in names:
                if not (_TEMP_RE.fullmatch(name) or name == _JOURNAL_TMP_NAME):
                    raise StateConflictError("unexpected entry")
                _assert_regular_file(os.path.join(batch_dir, name), "uncommitted batch entry")
                if os.lstat(os.path.join(batch_dir, name)).st_mode & 0o077:
                    raise StateConflictError("non-private entry")
        except (OSError, StateConflictError):
            out[entry] = BATCH_AMBIGUOUS
            continue
        out[entry] = BATCH_UNCOMMITTED
    return out


def abort_uncommitted_batch(aios_dir, batch_name, *, operator, reason):
    """Move one provably uncommitted batch out of the store, preserving it. Returns the evidence path."""
    _require_actor(operator)
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("an abort reason is required")
    with _MutationLock(aios_dir):
        root = os.path.abspath(aios_dir)
        if classify_pending_batches(root).get(batch_name) != BATCH_UNCOMMITTED:
            raise RecoveryQuarantineError(f"batch {batch_name!r} is not provably uncommitted; refusing abort")
        batch_dir = os.path.join(root, ".staging", batch_name)
        manifest = {"record_type": "L5_UNCOMMITTED_BATCH_ABORT", "batch": batch_name, "operator": operator,
                    "reason": reason, "aborted_at_utc": _utc_iso(),
                    "assumption": "journal-less batch never reached the commit point (honest fsync)",
                    "entries": {}}
        for name in sorted(os.listdir(batch_dir)):
            data, _ = _read_bound_file(os.path.join(batch_dir, name), "uncommitted batch entry")
            manifest["entries"][name] = _digest_bytes(data)
        qroot = _quarantine_root(root)
        if not os.path.lexists(qroot):
            _mkdir_durable(qroot)
        _assert_safe_directory(qroot, "L5 quarantine directory")
        target = os.path.join(qroot, f"aborted-{batch_name}-{uuid.uuid4().hex[:8]}")
        if os.lstat(qroot).st_dev != os.lstat(batch_dir).st_dev:
            raise DurabilityError("quarantine directory must be on the store device (atomic rename)")
        _write_staged(target + ".manifest.json", canonical_json(manifest).encode("utf-8"))
        _fsync_dir(qroot)
        _replace(batch_dir, target)
        _fsync_dir(qroot)
        _fsync_dir(os.path.join(root, ".staging"))
        return target


# ---------------------------------------------------------------------------
# The choke-point
# ---------------------------------------------------------------------------

def _require_actor(actor):
    if not isinstance(actor, str) or not actor.strip():
        raise ActorError(
            f"actor must be a non-empty string identifying who requested the "
            f"mutation, got {actor!r}"
        )
    return actor


def _load_existing(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _require_committed_event(aios_dir, entity):
    """Require the complete entity-import event to match persisted entity data.

    A matching ID/status/snapshot is insufficient: a tampered statement or
    source location must not borrow an unrelated valid receipt. The event's
    content-derived identity and canonical filename are checked as well.
    """
    events_dir = os.path.join(aios_dir, "events")
    if os.path.isdir(events_dir):
        for fn in sorted(os.listdir(events_dir)):
            if not fn.endswith(".json"):
                continue
            try:
                with open(os.path.join(events_dir, fn), "r", encoding="utf-8") as fh:
                    ev = json.load(fh)
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(ev, dict) or ev.get("kind") != "mutation":
                continue
            if ev.get("action") != "entity.imported":
                continue
            fields = (
                "entity_type", "entity_id", "status", "statement",
                "source_file", "source_line", "snapshot_id",
            )
            if any(ev.get(field) != entity.get(field) for field in fields):
                continue
            event_id = ev.get("event_id")
            if not isinstance(event_id, str):
                continue
            logical_event = {
                key: value for key, value in ev.items()
                if key not in ("timestamp_utc", "event_id")
            }
            if event_identity(logical_event) != event_id:
                continue
            if not fn.endswith(f"-{event_id}.json"):
                continue
            return
    raise StateConflictError(
        f"committed entity {entity['entity_type']} {entity['entity_id']} "
        f"has no matching integrity-bound audit event; state was tampered "
        f"with or predates M1.5")


def commit_batch(aios_dir, payloads, precondition=None):
    """Single shared atomic commit engine under the mutation lock.

    ``precondition`` (optional callable taking ``aios_dir``) runs while the
    lock is held and before anything is staged. Raising aborts the batch with
    no writes, which gives callers compare-and-swap semantics for the full
    read -> validate -> write sequence.
    """
    if not isinstance(payloads, (list, tuple)) or not payloads:
        raise ValueError("mutation batch must be a non-empty list or tuple")
    with _MutationLock(aios_dir):
        _recover_pending_unlocked(aios_dir)
        if precondition is not None:
            precondition(aios_dir)
        prepared = []
        destinations = set()
        for rel_dest, obj in payloads:
            dest = _safe_destination(aios_dir, rel_dest)
            if dest in destinations:
                raise StateConflictError("mutation batch contains duplicate destinations")
            destinations.add(dest)
            payload = (canonical_json(obj) + "\n").encode("utf-8")
            prepared.append((dest, payload))
        for dest, _payload in prepared:
            _ensure_safe_parent(aios_dir, os.path.dirname(dest))
            if os.path.lexists(dest):
                _assert_regular_file(dest, "existing mutation destination")

        staging_root = os.path.join(aios_dir, ".staging")
        if os.path.lexists(staging_root):
            _assert_safe_directory(staging_root, "authority staging directory")
        else:
            _mkdir_durable(staging_root)
            _assert_safe_directory(staging_root, "new authority staging directory")
        batch_id = uuid.uuid4().hex
        batch_dir = os.path.join(staging_root, f"batch-{batch_id}")
        _mkdir_durable(batch_dir)
        _assert_safe_directory(batch_dir, "new authority journal batch")

        ops = []
        for dest, payload in prepared:
            prior = None
            if os.path.lexists(dest):
                prior_bytes, _ = _read_bound_file(dest, "existing mutation destination")
                prior = _digest_bytes(prior_bytes)
            tmp = os.path.join(batch_dir, f"{uuid.uuid4().hex}.tmp")
            _write_staged(tmp, payload)
            ops.append({
                "tmp": tmp,
                "dest": dest,
                "digest": _digest_bytes(payload),
                "prior": prior,
            })

        # The journal becomes visible only by an atomic rename after its bytes
        # are durable, so a partially written journal is never interpreted.
        journal_path = os.path.join(batch_dir, _JOURNAL_NAME)
        journal_tmp = os.path.join(batch_dir, _JOURNAL_TMP_NAME)
        _write_staged(
            journal_tmp,
            canonical_json({"version": _JOURNAL_VERSION, "batch_id": batch_id,
                            "ops": ops}).encode("utf-8"),
        )
        _publish_journal(journal_tmp, journal_path)
        _fsync_dir(batch_dir)
        # ---- commit point: journal durable; recovery must roll forward ----

        for op in ops:
            parent = os.path.dirname(op["dest"])
            _ensure_safe_parent(aios_dir, parent, create=False)
            if os.path.lexists(op["dest"]):
                _assert_regular_file(op["dest"], "existing mutation destination")
            _replace(op["tmp"], op["dest"])
            _fsync_dir(parent)
        _fsync_dir(batch_dir)
        _finalize_batch(staging_root, batch_dir)
        return [op["dest"] for op in ops]


def apply_mutations(aios_dir, entities, actor, notice_factory=None):
    """Apply a validated batch of entity mutations atomically.

    All-or-nothing: if ANY entity fails validation, nothing is written.

    Replay semantics: an entity whose committed file already exists with
    identical canonical content is a no-op ("replayed"); no duplicate event
    is produced. Any other difference against an existing entity is rejected
    as an undefined transition.

    Returns {"applied": [...], "replayed": [...],
             "event_files": [...], "notice_file": str|None}.
    """
    _require_actor(actor)
    recover_pending(aios_dir)

    # ---- Phase 1: validate everything before touching disk -----------------
    seen = set()
    for pos, ent in enumerate(entities):
        validate_entity(ent)
        key = (ent["entity_type"], ent["entity_id"])
        if key in seen:
            raise ContractError(
                f"entity[{pos}]: duplicate ({key[0]}, {key[1]}) in batch")
        seen.add(key)

    applied, replayed = [], []
    for ent in entities:
        dest = os.path.join(aios_dir, _entity_relpath(ent))
        if os.path.exists(dest):
            existing = _load_existing(dest)
            if canonical_json(existing) == canonical_json(ent):
                _require_committed_event(aios_dir, ent)
                replayed.append((ent["entity_type"], ent["entity_id"]))
                continue
            raise TransitionError(
                f"undefined transition for {ent['entity_type']} "
                f"{ent['entity_id']}: an entity with this ID already exists "
                f"with different content. No status-transition rules are "
                f"defined in this repository (RX50 owns its free-form status "
                f"vocabulary); changing a committed entity is therefore not "
                f"a supported operation. Recorded difference is intentional "
                f"divergence and must be handled as such.")
        applied.append(ent)

    mutation_events = []
    for ent in applied:
        mutation_events.append({
            "kind": "mutation",
            "action": "entity.imported",
            "actor": actor,
            "entity_type": ent["entity_type"],
            "entity_id": ent["entity_id"],
            "status": ent["status"],
            "statement": ent["statement"],
            "source_file": ent["source_file"],
            "source_line": ent["source_line"],
            "snapshot_id": ent["snapshot_id"],
        })
    notice_event = None
    if notice_factory is not None:
        notice_event = dict(notice_factory(len(applied)))
        notice_event["kind"] = "notice"
        notice_event.setdefault("actor", actor)

    if not applied and notice_event is None:
        return {"applied": [], "replayed": [list(r) for r in replayed],
                "event_files": [], "notice_file": None}

    # ---- Phase 2+3: shared atomic commit kernel ----------------------------
    payloads = [(_entity_relpath(ent), ent) for ent in applied]
    event_files = []
    for ev in mutation_events:
        rel = _event_relpath(ev)
        event_files.append(os.path.basename(rel))
        payloads.append((rel, {**ev, "timestamp_utc": _utc_iso(),
                               "event_id": event_identity(ev)}))
    notice_file = None
    if notice_event is not None:
        rel = _event_relpath(notice_event)
        notice_file = os.path.basename(rel)
        event_files.append(notice_file)
        payloads.append((rel, {**notice_event, "timestamp_utc": _utc_iso(),
                               "event_id": event_identity(notice_event)}))

    commit_batch(aios_dir, payloads)

    return {
        "applied": [[t, i] for t, i in ((e["entity_type"], e["entity_id"]) for e in applied)],
        "replayed": [list(r) for r in replayed],
        "event_files": event_files,
        "notice_file": notice_file,
    }
