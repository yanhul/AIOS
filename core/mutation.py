"""Authoritative AIOS state mutation boundary (M1.5).

The operational mutation lock is stored alongside the state tree; every AIOS state mutation produced by the application MUST pass through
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
import errno
import hashlib
import json
import os
import re
import stat
import uuid

from . import state as state_layout
from .repo_paths import (
    _normalize_relative_parts,
    _opened_file_path,
    _relative_parts_for_target,
    _require_posix_dirfd_primitives,
    _traverse_dir_fds,
    _verify_fd_contained,
    load_verified_json,
    path_exists_contained,
    validate_single_component_id,
)

__all__ = [
    "MutationError",
    "ActorError",
    "ContractError",
    "TransitionError",
    "StateConflictError",
    "DurabilityError",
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


class DurabilityError(StateConflictError):
    """A required file or directory durability operation failed.

    This is fail-closed: callers must not treat a failed fsync as a committed
    mutation or continue to a success result.
    """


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

# Indirection kept module-level so failure-injection tests can patch the
# actual commit boundary without mocking assertions.
_replace = os.replace


def _fsync_file(fh):
    fh.flush()
    try:
        os.fsync(fh.fileno())
    except OSError as exc:
        raise DurabilityError(f"file fsync failed: {exc}") from exc


def _fsync_dir_fd(dir_fd):
    try:
        os.fsync(dir_fd)
    except OSError as exc:
        raise DurabilityError(f"directory fsync failed: {exc}") from exc


def _open_parent_and_root_fds(aios_dir, *, create=False):
    """Open (parent_fd, parent_real, root_fd, root_real) via dir_fd traversal from '/'.

    Every ancestor component is traversed with O_DIRECTORY | O_NOFOLLOW and fstat-checked
    so symlinked ancestor directories or symlinked aios_dir cannot be followed.
    """
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative mutation containment is not supported on Windows")
    raw = os.fspath(aios_dir)
    if not isinstance(raw, str) or not raw or "\x00" in raw:
        raise ValueError(f"invalid aios_dir: {aios_dir!r}")
    abs_aios = os.path.abspath(raw)
    if abs_aios == os.sep:
        raise ValueError("aios_dir cannot be filesystem root")
    # Ancestors supplied by the host/container may legitimately contain
    # symlinks (for example /tmp -> /private/tmp on macOS). Resolve the
    # trusted parent once, then retain no-follow checks for aios_dir itself
    # and every component beneath it.
    root_name = os.path.basename(abs_aios)
    parent_abs = os.path.realpath(os.path.dirname(abs_aios))
    abs_aios = os.path.join(parent_abs, root_name)
    if not root_name or root_name in {".", ".."}:
        raise ValueError(f"invalid aios_dir: {aios_dir!r}")

    parent_parts = tuple(p for p in parent_abs.split(os.sep) if p)
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)

    cur_fd = os.open(os.sep, dir_flags)
    try:
        st = os.fstat(cur_fd)
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("filesystem root is not a directory")
        for part in parent_parts:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o777, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(f"symlink component rejected: {part!r}") from exc
                    raise
                try:
                    next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        raise ValueError(f"symlink component rejected: {part!r}") from exc
                    if exc.errno == errno.ENOTDIR:
                        raise ValueError(f"symlink or non-directory ancestor rejected: {part!r}") from exc
                    raise
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {part!r}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"symlink or non-directory ancestor rejected: {part!r}") from exc
                raise
            os.close(cur_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"ancestor is not a directory: {part!r}")
        parent_fd = cur_fd
        cur_fd = -1
    except Exception:
        if cur_fd >= 0:
            os.close(cur_fd)
        raise

    try:
        parent_real = os.path.realpath(_opened_file_path(parent_fd))
        if os.path.normcase(parent_real) != os.path.normcase(parent_abs):
            raise ValueError(f"parent directory verification mismatch: {parent_abs!r}")

        try:
            root_fd = os.open(root_name, dir_flags, dir_fd=parent_fd)
        except FileNotFoundError:
            if not create:
                raise
            try:
                os.mkdir(root_name, 0o777, dir_fd=parent_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {root_name!r}") from exc
                raise
            try:
                root_fd = os.open(root_name, dir_flags, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {root_name!r}") from exc
                if exc.errno == errno.ENOTDIR:
                    raise ValueError(f"symlink or non-directory root rejected: {root_name!r}") from exc
                raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"symlink component rejected: {root_name!r}") from exc
            if exc.errno == errno.ENOTDIR:
                raise ValueError(f"symlink or non-directory root rejected: {root_name!r}") from exc
            raise

        try:
            st = os.fstat(root_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("aios_dir is not a directory")
            root_real = _verify_fd_contained(root_fd, parent_real, allow_root=False)
            if os.path.normcase(root_real) != os.path.normcase(abs_aios):
                raise ValueError(f"aios_dir verification mismatch: {abs_aios!r}")
            return parent_fd, parent_real, root_fd, root_real
        except Exception:
            os.close(root_fd)
            raise
    except Exception:
        os.close(parent_fd)
        raise


def _ensure_state_subdirs(root_fd, root_real):
    for dirname in state_layout.STATE_DIRS:
        sub_fd = _traverse_dir_fds(root_fd, root_real, (dirname,), create=True)
        os.close(sub_fd)


def _ensure_aios_root_and_dirs(aios_dir):
    """Safely initialize aios_dir and standard state subdirs via dir_fd traversal."""
    parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(aios_dir, create=True)
    try:
        _ensure_state_subdirs(root_fd, root_real)
    finally:
        os.close(root_fd)
        os.close(parent_fd)


def _mutation_lock_path(aios_dir):
    return os.path.join(os.path.dirname(os.path.abspath(aios_dir)), ".aios.mutation.lock")


class _MutationLock:
    """Cross-platform exclusive lock for one AIOS state tree."""
    def __init__(self, aios_dir):
        self.aios_dir = aios_dir
        self.fh = None
        self.root_fd = None
        self.root_real = None

    def __enter__(self):
        parent_fd, parent_real, root_fd, root_real = _open_parent_and_root_fds(
            self.aios_dir, create=True
        )
        lock_fd = -1
        try:
            _ensure_state_subdirs(root_fd, root_real)
            lock_name = ".aios.mutation.lock"
            flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
            try:
                lock_fd = os.open(lock_name, flags, 0o600, dir_fd=parent_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError(f"symlink component rejected: {lock_name!r}") from exc
                raise
            st = os.fstat(lock_fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("mutation lock is not a regular file")
            opened_lock = _verify_fd_contained(lock_fd, parent_real, allow_root=False)
            if os.path.normcase(opened_lock) != os.path.normcase(os.path.join(parent_real, lock_name)):
                raise ValueError("mutation lock verification mismatch")
            self.fh = os.fdopen(lock_fd, "a+b")
            lock_fd = -1
            self.root_fd = root_fd
            self.root_real = root_real
            root_fd = -1
        except Exception:
            if lock_fd >= 0:
                os.close(lock_fd)
            if root_fd >= 0:
                os.close(root_fd)
            raise
        finally:
            os.close(parent_fd)

        try:
            self.fh.seek(0)
            import fcntl
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        except BaseException:
            # __enter__ failures do not trigger __exit__; release every resource
            # acquired above before propagating the original lock error.
            fh, self.fh = self.fh, None
            root_fd, self.root_fd = self.root_fd, None
            if fh is not None:
                try:
                    fh.close()
                except Exception:
                    pass
            if root_fd is not None:
                try:
                    os.close(root_fd)
                except OSError:
                    pass
            raise
        return self

    def __exit__(self, exc_type, exc, tb):
        try:
            if self.fh is not None:
                import fcntl
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        finally:
            if self.fh is not None:
                self.fh.close()
                self.fh = None
            if self.root_fd is not None:
                os.close(self.root_fd)
                self.root_fd = None
        return False


def _write_staged(dir_fd, filename, payload_bytes, *, root_real):
    """Create and fsync a staged file strictly relative to a verified dir_fd."""
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative atomic write is not supported on Windows")
    validate_single_component_id(filename, label="staged filename")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(filename, flags, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"symlink component rejected: {filename!r}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("staged file is not a regular file")
        _verify_fd_contained(fd, root_real, allow_root=False)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload_bytes)
            _fsync_file(fh)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise


def _open_and_read_verified(parent_fd, filename, root_real):
    """Open filename relative to parent_fd with O_NOFOLLOW, fstat, and containment check."""
    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOCTTY", 0)
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(filename, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(f"symlink component rejected: {filename!r}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"target is not a regular file: {filename!r}")
        _verify_fd_contained(fd, root_real, allow_root=False)
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read()
    finally:
        if fd >= 0:
            os.close(fd)


def _replace_at(src_dir_fd, src_name, dst_dir_fd, dst_name, *, root_real=None):
    """Perform descriptor-relative atomic replace; fail closed on non-test pathname fallback."""
    if _replace is os.replace:
        os.replace(src_name, dst_name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return
    if not os.environ.get("PYTEST_CURRENT_TEST"):
        raise ValueError("pathname replacement fallback is disabled outside test hooks")
    try:
        _replace(src_name, dst_name, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        return
    except TypeError:
        pass
    if root_real is not None:
        _verify_fd_contained(src_dir_fd, root_real, allow_root=False)
        _verify_fd_contained(dst_dir_fd, root_real, allow_root=False)
    src_path = os.path.join(_opened_file_path(src_dir_fd), src_name)
    dst_path = os.path.join(_opened_file_path(dst_dir_fd), dst_name)
    _replace(src_path, dst_path)


def _cleanup_batch_dir(staging_fd, batch_name, batch_fd):
    """Remove regular entries inside batch_fd and rmdir batch_name via dir_fd."""
    try:
        for fn in os.listdir(batch_fd):
            try:
                st = os.stat(fn, dir_fd=batch_fd, follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode):
                    continue
                os.unlink(fn, dir_fd=batch_fd)
            except FileNotFoundError:
                pass
    finally:
        os.close(batch_fd)
    try:
        os.rmdir(batch_name, dir_fd=staging_fd)
    except FileNotFoundError:
        # Another idempotent cleanup attempt already removed this batch.
        return
    except OSError as exc:
        raise StateConflictError(
            f"cannot remove completed staging batch {batch_name!r}: {exc}"
        ) from exc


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


def _recover_pending_unlocked(aios_dir, *, root_fd=None, root_real=None):
    """Roll forward journaled batches; caller owns the mutation lock."""
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative mutation containment is not supported on Windows")

    owns_fds = root_fd is None
    parent_fd = None
    if owns_fds:
        try:
            parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
                aios_dir, create=False
            )
        except FileNotFoundError:
            return

    try:
        try:
            staging_fd = _traverse_dir_fds(root_fd, root_real, (".staging",), create=False)
        except FileNotFoundError:
            return
        try:
            for entry in sorted(os.listdir(staging_fd)):
                validate_single_component_id(entry, label="staging batch")
                batch_fd = _traverse_dir_fds(staging_fd, root_real, (entry,), create=False)
                try:
                    try:
                        jst = os.stat(_JOURNAL_NAME, dir_fd=batch_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        jst = None
                    if jst is not None:
                        if stat.S_ISLNK(jst.st_mode):
                            raise ValueError(f"symlink component rejected: {_JOURNAL_NAME!r}")
                        if not stat.S_ISREG(jst.st_mode):
                            raise ValueError(f"journal is not a regular file: {_JOURNAL_NAME!r}")
                        journal = json.loads(
                            _open_and_read_verified(batch_fd, _JOURNAL_NAME, root_real).decode("utf-8")
                        )
                        for op in journal["ops"]:
                            dest_parts = _relative_parts_for_target(root_real, op["dest"])
                            if "rel_dest" in op:
                                if _normalize_relative_parts(op["rel_dest"]) != dest_parts:
                                    raise StateConflictError(
                                        f"journal op rel_dest diverges from dest: {op.get('dest')}"
                                    )
                            tmp_parts = _relative_parts_for_target(root_real, op["tmp"])
                            if len(tmp_parts) != 3 or tmp_parts[0] != ".staging" or tmp_parts[1] != entry:
                                raise ValueError(f"journal tmp escapes staging batch: {op.get('tmp')!r}")
                            tmp_name = validate_single_component_id(tmp_parts[2], label="staged temp")
                            dest_name = dest_parts[-1]

                            dest_parent_fd = _traverse_dir_fds(
                                root_fd, root_real, dest_parts[:-1], create=True
                            )
                            try:
                                try:
                                    dst_st = os.stat(dest_name, dir_fd=dest_parent_fd, follow_symlinks=False)
                                except FileNotFoundError:
                                    dst_st = None
                                if dst_st is not None:
                                    if stat.S_ISLNK(dst_st.st_mode):
                                        raise ValueError(f"symlink component rejected: {dest_name!r}")
                                    if not stat.S_ISREG(dst_st.st_mode):
                                        raise ValueError(f"target is not a regular file: {dest_name!r}")
                                    actual = _digest_bytes(
                                        _open_and_read_verified(dest_parent_fd, dest_name, root_real)
                                    )
                                    if actual != op["digest"]:
                                        raise StateConflictError(
                                            f"committed file diverges from journal: {op['dest']}"
                                        )
                                else:
                                    try:
                                        tmp_st = os.stat(tmp_name, dir_fd=batch_fd, follow_symlinks=False)
                                    except FileNotFoundError as exc:
                                        raise StateConflictError(
                                            f"journal op unrecoverable (temp and dest both missing): {op['dest']}"
                                        ) from exc
                                    if stat.S_ISLNK(tmp_st.st_mode):
                                        raise ValueError(f"symlink component rejected: {tmp_name!r}")
                                    if not stat.S_ISREG(tmp_st.st_mode):
                                        raise ValueError(f"staged temp is not a regular file: {tmp_name!r}")
                                    _replace_at(
                                        batch_fd,
                                        tmp_name,
                                        dest_parent_fd,
                                        dest_name,
                                        root_real=root_real,
                                    )
                                    _fsync_dir_fd(dest_parent_fd)
                            finally:
                                os.close(dest_parent_fd)
                        os.unlink(_JOURNAL_NAME, dir_fd=batch_fd)
                except Exception:
                    os.close(batch_fd)
                    raise
                _cleanup_batch_dir(staging_fd, entry, batch_fd)
        finally:
            os.close(staging_fd)
    finally:
        if owns_fds:
            os.close(root_fd)
            os.close(parent_fd)


def recover_pending(aios_dir):
    """Recover pending journal batches under the shared mutation lock."""
    with _MutationLock(aios_dir) as lock:
        _recover_pending_unlocked(aios_dir, root_fd=lock.root_fd, root_real=lock.root_real)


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


def _load_existing(aios_dir, rel_path=None, *, root_fd=None, root_real=None):
    """Load JSON beneath an already verified root descriptor when supplied."""
    if rel_path is None:
        raise ValueError("aios_dir and rel_path are required for verified read")
    parts = _normalize_relative_parts(rel_path)
    owns_root = root_fd is None
    parent_fd = None
    if owns_root:
        parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
            aios_dir, create=False
        )
    try:
        target_parent_fd = _traverse_dir_fds(
            root_fd, root_real, parts[:-1], create=False
        )
        try:
            raw = _open_and_read_verified(target_parent_fd, parts[-1], root_real)
            return json.loads(raw.decode("utf-8"))
        finally:
            os.close(target_parent_fd)
    finally:
        if owns_root:
            os.close(root_fd)
            os.close(parent_fd)

def _require_committed_event(aios_dir, entity, *, root_fd=None, root_real=None):
    """Require the complete entity-import event beneath one verified root."""
    _require_posix_dirfd_primitives()
    if os.name == "nt":
        raise ValueError("descriptor-relative mutation containment is not supported on Windows")
    owns_root = root_fd is None
    parent_fd = None
    if owns_root:
        try:
            parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
                aios_dir, create=False
            )
        except FileNotFoundError:
            raise StateConflictError(
                f"committed entity {entity['entity_type']} {entity['entity_id']} "
                "has no matching integrity-bound audit event; state was tampered "
                "with or predates M1.5")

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
                    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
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
            finally:
                os.close(events_fd)
    finally:
        if owns_root:
            os.close(root_fd)
            os.close(parent_fd)
    raise StateConflictError(
        f"committed entity {entity['entity_type']} {entity['entity_id']} "
        "has no matching integrity-bound audit event; state was tampered "
        "with or predates M1.5")

def commit_batch(aios_dir, payloads, precondition=None, *, root_precondition=None):
    """Single shared atomic commit engine under the mutation lock.

    ``precondition`` (optional callable taking ``aios_dir``) runs while the
    lock is held and before anything is staged. Raising aborts the batch with
    no writes, which gives callers compare-and-swap semantics for the full
    read -> validate -> write sequence.
    """
    with _MutationLock(aios_dir) as lock:
        # Recover a journal left by a prior crash while still holding the same
        # lock used for the precondition and the new commit.
        _recover_pending_unlocked(
            aios_dir, root_fd=lock.root_fd, root_real=lock.root_real
        )
        if precondition is not None:
            precondition(aios_dir)
        if root_precondition is not None:
            root_precondition(lock.root_fd, lock.root_real)

        normalized_payloads = [
            (_normalize_relative_parts(rel_dest), obj) for rel_dest, obj in payloads
        ]

        root_fd = lock.root_fd
        root_real = lock.root_real
        staging_fd = _traverse_dir_fds(root_fd, root_real, (".staging",), create=True)
        try:
            batch_id = uuid.uuid4().hex
            batch_name = f"batch-{batch_id}"
            batch_fd = _traverse_dir_fds(staging_fd, root_real, (batch_name,), create=True)
            batch_closed = False
            try:
                ops = []
                for dest_parts, obj in normalized_payloads:
                    payload = (canonical_json(obj) + "\n").encode("utf-8")
                    tmp_name = f"{uuid.uuid4().hex}.tmp"
                    _write_staged(batch_fd, tmp_name, payload, root_real=root_real)
                    ops.append({
                        "tmp": os.path.join(root_real, ".staging", batch_name, tmp_name),
                        "tmp_name": tmp_name,
                        "dest": os.path.join(root_real, *dest_parts),
                        "rel_dest": "/".join(dest_parts),
                        "dest_parts": dest_parts,
                        "digest": _digest_bytes(payload),
                    })

                journal_ops = [
                    {
                        "tmp": op["tmp"],
                        "dest": op["dest"],
                        "rel_dest": op["rel_dest"],
                        "digest": op["digest"],
                    }
                    for op in ops
                ]
                _write_staged(
                    batch_fd,
                    _JOURNAL_NAME,
                    canonical_json({"batch_id": batch_id, "ops": journal_ops}).encode("utf-8"),
                    root_real=root_real,
                )
                _fsync_dir_fd(batch_fd)

                for op in ops:
                    dest_parts = op["dest_parts"]
                    dest_name = dest_parts[-1]
                    dest_parent_fd = _traverse_dir_fds(
                        root_fd, root_real, dest_parts[:-1], create=True
                    )
                    try:
                        try:
                            existing_st = os.stat(dest_name, dir_fd=dest_parent_fd, follow_symlinks=False)
                        except FileNotFoundError:
                            existing_st = None
                        if existing_st is not None:
                            if stat.S_ISLNK(existing_st.st_mode):
                                raise ValueError(f"symlink component rejected: {dest_name!r}")
                            if not stat.S_ISREG(existing_st.st_mode):
                                raise ValueError(f"target is not a regular file: {dest_name!r}")
                        _replace_at(
                            batch_fd,
                            op["tmp_name"],
                            dest_parent_fd,
                            dest_name,
                            root_real=root_real,
                        )
                        _fsync_dir_fd(dest_parent_fd)
                    finally:
                        os.close(dest_parent_fd)

                os.unlink(_JOURNAL_NAME, dir_fd=batch_fd)
                _cleanup_batch_dir(staging_fd, batch_name, batch_fd)
                batch_closed = True
                return [op["dest"] for op in ops]
            except Exception:
                if not batch_closed:
                    os.close(batch_fd)
                raise
        finally:
            os.close(staging_fd)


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
    try:
        parent_fd, _parent_real, root_fd, root_real = _open_parent_and_root_fds(
            aios_dir, create=False
        )
    except FileNotFoundError:
        applied.extend(entities)
    else:
        # Bind every replay decision in this invocation to one opened root.
        # Reopening by pathname for each entity could mix records from two
        # different stores if the root path is replaced mid-batch.
        try:
            for ent in entities:
                rel_dest = _entity_relpath(ent)
                parts = _normalize_relative_parts(rel_dest)
                try:
                    target_parent_fd = _traverse_dir_fds(
                        root_fd, root_real, parts[:-1], create=False
                    )
                except FileNotFoundError:
                    applied.append(ent)
                    continue
                try:
                    try:
                        existing_st = os.stat(
                            parts[-1], dir_fd=target_parent_fd, follow_symlinks=False
                        )
                    except FileNotFoundError:
                        existing_st = None
                    if existing_st is None:
                        applied.append(ent)
                        continue
                    if stat.S_ISLNK(existing_st.st_mode):
                        raise ValueError(f"symlink component rejected: {parts[-1]!r}")
                    if not stat.S_ISREG(existing_st.st_mode):
                        raise ValueError(f"target is not a regular file: {parts[-1]!r}")
                    raw = _open_and_read_verified(target_parent_fd, parts[-1], root_real)
                    existing = json.loads(raw.decode("utf-8"))
                    if canonical_json(existing) == canonical_json(ent):
                        _require_committed_event(
                            aios_dir, ent, root_fd=root_fd, root_real=root_real
                        )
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
                finally:
                    os.close(target_parent_fd)
        finally:
            os.close(root_fd)
            os.close(parent_fd)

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
