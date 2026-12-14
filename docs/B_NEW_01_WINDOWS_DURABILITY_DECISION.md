# B-NEW-01: Windows L5 Mutation Durability — Closure & Fail-Closed Contract

Status: **CLOSED — BLOCKED / FAIL-CLOSED (No Implementation Authorization)**
Scope: PR #196 (`mcp-probe/gemini-write-test-20261212`) and `main` (`core/mutation.py`, `core/verification.py`, `core/repo_paths.py`, `docs/SECURITY_L5_F3_F4_F6_F7.md`)

---

## 1. Decision & Authorization

1. **Windows mutation is NOT supported.**
   - **On `main` (PR #184):** `core/mutation.py::_require_supported_platform()` enforces POSIX (`os.name == "posix"`, `os.O_NOFOLLOW`, `os.O_DIRECTORY`, directory `fsync`, and `flock`) and fails closed on Windows.
   - **On PR #196 (`mcp-probe/gemini-write-test-20261212`):** `core/mutation.py` (`_open_parent_and_root_fds`, `_write_staged`, `_recover_pending_unlocked`, `_require_committed_event`), `core/verification.py` (`resolve_evidence`, `_require_committed_event`, `load_verifications`), and `core/repo_paths.py` (`write_verified_text`) explicitly reject `os.name == "nt"` with `ValueError("descriptor-relative ... is not supported on Windows")`.
2. **`DurabilityError` is required behavior, not a bug to fix.**
   - In `core/mutation.py` on `main`, `DurabilityError` (subclass of `StateConflictError`) is the mandatory fail-closed contract whenever the platform lacks POSIX `O_DIRECTORY` / `O_NOFOLLOW` / directory `fsync` guarantees or when `_fsync_file` / `_fsync_dir` fails with `OSError`.
   - `DurabilityError` must never be suppressed, caught-and-ignored, or bypassed with unverified Win32 fallbacks.
3. **No implementation authorization.**
   - B-NEW-01 design research is closed here. No authorization is granted to implement a Windows L5 mutation backend, Windows durability shim, or Windows unlock in PR #196 or follow-up branches.
   - Engineering focus returns to the active **P1.1**, **B-NEW-03**, and **B-NEW-05** regressions.

---

## 2. Process-Crash Recovery vs. Power-Loss Durability

| Property | Process-Crash Recovery | Power-Loss Durability |
|---|---|---|
| **Definition** | Recovery after abrupt process termination (`_Crash` exception injection, `os._exit`, `SIGKILL` on POSIX; `TerminateProcess` on Windows) while the OS kernel page cache and filesystem metadata remain intact. | Survival of file contents, parent directory entries, and rename namespace bindings across an actual power cut or OS crash/BSOD. |
| **POSIX (`main`)** | **Verified** via `tests/test_l5_durability_adversarial.py` (exception injection at every primitive + `SIGKILL` before/after commit point). | **Not tested** (explicitly listed as a residual risk in `docs/SECURITY_L5_F3_F4_F6_F7.md`; storage that lies about `fsync` is out of scope). |
| **Windows** | **Unsupported / Not implemented** (`DurabilityError` on `main`; `ValueError` on PR #196). | **UNSUPPORTED.** Non-admin user-mode Win32 has no documented `FlushFileBuffers` contract for directory handles; `MoveFileExW(MOVEFILE_WRITE_THROUGH)` documents flush only for cross-volume copy-and-delete (same-volume rename namespace durability is `UNKNOWN`); `SetFileInformationByHandle(FileRenameInfoEx)` has no `WRITE_THROUGH` flag. |

---

## 3. Event & Journal Architecture (Per Actual Source Code)

AIOS **does not** write event files directly to `events/` prior to journal commit. Every state/verification record and its paired audit event are staged and committed together as ops inside a single `commit_batch()` transaction:

1. **Journal & Staging (`core/mutation.py`):**
   - **On `main` (`_JOURNAL_VERSION = 3`):**
     - Staging directory: `.staging/batch-<32hex>/`.
     - Each payload is written to `<32hex>.tmp` (`O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW`) and fsynced (`_fsync_file`).
     - Journal is written to `journal.json.partial` (`{"version": 3, "batch_id": "<32hex>", "ops": [{"tmp": "<32hex>.tmp", "dest": "<rel_path>", "digest": "<sha256>", "prior": "<sha256>|null"}]}`), fsynced, atomically renamed to `journal.json` (`_publish_journal` — **the commit point**), and `_fsync_dir(batch_dir)` is called. (Version 2 absolute-path journals remain readable for recovery.)
     - Each op is atomically renamed (`_replace`) to `dest` followed by `_fsync_dir(parent)`, then `_fsync_dir(batch_dir)`.
     - `_finalize_batch()` renames `batch-<id>` to `done-<id>` (`_fsync_dir(staging)`), and `_cleanup_done()` unlinks `journal.json` (`_fsync_dir(done_dir)`), removes `done-<id>` (`_rmdir`), and fsyncs `staging`.
     - `_recover_pending_unlocked()` runs `_validate_journal()` across all ops before any write. Missing `journal.json` in `batch-<id>`, non-canonical/corrupt journal, unexpected entries, missing `(tmp, dest)` pairs, or digest mismatches call `_quarantine()` and raise `RecoveryQuarantineError` (`UNKNOWN`), preserving all staging evidence.
   - **On PR #196 (`mcp-probe/gemini-write-test-20261212`, pre-#184 base):**
     - Uses `dir_fd` traversal (`_open_parent_and_root_fds`, `_traverse_dir_fds`, `_replace_at`, `_cleanup_batch_dir`) and `journal.json` with `{"batch_id": batch_id, "ops": [{"tmp", "dest", "rel_dest", "digest"}]}`.
     - `commit_batch()` acquires `_MutationLock` and executes `_recover_pending_unlocked()` **before** `precondition` and `root_precondition` (verified by `tests/test_b_new_05_commit_batch_recovery.py`). Diverging `dest` or missing `(tmp, dest)` raises `StateConflictError`.
2. **Paired Audit Events (`events/`):**
   - **Entity mutations (`core/mutation.py::apply_mutations`):** Writes `events/EVT-<YYYYMMDDTHHMMSSZ>-<event_id>.json` (`kind="mutation"`, `action="entity.imported"`, `event_id = event_identity(logical_event)`). `_require_committed_event()` scans `events/*.json` for matching entity fields, `event_identity`, and filename suffix `-{event_id}.json`.
   - **Verifications (`core/verification.py::apply_verification`):** Commits `verifications/VF-<identity>.json` and `events/EVT-<timestamp>-<event_id>.json` (`kind="mutation"`, `action="verification.recorded"`) in one `commit_batch(..., root_precondition=_verify_evidence_snapshot)`. `_require_committed_event()` validates `EVT-<timestamp>-<expected_event_id>.json` via `split("-", 2)` with length/prefix checks so malformed filenames in `events/` are skipped without `IndexError` and fail closed if no valid event exists (verified by `tests/test_b_new_03_verification_parser.py`).

---

## 4. Process-Crash Matrix (POSIX `core/mutation.py` Protocol)

> **Scope note:** This matrix describes **process-crash** behavior on POSIX (`main` `core/mutation.py`). Windows is rejected at `_require_supported_platform()` (`DurabilityError`) / `_open_parent_and_root_fds()` (`ValueError`). Power-loss durability is **not** claimed.

| # | Crash Point | On-Disk State After Process Crash | `recover_pending()` Action | Replay Idempotent? | Blocks as `UNKNOWN`? |
|---|---|---|---|---|---|
| 1 | `batch-<id>/` created, before payload write | Empty `batch-<id>/`; no `journal.json`; `dest` & `events/` unchanged | `_recover_pending_unlocked` sees orphan `batch-<id>` without `journal.json` → `_quarantine()` | No | **Yes** (`RecoveryQuarantineError`) |
| 2 | Staged `<tmp>` created, before `_fsync_file` | Partial/unflushed `<tmp>` in `batch-<id>/`; no `journal.json`; `dest` unchanged | Orphan `batch-<id>` without `journal.json` → `_quarantine()` | No | **Yes** (`RecoveryQuarantineError`) |
| 3 | Staged `<tmp>` + event `<tmp>` flushed, before journal | Complete `<tmp>` files in `batch-<id>/`; no `journal.json`; `dest` unchanged | Orphan `batch-<id>` without `journal.json` → `_quarantine()` | No | **Yes** (`RecoveryQuarantineError`) |
| 4 | Partial `journal.json.partial` write | Truncated `journal.json.partial`; no `journal.json`; `dest` unchanged | Orphan `batch-<id>` without `journal.json` → `_quarantine()` | No | **Yes** (`RecoveryQuarantineError`) |
| 5 | `journal.json.partial` flushed, before `_publish_journal` | Complete `journal.json.partial`; no `journal.json`; `dest` unchanged | Orphan `batch-<id>` without `journal.json` → `_quarantine()` | No | **Yes** (`RecoveryQuarantineError`) |
| 6 | **Commit point:** `_publish_journal` (`journal.json` renamed) + `_fsync_dir(batch_dir)` | `journal.json` present & valid; all `<tmp>` present; `dest` & `events/` at `prior` state | `_validate_journal` validates all ops → `_roll_forward` renames all ops + `_finalize_batch` | **Yes** | No |
| 7 | Mid-roll-forward (some `dest` renamed, remaining `<tmp>` in `batch-<id>`) | `journal.json` present; completed ops at new `digest` (`<tmp>` gone); remaining ops have `<tmp>` & `prior` | `_validate_journal` accepts already-applied ops (`dest_digest == op["digest"]`) and stages remaining ops → `_roll_forward` + `_finalize_batch` | **Yes** | No (unless `dest` was tampered/deleted) |
| 8 | All `dest` & `events/` renamed, before `_finalize_batch` | `journal.json` present; all `dest` & `events/` at new `digest`; no `<tmp>` left | `_validate_journal` sees all ops already applied → `_finalize_batch` retires `batch-<id>` | **Yes** | No |
| 9 | `_finalize_batch` renamed `batch-<id>` → `done-<id>` | `done-<id>/` exists (with or without `journal.json`); all `dest` & `events/` at new `digest` | `_recover_pending_unlocked` sees `done-<id>` → `_cleanup_done()` unlinks `journal.json` & removes `done-<id>` | **Yes** | No (unless unexpected entries in `done-<id>`) |
| 10 | `_cleanup_done` unlinked `journal.json`, before `rmdir(done-<id>)` | Empty `done-<id>/`; all `dest` & `events/` at new `digest` | `_cleanup_done()` removes empty `done-<id>` and fsyncs `.staging` | **Yes** | No |

---

## 5. Active Focus in PR #196

With B-NEW-01 closed as fail-closed (`DurabilityError` / `ValueError` on Windows, no implementation authorization), PR #196 work focuses on:
- **P1.1**: Descriptor-relative containment and single-root descriptor reuse across mutation replay and verification (`tests/test_p1_1_descriptor_reuse.py`, `tests/test_p1_1_mutation_replay_descriptor.py`, `tests/test_p1_loader_containment.py`).
- **B-NEW-03**: Fail-closed verification event filename parsing (`tests/test_b_new_03_verification_parser.py`).
- **B-NEW-05**: `commit_batch()` pending journal recovery under `_MutationLock` before preconditions (`tests/test_b_new_05_commit_batch_recovery.py`).
