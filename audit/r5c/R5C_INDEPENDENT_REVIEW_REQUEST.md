# R5c — Independent review request

**Current status: R5c = BLOCKED / NOT VERIFIED. Q12, Q18-B, Q18-C = BLOCKED.** This request does not change any status. The review is not complete until the reviewer's own results exist.

## Reviewer rules
- Be independent of the implementation author (the same agent wrote the P1 code, the P1 report, the source audit, the decision matrix and the v10 draft). Do **not** rely on any of their conclusions; re-derive every result.
- Keep three evidence classes separate and label each result with one of them:
  1. **SOURCE REVIEW** — reading code and spec;
  2. **PROCESS TESTS** — pytest / reproducers with process-level faults (exceptions, kills, restarts);
  3. **CRASH-DURABILITY EVIDENCE** — block-level write-log replay (dm-log-writes + prefix replay, CrashMonkey, ALICE or equivalent) on the target filesystem.
- strace output, syscall order and mocked or injected fsync results are **not** crash-consistency evidence.
- RT-S12, M-S12 and RT-S8 may be marked PASS / KILLED only after a block-level harness actually ran, with logs that a third party can reproduce. Otherwise: NOT RUN.
- Allowed verdicts: PASS / FAIL / BLOCKED / NOT RUN. Do not mark any G/N item ACCEPTED; that is the spec owner's decision.

## Material (verify SHA-256 before use)
| File (in `yanhul/temp` `tests/`, or on branch `wip/r5c-audit-artifacts` once published) | SHA-256 |
|---|---|
| `R5c_L6_VERIFIER_ISOLATION_SPEC_v9.md` | `82e6f9ccf98b368c40b3e638ee06f29ad9415951c9ef4ff2547691a98474f99b` |
| `r5c_vstore.py` | `79adaa7283a743f2bfaa5b78c2eaae97b1ad0cc011607366133405ee6957895c` |
| `r5c_v9_p1.diff` (apply to `yanhul/aios` `665e73a1c4a9a8c283d28becd0a15adc6efd0f17`) | `119bcb0f46219850d4cf45a1c8c73dbcb6298ef18b4a46503fc6a0428374ca18` |
| `R5c_v9_P1_REPORT.md` | `6f47f17120406ca6ae9cde180ebbb756e3023453980f9db717b20825dcefa5d7` |
| `R5C_P1_SOURCE_AUDIT.md` | `a34a6e056e2a507f4f7a4cc7ed621729e8ac963d5e2aef49981336b5d0892e2c` |
| `audit_repro.py` | `b5c4a46af4e1c31db225102659c0279a2a72e083a5c9f29342f9108525f534fd` |
| `audit_repro_output.txt` | `b2c6d52342ac4983f96b257a465cd9bea5510050423d6b9594c992d490e6702f` |
| `R5C_SPEC_DECISION_MATRIX.md` | `c870257306f36dd9f9a78307a2d9cceb4d4920225ca92c218cd1e31daf264ad6` |
| `R5C_L6_VERIFIER_ISOLATION_SPEC_v10_DRAFT.md` | `f53c07384c5771faead72ac3bb58fb8401c9f8a99915cf74ac494c2f328a6edf` |
| `R5C_SPEC_REVISION_REPORT.md` | `3af2b6beb639da85f645ddb05af52286dde050c7aef71f5daf132131673e945a` |
The last three are not yet in this WIP branch (see the publication report); obtain them from the author and check the hashes.

## Build the review tree
```
git clone https://github.com/yanhul/aios && cd aios
git archive 665e73a1c4a9a8c283d28becd0a15adc6efd0f17 | tar -x -C /tmp/audit_aios
cd /tmp/audit_aios && git apply <path>/r5c_v9_p1.diff
python3 -m pytest -q -p no:cacheprovider tests/test_r5c_vstore.py tests/r5c_p2 -rs
python3 <path>/audit_repro.py     # note: it inserts /tmp/audit_aios into sys.path
```
Run once as root and once as a non-root UID_v with a separate W UID; owner checks are trivially true under root.

## Required deep checks
1. **G2 — K_V seal.** §2.2 calls the seal optional; SR-5.2(1)/SV-3 require it. Is the contradiction real? What does the P1 HMAC actually protect against, and what not (replay of an older valid record, SR-5.2(9))? Key handling in P1 (`seal_key` passed in by the caller).
2. **F1 and INV-Q.** Reproduce F1 **from scratch** (do not reuse the author's output): two crashes at S3 for the same seq → quarantine collision → SERVING → fail-stop on the first commit, after every restart. Confirm or refute; check whether other quarantine failures (`EXDEV`, `ENOSPC`, read-only FS, symlink or directory occupying `hwm/tmp.<e>.<s+1>`) give the same state. Assess whether candidate invariant INV-Q is sufficient and correctly scoped, and compare options O1–O5.
3. **G6 — EXDEV.** Place `ledger/` and `hwm/` on different filesystems (e.g. bind/loop mounts) and check S5, S6a, LR-4 and quarantine behaviour.
4. **G7 / N2.** Foreign-epoch files in `pending/` and `committed/`; non-grammar entries, symlinks and subdirectories in `hwm/` (including names like `tmp.3.007`). Is anything that can affect recovery or authority silently ignored?
5. **N3 — LOCK and the UID boundary.** LOCK owner/mode/type/link count; SV-1 opening LOCK before SV-2 validates `ledger/`; whether W (separate UID) can open or `flock` LOCK on the target platform; do not widen the threat model (SR-5.2(9)).
6. Re-check audit findings F2 (raw exceptions in startup), F3 (`VServer.handle`), F4 (report/artifact mismatches), F5 (lstat/open TOCTOU), F6 (`renameat2` portability), F7 (root-only runs).

## Finding format (one row per finding)
| ID | Severity | File:line | Reproducer | Expected | Actual | Impact | Evidence class | Closing condition |
|---|---|---|---|---|---|---|---|---|

## Deliverables from the reviewer
Report with commit SHAs and file hashes used, exact commands and exit codes, raw outputs, the finding table, and the verdict per evidence class. Until that report exists, the independent review is **NOT DONE**.
