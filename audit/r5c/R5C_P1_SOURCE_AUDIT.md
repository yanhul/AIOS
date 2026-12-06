# R5C P1 — Source + spec conformance audit

**Overall verdict: BLOCKED.** One functional defect (F1, availability, fail-closed) reproduced; 7 spec gaps open; Tier-A, crash-consistency and non-root evidence absent. RT-S12 / M-S12 / RT-S8: **NOT RUN**.

**Independence:** this audit was performed by the same agent that wrote the code. It is **not** an independent review; a second reviewer is still required.

## 0. Inputs (read in full from `yanhul/temp` `main` @ `fadd7f4cb7bf9c9789b15c68e04c76c4591d317d`, folder `tests/`)
| File | sha256 |
|---|---|
| `R5c_L6_VERIFIER_ISOLATION_SPEC_v9.md` (SR-2.2, SR-5.2 items 1–12, SV-1…SV-9, LR-1…LR-14, SR-5.6, result codes) | `82e6f9ccf98b368c40b3e638ee06f29ad9415951c9ef4ff2547691a98474f99b` |
| `r5c_vstore.py` (664 lines, read in full) | `79adaa7283a743f2bfaa5b78c2eaae97b1ad0cc011607366133405ee6957895c` |
| `r5c_v9_p1.diff` (applied to a clean export of AIOS `665e73a1`; resulting `core/r5c_vstore.py` byte-identical to the uploaded file) | `119bcb0f46219850d4cf45a1c8c73dbcb6298ef18b4a46503fc6a0428374ca18` |
| `R5c_v9_P1_REPORT.md` | `6f47f17120406ca6ae9cde180ebbb756e3023453980f9db717b20825dcefa5d7` |
Audit tree: `git archive 665e73a1… | tar -x -C /tmp/audit_aios && git apply r5c_v9_p1.diff` (3 trailing-whitespace warnings, applied cleanly). No file in any repository was modified.

## 1. SV / LR conformance (P1 = process-level only; durability always NOT VERIFIED)
| Item | Verdict | Basis |
|---|---|---|
| SV-1 lock | PASS | contention → `V_STORE_LOCKED` (test + R4); symlinked / missing LOCK → `LEDGER_STORE_LAYOUT_INVALID` (R4). LOCK owner/mode not checked (spec silent, N3) |
| SV-2 / LR-14 | PASS | `test_lr14_layout` ×4 (mode, symlink) |
| SV-3 | PASS | missing / truncated / bit-flip / wrong seal key / bad epoch-record signature tests |
| SV-4 / LR-8 (Tier-A) | NOT VERIFIED | not implemented; refused (`TIER_A_NOT_IMPLEMENTED`), Q12 |
| SV-5 | PASS | LR-2, LR-3, LR-7 tests; non-`ClockStateUnavailable` exceptions escape (F2) |
| SV-6 | PASS | LR-4 (`test_pending_segment_recovery_lr4`), LR-5, LR-6 (collision test), LR-11 |
| SV-6b | PASS (order + fail-closed at process level); durability NOT VERIFIED | runs in genesis, committed and LR-4 branches; event order SV-6b → fsync committed → fsync pending → SV-7 → SV-9 → first serve; open/fsync failure on either dir → `UNAVAILABLE`, `served = 0` (8 parametrised cases) |
| SV-7 | PASS | full-chain recomputation in every recovery test |
| SV-8 | **FAIL** | F1 (quarantine-name collision → permanent fail-stop); unknown `hwm/` entries ignored (N2) |
| SV-9 | PASS | no serve before SV-9 (ordering test; `handle` before `start` → UNAVAILABLE) |
| LR-1 | PASS | happy path + restart |
| LR-2, LR-3, LR-5, LR-6, LR-7, LR-10, LR-11, LR-13 | PASS | one named test each |
| LR-4 | PASS | finalise via `renameat2(RENAME_NOREPLACE)`, then SV-6b |
| LR-9 | PASS with note | orphan pending quarantined; on quarantine failure the file stays and SERVING continues, as the spec allows (R7) |
| LR-12 | **FAIL** | F1 |
| LR-14 | PASS | see SV-2 |
| Commit L…S6b order (Tier-L) | PASS (order) | `test_commit_step_order_tier_l`: S0c, S0d, S2, S3, S5, S6, S6a, S6b; no S4 |
| Crash windows S0a…S7 | NOT VERIFIED | only process-level faults at S3, S6a, S6b were exercised; no power-loss simulation |
| Concurrency (in-process) | PASS (basic) | 16 threads → seq 1…16; boundary-level interleavings NOT VERIFIED |
| Fail-stop | PASS | collision test: later commits refused, sentinel intact |

## 2. Findings
| ID | Severity | Location | Reproducer (`audit_repro.py`) | Expected | Actual | Impact |
|---|---|---|---|---|---|---|
| F1 | **Medium** (availability; fail-closed, no integrity loss) | `r5c_vstore.py` L597–613 (deterministic quarantine names `"hwm." + name`), L419 (S1 create-exclusive `tmp.<e>.<s+1>`); spec SR-5.2(11) "quarantine failure … stays in place (… inert)" | R1: two process-level crashes at S3 for the same `seq` → 2nd restart: `QUARANTINE_FAILED` for `hwm/tmp.3.1` (name already in `quarantine/`) → SERVING → first commit → `FAIL_STOPPED` (`FileExistsError … hwm/tmp.3.1`); every later restart repeats | V recovers to a state where commits succeed, or refuses to start | V reports SERVING, then fail-stops on the first commit, permanently, without operator action | permanent loss of availability after two identical crashes. Root cause partly in the spec: an unquarantined `tmp.<e>.<s+1>` is **not** inert, because S1 of the next commit needs that name. **Owner question Q-N1:** must quarantine names be unique (e.g. a nonce suffix), and/or must a failed quarantine of `tmp.<e>.<s+1>` (or of `pending/seg.<e>.<s+1>.*`) fail startup closed instead of continuing? |
| F2 | Low | L490–495 (flock: non-EWOULDBLOCK `OSError` re-raised raw); L520–537, L583–605 (`listdir` errors); L556–560 (LR-4 catches only `OSError`) | R2: `PermissionError` from `listdir(committed)` → `VServer.start()` raises, state stays `RECOVERING`. R2b: `renameat2` missing (`AttributeError`) during LR-4 → `start()` raises | every startup failure → `CLOCK_STATE_UNAVAILABLE` (SR-5.2(4a): "each step fails closed") | raw exception; state `RECOVERING`; `served = 0`, `handle` returns UNAVAILABLE | no request served (safe), but the documented state/diagnostic contract is broken; a supervisor keyed on `state` would see `RECOVERING` |
| F3 | Low | L402 (`canonical(records)` raises `ValueError`), L649 `VServer.handle` (no handler; no closed schema) | R11: `records=[1.5]` → `ValueError` escapes `handle`; unknown request fields (`hwm_override`, `keys`) accepted | refusal response; SR-2.2 closed schema | exception; unknown fields ignored | no state change (refused before S0a). `VServer` is a P1 stub (G9); must not be taken as the §5 IPC |
| F4 | Low (evidence) | `R5c_v9_P1_REPORT.md` §2, §3 | compare report to diff / test collection | report matches artifacts | (a) `tests/r5c_p2/strace_lr4_restart.txt` is listed in §2 but is **not** in `r5c_v9_p1.diff` nor in `yanhul/temp`; (b) §3 says `test_sv6b_failure_fails_closed[16 cases]`, collection shows **8** (4 ops × 2 branches); total 45 is correct | the strace evidence is not independently inspectable; one count overstated |
| F5 | Info | L442/L451 `lstat(path)` then L464 `read_file(path)` (open by path); parent dirs not pinned (`openat` with verified dir fds not used) | not demonstrated | check bound to the opened fd | check-then-open by path (O_NOFOLLOW only on the last component) | exploitation needs UID_v or root, which SR-5.2(9) already excludes; **not concluded as a vulnerability**. Hardening: open with O_NOFOLLOW then `fstat` the fd; resolve via directory fds |
| F6 | Info | L201–209 `rename_noreplace` | analysis | portable conformant primitive | Linux only (`renameat2` via glibc ≥ 2.28 symbol, kernel ≥ 3.15, FS support: ext4 here verified, EEXIST on collision); unsupported FS → `EINVAL` → fail-stop / `LR4_FINALISE_FAILED`; non-Linux libc → `AttributeError` (F2) | crash atomicity of rename is Q16 (platform evidence), not shown by P1 |
| F7 | Info (env) | — | all tests run as root | non-root UID_v, separate W UID | owner/mode checks trivially satisfied for root | §4 row 6 / LR-13 / LR-14 owner checks unproven |

No integrity or authority-bypass defect was reproduced.

## 3. G1–G9 (and new gaps) — classification and owner questions
| ID | Class | Status | Question for the spec owner |
|---|---|---|---|
| G1 canonical JSON | SPEC GAP | BLOCKED | Which canonicalisation (e.g. RFC 8785 JCS)? Integer range, string escaping, key ordering? |
| G2 K_V seal | SPEC GAP | BLOCKED | Algorithm (HMAC-SHA256?), key length, custody/rotation? |
| G3 epoch record | SPEC GAP (Q9) | BLOCKED | Format, signature scheme, where it is stored, exact bytes hashed for `H_0`? |
| G4 encodings / `‖` | SPEC GAP | BLOCKED | Hex or base64 in JSON? Is `‖` raw-byte concatenation of digests? |
| G5 seq-0 record | SPEC GAP | BLOCKED | Values of `txid`, `segment_digest`, `prev_digest` at genesis? |
| G6 names / layout | SPEC GAP | BLOCKED | Exact file-name grammar (leading zeros, txid encoding) and directory layout? |
| G7 foreign-epoch files | SPEC GAP | BLOCKED | After an epoch change, how are `pending/` / `committed/` files of older epochs handled? (implementation fails closed → a leftover file blocks startup permanently, R6) |
| G8 `effective_now` | IMPLEMENTATION DEVIATION (scoped out of P1) | BLOCKED | none (SR-5.7 defines it; not implemented) |
| G9 IPC | IMPLEMENTATION DEVIATION (scoped out of P1) | BLOCKED | none (SR-2.1/§5 define it; `VServer` is in-process) |
| N1 quarantine naming / failure | SPEC DEFECT (F1) | BLOCKED | see F1 |
| N2 unknown entries in `hwm/` | SPEC GAP | BLOCKED | Should non-grammar files or subdirectories in `hwm/` fail closed (like LR-13) or be ignored? (implementation ignores them, R3) |
| N3 LOCK file | SPEC GAP | BLOCKED | Required owner/mode of `ledger/LOCK`; diagnostic when it cannot be opened? |
None is ACCEPTED: acceptance requires an owner decision.

## 4. P1 tests verified as actually executed
Command (audit tree): `python3 -m pytest -q -p no:cacheprovider tests/test_r5c_vstore.py tests/r5c_p2 -rs` → **45 passed, 3 skipped**, exit 0.
- Ran (45): happy path, step order, HWM monotone, LR-4 recovery, already-committed recovery, SV-6b ordering ×3 (genesis / committed / LR-4), SV-6b failures ×8, no-replace collision, current missing / truncated / bit-flip, wrong epoch record, wrong seal key, LR-2, LR-3, LR-5, LR-7, LR-10, LR-11, LR-13 ×3, LR-14 ×4, Tier-A refused, Tier-L temp/orphan quarantine, second-process lock, refusal before S0a, 16-thread concurrency, canonical parser ×5.
- Nature: real filesystem syscalls on ext4 in `tmp_path`; ordering assertions use an **instrumented wrapper** that records the real calls (not a mock); failures are **injected exceptions** (fault injection) — no test mocks a successful fsync. No power-loss simulation.
- Skipped (3): `tests/r5c_p2/test_rt_s12_m_s12_rt_s8.py` — RT-S12, M-S12, RT-S8 (BLOCKED: no block-level harness). **NOT RUN.**
- Syscall trace: claimed in the report, artifact missing from the uploaded set (F4) → not verifiable from the inputs.
- Not covered by any P1 test: quarantine failure (F1), unknown `hwm/` files, foreign epoch, LOCK mode, non-`ClockStateUnavailable` startup errors, repeated crashes, non-root execution.

## 5. Conditions to enter P2
1. Owner decisions recorded for G1–G7 and N1–N3 (or explicit acceptance of the provisional values).
2. New WIP revision fixing F2 and F3, and implementing the owner's decision for F1/N1; P1 rerun, with new tests for F1, R2/R2b, R3, R6, R11.
3. Upload the missing strace artifact and correct the report counts (F4); publish a SHA256SUMS covering all P1 artifacts.
4. Non-root run with distinct UID_v and W UIDs (F7).
5. Q16 platform statement: target kernel, libc and filesystem with `RENAME_NOREPLACE` and directory-fsync semantics.
6. Block-level crash harness (dm-log-writes + prefix replay, CrashMonkey or ALICE) on that platform, operated by an **independent** tester, with the RT-S12 oracle in `tests/r5c_p2/` and mutants `M_S12_a.diff` / `M_S12_b.diff`.
Until all six hold: **BLOCKED**. Q18-B and Q18-C remain BLOCKED. Tier-A (Q12) remains unimplemented.

## 6. Reproduction
```
git -C <aios-clone> archive 665e73a1c4a9a8c283d28becd0a15adc6efd0f17 | tar -x -C /tmp/audit_aios
cd /tmp/audit_aios && git apply <temp>/tests/r5c_v9_p1.diff
python3 -m pytest -q -p no:cacheprovider tests/test_r5c_vstore.py tests/r5c_p2 -rs
python3 audit_repro.py            # cases R1, R2, R2b, R3, R4, R6, R7, R11
```
`audit_repro.py` sha256 `b5c4a46af4e1c31db225102659c0279a2a72e083a5c9f29342f9108525f534fd`; its output `audit_repro_output.txt` sha256 `b2c6d52342ac4983f96b257a465cd9bea5510050423d6b9594c992d490e6702f`. Key lines:
```
R1  restart2: … log=['QUARANTINED', 'QUARANTINE_FAILED'] … first commit after restart2 -> FAIL_STOPPED | FileExistsError … hwm/tmp.3.1 ; restart3 first commit -> FAIL_STOPPED
R2  start() raised PermissionError | state: RECOVERING served: 0
R2b start() raised AttributeError | state: RECOVERING served: 0
R3  startup OK seq 0 hwm/: ['current', 'current.bak', 'garbage', 'subdir', 'tmp.3.007']
R4  LOCK mode 0666 accepted: True ; LOCK symlink -> LEDGER_STORE_LAYOUT_INVALID ; contention -> UNAVAILABLE V_STORE_LOCKED
R6  foreign-epoch pending -> LEDGER_EPOCH_FOREIGN
R7  start -> SERVING | log: ['QUARANTINE_FAILED'] | handle -> OK seq 1
R11 handle raised ValueError floats not allowed | files: [] | seq 0 ; unknown fields accepted -> OK seq 1
```
All reproducers use process-level faults; none simulates power loss.

## 7. Scope
No source, spec or repository file was modified; no commit, push, PR, merge or deploy. Executed: `git fetch/archive/apply` into `/tmp`, pytest, the reproducer script.
