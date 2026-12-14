# F7 EEA — G1–G3 Adversarial Trust-State Audit

Date: 2026-12-14. Harness: `tests/test_eea_g1_g3_adversarial.py` (26 tests, throwaway keys, isolated temp
storage). Production: **UNKNOWN**. Verdict: **PARTIAL**.

## 1. Baseline and scope

| Check | Result |
|---|---|
| Local HEAD / remote branch / PR #198 head | `cd52d9704417e3142f75b31563d1c0ffe179602f` (all equal) |
| PR #198 | open, Draft, not merged |
| PR #197 | `fa4ba72760f6b7e365b2bd968652984c3edec2c4`, open, Draft (unchanged) |
| Working tree / index | clean |
| B09 (`core/process_env.py`, `tests/test_subprocess_env_call_sites.py`) vs `main` | identical |
| `core/eea/native/eea_launch.c` | last changed `9ad3285`; untouched |

Scope: G1 (mark genesis/recovery), G2 (pin and revocation-list freshness, snapshot rollback), G3
(atomicity, concurrency, crash consistency). Code read: `trust_mark.py`, `trust_pin.py`
(`FileHighWaterMark`, `_check_revocations`, `parse_v2`, `production_pin_ok`), `verify.py`,
`verifier_service.py`, `ledger.py` (`NonceLedger`), `supervisor.run`.

## 2. Trust-state model and actual update sequence

State on the verifier host (one 0700 directory for the mark):

| File | Content | Written by |
|---|---|---|
| `hwm.json` | `{sequence, pin_digest, ceremony_digest, revocations}` (canonical JSON; `revocations` added by F1) | `initialize`, `check_and_advance`, `advance_revocations` |
| `hwm.json.audit` | one canonical line per applied ceremony | `initialize` |
| `hwm.json.lock` | `flock` target | all mark operations |
| nonce ledger dir | one file per consumed nonce | `NonceLedger.consume` |

Pins and revocation lists are not stored; they are presented per call.

`production_verify` call order (actual code path):
1. request / keys / pin / list presence → UNKNOWN if missing.
2. backends from `PRODUCTION_BACKENDS` (empty → UNKNOWN; nothing below runs in a deployed process).
3. `parse_v2`: schema → signature → scope → expiry → list (signature, scope, freshness, revoked, `min_sequence`)
   → **mark** `check_and_advance(seq, digest, prev, revocations=(issued_at, list_digest))` under the mark lock,
   one write (tmp, fsync, rename, dir fsync).
4. anchors at merge base → verifier baseline → `verify(production=True)` → ledger `consumed` checks →
   evidence checks → `consume(evidence nonce)` → `consume("ra-" + runner nonce)`.

`initialize`: lock → read mark → verify ceremony → audit replay check → append audit + fsync → write mark
(tmp, fsync, rename, dir fsync) → unlock.

Locks are per store: the mark lock does not cover the nonce ledger. There is no multi-store transaction;
each store is individually monotonic, and every cross-store ordering was checked for replay (§4, G3).

## 3. Attack matrix (results after the F1 fix; "file" = `FileHighWaterMark`, "ind" = independent-mark double)

### G1

| # | Attack | Result | Why |
|---|---|---|---|
| 1 | replay applied ceremony | BLOCKED | mark exists (genesis) / audit has id (recovery) |
| 2 | restore pre-genesis snapshot (no mark, no audit), replay ceremony | **re-seeded** within ceremony TTL; UNKNOWN after expiry | L1: local storage cannot detect; ceremony TTL ≤ 1 h bounds it; file mark never production |
| 3 | delete mark, keep audit | check UNKNOWN; ceremony replay BLOCKED | missing mark ≠ genesis; audit replay check |
| 4 | delete audit, keep mark | genesis BLOCKED; recovery replay BLOCKED | mark exists; recovery `prior_mark_digest` no longer matches |
| 5 | restore mark + audit to an older post-genesis snapshot | old pin accepted by the helper (file); BLOCKED with the current list; newer recovery ceremony BLOCKED | local rollback undetectable; list `min_sequence` refuses |
| 6 | storage loss | UNKNOWN until a new recovery ceremony | — |
| 7 | reuse id with fresh signatures / reuse signatures on altered target | BLOCKED / BLOCKED | audit id check / signature over whole body |
| 8 | change recovery target (`prior_mark_digest`) | BLOCKED | invalid signature |
| 9 | two keys held by one principal | **accepted** | code proves only distinct keys; independence is A4 evidence |
| 10 | 16 concurrent genesis ceremonies | 1 applied, 15 BLOCKED, 1 audit line | lock spans read–verify–write |
| 11 | crash after audit append, before mark write | UNKNOWN; retry BLOCKED; new ceremony needed | fail-closed (availability cost) |
| 12 | uncertain write (dir fsync fails) then retry | UNKNOWN, then retry BLOCKED; pin verifies on the visible mark | no duplicate transition |

### G2 (ind = mark that cannot be rolled back; isolates the list as the replayed artifact)

| Combination | Result |
|---|---|
| current pin + current list | production OK |
| old pin + old unexpired list | BLOCKED (mark rollback) |
| old pin + new list | BLOCKED |
| new pin + old list | BLOCKED (F1 list rollback; before F1: accepted, not production) |
| same sequence, different digest | BLOCKED |
| sequence gap | UNKNOWN |
| wrong previous digest | BLOCKED |
| revoked current pin | BLOCKED |
| expired / not-yet-valid list | UNKNOWN / UNKNOWN |
| list for another repository | BLOCKED |
| list signed by a key outside the keyring (signer rotation without keyring update) | UNKNOWN |
| **revoked pin + replay of the previous unexpired list** | **before F1: production OK** (F1); after: BLOCKED |
| list replay after restart (file) | before F1: accepted; after: BLOCKED |
| same `issued_at`, different list | BLOCKED (equivocation) |
| restored file mark + old list | accepted by the helper, never production (file mark not independent) |
| full restore of file mark (incl. list watermark) + old list | accepted by the helper (residual R1), never production |

### G3

| Crash / failure point | Result | State |
|---|---|---|
| lock (`flock`) fails | UNKNOWN | unchanged |
| temp open fails | UNKNOWN | unchanged |
| temp fsync fails | UNKNOWN | unchanged |
| rename fails | UNKNOWN | unchanged; temp left, never read as state |
| after rename, dir fsync fails | UNKNOWN | new state visible; retry is the same transition (equal → accepted once); old pin BLOCKED |
| ledger: dir fsync fails after link | UNKNOWN | entry visible; retry returns "already consumed" (never twice) |
| ledger: crash between evidence and runner nonce | evidence nonce consumed, runner nonce free | at most one ATTESTED can use either nonce |
| mark advanced, ledger consume not reached | retry re-verifies the same pin (equal) | no replay: nonces unconsumed, nothing attested |
| audit appended, mark not written | UNKNOWN, ceremony spent | fail-closed |
| 24 concurrent rotations (G-series test) | 1 accepted, 23 BLOCKED | no lost update/equivocation |
| verification ∥ recovery (8 + 1 processes) | serialized by the mark lock; recovery applies only on the state it names | — |

Stale locks: `flock` is released by the kernel on process death; no lock files are trusted for content.
Temp files (`*.tmp-*`) are never read as state.

## 4. Confirmed finding

### F1 — older still-valid revocation list overrides a newer one (HIGH within the production model)

| | |
|---|---|
| Initial state | independent mark at sequence 2; list L1 (`min_sequence` 2, `issued_at` t−60) accepted |
| Attack | authority issues L2 (t−30) revoking pin 2 without a successor; verifier sees L2 (BLOCKED); attacker then presents L1 again |
| Replayed artifact | L1 (authentic, unexpired, ≤ 24 h) |
| Expected | BLOCKED |
| Actual at `cd52d97` | `parse_v2` status None, `production_pin_ok` True → production OK; also after restart (file mark: accepted) |
| State change | mark unchanged (no list state existed) |
| Root cause | revocation lists were checked only for signature, scope and timestamps; the verifier kept no record of the newest list, so freshness was "any unexpired list" |
| Reproducer / regression | `test_g2_f1_old_unexpired_list_bypasses_later_revocation`, `test_g2_f1_list_rollback_survives_restart_on_file_mark` (both failed at `cd52d97`), `test_g2_f1_refusing_list_recorded_on_file_mark_and_equivocation`, matrix row "new pin + old list" |
| Fix | the mark records `revocations: {issued_at, digest}` in the same atomic write as the pin state; older list → BLOCKED, same `issued_at` different digest → BLOCKED; an authentic list that refuses the pin is recorded too (`advance_revocations`), so a revocation cannot be undone by replay. A mark backend without the `revocations` parameter fails closed (UNKNOWN). |
| Close criteria | tests above pass; independent mark backend implements the same rule (requirement on A2 adapters) |
| Severity | High: undoes an emergency revocation for up to the list TTL. Exploitable only if the verifier sees the old list after the new one — i.e. list delivery is attacker-influenced. |

Pre-existing test `test_p2_signed_revocation_list` reused one `issued_at` for different lists; its last two
inputs now carry later `issued_at` values. All its assertions are unchanged.

### Limitations reproduced (not fixable in code without independent state)

* **L1** (G1 #2): restoring the complete pre-genesis state lets an unexpired ceremony re-seed the mark.
  Bound: ceremony TTL ≤ 1 h; file mark never production.
* **R1** (G2 last row): restoring the whole file mark also restores the list watermark, reopening the
  list-replay window for the file mark. Production refuses the file mark.
* **G1 #9**: two keys from one principal satisfy the threshold.

## 5. Answers to the required questions

1. **Old complete snapshot → ceremony reusable?** Yes, only while the ceremony is unexpired (≤ 1 h); afterwards
   UNKNOWN (`test_g1_a2_*`). The file mark involved is never accepted for production.
2. **Old HWM + old list → old pin acceptable?** With the file mark: accepted by `parse_v2`, refused by
   production (`test_g2_restored_mark_and_old_list_*`). With an independent mark: BLOCKED (matrix).
3. **Old valid list bypasses current revocation?** Yes at `cd52d97` (F1). Fixed: BLOCKED once the verifier has
   seen the newer list. If the verifier never receives the newer list, nothing in code can know it exists.
4. **Crash → inconsistent HWM/ledger/audit permitting replay?** No reproducible case. Every crash point leaves
   either the old state (UNKNOWN, retry safe) or the new state (same transition on retry); ledger entries are
   never consumed twice. Ceremony crash after audit → spent ceremony, UNKNOWN (availability, not acceptance).
5. **Concurrent rotations → lost update/equivocation?** No: 24 rivals → 1 accepted, 23 BLOCKED; 16 genesis → 1.
6. **Uncertain persistence retried safely?** Yes: UNKNOWN is returned; retry either re-applies the identical
   transition or finds it applied; never reversed (`test_g3_crash_points_*`, `test_g1_a12_*`).
7. **Missing mark/audit mistaken for genesis?** No: missing mark → UNKNOWN; only a ceremony seeds it. A missing
   audit alone does not enable genesis (mark exists). Both missing = L1.
8. **Impossible without an independent monotonic witness:** whole-host rollback (mark + audit + list watermark
   restored together) combined with an unexpired ceremony or an unexpired older list; and withholding a newer
   list from a verifier that never saw it. Requires the independent mark (audit §J) and authority-pull list
   delivery with short TTL.
9. **Supervisor refuses on UNKNOWN?** Yes. `supervisor.run` collects every precondition failure in `unknown`
   and returns via `finish()` before `launch_candidate`; an `eea-production` pin that is not
   `production_pin_ok` is such a failure, and `trust_pin.load` in the Supervisor passes no mark, keys or list,
   so every production pin is refused. The Supervisor does not consume a verifier verdict at all.
10. **Production path bypassing the entrypoint?** No production caller of `verify()` or `production_verify`
    exists (`grep` over `core/`, `scripts/`, `cli/`). `verify(production=True)` remains a library function
    callable with test doubles in tests; its gates still require `production_pin_ok` and a ledger declaring
    rollback protection, which no class in `core/` does.

## 6. Regression tests

`tests/test_eea_g1_g3_adversarial.py`: G1 a1–a12, G2 matrix + F1 (3) + residual (2), G3 crash points (5
parametrized), ledger crash/uncertain (2), verification ∥ recovery. Harness: `State.snapshot/restore`
(whole or selected files), fresh objects per call (restart), `multiprocessing` fork pools, `monkeypatch`
failure injection at `flock`, temp open, fsync, rename, directory fsync.

## 7. Fixes made

`core/eea/trust_pin.py` only: `_next_revocations`, `FileHighWaterMark.advance_revocations`, `revocations`
in mark state and in `check_and_advance`, `parse_v2` passes `(issued_at, list_digest)` to the mark and
records refusing lists. Test double `IndependentHwmDouble` implements the same rule.

## 8. External infrastructure (unchanged owners)

| Need | Interface | Owner |
|---|---|---|
| independent mark | `check_and_advance(seq, digest, prev, revocations=(issued_at, digest))` + `advance_revocations` with conditional write in a separate trust domain | infrastructure administrator + security custodian |
| list delivery | verifier pulls the newest list from the authority; TTL as short as operations allow | security custodian |
| ceremony approvers | ≥ 2 people distinct from the pin authority, keys in KMS/HSM | repository owner appoints (A4 BLOCKED) |
| rollback-protected nonce ledger | unique conditional insert, durable ack | infrastructure administrator |

## 9. Supervisor bypass assessment

See §5 Q9/Q10: no bypass found. Production execution is refused unconditionally today.

## 10. Remaining risks and close criteria

| Risk | Close criteria |
|---|---|
| L1 ceremony reuse after full restore | independent mark records ceremony ids |
| R1 list watermark restored with the file mark | independent mark backend registered in `PRODUCTION_BACKENDS` |
| newer list withheld from the verifier | authority-pull delivery, monitoring of list age |
| key holders not independent | A4 evidence: named custodian ≠ repo admin, approval records |
| no multi-store transaction (mark vs ledger) | none needed per §3 G3 analysis; re-audit when real backends exist |

Verdict: **PARTIAL** — F1 fixed; L1, R1 and A4 need independent infrastructure. Production **UNKNOWN**.
