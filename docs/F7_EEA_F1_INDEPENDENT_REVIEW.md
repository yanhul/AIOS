# F7 EEA — Independent Review of the F1 Revocation-Freshness Fix (`9d395bdf`)

Date: 2026-12-14. Tests: `tests/test_eea_f1_review.py` (13 tests). Production: **UNKNOWN**. Verdict: **PARTIAL**.

## 1. Baseline

| Check | Result |
|---|---|
| Local / remote branch / PR #198 head | `9d395bdf59e287fd101e518346f4c31822618571` (equal) |
| Working tree / index | clean |
| PR #198 | open, Draft, not merged |
| PR #197 | `fa4ba72760f6b7e365b2bd968652984c3edec2c4`, open, Draft (unchanged) |
| B09 vs `main` | identical |
| `eea_launch.c` | last changed `9ad3285`; untouched |

## 2. F1 code review (actual code at `9d395bdf`)

Path: `parse_v2` → pin schema/signature/scope/`revoked_anchors`/expiry → `_check_revocations` (schema,
values, keyring, signature, scope, `issued_at - skew <= now < expires_at`) → then:
* list refuses the pin (revoked digest or `min_sequence` above the sequence): `advance_revocations((issued_at,
  list_digest))`, return BLOCKED;
* list accepts: `check_and_advance(seq, pin_digest, prev, revocations=(issued_at, list_digest))`.

`FileHighWaterMark.check_and_advance` holds `flock` across read → all pin rules → `_next_revocations` →
**one** canonical write of `{sequence, pin_digest, ceremony_digest, revocations}` (temp, fsync, rename,
dir fsync). `_next_revocations`: older `issued_at` → BLOCKED; equal `issued_at`, other digest → BLOCKED;
otherwise record. `advance_revocations` uses the same lock, rule and write.

| # | Property | Result | Evidence |
|---|---|---|---|
| 1 | newer valid list advances state | holds | `test_p1_p5_*` |
| 2 | revoking list recorded before BLOCKED | **holds only when recording succeeds** — see D1 | `test_p2_*`, `test_d1_*` |
| 3 | older list cannot restore acceptance | holds (after a recorded newer list) | `test_p1_p5_*`, F1 tests |
| 4 | same `issued_at`, other digest rejected | holds | `test_p1_p5_*` |
| 5 | same list after restart ok only if no newer one accepted | holds | `test_p1_p5_*` |
| 6–8 | bad signature / wrong scope / stale or future / untrusted key never advance | holds (mark bytes unchanged) | `test_p6_p8_*` (5 cases) |
| 9 | failed/uncertain update cannot return ATTESTED | holds: `HwmError` → `PinResult(status)` with `pin=None`; no `TrustPin` is registered, so `production_pin_ok` and `verify` cannot pass | `test_crash_*`, G3 tests |
| 10 | backend without freshness capability → UNKNOWN | holds on the accepting path (`TypeError` → UNKNOWN); on the refusing path verdict is BLOCKED and, after D1, says "not recorded" | `test_p10_*`, `test_d1_*` |
| 11 | pin and list state cannot diverge through partial update | holds: one file, one rename, both fields in the same canonical document; a pin-rule failure aborts before the list is applied | `test_newer_list_with_older_pin_or_bad_chain_mark_unchanged` |
| 12 | concurrency cannot regress the list | holds: 20 lists in reverse order across 10 processes → recorded = newest accepted | `test_p12_*` |

Logical atomicity: the transition (pin state, list state) is decided and written under one lock in one
document, so it is atomic at the state level for this store. It is **not** atomic with the nonce ledger or
with the ceremony audit log (separate stores); the G1–G3 audit showed no replay arises from that ordering.

## 3. State-transition analysis

States: `M = (seq, pin_digest, ceremony_digest, R)`, `R = None | (issued_at, digest)`.

| Input | Guard | Next |
|---|---|---|
| pin p, list L accepts p | pin rules ok ∧ `L.at > R.at` ∨ (`L.at = R.at` ∧ same digest) ∨ `R = None` | `(p.seq, p.dig, c, L)`; no write if unchanged |
| pin p, list L accepts p | `L.at < R.at` | BLOCKED, `M` unchanged |
| pin p, list L refuses p | `L` authentic and fresh | `(seq, dig, c, max(R, L))` via `advance_revocations`; BLOCKED |
| any rule fails | — | `M` unchanged |
| write uncertain | rename done, dir fsync failed | UNKNOWN; `M'` visible, maybe not durable; retry is idempotent |

Invariant: `R.at` never decreases in a surviving file; `seq` never decreases; both change only together in
one write. A whole-file restore resets both (R1).

## 4. Adversarial results (`tests/test_eea_f1_review.py`)

| Case | Result |
|---|---|
| same `issued_at`, same digest (restart) | accepted |
| same `issued_at`, different digest | BLOCKED |
| newer list with rolled-back pin (list `min_sequence` 1, mark at 2) | BLOCKED by the mark (list not recorded; harmless: the newer list is the attacker's choice) |
| newer list with invalid previous digest | BLOCKED, mark bytes unchanged |
| newer list revokes current pin | BLOCKED, recorded |
| concurrent lists, different `issued_at` | no regression |
| crash before persistence (rename fails) | UNKNOWN, mark unchanged; restart: same list accepted |
| crash after persistence, before verdict (dir fsync fails) | UNKNOWN; state visible; restart: older list BLOCKED, same list accepted |
| storage failure while recording a revoking list | **D1** |
| backend lacking `revocations` parameter | UNKNOWN |

## 5. Confirmed defect

### D1 — failed recording of a revoking list was silent (medium)

* Initial: genesis mark, list L1 (t−60) accepted.
* Attack: storage fails (e.g. ENOSPC, injected at `os.replace`) while the verifier processes L2 (t−30),
  which revokes the current pin; or the mark backend has no `advance_revocations`.
* Response at `9d395bdf`: `BLOCKED ("trust pin revoked by the revocation list",)` — identical to a recorded
  refusal; `parse_v2` wrapped the call in `contextlib.suppress(Exception)`.
* State: `R` stays at L1; a later replay of L1 is accepted again (equivalent to L2 being withheld).
* Expected: verdict BLOCKED **and** an explicit statement that the refusal was not recorded.
* Root cause: best-effort recording with all errors suppressed.
* Fix (`core/eea/trust_pin.py`): BLOCKED is kept; if recording fails (non-BLOCKED `HwmError`, any other
  exception, or no `advance_revocations`), the reason `revocation not recorded at the mark: …` is appended.
  A BLOCKED from `advance_revocations` means an equal-or-newer list is already recorded and is not reported.
* Regression: `test_d1_refusal_not_recorded_must_be_reported` (failed at `9d395bdf`, passes now).
* Limit: this makes the gap visible; it cannot make an unrecordable refusal durable. Close criterion: the
  independent witness (§6) records the list, or the verifier is held at UNKNOWN by operations until it does.

No other defect reproduced.

## 6. External witness contract (design only — nothing implemented or deployed)

Purpose: close L1 (ceremony reuse after full restore) and R1 (list watermark restored with the file mark).

**State per (repository_id, environment):**
`{version (u64, strictly +1 per change), state_digest, pin_sequence, pin_digest, rev_issued_at, rev_digest,
ceremony_id, ceremony_digest, consumed_ceremonies (set of digests, append-only)}`.
`state_digest = sha256(canonical(state without state_digest))`.

**Operations (all signed by the witness key, which the verifier pins out of band):**

| Operation | Input | Rule |
|---|---|---|
| `read(challenge)` | verifier nonce (≥ 128 bit, fresh per verification) | returns state + `version` + `sig(domain ‖ challenge ‖ request_digest ‖ state)` |
| `compare_and_advance` | `expected_version`, `expected_state_digest`, new pin/list fields, `challenge`, `request_digest` | applies only if version and digest match and pin rules + `_next_revocations` hold; returns signed new state; mismatch → signed refusal with current state |
| `initialize` | threshold ceremony record | only if no state exists; ceremony digest added to `consumed_ceremonies` in the same transaction |
| `recover` | threshold recovery ceremony naming `expected_state_digest` (or "lost" with witness-side evidence of loss) | ceremony digest must not be in `consumed_ceremonies`; `version` keeps increasing, never resets |

**Freshness and binding:** the verifier generates the challenge, includes `request_digest = digest(repository_id,
environment, run_id, evidence_digest, pin_digest, list_digest)`, and accepts a witness response only if the
signature verifies under the pinned witness key, the challenge and request digest match exactly, and
`version` ≥ the last version this verifier process saw. A response for another request or challenge is
UNKNOWN.

**Rollback detection:** `version` and `consumed_ceremonies` live in the witness's trust domain, so restoring
the verifier host (mark, audit log, list watermark) changes nothing the verifier trusts. A witness that
returns a lower `version` than any signed response the verifier retained is BLOCKED (witness rollback).

**Crash recovery:** `compare_and_advance` is idempotent per `(expected_version, request_digest)`; a verifier that
lost the response re-reads with a new challenge and sees either the old or the new version — never both
applied twice.

**Unavailable witness:** UNKNOWN. No fallback to `FileHighWaterMark` or any local state.

**Not acceptable as proof:** any `independent=True` attribute or self-description. Independence = a separate
operator, credentials and storage, evidenced by deployment records (A4), plus the pinned witness key.

**Interface in code:** a reviewed adapter class registered in `verifier_service.PRODUCTION_BACKENDS`
implementing `check_and_advance(..., revocations=...)`, `advance_revocations`, `initialize` with the semantics
above. None exists.

## 7. Threat-model boundary

| Threat | File mark (today) | With the witness | Remains open |
|---|---|---|---|
| old snapshot restored locally | accepted by helper; production refuses (not independent) | detected (version in witness domain) | — |
| old signed list replayed | BLOCKED if a newer list was recorded; accepted after whole-file restore (R1) | BLOCKED | list never seen by anyone (below) |
| newer list withheld from the verifier | old list accepted until expiry (≤ 24 h) | same, unless the witness itself receives lists from the authority | needs authority-pull delivery or authority → witness push |
| witness unavailable | n/a | UNKNOWN | availability |
| witness compromised | n/a | can roll back or forge state; no code-level defence | trust assumption |
| witness admin colluding with pin authority | n/a | can mint pins and approve their state | separation of duties is governance (A4) |
| two ceremony keys held by one person | threshold satisfied | same | governance (A4) |
| D1: refusal not recordable | BLOCKED with "not recorded" | witness records or UNKNOWN | operations must act on the reason |

## 8. Residual risks and close criteria

| Item | Close criteria |
|---|---|
| L1 | witness `consumed_ceremonies` checked in the same transaction as `initialize/recover`; test: full verifier-host restore + ceremony replay → BLOCKED |
| R1 | witness holds `rev_issued_at/rev_digest`; test: verifier-host restore + older list → BLOCKED |
| D1 | witness records lists; until then the "not recorded" reason is alerted on |
| withheld list | authority-pull list delivery with monitored list age |
| A4 | named custodian ≠ repository admin, distinct ceremony approvers, witness operator separate from pin authority |

## Verification (this review)

| Command | Exit | Result |
|---|---|---|
| `python -m pytest -q -p no:cacheprovider tests/test_eea_f1_review.py` (at `9d395bdf`, before fix) | 1 | 12 passed, 1 failed (`test_d1_*`) |
| `python -m pytest -q -p no:cacheprovider tests/test_eea_f1_review.py tests/test_eea_g1_g3_adversarial.py tests/test_eea_genesis_service.py tests/test_eea_ledger_rollback_pin_v2.py tests/test_eea_production_trust.py tests/test_eea_trust.py tests/test_eea_supervisor.py` | 0 | 262 passed, 5 skipped |
| `python -m pytest -q -p no:cacheprovider` (full suite, after fix) | 0 | 1532 passed, 37 skipped |
| `ruff check core/eea/trust_pin.py tests/test_eea_f1_review.py` | 0 | clean |
| `bandit -q core/eea/trust_pin.py` | 0 | no issues |

Root sandbox tests are skipped locally (no delegated cgroup v2); they run only in the CI job
`eea-tests-and-capability`.

Verdict: **PARTIAL** — F1 holds for properties 1, 3–12; D1 fixed (made explicit); L1, R1, withheld list and
A4 require the independent witness and governance. Production **UNKNOWN**.
