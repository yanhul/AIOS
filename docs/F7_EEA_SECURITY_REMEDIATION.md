# AIOS F7 EEA — Security Remediation Report

- **Target PR:** `#198` (`claude/exciting-lamport-b77ibt`, Draft)
- **Authorized Starting HEAD:** `fa2227b35ea81338f6591a0ba0a5f45e355c326c`
- **Base `main`:** `e0eabdd148012f74e206dbfd948b66304de4d4f1` (untouched)
- **PR `#197`:** `fa4ba72760f6b7e365b2bd968652984c3edec2c4` (corrected; the earlier value was not a valid SHA) (untouched)
- **Reference review:** none in the repository. An earlier version of this line named a pre-production review document that was never committed (no commit in `git log --all` touched it; not found in PR bodies). The reference was removed at the G-series follow-up; no review content is reconstructed here.

---

## Status Summary by Finding

| Finding | Severity | Classification | Code / Test Status |
|---|---|---|---|
| **P0-1** | P0 | Empty production trust roots, external KMS/HSM/runner/interpreter bootstrap | `EXTERNAL_DEPENDENCY` |
| **P0-2** | P0 | `trust_pin/v1` unsigned filesystem pin, no revocation/sequence HWM | `FIXED_AND_TESTED` (v2 code + HWM tests; live deployment depends on P0-1) |
| **P0-3** | P0 | `NonceLedger` deletion/corruption/TOCTOU & silent fail-open on `consumed()` | `FIXED_AND_TESTED` (local FS integrity + `flock`; external snapshot rollback remains an infra dependency) |
| **P1-1** | P1 | `verify.py` mapped forged/tampered/mismatched `runner_attestation/v3` to `UNKNOWN` instead of `BLOCKED` | `FIXED_AND_TESTED` |
| **P1-2** | P1 | `trust_anchor.py` accepted duplicate `key_id`s, ignored `key_id != key_id_for(public_key)`, and did not block revoked keys | `FIXED_AND_TESTED` |
| **P1-3** | P1 | `SigningAuthority` allowed `None` ledgers, `"PASS" in json.dumps(...)` substring bypass, and v3 auth without anchor/pin digest binding | `FIXED_AND_TESTED` (live KMS/authorizer service remains `EXTERNAL_DEPENDENCY`) |
| **P1-4** | P1 | `toolchain.py` partial measurement (`driver, cc1, as, ld, libc.a`), unpinned Python/stdlib/headers/CRT, and no live GitHub API atomic lock | `FIXED_NOT_FULLY_VERIFIED` (extended measurement & scope metadata added; full hermetic closure & live GitHub API lock require external infra) |

---

## Detailed Remediation Log

### P0-1 — Production Trust Roots & External Bootstrap (`EXTERNAL_DEPENDENCY`)
- **Finding:** `eea/trust_anchors.json` has `keys: []`, `runner_attestation_keys: []`, `allowed_custody: []`. Production KMS/HSM signer, independent authorizer, and external runner attestation authority are not provisioned.
- **Action Taken:** Intentionally left `eea/trust_anchors.json` empty. No fake production keys, pins, or KMS endpoints were added.
- **Closure Criteria:** Out-of-band provisioning of KMS/HSM keys, independent authorizer, signed `trust_pin/v2`, signed toolchain/interpreter provenance, and live external verification.

### P0-2 — `trust_pin/v2` Signed Pin, Key-Rotation & High-Water Mark (`FIXED_AND_TESTED`)
- **Before (`core/eea/trust_pin.py`):** Only `aios.eea.trust_pin/v1` existed (unsigned JSON relying on host filesystem ownership/mode, no monotonic sequence number, no anchor revocation list).
- **After (`core/eea/trust_pin.py`):**
  - Added `SCHEMA_V2 = "aios.eea.trust_pin/v2"`, `PIN_DOMAIN_V2 = b"aios.eea.trust_pin/v2\x00"`, `parse_v2()`, and `FileHighWaterMark`.
  - `parse_v2()` verifies an Ed25519 signature from pinned `authority_keys`, enforces positive integer `sequence`, checks `revoked_anchors` (`BLOCKED` if active anchor is revoked), and enforces monotonic sequence + anti-equivocation against `FileHighWaterMark` (`BLOCKED` on rollback/equivocation; `UNKNOWN` on storage fault).
  - Kept `parse()` (`v1`) intact for existing non-v2 CI/test fixtures.
- **Regression Test:** `tests/test_eea_production_trust.py::test_p0_2_trust_pin_v2_signed_hwm_and_revocation`.

### P0-3 — `NonceLedger` Integrity, Locking & Fail-Closed Error Handling (`FIXED_AND_TESTED`)
- **Before (`core/eea/ledger.py`, `core/eea/verify.py`):**
  - Deleting a nonce file allowed `nl.consume(nonce)` to succeed again; removing the ledger directory caused `nl.consumed(nonce)` to return `False` and `nl.consume(nonce)` to raise unhandled `FileNotFoundError`.
  - Nonce files had fixed `.tmp` names and no `flock` serialization.
- **After (`core/eea/ledger.py`, `core/eea/verify.py`):**
  - Added `LedgerError(status, reason)` distinguishing storage unavailability (`UNKNOWN`) from entry corruption/tampering (`BLOCKED`).
  - Added `_check_dir()`, `O_NOFOLLOW` open/verify (`_verify_existing` validating canonical JSON `{"nonce": ..., "digest": sha256(nonce)}`), `fcntl.flock` serialization across concurrent `consume()` calls, and unique `.tmp-<pid>-<rand>` atomic write/rename.
  - Updated `verify.py` to catch `(LedgerError, OSError)` on `consumed()` / `consume()` and map `LedgerError.status` (`BLOCKED` or `UNKNOWN`) cleanly instead of crashing or failing open.
- **Remaining Limitation:** Local POSIX filesystems cannot prevent out-of-band VM snapshot rollback without an external replicated/append-only ledger (tracked under P0-1).
- **Regression Tests:** `tests/test_eea_production_trust.py::test_p0_3_nonce_ledger_storage_fault_and_corruption`, `test_p0_3_nonce_ledger_concurrent_consume`.

### P1-1 — `runner_attestation/v3` Forgery & Binding Mismatch Semantics (`FIXED_AND_TESTED`)
- **Before (`core/eea/runner_attestation.py`, `core/eea/verify.py`):** `verify_in_evidence()` returned `(False, reason)` for all failures, and `verify.py` mapped every failure to `UNKNOWN`, masking forged signatures, revoked runner keys, and binding/measurement mismatches as `UNKNOWN` instead of `BLOCKED`.
- **After (`core/eea/runner_attestation.py`, `core/eea/verify.py`):**
  - Added `classify_in_evidence()` and `_check_statement_classified()` returning explicit `(status, reason)`:
    - `UNKNOWN`: missing statement, unattested status, empty/unavailable `authority_keys`, malformed timestamps, expired statement.
    - `BLOCKED`: invalid signature, unpinned `authority_key_id`, revoked `runner_attestation` key, binding mismatch (`repository`, `environment`, `run_id`, `pr_head_sha`, `merge_base_sha`, `launcher`, `interpreter`, `supervisor`, `toolchain`, `runner_id`), or evidence measurement mismatch.
  - Updated `verify.py` to propagate `classify_in_evidence()`'s `BLOCKED` vs `UNKNOWN` status.
  - Updated `tests/test_eea_trust.py` and `tests/test_eea_production_trust.py` assertions where forged/tampered/binding-mismatched statements previously asserted `UNKNOWN` and now assert `BLOCKED`.
- **Regression Tests:** `tests/test_eea_production_trust.py::test_f3_statement_binding_mismatch_not_attested`, `test_forged_statement_wrong_key_and_tampered`, `test_attestation_authority_unavailable_is_unknown`, and `tests/test_eea_trust.py::test_production_verifier_rechecks_statement_bindings_and_replay`.

### P1-2 — `trust_anchor.py` Key ID Binding, Duplicate Rejection & Revocation (`FIXED_AND_TESTED`)
- **Before (`core/eea/trust_anchor.py`, `core/eea/verify.py`):**
  - `load_trust_anchors()` did not verify `key_id == key_id_for(public_key)`.
  - Duplicate `key_id` entries overwrote earlier entries (e.g., `revoked: True` followed by `revoked: False` with a different public key silently un-revoked the key ID).
  - Revoked keys were omitted from `keys` without propagating `revoked_keys` so `verify.py` returned `UNKNOWN` instead of `BLOCKED`.
- **After (`core/eea/trust_anchor.py`, `core/eea/verify.py`):**
  - Added `_parse_key_list()` enforcing `key_id == key_id_for(public_key)` (`BLOCKED` on mismatch), rejecting duplicate `key_id`s (`BLOCKED`), requiring strict `bool` `revoked`, and recording `revoked_keys` and `revoked_runner_keys` on `AnchorResult`.
  - Updated `verify.py` so evidence signed by a `revoked_keys` key ID returns `BLOCKED`.
- **Regression Test:** `tests/test_eea_production_trust.py::test_p1_2_trust_anchor_validation_and_revocation`.

### P1-3 — `SigningAuthority` Ledger Enforcement, Exact `"PASS"` Check & `v4` Auth (`FIXED_AND_TESTED`)
- **Before (`core/eea/signing.py`):**
  - `SigningAuthority(..., auth_ledger=None, evidence_nonce_ledger=None, production=True)` could be instantiated without ledgers.
  - `"PASS" in json.dumps(unsigned)` blocked any evidence containing `"PASS"` anywhere (e.g., repository/PR metadata `"org/BYPASS-repo"`).
  - `aios.eea.run_authorization/v3` did not bind `trust_anchors_digest` or `trust_pin_digest`.
- **After (`core/eea/signing.py`):**
  - Required non-`None` `auth_ledger` and `evidence_nonce_ledger` in `__init__` when `production=True`, and in `sign()` unconditionally.
  - Replaced `"PASS" in json.dumps(unsigned)` with structural `_contains_pass(unsigned)` checking exact `"PASS"` values/keys/tokens without false-matching substrings like `"BYPASS"`.
  - Added `AUTH_SCHEMA_V4 = "aios.eea.run_authorization/v4"` (`AUTH_DOMAIN_V4`, `AUTH_FIELDS_V4`) binding `trust_anchors_digest` and `trust_pin_digest`, required when `production=True`.
  - Wrapped ledger `consumed()` / `consume()` calls in `LedgerError -> SigningRefused`.
- **Regression Tests:** `tests/test_eea_production_trust.py::test_f2_production_authority_signs_only_eea_production`, `test_p1_3_signing_authority_pass_substring_and_ledgers`.

### P1-4 — Toolchain Measurement Scope & Verifier Timestamp/Lock Hardening (`FIXED_NOT_FULLY_VERIFIED`)
- **Before (`core/eea/toolchain.py`, `core/eea/verify.py`):**
  - `toolchain.py` measured only `driver, cc1, as, ld, libc.a` without declaring partial scope or measuring `libgcc.a`, CRT objects (`crt1.o`, `crti.o`, `crtn.o`), `libpython`, or `stdlib`.
  - `verify.py` did not validate `started_at <= finished_at` or `resolved_at` integer types.
- **After (`core/eea/toolchain.py`, `core/eea/verify.py`):**
  - Added `MEASUREMENT_SCOPE = "partial_compiler_and_interpreter_binary"` and `measure_extended()` in `core/eea/toolchain.py` (preserving `eea/toolchain.json` v1 compatibility for CI).
  - Added `started_at <= finished_at` and `resolved_at` type checks in `core/eea/verify.py`.
- **Remaining Limitation:** Full hermetic toolchain/interpreter pinning and live GitHub API atomic run-lock verification require external build/runner infrastructure (tracked under P0-1).

---

## Verification & Five-Part Status Separation

1. **Code Remediation Status:** `IMPLEMENTED` on PR `#198` (`core/eea/ledger.py`, `core/eea/trust_anchor.py`, `core/eea/runner_attestation.py`, `core/eea/verify.py`, `core/eea/signing.py`, `core/eea/toolchain.py`, `core/eea/trust_pin.py`, `tests/test_eea_trust.py`, `tests/test_eea_production_trust.py`, `docs/F7_EEA_SECURITY_REMEDIATION.md`).
2. **Regression Test Status (Local Harness):** `tests/test_eea_trust.py`: 69 passed, 0 failed, 1 skipped (root-only UID test); `tests/test_eea_production_trust.py`: 46 passed, 0 failed, 0 skipped.
3. **CI Integration Status:** Pending verification against GitHub Actions check runs on the pushed commit.
4. **External Production Dependency Status:** `UNMET` (P0-1: empty `eea/trust_anchors.json`, no provisioned KMS/HSM signer, no independent authorizer, no external `runner_attestation/v3` authority, no external replicated nonce/HWM store).
5. **Production Trust Status:** `UNKNOWN` (cannot leave `UNKNOWN` until P0-1 external dependencies are provisioned and verified).


---

## Follow-up at `b348ab2` (rebaseline, CI failure, production gates)

### Full-suite failures at `b348ab2` (runs 49237989731 job 151477566054, 49237989704 job 151477381448)

Both jobs ran `python -m pytest -q` and exited **2** with the same collection error:
`ImportError: cannot import name 'MemoryHighWaterMark' from 'tests.test_eea_trust'` while importing
`tests/test_eea_ledger_rollback_pin_v2.py`. Root cause: `b348ab2` removed `MemoryHighWaterMark`,
`sign_pin_v2`, `sign_revocations` and `v2_pin_for` from `tests/test_eea_trust.py` (and the APIs they
exercised: hash-chained ledger, `trust_pin.verify_v2`) but left the importing test file. Classification:
**test regression** (stale test module after an API rewrite); not flaky, not environment. Reproduced
locally on `b348ab2`: same command, same error, exit 2. Fix: the test module was ported to the
`b348ab2` API (`parse_v2`, `HwmError`, `check_and_advance`, per-file ledger) — properties the new code
still provides are asserted directly; properties it no longer provides locally (deleted entry / snapshot
restore) are asserted at the production verifier (R1). Status: **CLOSED** (locally; CI below).

### R1 — production gates removed by `b348ab2` (P0, regression)

* **Root cause:** `b348ab2` deleted the production checks that required (a) a rollback-protected nonce
  ledger and (b) a trust pin that is a signed v2 pin checked against an independent high-water mark,
  while `trust_pin.load` (used by the Supervisor) and `verify()` still accepted v1 pins.
* **Reproducer on `b348ab2`:** production `verify()` with a v1 pin and a local `NonceLedger` → `ATTESTED`;
  after deleting the two ledger entries the same evidence → `ATTESTED` again (replay).
  `tests/test_eea_ledger_rollback_pin_v2.py::test_r1_*`: 4 of 5 fail on `b348ab2` core, all pass after the fix.
* **Fix (minimal):** `TrustPin.hwm_independent` (set by `parse_v2` only when the mark declares
  `independent`); `FileHighWaterMark.independent = False`; `NonceLedger.rollback_protected = False`;
  production `verify()` returns `UNKNOWN` unless the pin schema is v2 with `hwm_independent` and the
  nonce ledger is `rollback_protected`. No test double is reachable from `core/` (asserted).
* **Close criteria:** tests pass; a production deployment supplies a real independent mark and a
  rollback-resistant ledger backend (neither exists).

### Status

| Item | Status |
|---|---|
| Full-suite failure 1 (job 151477566054) | CLOSED (pending CI on the fix commit) |
| Full-suite failure 2 (job 151477381448) | CLOSED (same root cause) |
| R1 production gates | CLOSED in code |
| A2 verifier service / durable ledger / independent HWM | NOT_IMPLEMENTED |
| A4 independent trust administrator | BLOCKED |
| A5 trust pin v2 integration | NOT_INTEGRATED (verifier gate enforced; Supervisor `load()` is called without authority keys, so a v2 pin yields UNKNOWN there; no production verifier entrypoint passes authority keys + independent HWM) |

Production: **UNKNOWN**.

---

## Follow-up at `88d7e94` (pin v2 gaps, provenance, Supervisor refusal)

### R1 audit (commit `88d7e94`)

| Check | Result | Evidence |
|---|---|---|
| Production rejects pin v1 | yes | `test_r1_production_refuses_v1_pin` |
| Requires v2 + independent mark + rollback-protected ledger | yes, but by **declared flags** | `hwm_independent`, `rollback_protected` are declarations; code cannot prove independence |
| Missing dependency → UNKNOWN | yes | `test_r1_*`, `test_a3_*` |
| Original replay reproducer re-run | first verify `UNKNOWN` ("nonce ledger is not rollback-protected"); nothing consumed, so the deletion step has no entry to delete (script stops there) | `ev5/orig_replay_repro_new.txt` |
| Test double reachable from `core/` | no | `test_r1_no_test_double_reachable_from_core` |
| **Gap R3** | a caller-built `TrustPin(schema=v2, hwm_independent=True)` or an equal copy passed the gate without `parse_v2` | `test_r3_constructed_or_copied_pin_is_not_verified` → `ATTESTED` on `88d7e94` |
| **Gap R2** | Supervisor accepted a v1 pin naming `eea-production` and would proceed to execution | `test_r2_supervisor_refuses_production_environment_without_verified_v2_pin` fails on `88d7e94` |

### Fixes

* **R3:** `parse_v2` registers each pin it returns by object identity (`WeakValueDictionary`; value equality
  would accept copies). `trust_pin.production_pin_ok(pin)` = registered ∧ schema v2 ∧ `hwm_independent` ∧
  `revocation_checked`. Used by the verifier and the Supervisor. Limit: in-process code can still call
  `parse_v2` with a double; the real boundary is the verifier service (A2).
* **R2:** Supervisor appends an UNKNOWN reason and refuses execution when the pin names `eea-production`
  and `production_pin_ok` is false. The Supervisor has no authority keys, so production execution is
  always refused today — intended.
* **P2 schema (pin v2, no deployed pins existed, field added in place):**
  * Body fields: `schema, repository_id, environment, anchors_sha256, sequence, previous_pin_digest,
    revoked_anchors, issued_at, expires_at, authority_key_id`; `previous_pin_digest` is `null` iff
    `sequence == 1`, else 64 hex.
  * Signature input: `b"aios.eea.trust_pin/v2\0" || canonical_bytes(body)` (`core.eea.canonical`: sorted
    keys, compact, UTF-8, integers only); pin digest = `digest(document incl. signature)`.
  * Revocation list `aios.eea.trust_pin_revocations/v1`, separately signed by an authority key:
    `repository_id, environment, revoked_pin_digests, min_sequence, issued_at, expires_at (≤ 24 h),
    authority_key_id`; input `b"aios.eea.trust_pin_revocations/v1\0" || canonical_bytes(body)`.
    Untrusted key → UNKNOWN; bad signature, other scope, revoked digest, sequence below minimum →
    BLOCKED; stale → UNKNOWN. Production requires it (`revocation_checked`).
  * Mark rules (`check_and_advance(sequence, digest, previous)`): lower → BLOCKED (rollback); equal with
    other digest → BLOCKED (equivocation); `+1` with wrong previous → BLOCKED; gap > 1 → UNKNOWN; empty mark →
    first pin accepted (bootstrap: the custodian must seed the mark; an emptied mark is indistinguishable
    from bootstrap — must be prevented by the mark backend). The mark is advanced only after every other
    check, so a refused pin never moves it.
  * `parse_v2(environment=...)` binds the environment (BLOCKED on mismatch).
  * Recovery: custodian signs a revocation list (revoked digest and/or raised `min_sequence`) and a new pin
    `sequence+1` chained to the last recorded pin; a lost authority key → no new pins → UNKNOWN until a new
    key is distributed out of band and the anchors/verifier config are updated by the custodian.

### Tests (all with throwaway keys and test doubles; none proves independence)

Valid rotation, wrong previous digest, gap, rollback, equivocation, revoked (list and `revoked_anchors`),
below `min_sequence`, invalid list signature, untrusted list key, stale list, wrong repository/environment,
expired pin, invalid pin signature, missing mark, mark unavailable, restored old `FileHighWaterMark`
snapshot (accepted locally, refused by production), refused pin does not advance the mark, constructed /
copied pin, Supervisor refusal. File: `tests/test_eea_ledger_rollback_pin_v2.py` (34 tests).
Existing assertions unchanged; `make_pin` in `test_p0_2` gained the new field only.

| Finding | Status |
|---|---|
| R2 Supervisor executes under eea-production without verified pin | CLOSED (code) |
| R3 pin provenance | CLOSED (code; in-process limit documented) |
| P2 previous digest / signed revocation list | CLOSED (code) |
| A2 | NOT_IMPLEMENTED |
| A4 | BLOCKED |
| A5 integration | PARTIAL: verifier and Supervisor enforce v2; no production component supplies authority keys, mark or revocation list → always UNKNOWN |

---

## G-series follow-up at `33b93d5` (mark genesis/recovery, rollback witness, backend faults, verifier entrypoint)

Baseline verified before editing: local = `origin/claude/exciting-lamport-b77ibt` = PR #198 head =
`33b93d5e4b60bde82292bdd0c75a0c7ee07ea856`; PR #198 open/Draft/unmerged; PR #197 `fa4ba72` open/Draft.

| ID | Finding | Root cause | Reproducer (fails at `33b93d5`) | Fix | Close criteria |
|---|---|---|---|---|---|
| G1 | First pin trusted; deleted/emptied mark re-initialised by any presented pin (any sequence, any `previous_pin_digest`) | `FileHighWaterMark.check_and_advance` treated an absent file as genesis | `test_g1_first_pin_without_genesis_is_not_trusted`, `test_g1_empty_deleted_and_malformed_mark_unknown` | absent mark → UNKNOWN; mark created only by `initialize()` from a threshold (2) ceremony signed by keys disjoint from the pin-authority keys (`core/eea/trust_mark.py`); recovery must name the sha256 of the current mark (or null when lost); ceremony appended to `<mark>.audit`, replay BLOCKED; mark file must be private, runner-owned, no symlink, one link | tests in `tests/test_eea_genesis_service.py::test_g1_*` |
| G2 | A restored mark snapshot revived an older, still-valid pin; nothing outside the verifier host witnessed the current sequence | production accepted a revocation list with any `min_sequence` | `test_g2_production_requires_list_naming_current_sequence` | `production_pin_ok` additionally requires the signed revocation list's `min_sequence == pin.sequence` | `test_g2_*` |
| G3 | Concurrent rotations / crash / uncertain write on the mark | no lock; temp name per PID only; no directory fsync | `test_g3_*` (needs the new mark format) | `flock` on `<mark>.lock`, unique temp, fsync file + rename + fsync directory; any failure → UNKNOWN and the pin is not accepted | `test_g3_concurrent_rotations_one_winner` (24 rivals, 1 accepted, 23 BLOCKED), crash and dir-fsync tests |
| G4 | A ledger or mark backend raising anything but `LedgerError`/`OSError`/`HwmError` escaped `verify()` / `parse_v2()` as an exception | narrow `except` clauses | `test_g4_ledger_backend_exception_is_unknown_not_raised`, `test_g4_mark_backend_exception_is_unknown` | broad catch at the backend boundary → UNKNOWN | same tests |
| G5 | Incomplete verification request raised `KeyError` | `request[f]` without presence check | `test_g5_incomplete_request_is_unknown_not_keyerror` | `REQUEST_FIELDS` check → UNKNOWN | same test |
| G6 | No production verifier entrypoint; independence/rollback protection was a self-declared attribute any caller could set | library-only verifier | `test_a2_*`, `test_a5_*` | `core/eea/verifier_service.production_verify`: takes raw pin and list bytes only, builds the mark and ledger itself from `PRODUCTION_BACKENDS` (exact type, no subclass); the registry is **empty**, so every call is UNKNOWN (NOT_AVAILABLE) | `test_a2_shipped_registry_has_no_backend_and_every_call_is_unknown`, wiring test with in-test registration |

### Rollback detection (how, and its limit)

1. Local mark: detects sequence rollback, equivocation, bad chain and gap **only while its file is intact**.
   A provider restoring the whole host (mark and audit log together) is not detectable locally; this is
   why `FileHighWaterMark.independent` stays `False` and production refuses it.
2. Authority witness (G2): each production verification needs a revocation list signed by the pin
   authority, valid ≤ 24 h, whose `min_sequence` equals the current pin's sequence. A restored mark plus an
   older pin is BLOCKED by that list. Residual window: an attacker who also replays an older, still-valid
   list (≤ 24 h) can present the pin that list names. Closing it needs the independent mark backend
   (audit §J) or a shorter list TTL — infrastructure, not code.
3. Missing / emptied / deleted mark → UNKNOWN (cannot be told apart from first use). Only a threshold
   ceremony re-seeds it. Ceremony replay is refused via the audit log, which is itself local: a restored
   audit log plus an unexpired ceremony (TTL ≤ 1 h) can re-seed the same (sequence, pin) — bounded by G2.

### What code cannot establish

Ceremony keys and pin-authority keys are checked to be disjoint (ids and public keys) and two distinct
ceremony keys are required. Code cannot prove those keys are held by different people, or by anyone other
than the repository owner. That is A4 deployment evidence; A4 stays BLOCKED.

A4 evidence gathered at this follow-up: `GET /repos/yanhul/AIOS` → owner `yanhul`, type `User` (personal
account, no organization). Collaborator and environment-protection endpoints were not readable from this
session (HTTP 403 from the session proxy), so no other administrator, custodian, ceremony approver or
recovery authority could be identified. No independent trust administrator is evidenced. Required external
action: the repository owner appoints a security custodian who is not a repository administrator, plus a
second ceremony approver; both hold keys in KMS/HSM; approvals for genesis, rotation, revocation, mark
reset/recovery and production authorization each leave a signed record (ceremony record / signed pin /
signed list) plus an append-only audit entry naming the approvers.

| Item | IMPLEMENTED | TESTED | INTEGRATED | INFRASTRUCTURE_VERIFIED | PRODUCTION_READY |
|---|---|---|---|---|---|
| Mark genesis/recovery ceremony | yes (`trust_mark`, `FileHighWaterMark.initialize`) | yes | `parse_v2` via mark | no | no |
| Revocation `min_sequence` witness | yes | yes | `production_pin_ok` | no | no |
| Verifier entrypoint | interface + NOT_AVAILABLE behaviour | yes | no caller in production | no | no |
| Production mark / ledger backends | NOT_IMPLEMENTED (registry empty) | — | — | NOT_AVAILABLE | no |
