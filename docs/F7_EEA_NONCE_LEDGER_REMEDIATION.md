# F7 EEA — Nonce Ledger and Trust Pin Remediation (A1–A5)

Base: `fa2227b` (audit `docs/F7_EEA_PRODUCTION_INFRASTRUCTURE_READINESS_AUDIT.md`). Production: **`UNKNOWN`**
(unchanged). Final status of this remediation: **`PARTIAL`** — code closes the repository-side gaps; every
guarantee that depends on an independent store or trust administrator is still absent.

## 1. Baseline (verified before changes)

HEAD = remote = `fa2227b`, clean tree; PR #198 draft/open/unmerged; PR #197 draft at `fa4ba72`; B09 files
blob-identical to `main`; `eea_launch.c` unchanged since `2f9a81a`; CI at `fa2227b`: all success,
`attest-f7-evidence` skipped.

## 2. Root causes and reproducers

| ID | Root cause | Reproducer (old code) |
|---|---|---|
| A1 | `NonceLedger` = one marker file per nonce, existence-only; no chain, no sequence, no external mark | delete the entry / restore a snapshot → `consume()` returns `True` again (`test_a1_deleted_entry_is_detected_not_reconsumable` fails on `fa2227b`) |
| A2 | `verify()` is a library; no service/entrypoint owns the verifier ledger | `grep NonceLedger(` in `core/`, `scripts/`: only the Supervisor's runner-side statement ledger |
| A3 | ledger I/O raised raw `OSError`/`FileNotFoundError`; final `consume()` in `verify()` not guarded | read-only/EIO storage → `verify()` raises `OSError` (audit scratch reproducer; `test_a3_write_failure_*`, `test_a3_missing_*` fail on `fa2227b`) |
| A4 | v1 pin authenticity = whoever administers the GitHub environment = repository owner | configuration (owner type `User`, admin) |
| A5 | pin v1 has no signature, sequence, previous-pin link or revocation | production verifier accepted a v1 pin (`test_a5_production_verifier_refuses_v1_pin`) |

On `fa2227b` 9 of the selected regression tests fail (`a_repro_old.txt`: A1 deleted entry, A3 missing dir,
A3 write failure ×4, A3 verifier ×2, A5 v1 pin). Caveat: with old `core/`, the two `a3_verifier` tests and the
`a5` test fail because the new test helper calls `trust_pin.verify_v2`, which did not exist; the old A3
behaviour itself (raw `OSError` from `verify()`) is the audit scratch reproducer.

## 3. Code changes

* `core/eea/ledger.py`
  * `NonceLedger` rewritten as a hash chain: `NNNNNNNN.nonce` = canonical `{seq, prev, nonce, entry_digest}`;
    commit = temp + fsync + `link()` + dir fsync; consumers serialized by `flock(.lock)` (kernel releases it if
    the holder is SIGKILLed). Gap, foreign file, modified, partial or duplicated entry → `LedgerError(BLOCKED)`.
  * `HighWaterMark` contract (`read`, `compare_and_set`, `independent`). Head behind mark → `BLOCKED`
    (rollback); entry at mark differs → `BLOCKED`; head more than one ahead → `BLOCKED`; head exactly one
    ahead → roll forward under lock (commit finished, mark advance lost); mark unavailable/malformed →
    `UNKNOWN`; mark advance raises → `UNKNOWN` (outcome uncertain; the nonce stays consumed, retries get
    "already consumed"); CAS lost → `BLOCKED` (forked or restored ledger).
  * `rollback_protected` is True only with a mark that declares `independent`.
  * Every `OSError` → `LedgerError(UNKNOWN)`; missing directory included. Temp files get a random suffix, so a
    killed writer's leftover can no longer make a fresh nonce look consumed.
  * Backend exceptions are caught as `Exception` only around the high-water backend call, and the reason
    records the exception type (no message, so no backend secrets are echoed). Programming errors elsewhere
    still propagate.
* `core/eea/verify.py` — production requires `nonce_ledger.rollback_protected` (else `UNKNOWN`) and a pin
  with `rollback_protected` (else `UNKNOWN`); the final `consume()` calls are guarded so any `LedgerError`
  becomes a verdict. `ATTESTED` is returned only after both consumes returned `True`.
* `core/eea/signing.py` — ledger failures → `SigningRefused` (never a signature).
* `core/eea/runner_attestation.py` — ledger failure → statement `invalid`.
* `core/eea/trust_pin.py` — `aios.eea.trust_pin/v2` + `verify_v2`: Ed25519 signature by an authority key
  supplied out of band; binds repository, environment, anchors digest, signer key id, `sequence`,
  `previous_pin_digest`, issued/expires; requires a fresh (≤ 24 h) signed revocation list
  (`revoked` digests, `min_sequence`); high-water checks: rollback → `BLOCKED`, same sequence/different
  digest → `BLOCKED`, rotation not chained to the recorded pin → `BLOCKED`, empty mark with non-genesis pin →
  `UNKNOWN`, mark unavailable/uncertain → `UNKNOWN`. Not wired into `trust_pin.load`; no pin authority exists.
* Tests: `tests/test_eea_ledger_rollback_pin_v2.py` (35). `tests/test_eea_trust.py`: `MemoryHighWaterMark`
  (test double, declared independent only so the production path can be exercised), v2 pin/revocation
  signing helpers with throwaway keys, `_prod_ra_ctx` now uses a v2 pin and a mark-protected ledger. No
  assertion weakened, no test removed.

## 4. Regression matrix

| Scenario | Result |
|---|---|
| 96 consumers / 16 processes, one nonce | exactly 1 `True`, rest `False`; then 64 distinct nonces in parallel: 64 `True`, chain length 65 |
| duplicate nonce | `False` |
| crash before commit (killed before `link`) | nonce not consumed, later consume succeeds |
| crash after commit, before mark advance | `UNKNOWN`; retry `False`; mark rolled forward |
| partial write / modified / duplicated / foreign file | `BLOCKED` |
| entry deleted | `BLOCKED` |
| snapshot / backup restore, tail truncation (with mark) | `BLOCKED` (`rolled back`) |
| same, production verifier resubmit | `BLOCKED` |
| whole-dir restore **without** mark | undetectable → ledger `rollback_protected=False` → production `UNKNOWN` |
| storage missing / EROFS / EIO / ENOSPC / EACCES / read error | `UNKNOWN` (`LedgerError`), verifier verdict `UNKNOWN`, signer refuses |
| mark unavailable / malformed | `UNKNOWN` |
| mark rolled back below head; mark advanced by another writer | `BLOCKED` |
| ledger entries but mark never set | `BLOCKED` |
| pin v2: replay old pin, sequence rollback, equivocation, revoked, below min sequence, broken rotation chain | `BLOCKED` |
| pin v2: expired, revocation list missing/stale, no authority key, mark unavailable/lost | `UNKNOWN` |
| pin v2: invalid signature, unpinned authority, wrong repository, wrong environment | `BLOCKED` |
| production verifier with v1 pin | `UNKNOWN` |

## 5. Storage trust boundary and limits

* The chain protects against **partial** tampering. It does not, and cannot, protect against a consistent
  rollback of the directory. Only the high-water mark can, and only if it lives in a trust domain that is
  not restored together with the ledger (different service, different credentials, its own monotonic
  guarantee). A local file, SQLite or ordinary database used for both is **not** rollback-resistant.
* Neither a durable nonce store nor an independent mark exists. `MemoryHighWaterMark` is a test double.
* A lost or reset mark store is the remaining single point: an empty mark with a ledger that has entries
  → `BLOCKED`; an empty mark with an empty (restored) ledger is indistinguishable from genesis: the mark
  backend must make "never set" durable and auditable.
* Throughput: each consume re-reads the chain (O(n)). Fine for tests; production needs a backend with
  indexed unique-key conditional insert. Checkpointing is a follow-up for the chosen backend.

## 6. A2 — Verifier runtime (design, `NOT_IMPLEMENTED`)

| Concern | Design |
|---|---|
| Runtime | dedicated verifier service outside GitHub-hosted runners (they keep no state between jobs) |
| Entry point | `verify()` behind a service API; no repository script stands in for it |
| Ledger backend | store with atomic conditional insert (unique key), durable commit acknowledgment, point-in-time restore audited |
| High-water mark | separate service / account (e.g. KMS-signed monotonic counter or append-only log with external witness) |
| Identities | verifier service identity: read/write ledger, CAS mark; no candidate, runner or repository-admin identity has write access |
| Candidate isolation | ledger and mark unreachable from runners; verifier gets evidence only |
| Backup/restore | restores allowed only with a mark-reconciliation procedure; a restore without it yields `BLOCKED` by design |
| Retention / monitoring | ledger ≥ evidence lifetime + 1 year; alerts on `BLOCKED` rollback, mark CAS loss, `UNKNOWN` rate |
| Owner | infrastructure administrator (service), security custodian (mark) |

## 7. A4 — Independent trust pin ownership (`BLOCKED`)

The repository is owned by a single personal account that is also admin. There is no second identity that
could act as trust administrator, so separation of duties cannot exist yet. v2 removes the repository
admin's ability to mint a pin **only if** the pin-authority key is held by a different custodian and the
verifier receives that public key out of band. Required: trust-administrator identity distinct from
repository admin; pin authority key in KMS/HSM; two-person approval for signing pins and revocation
lists; append-only audit of every pin/revocation; emergency recovery = signed revocation with raised
`min_sequence` plus re-seeding of the mark by the custodian. None exists.

## 8. Status

| Item | Implemented | Tested | Infrastructure verified | Production ready |
|---|---|---|---|---|
| A1 ledger chain + mark contract | yes | yes (test double mark) | no | no |
| A2 verifier service | no | no | no | no |
| A3 failure semantics | yes | yes | no | no |
| A4 independent trust admin | no | — | no | no → `BLOCKED` |
| A5 pin v2 | yes (not wired into `load`) | yes | no | no |

Remaining: A2 (service), A4 (custodian), durable ledger backend, independent mark backend, pin authority,
plus KMS/HSM and attestation authority from earlier audits.

## 9. Verification (local, container: Linux 6.18, Python 3.13, cgroup v1 hybrid)

| Suite | Command | Exit | Result |
|---|---|---|---|
| EEA unprivileged (10 files) | `python -m pytest -q -rs -p no:cacheprovider tests/test_eea_*.py tests/test_f6_f7_trusted_test_evidence.py tests/test_subprocess_env_call_sites.py` | 0 | 299 passed, 12 skipped (cgroup v2 delegation / root) |
| New A1/A3/A5 | `python -m pytest -q tests/test_eea_ledger_rollback_pin_v2.py` | 0 | 35 passed |
| Full suite | `python -m pytest -q -p no:cacheprovider` | 0 | 1470 passed, 37 skipped |
| Root sandbox | — | — | NOT_RUN locally (no cgroup v2 delegation); CI job `eea-tests-and-capability` |
| Ruff | `ruff check core/eea <eea tests>` | 1 | 49 pre-existing, 0 new |
| Bandit | `bandit -q -r core/eea` | 1 | Low 10 / Medium 8 / High 0, unchanged |
| GCC | `gcc -O2 -Wall -Wextra -Werror -static -fanalyzer core/eea/native/eea_launch.c` | 0 | 0 warnings |

Commit and CI: see the PR #198 commit list for the commit adding this file.
