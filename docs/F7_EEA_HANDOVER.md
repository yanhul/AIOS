# F7 EEA — Handover (PR #198)

Date: 2026-12-14. Branch `claude/exciting-lamport-b77ibt`, PR #198 **Draft, not merged**. PR #197 untouched
at `fa4ba72`. Production status: **UNKNOWN** — no production pin, key, ledger, mark, verifier service or
attestation authority exists. Nothing was deployed or executed in production.

## Commits in this work (oldest first)

| Commit | Content |
|---|---|
| `7343d14`, `1617fa3` | F1–F3: production nonce ledger required, authorization v3 (environment), runner_attestation/v3 bindings; bytecode removal |
| `fa2227b` | infrastructure readiness audit (A1–A6) |
| `368ba89` | hash-chained ledger + `verify_v2` (later replaced by the owner) |
| `b348ab2` | **repository owner**: rewrite of ledger / trust_pin / signing / attestation (P0-2, P0-3, P1-1..P1-4) |
| `88d7e94` | full-suite collection fix; R1 production gates restored |
| this commit | R2 Supervisor refusal, R3 pin provenance, pin v2 `previous_pin_digest`, signed revocation list, docs |

## Where to read

* `docs/F7_EEA_SECURITY_REMEDIATION.md` — findings, root causes, fixes, schemas (latest sections at the end).
* `docs/F7_EEA_PRODUCTION_INFRASTRUCTURE_READINESS_AUDIT.md` — sections B–J: inventory, trust chain,
  service contract, A4 threat model, status matrix, external owners.
* `docs/F7_EEA_PRODUCTION_TRUST_BOOTSTRAP.md`, `docs/F7_EEA_NONCE_LEDGER_REMEDIATION.md` — earlier
  design; the ledger section of the latter describes the `368ba89` implementation that `b348ab2` replaced.

## Invariants to keep

1. Production verify returns ATTESTED only with `trust_pin.production_pin_ok(pin)` and a ledger with
   `rollback_protected is True`. Never set those flags in `core/` for local storage.
2. Supervisor refuses execution for an `eea-production` pin that is not `production_pin_ok`.
3. Test doubles (`IndependentHwmDouble`, `RollbackProtectedLedgerDouble`, throwaway keys) stay in `tests/`.
4. ATTESTED ≠ PASS; storage/mark/authority failures are UNKNOWN; violations BLOCKED.
5. Do not touch B09 (`core/process_env.py`, `tests/test_subprocess_env_call_sites.py`) or `eea_launch.c`.

## Open items

| Item | Status | Next step | Owner |
|---|---|---|---|
| A2 verifier service + durable ledger + independent mark | NOT_IMPLEMENTED | choose backends per the contract in audit §J, implement adapters satisfying `rollback_protected` / `independent` with evidence | infrastructure admin + custodian |
| A4 independent trust administrator | BLOCKED | appoint custodian ≠ repo admin, KMS key, approval process | repository owner / organization |
| A5 integration | PARTIAL | production entrypoint that loads authority keys, mark and revocation list out of band and calls `parse_v2` | code, after A2/A4 |
| KMS/HSM signer, authorizer key | NOT_AVAILABLE | provider decision, read-only metadata check, one real signature in non-production | custodian + cloud provider |
| Runner attestation authority, TPM/CVM | NOT_AVAILABLE | issuer design per runner_attestation/v3 | infrastructure / hardware provider |
| Broken doc reference `F7_EEA_PRE_PRODUCTION_SECURITY_REVIEW.md` | open | author commits the review or removes the reference | repository owner |
| `eea-tests-and-capability` OOM test nondeterminism | observed once at `1617fa3` | investigate which process the kernel OOM-kills | code |
| Ruff: 54 pre-existing findings in EEA files | unchanged | separate cleanup | code |

## How to verify locally

```bash
python -m pytest -q -p no:cacheprovider tests/test_eea_ledger_rollback_pin_v2.py tests/test_eea_production_trust.py tests/test_eea_trust.py
```

```bash
python -m pytest -q -p no:cacheprovider
```

Root sandbox tests need a delegated cgroup v2 subtree and root: they run only in the CI job
`eea-tests-and-capability`.
