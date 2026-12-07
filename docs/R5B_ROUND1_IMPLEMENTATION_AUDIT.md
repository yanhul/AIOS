# R5b Round 1 Implementation Audit

Status: **AUDIT CONFIRMED / IMPLEMENTATION BLOCKED / NOT VERIFIED**
Repository: `yanhul/AIOS`
Source branch: `wip/r5b-round1-no-hmac`
Scope: Round 1 authority-owned issuance only. This audit does not authorize merge, deployment, provider side effects, or changes to `main`.

## 1. Source inspected

The following files were fetched from the source branch during this audit:

- `core/authority_service.py` — blob SHA `27f6aae2186601feb45f5688717f20f66607e7ed`
- `core/authority.py` — blob SHA `500bd3479c9509064e17bc6872c1189774e96306`
- `core/contract.py`
- `core/authority_store.py`
- `tests/test_m6_authority.py`
- `tests/test_authority_attestation_persistence.py`
- `docs/R5B_AUTHORITY_OWNED_ISSUANCE_DESIGN.md`

## 2. Confirmed implementation facts

### 2.1 Service protocol only attests an existing permit

In `core/authority_service.py`:

- `PROTOCOL` is `aios.authority.ipc/v1`.
- `_FIELDS` accepts exactly `protocol`, `request_id`, `operation`, and `permit_id`.
- `AuthorityService.handle()` accepts only `ATTEST_EXECUTION_PERMIT`.
- The handler loads an existing permit and its contract from `self.aios_dir`, validates them, resolves capabilities and policy, and then writes an Ed25519 attestation.
- No request operation accepts a contract for service-side issuance.
- No request-id ledger or durable idempotency record is committed with issuance.

Therefore the daemon currently authenticates/attests a worker-created permit; it does not own contract/permit issuance.

### 2.2 Worker persists authority records before IPC

In `core/authority.py`, `persist_permit()`:

1. Validates local socket and public-key environment configuration.
2. Canonicalizes the contract.
3. Calls `persist_contract()`.
4. Calls `issue_permit()` in the worker process.
5. Writes the permit using `commit_batch()`.
6. Only then calls `request_permit_attestation()`.

The worker therefore controls creation and persistence of the contract and permit before the independent service is consulted. A failed IPC can leave an unattested permit record. The attestation gate may reject it later, but that does not transfer issuance authority to the daemon.

### 2.3 The service and worker share the same authority tree

The daemon loads contract/permit records from `self.aios_dir`. The existing API takes a permit ID rather than a canonical contract request. The current interface therefore depends on the worker having already populated the daemon's input tree.

### 2.4 Current persistence primitive does not itself provide issuance idempotency

`core/authority_store.py` delegates atomic file batches and recovery to the mutation engine. That provides the storage adapter; it does not, by itself, implement a request-ID ledger, altered-replay rejection, or concurrent duplicate issuance semantics for the service operation.

## 3. Round 1 blockers

| ID | Blocker | Required repair |
|---|---|---|
| R5B-I1 | Worker creates and persists contract | Service validates and creates contract |
| R5B-I2 | Worker derives and persists permit | Service derives permit from service-authorized contract |
| R5B-I3 | Service signs only after reading worker-writable records | Service signs only its own newly committed issuance |
| R5B-I4 | No durable request-ID ledger | Commit request digest and result in the same transaction |
| R5B-I5 | No explicit same-ID/different-body conflict rule | Exact replay returns original result; altered replay rejects |
| R5B-I6 | No proven concurrent duplicate serialization | Add service-level serialization and concurrency tests |
| R5B-I7 | Unix socket is local to one host/job | Keep it for single-host integration only; cross-job CI requires authenticated network transport and durable shared service |
| R5B-I8 | Worker-side authorization still resolves local policy/capability files | Verify the service-issued signed decision against independently pinned trust; local copies are not authority |

## 4. Safe implementation sequence

1. Add a strict v2 domain operation, `ISSUE_EXECUTION_PERMIT`, carrying a canonical contract request and stable request ID.
2. Authenticate the caller before accepting the issuance request. The service must authorize the caller/issuer using service-owned policy; it must not trust a caller-supplied issuer string by itself.
3. Resolve capabilities and policy only from the service-owned state tree.
4. Derive contract identity and permit inside the service.
5. Sign the exact contract/permit binding with the service-owned Ed25519 key.
6. Atomically commit contract, permit, attestation, request digest/result ledger entry, and audit event.
7. Serialize duplicate request IDs; reject same ID with a different canonical request digest.
8. Migrate every worker callsite away from `persist_contract()`, worker-side `issue_permit()`, and authority-record `commit_batch()`.
9. Make consumers verify the service response using a deployment-pinned public key. A local cache is non-authoritative.
10. Add process-level restart, crash-window, replay, and concurrent duplicate tests using distinct OS identities and a persistent service-owned directory.
11. Implement authenticated cross-job transport separately; do not pretend a per-job Unix socket or `runner.temp` is shared.

## 5. CI evidence observed

GitLab project `msc-group3811244/AIOS`, branch `wip/r5b-ff225894-ci`:

- Pipeline `3163201112`, SHA `30651df90a7285945bf7d725656877aaf94c236d`: aggregate status **failed**.
- Its only listed job, `r5b-round1-no-hmac` (job `18709495951`), finished **success**.
- This is not a pipeline PASS. The aggregate failure remains unexplained by the one successful job.
- The GitLab branch is a CI harness branch and is not the GitHub source branch. Its job result does not prove the latest GitHub WIP source was tested.
- The earlier 942-pass result belongs to the earlier tested source SHA and must not be attributed to the current source head.

## 6. Verdict and gates

**Round 1: BLOCKED.**

- Authority-owned issuance: **NOT IMPLEMENTED**.
- Protocol v2: **NOT IMPLEMENTED**.
- Durable request-ID ledger: **NOT IMPLEMENTED**.
- Cross-job authenticated service: **NOT PROVISIONED**.
- Distinct service/worker identity integration: **NOT RUN**.
- Crash/replay/concurrency integration against the real service: **NOT RUN**.
- Production authority authenticity: **NOT VERIFIED**.

Do not remove fail-closed workflow gates. Do not allow provider/TRY side effects, merge, or deployment on the basis of the current attestation-only service.

This audit is an evidence record, not a claim that the repair has been implemented.
