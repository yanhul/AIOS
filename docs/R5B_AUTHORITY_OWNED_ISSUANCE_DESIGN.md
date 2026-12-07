# R5b Authority-Owned Contract/Permit Issuance Design

Status: **DESIGN DECISION / IMPLEMENTATION NOT STARTED / NOT VERIFIED**
Target: `wip/r5b-round1-no-hmac`
Scope: Round 1 only. No merge, deployment, key rotation, or production side effects.

## 1. Verified implementation gap

The current WIP has an Ed25519 Unix-socket service, but its only mutating request is `ATTEST_EXECUTION_PERMIT`. The worker still calls `persist_contract()` and writes the permit through `commit_authority_batch()` before IPC. The daemon then reads those worker-created files from its configured `aios_dir`.

The repair workflow creates `AIOS_REPAIR_AUTHORITY_DIR` under `${runner.temp}` in each apply job. Proposal/apply/reconcile jobs execute on separate hosted runners. A Unix socket and runner-temporary directory are local to one job and cannot be treated as a shared authority service or durable cross-job store. The current daemon requires its state directory to be authority-UID-owned, which conflicts with the worker-created directory.

The GitLab branch `wip/r5b-ff225894-ci` is a CI harness branch, not the source-of-truth implementation branch: its checked-out `core/authority.py` still contains the old HMAC implementation. The latest GitHub WIP source must be fetched by the exact source SHA in CI; do not infer source freshness from the GitLab branch HEAD.

## 2. Architecture decision

Use a **long-lived authority service on a separately administered host/runtime**, with authority-owned durable storage. Hosted CI jobs are untrusted clients. Do not attempt to share a local Unix socket or `runner.temp` across jobs.

The authority service:
- Runs under a dedicated OS service UID on its host.
- Owns the private Ed25519 key, policy/trust configuration, capability registry, durable ledger, and all contract/permit/attestation records.
- Exposes a narrowly scoped authenticated network API (TLS with workload identity; prefer GitHub OIDC token validation with strict issuer, audience, repository, workflow, ref, and run claims; do not use a long-lived signing secret in CI).
- Uses a transactional durable store. The worker cannot mount, write, or administer it.
- Does not expose a generic signing endpoint.

The client process receives only the public key and the returned immutable contract/permit/attestation objects. Local copies are untrusted caches, not authority state. Authorization must cryptographically verify the authority signature and exact contract/permit binding; it must not treat worker-writable local capability/policy files as a fresh authority decision.

A local Unix-socket deployment may be used for dedicated single-host integration tests, but it is not the cross-job production transport.

## 3. Required domain operation

Replace the current two-step worker flow (`persist_contract` then `persist_permit` then `ATTEST_EXECUTION_PERMIT`) with one service operation:

`ISSUE_EXECUTION_PERMIT`

Request schema (strict; reject unknown and duplicate fields):

- `protocol`: `aios.authority.ipc/v2`
- `request_id`: caller-generated stable idempotency key
- `operation`: `ISSUE_EXECUTION_PERMIT`
- `contract`: complete canonical execution contract
- `issuer`: requested issuer identity (service policy decides whether this client may request it)

The service must authenticate the workload before parsing the domain request, then:
1. Validate the contract schema and canonical identity.
2. Load capability and policy records from its own protected store; reject missing, inactive, revoked, or digest-mismatched references.
3. Authorize the workload/issuer/task scope under service-owned policy.
4. Derive the permit itself; never accept a caller-supplied permit or signature payload.
5. Construct the Ed25519 attestation over the canonical contract/permit binding.
6. Atomically commit the contract, permit, attestation, request-id ledger entry, and audit event in one transaction.
7. Return the exact committed contract, permit, attestation, key ID, and request ID.

Idempotency:
- Same request ID + byte-equivalent canonical request returns the exact previously committed result.
- Same request ID + different request digest is rejected as replay conflict.
- A crash before transaction commit leaves no issuance.
- A crash after commit but before response is recovered by exact replay and returns the same issuance.
- Concurrent duplicate requests serialize on the request ID and cannot mint competing permits.

The service must bind `request_id`, request digest, contract ID, permit ID, key ID, policy digest, and issuance ID in its durable audit record. Expiry/revocation fields are not to be invented: define their schema and enforcement before implementation if Round 1 requires them.

## 4. Client and verifier changes

- The worker must stop calling `persist_contract()`, `persist_permit()`, or `commit_authority_batch()` for authority records.
- The worker sends the canonical contract request and receives the committed records.
- The client may write a non-authoritative local cache only after verifying the service response; cache loss must not change authority state.
- `authorize_ed25519()` must verify the signed contract/permit binding from the response/cache using a deployment-pinned public key. It must not rely on worker-writable capability registry or policy files to recreate the issuance decision.
- Any consumer that requires a local contract/permit record must consume the verified service response or verified cache. Missing, malformed, mismatched, or unverifiable records remain BLOCKED/UNKNOWN.
- The service's public key must be pinned through an independently administered deployment trust store, not learned from the same response being verified.

## 5. CI integration and state continuity

The authority service is not started by a hosted job and is not provisioned by this WIP. Each proposal/apply/reconcile job obtains a short-lived workload identity and calls the same authority endpoint. The authority ledger persists across job boundaries and workflow retries.

CI must fail closed if:
- OIDC token validation or audience/repository/workflow/ref/run binding fails;
- service endpoint or TLS identity is unavailable or untrusted;
- policy/capability state is missing or stale;
- request outcome is ambiguous and cannot be resolved by idempotent lookup;
- returned signature or exact binding fails verification.

Artifacts may carry public contract/permit/attestation objects between jobs, but are never the authority database. Every consuming job re-verifies the signature and run/repository/base-SHA binding.

Do not remove the existing workflow gates until the service endpoint, trust configuration, and durable store are actually provisioned and tested. No provider/TRY side effect may occur before the authority preflight succeeds.

## 6. Implementation sequence

1. Implement protocol v2 request/response schema and canonical request digest.
2. Add service-owned capability/policy bootstrap and read-only runtime validation; no worker registration path.
3. Implement atomic issuance + request-id ledger transaction in the authority store.
4. Add authenticated network transport and strict workload identity validation. Keep Unix-socket transport only as a local integration adapter over the same domain handler.
5. Replace worker-side contract/permit writes with the single issuance call; remove temporary authority directory assumptions.
6. Change authorization consumers to verify signed issuance without trusting local policy/capability copies.
7. Add tests for schema rejection, unauthorized workload/issuer, policy/capability denial, same-ID replay, altered replay, concurrent duplicate issuance, and crash-before/after-commit.
8. Run actual integration tests with distinct service/worker identities and a persistent store. Record service identity, worker identity, source SHA, policy/key IDs, raw test output, and restart evidence.
9. Only then consider changing the workflow gate from deliberate BLOCKED to a live preflight.

## 7. Acceptance criteria

Round 1 remains **BLOCKED** until all are proven:
- The service, not the worker, creates and commits contract, permit, and attestation.
- Service-owned capability/policy/trust records are the only issuance authority.
- One atomic transaction covers issuance and idempotency ledger.
- Exact replay is idempotent; altered replay is rejected; concurrent duplicates cannot create divergent records.
- State survives service restart and separate CI jobs.
- Workload identity is independently validated and constrained to repository/workflow/ref/run.
- Worker cannot write/read/administer authority store, policy, trust store, or private key.
- A real integration run proves all of the above; unit tests and in-process seams do not qualify.

## 8. Explicit non-goals

This design does not claim that a service is deployed, that OIDC trust is configured, that the authority store exists, or that the workflow can reach such a service. It does not fix the separate evidence/effect/provider/artifact/retry HMAC domains. It does not authorize merge, deployment, production key changes, or modification of `main`.

**Current verdict: DESIGN ONLY / IMPLEMENTATION NOT STARTED / NOT VERIFIED.**
