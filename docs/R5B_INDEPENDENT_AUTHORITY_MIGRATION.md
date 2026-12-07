# R5b Independent Authority Service Migration

Status: **WIP PARTIAL CUTOVER / DEPLOYMENT NOT IMPLEMENTED / NOT VERIFIED**
Branch: `fix/r5b-authority-boundary`
Baseline: `665e73a1c4a9a8c283d28becd0a15adc6efd0f17`

## 1. Decision

R5b must move from in-process, shared-secret authority to an independently protected authority service. Merely replacing HMAC with Ed25519, moving a key file, or adding a socket around a generic `sign(bytes)` operation is insufficient. The authority process must independently validate the domain request and derive the exact bytes it is willing to attest.

The worker/executor is an untrusted requester. It must never receive a private key, shared signing secret, signer object, or a generic signing oracle.

## 2. Trust boundaries

- **Worker UID/process:** executes tasks and submits immutable requests/evidence. Treat all arguments, environment, imports, clocks, local files, and self-reported status as attacker-controlled.
- **Authority UID/process:** owns policy/configuration and signing private keys; validates contract, capability grant, policy digest, permit lifecycle, issuer authorization, evidence provenance, expiry, replay state, and durable state transitions. It is the only signer.
- **Verifier/Gateway:** receives public keys only; verifies signatures and exact bindings. It does not receive private signing material.
- **L5 store:** authority-owned durable journal/state. Worker must not be able to rewrite authority records or the signing key directory.

The authority process must run under a distinct OS identity from the worker. Separate processes under the same UID are not an adequate boundary against a compromised worker.

## 3. IPC contract

Use a local Unix-domain socket with a versioned, length-bounded, canonical JSON protocol. The service must:

1. Validate the socket path and permissions at startup; reject symlinked or worker-writable parent paths.
2. Authenticate peers using OS peer credentials (`SO_PEERCRED` on Linux); allow only configured worker/service UIDs and operation-specific principals.
3. Enforce a strict request schema, maximum frame size, request ID, protocol version, and operation allowlist.
4. Reject unknown fields, duplicate JSON keys, non-canonical encodings, malformed digests, and unsupported algorithms.
5. Apply per-operation authorization and rate/size limits.
6. Persist state transitions and replay/nonce consumption atomically before returning a signed result.
7. Return a signed, domain-specific attestation; never expose a `sign arbitrary payload` or `get secret` operation.
8. Fail closed on unavailable policy, key, store, clock, peer credentials, or recovery.

Proposed operations are domain commands, not generic crypto:
- `ISSUE_EXECUTION_PERMIT`: authority loads/validates the canonical contract and capability/policy records itself; caller cannot supply a verdict.
- `ATTEST_EXECUTION_PERMIT`: authority verifies the persisted permit and issuer authorization, then signs the canonical permit binding.
- `ATTEST_EVIDENCE`: authority validates evidence provenance and permitted level transition before signing.
- `AUTHORIZE_EFFECT`: authority validates effect type, actor, contract, permit, and current lifecycle state.
- `AUTHORIZE_RETRY`: authority validates Gateway receipt, exact prior attempt/fence, issuer decision, nonce, and one-time consumption before issuing a retry permit.
- `VERIFY_* `: verification can be performed by public-key-only verifier code; it must not call back into a private-key API.

Every response binds protocol version, operation, request ID, issuer/key ID, subject digest, policy digest, issued-at/expiry, and a unique attestation ID where applicable. Canonicalization rules must be shared and versioned.

## 4. Cryptography and key custody

- Use Ed25519 for new authority attestations. Private keys remain readable only by the authority UID (or a stronger OS keystore/HSM boundary); verifier processes receive pinned public keys only.
- Key IDs are derived from public-key bytes and pinned by deployment policy. Unknown keys and algorithm downgrade are rejected.
- Key rotation requires an explicit trust-store transition with overlap policy and audit record; no implicit environment-based key discovery.
- No HMAC compatibility fallback for authority decisions. Existing HMAC records may be read only under an explicitly time-bounded migration verifier, never accepted as fresh production authority.
- The service must not expose private-key bytes, signing handles, or secrets in IPC, logs, exceptions, crash dumps, or diagnostic endpoints.

## 5. Durable state and replay safety

Authority-owned state must include request IDs, permit IDs, nonce/consumption state, issuer decisions, key IDs, policy digests, and audit events. Mutating operations must be idempotent for exact request replay and reject same-ID/different-content replay. The service must recover its journal before accepting requests. A crash after commit but before response must return the same result on exact replay; it must never mint a second authorization.

The worker must not be able to write the authority state tree, replace policy files, alter the trust store, or change service startup configuration.

## 6. Required migration inventory

The following existing modules are in scope and must not retain worker-accessible signing secrets after cutover:

| Module | Existing concern | Required destination |
|---|---|---|
| `core/authority.py` | Legacy HMAC API removed on WIP; caller still persists contract/permit before IPC attestation | Service-owned contract/permit creation and durable commit over domain IPC |
| `core/attestation.py` | Legacy HMAC API disabled on WIP | Ed25519 domain attestation + public verifier; retain only explicit disabled compatibility surface |
| `core/evidence.py` | `attest_evidence(record, secret)` | Authority evidence-attestation command |
| `core/evidence_gate.py` | Secret kwarg/environment fallback | Public-key-only verification |
| `core/effect_authority.py` | In-process authorization; keyring returns secrets | Authority effect/retry commands |
| `core/gateway_effect_adapter.py` | Receives attestation/issuer secrets | Signed domain request/response only |
| `core/provider_authority.py` | Provider signer retains HMAC secret in object | Separate provider signer boundary and pinned public verifier |
| `core/artifact_attestation.py` | Caller-supplied HMAC secret | Authority artifact-attestation command |
| `core/gateway_retry_permit.py` | Signer object holds private key in caller process | Authority-only retry permit issuance |
| `core/absorption_authority.py` | Caller supplies approval private key | Confirm separate governance custody; no worker-visible private key |

No module is considered migrated merely because its algorithm changes. Call sites, constructors, tests, environment variables, fixtures, CLI entry points, and deployment manifests must all be included.

## 7. Migration sequence

1. **Inventory and freeze:** enumerate every signer, verifier, secret/key source, call site, environment variable, test fixture, process entry point, and deployment owner. Preserve current reproducer tests as negative security tests.
2. **Service foundation:** implement the authority daemon, peer-credential IPC, strict protocol parser, key custody, health/readiness semantics, durable request ledger, and public-key verifier.
3. **Execution authority cutover:** migrate contract/permit persistence and authorization. Remove worker-facing raw-secret APIs and environment fallbacks.
4. **Evidence/effect cutover:** migrate evidence, effect, provider receipt, artifact, and retry issuance; verify every path uses the intended authority boundary.
5. **Deployment boundary:** install service and key material under distinct UID and protected paths; prove worker cannot read key, write state/policy, impersonate authority, ptrace/service-control authority, or replace IPC endpoints.
6. **Adversarial validation:** rerun N1-N11 and Pi-A4b from a compromised worker process, plus restart/crash/replay/concurrency tests and Gateway reconciliation tests.
7. **Cutover:** disable legacy HMAC authority acceptance and raw-secret APIs only after all callers and deployments have migrated. No dual-mode silent fallback.

## 8. Mandatory acceptance evidence

R5b remains **BLOCKED** until all of the following are demonstrated on the actual deployment target:

- Authority and worker have distinct UIDs and process boundaries; peer credentials are checked on every connection.
- Worker cannot read signing keys, write authority state/policy/trust-store, replace service binary/config/socket, ptrace authority, or signal/control the service.
- Worker-controlled environment, monkeypatches, import replacement, clock rollback, and filesystem substitutions cannot alter authority decisions.
- No signing secret/private-key object crosses the IPC or worker API boundary.
- Public-key verification works independently without private-key access.
- All in-scope call sites are migrated; no legacy environment/kwargs signing path remains reachable in production.
- Exact request replay is idempotent; altered replay is rejected; nonce/permit consumption survives restart.
- Crash injection around every durable transition yields either committed-and-replayable or not-committed; never ambiguous success.
- N1-N11 and Pi-A4b fail to reproduce their prior unauthorized outcomes from the worker boundary.
- Gateway ambiguous outcomes remain UNKNOWN; no retry or promotion without authenticated receipt and durable reconciliation.
- Test reports identify exact commit, runtime UID, service UID, policy/key IDs, test commands, and raw results.

## 9. Explicit non-goals

- Do not treat CI green, daemon health, key-file mode checks, or a passing in-process unit test as proof of isolation.
- Do not claim a separate process is independent unless OS permissions and deployment controls prove the boundary.
- Do not automatically promote old HMAC attestations to Ed25519 trust.
- Do not merge, deploy, rotate production keys, or change main as part of this WIP migration.

## 10. Current implementation status

The WIP cutover has removed the legacy HMAC permit-attestation API and unused legacy attestation loader from `core/authority.py`, disabled the old `core/attestation.py` API, and disabled the obsolete single-shot `scripts/ci_repair_apply.py` entrypoint. The product crash/recovery harness now performs the same authority preflight before creating temporary state, and its workflow gates that job until the service-owned state boundary is deployed. The active multi-attempt CI repair caller no longer reads `AIOS_AUTHORITY_ATTESTATION_SECRET`; its workflow no longer injects that secret and now has a root preflight job that blocks the campaign before any TRY/provider side effect. The caller itself requires a live, protected, distinct-UID authority socket and pinned Ed25519 public key when that gate is eventually replaced by a real deployment. This is not a completed deployment: `persist_permit()` still persists the contract/permit in the caller process before requesting service attestation, while `run_server()` requires the shared state directory to be authority-UID-owned. The current repair workflow creates that directory as the runner and does not launch/provision the service. This ownership/IPC mismatch must be resolved by moving contract/permit creation and commit behind the authority service, then tested with distinct UIDs on the actual target. Evidence/effect/provider/artifact/retry signing migrations remain separate later work. Therefore Round 1 remains **BLOCKED** and R5b remains **NOT PROMOTABLE**.
