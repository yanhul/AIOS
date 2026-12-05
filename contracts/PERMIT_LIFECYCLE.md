# AIOS Permit Lifecycle / Revocation Contract v1

Status: NORMATIVE DESIGN CONTRACT

This document defines the lifecycle semantics of AIOS execution permits. It does not implement revocation and does not create a second authority plane.

## 1. Purpose

A permit proves that an authority decision was issued for a specific immutable contract, task, actor, capability set, effect set, budget, and policy. Cryptographic validity alone does not prove that the permit remains currently authorized.

AIOS therefore distinguishes:

- **integrity** — the permit is authentic and its immutable contents have not changed;
- **authorization status** — the permit is currently usable for a new governed effect attempt.

A valid permit MAY be revoked without becoming cryptographically invalid.

## 2. Ownership

| Concern | Owner | Rule |
|---|---|---|
| Permit issuance | AIOS authority boundary / authorized issuer | creates an immutable permit |
| Revocation decision | authority issuer / governing authority | decides whether an issued permit remains authorized |
| Revocation source of truth | AIOS Core authority state | durable, auditable current status |
| Authorization enforcement | AIOS Core | every consequential authorization MUST consult current status |
| Gateway enforcement | external-effect boundary | consumes AIOS authorization; MUST NOT create a second revocation authority |
| Contract epoch | AIOS contract authority | optional coarse-grained invalidation, not a substitute for per-permit revocation |

External authority may request or cause revocation, but the enforcement boundary remains AIOS Core.

## 3. Immutable permit identity

A permit is content-bound and immutable once persisted.

`permit_id` remains stable for the lifetime of the permit.

Revocation MUST NOT mutate the permit artifact itself. Revocation is a separate lifecycle record keyed by `permit_id`.

Therefore:

`permit artifact != permit lifecycle state`

A verifier MUST be able to distinguish an unchanged permit from its current authorization status.

## 4. Lifecycle states

The normative lifecycle is:

`ISSUED -> ACTIVE -> REVOKED`

Optional terminal state:

`ISSUED -> EXPIRED`
`ACTIVE -> EXPIRED`

Rules:

1. A newly persisted permit becomes `ACTIVE` only after successful authority validation.
2. `REVOKED` is terminal.
3. `EXPIRED` is terminal.
4. `REVOKED` and `EXPIRED` permits MUST NOT authorize a new effect attempt.
5. Revocation MUST NOT be represented by deleting the permit artifact.
6. Re-activation of a revoked or expired permit is forbidden. A new permit MUST be issued.

Until expiry semantics are implemented, `EXPIRED` is reserved and MUST NOT be inferred from timestamps that are not part of the authoritative contract.

## 5. Revocation record

The revocation state SHOULD be represented independently from the immutable permit artifact and MUST contain at least:

- `permit_id`
- `status`
- `revoked_at` when status is `REVOKED`
- `revoked_by` / authority identity
- `reason_code`
- `record_version` or monotonic lifecycle sequence
- provenance/evidence reference for the authority decision

The exact storage mechanism is an implementation detail, but updates MUST be atomic and durable.

## 6. Authorization rule

`authorize(contract_id, permit_id)` MUST establish all of the following before authorizing a new consequential effect:

1. canonical contract exists and is valid;
2. canonical permit exists and is valid;
3. permit is bound to the canonical contract;
4. capability/effect/policy constraints remain valid;
5. permit lifecycle status is `ACTIVE`;
6. if a contract epoch is used, the permit's epoch remains current;
7. the authorization decision is auditable.

A missing, malformed, contradictory, or unknown lifecycle record MUST fail closed.

## 7. Revocation timing

Revocation applies to **new authorization decisions** after the revocation becomes authoritative.

An already dispatched attempt is not retroactively transformed into `REVOKED` merely because its permit is later revoked. Its receipt MUST still be reconciled against the effect/attempt bindings and current governance rules.

A retry is a new authorization decision and therefore MUST re-check permit lifecycle status. A revoked permit MUST NOT cross the dispatch boundary for a retry.

## 8. Concurrency / race rule

The authority check and creation of a newly authorized dispatch decision MUST use a consistent lifecycle observation.

If revocation races with authorization, the implementation MUST provide a deterministic ordering point. It MUST NOT report authorization as successful after observing a committed revocation.

The implementation MAY use a transaction, monotonic authority sequence, or equivalent serialization mechanism.

## 9. Contract epoch

A contract epoch MAY be included as an additional invalidation mechanism:

`contract_id + authority_epoch`

An epoch change invalidates permits bound to prior epochs.

Epoch semantics are coarse-grained and MUST NOT be used to model selective per-permit revocation. If both mechanisms exist:

`permit_active AND permit_epoch == current_epoch`

are required for authorization.

Changing the immutable contract content still creates a new `contract_id`; epoch is therefore an authority-lifecycle primitive, not a replacement for contract identity.

## 10. Attestation interaction

Attestation proves the binding of the contract, permit, and issuer. It does not by itself prove that the permit is currently active.

Therefore:

`verify_attestation() == cryptographic/binding validity`

and

`authorize() == current authorization validity`

A revoked permit MUST fail authorization even if its attestation remains cryptographically valid.

## 11. Gateway interaction

The Gateway adapter MUST:

- receive an AIOS-authorized permit;
- preserve the authoritative `permit_id`;
- reject missing or inconsistent authority bindings;
- never mint, revoke, reactivate, or reinterpret permits;
- rely on AIOS Core for current authority status.

Gateway receipt/attempt state is independent from permit lifecycle state.

## 12. Audit requirements

Every lifecycle transition MUST be auditable with:

`permit_id -> previous_status -> new_status -> authority -> reason -> evidence/provenance -> lifecycle_sequence`

The audit record MUST be durable and must not overwrite the historical transition.

## 13. Failure semantics

The following conditions MUST fail closed for consequential authorization:

- unknown permit;
- malformed lifecycle record;
- missing lifecycle record when lifecycle enforcement is enabled;
- `REVOKED` permit;
- `EXPIRED` permit;
- lifecycle record contradicts authoritative permit identity;
- stale lifecycle sequence;
- stale contract epoch;
- unverifiable revocation authority/provenance.

These conditions MUST NOT be converted into successful authorization or silently downgraded to a workload-level `UNKNOWN`.

## 14. Non-goals

This contract does not define:

- a universal external identity system;
- a distributed consensus protocol;
- provider-specific gateway revocation;
- retroactive cancellation of already executed physical effects;
- automatic expiry until expiry fields and clock semantics are explicitly specified.

## 15. Required future implementation proof

Before declaring permit revocation implemented, AIOS MUST have tests demonstrating at least:

1. active permit authorizes;
2. revoked permit is rejected;
3. revoked permit cannot retry/redispatch;
4. valid attestation cannot bypass revocation;
5. revocation survives process restart;
6. revocation record cannot be silently replaced by an older state;
7. selective revocation of permit A does not revoke permit B;
8. contract-wide epoch invalidation rejects prior-epoch permits if epochs are implemented;
9. in-flight attempt semantics remain distinct from new authorization;
10. Gateway crossing cannot create or bypass lifecycle state.

## Gateway RetryPermit v5 (Gateway-backed effects only)

A Gateway-backed `UNKNOWN` effect cannot use the generic `retry_dispatch()` path. The only permitted transition is L6 `core.gateway_retry_authority.issue_gateway_retry_permit()` (fed by the L2 query `gateway_ticket_snapshot()`), followed by L2 `retry_gateway_effect()` and the atomic L6 mapping boundary `effect_authority.gateway_retry_dispatch()`.

Ownership: only L6 holds the issuer secret and the Ed25519 `GatewayRetryPermitSigner`. L2 and the mapping boundary accept only a public-key `GatewayRetryPermitVerifier` (`signer.verifier()`); passing a signer or any other object raises `TypeError`.

Validity: a permit is valid only while `issued_at - MAX_CLOCK_SKEW_SECONDS (30) <= now < expires_at`, with finite numeric timestamps, `expires_at > issued_at` and lifetime `<= MAX_PERMIT_TTL_SECONDS (300)`. The window is half-open: at `now == expires_at` the permit is already invalid. It is checked independently of the 900 s retry authorization:

1. L2 `retry_gateway_effect()` — advisory fail-fast check before the permit is sent to Gateway.
2. L6 `gateway_retry_dispatch()` — the one authoritative signature+window check, with the clock read *at mapping time* (`now = pinned.check(stored_permit)`). The same `now` is used for the retry-authorization check and `consumed_at`. L2 hands down no timestamp or clock, so Gateway/transport latency past `expires_at` is rejected.
3. Deadline guard `_expect_permit_unexpired` — re-reads only the clock under the L5 mutation lock immediately before the journal write and refuses if `now >= expires_at`.

Any refusal leaves the effect `UNKNOWN`, the retry authorization and the permit unconsumed; a replay of an expired permit is refused at step 1 before transport.

Residual race: after step 3 passes, the durable journal write/fsync/rename still takes time, so the commit can complete up to that duration after `expires_at`. Semantics: the permit was valid at the recorded decision instant (`consumed_at`) and at the start of the locked commit. This cannot be removed without a commit-time clock inside the journal protocol.

Clock: one process-wide authority clock, `gateway_retry_permit.DEFAULT_CLOCK` (a `NonDecreasingClock` over `time.time`), read through `authority_now()` for issuance (`issued_at`, `reconciled_at` when `now` is omitted) and for every validity decision. No API takes a `now` or `clock` for validity (`check()`, `verify()`, `retry_gateway_effect()`, `gateway_retry_dispatch()`, `GatewayRetryPermitVerifier(...)`). L6 accepts only the exact `GatewayRetryPermitVerifier` type and rebuilds it from `public_key_hex`/`key_id`, so subclasses or overridden instance methods do not take part. Tests replace the clock with `monkeypatch.setattr(gateway_retry_permit, "DEFAULT_CLOCK", NonDecreasingClock(fake))`; `authority_now()` refuses any replacement that is not a `NonDecreasingClock`. In-process code can still rebind module globals; that is not a security boundary.

Clock model: permit timestamps are wall-clock epoch seconds, so a monotonic clock cannot be compared with them. `NonDecreasingClock` is a wall clock with a process-local high-water mark, updated under a lock (concurrent callers never observe a decrease). Rollback inside a process cannot revive a permit; rollback across a restart is NOT covered (high-water not persisted). A forward jump is honoured and sticks until the wall clock catches up: permits look expired and newly issued ones are refused (fail closed, availability loss). A failing source or a non-finite/non-numeric value raises `GatewayRetryPermitInvalid` (verify → `False`) and leaves the high-water unchanged.

Not covered here (BLOCKED with the trust model, F-03/F-04): the verifier public key is still supplied by the caller rather than pinned in deployment configuration.

Migration (breaking): `prepare_gateway_retry_permit(transport, ticket=..., ...)` was removed from `core.gateway_effect_adapter`. Call `issue_gateway_retry_permit(ticket_state=gateway_ticket_snapshot(transport, ticket), ticket=..., ...)`. Issuance refusals now raise `GatewayRetryPermitError` (not a `GatewayTransportError` subclass); a missing ticket in Gateway status still raises `GatewayTransportError`. `retry_gateway_effect(..., signer=..., now=...)` and `gateway_retry_dispatch(..., signer=..., now=...)` became `verifier=` with no `now` parameter; there is no time injection in the API (see Clock above). No in-repository production caller used the removed API.

The preparation step requires: (1) a pre-POST persisted TRY request binding on the current attempt; (2) a valid HMAC-signed TRY operation receipt matching request ID, digest, repository, target SHA and attempt; (3) the receipt's exact `FAILED / NOT_SUBMITTED` classification, currently limited to local provider configuration preflight failures; (4) the exact prior Gateway attempt/fence/receipt digest from Gateway's durable status; and (5) a separate issuer approval from the deployment-pinned retry issuer keyring. `UNKNOWN`, provider HTTP failures, timeouts, `COMPLETED`, and malformed receipts cannot produce a permit.

AIOS persists reconciliation evidence and an Ed25519-signed `AIOS_GATEWAY_RETRY_PERMIT_V1` before sending it to Gateway. The permit is one-use and binds both the previous attempt and the exact next Gateway attempt/fence. Gateway verifies with public keys only, consumes the nonce atomically, and returns an executable attempt only on first use. AIOS then re-verifies the permit, evidence digest, issuer authorization and Gateway response before atomically recording `DISPATCHED` with the new attempt/fence.

A replay after Gateway allocation is always non-executable. If Gateway committed the attempt but AIOS did not persist the mapping, the adapter leaves AIOS `UNKNOWN` and blocks execution; it does not infer success, issue another attempt, or spend another permit. If AIOS already persisted `DISPATCHED`, resume must reconcile the provider attempt and must not invoke it again.
