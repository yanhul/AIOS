# DR-RESET v1 — B0/B1 reference baseline

Status: **model-free development reference, not a production replacement**.
This documents B0/B1; [B2 recovery and verifier](B2-RECOVERY.md) supersedes the fixture schema and extends the same six layers without changing legacy production paths.
Base: `e0eabdd148012f74e206dbfd948b66304de4d4f1`. Legacy paths remain unchanged.
The vNext API is opt-in, uses a new versioned database, and cannot dispatch
legacy adapters, models, Git, network, shell or other external operations.

## Six layers (unchanged)

| Layer | Owner | B1 implementation / later migration |
|---|---|---|
| L6 | Authority & evidence: contract, permit, revocation, acceptance | `core/vnext_authority.py` |
| L5 | Durable facts, events, atomic mutation; no execution dependency | `core/vnext_ledger.py` |
| L4 | Graph orchestrator | Later: consume events and request claims. |
| L3 | Bounded loop controller | Later: request actions and submit observations, never self-accept. |
| L2 | Harness adapter / broker ingress | `core/vnext_endpoint.py`, `core/vnext_broker.py` |
| L1 | Model & tools | One deliberately synthetic counter insert; no external provider. |

This is a logical ownership map, not six processes. L6 validates authorization
and commands L5; the L2 endpoint only routes signed messages. L5 is not a
scheduler or a policy engine. AIOS remains headless and independent.
External coding workers, UIs, oracle implementations and media/desktop tools are
replaceable adapters, not new layers or independent sources of authority.

## ADRs and trust model

1. One new SQLite WAL transactional ledger. UNIQUE effect ID, immutable contract
   and permit digest, permanent revocation tombstones, append-only events.
   Claim creation and observation commit each have all-or-nothing semantics.
   Database durability alone is not rollback resistance.
2. Trusted service config pins six distinct roles and distinct Ed25519 public
   keys: single service owner, issuer, worker, broker, oracle, witness; multiple
   workers may exist. Owner binds the particular tenant/project/mission/node,
   worker, issuer, exact source, capability manifest, policy, target, action,
   limits and expiry. No actor name or caller-supplied Python adapter is
   sufficient. Service owner is global in this reference, not tenant-admin RBAC.
3. Unique logical effect corresponds to tenant/project/mission/node/capability/
   target/action, not an arbitrary caller ID. Only attempt 1/no retries in B1.
   Conflicting contract or permit for the same logical effect is denied.
   Authenticated worker claim commits intent only; authenticated broker send
   rechecks current local authority and a live challenge-bound W checkpoint.
4. Permit and issuer revocation are separate monotone domains. A signed
   negative from owner or W is effective when received and committed; no fresh
   ACTIVE proof is needed for negatives. A trusted negative cancels CLAIMED
   effects. W outage, stale/future/mismatched ACTIVE or epoch change denies
   new claim/send. No automatic reactivation. Keys and epochs fixed at 1 for B1;
   rotation, signed lifecycle restoration, production W, split-view and
   concealed/undelivered revocation remain B2/B5 requirements.
5. The fixture effect is **the unique counter row insertion committed in the
   same transaction as OBSERVED and its receipt/event**. It has no out-of-DB
   side effect. Revoke and fixture send serialize via BEGIN IMMEDIATE on the same
   ledger. A W change not yet delivered is not magically observed; the live
   challenge closes cached checkpoint replay, not global instantaneous
   revocation across networks. Do not apply this local atomicity proof to real
   providers. In B2, distinguish SEND_GATE/SUBMITTING/UNKNOWN/RECONCILING;
   use a cooperative receiver fence or block nonconforming capability.
6. Observation alone never grants PASS. Model-free oracle is separately keyed,
   checks the actual fixture through an independent read-only SQL connection,
   and signs exact effect, receipt hash, evidence hash and decision. Kernel
   checks against durable facts. Terminal is immutable and idempotent. This is
   not F7 or real external test-harness independence; F7 remains fail-closed.
7. Strict budget: fixed capability only, zero integer USD, one attempt, no
   caller-supplied tool selection, no fallback. Memory is not authority;
   projection/migration is deferred to B4.

## State machine and data model

```
signed contract + signed permit + fresh W
  -> CLAIMED (one effect/attempt, no send)
    -> CANCELLED_BEFORE_SEND (trusted revoke)
    -> OBSERVED (atomic fixture effect + receipt + event)
      -> TERMINAL (independent signed decision bound to existing evidence)
```

Expired or unavailable authority before the fixture commit produces a denial,
not PASS. Observed/terminal effects can be queried/replayed idempotently by the
authenticated broker without another effect. Denied requests are not claim
creation. For B1 there is no grace period, external retry or resume submission.
The B2 state machine expands this reference; external effects must remain
disabled until UNKNOWN recovery and independent verification are qualified.

Versioned API: `contracts/vnext/messages.schema.json`. Canonical JSON is Python
JSON sorted keys, compact separators, ASCII escaping, no nonfinite values.
Signature is Ed25519 over canonical UTF-8 `{version,kind,signer,body}`.
All IDs and SHA256 fields are constrained. Strict JSON endpoint rejects duplicate
keys and oversized requests, routes only listed request kinds; signatures are
checked against fixed role keys. Contract and permit content survive restart in
the trusted ledger. B2 will persist full signature/witness provenance and
introduce validated migrations and receipts for external effects.

## Principal and deployment limits

The B1 API and broker run in a trusted service address space; this is a
**synthetic reference**. A Python import boundary is not an OS security
boundary. Direct DB access, trusted configuration/witness/clock replacement,
same-UID rollback and arbitrary code in the trusted service are outside the B1
model. A dedicated private directory (DB mode 0600) is required; symlinks and
legacy schema opens are rejected. No production socket, keys, external provider,
or privileged deployment is installed. The independent oracle and W keys in
test fixtures are generated only for tests; distinct test keys do not establish
real independent custody. TTL is fixture-only 1–30 seconds, default 5, no
production TTL chosen. No external calls or publication capability are wired.

## Migration path / gates

| Batch | Scope | Required evidence |
|---|---|---|
| B0/B1 | Contract, role matrix, fixture API, transactional effect and independent typed decision | G0 design and G1 fixture gate; original regression and independent variants |
| B2 | durable recovery, signed witness/lifecycle, external verifier and receipt reconciliation | crash / disk / lost receipts; no replay; real independent positive and negative oracle |
| B3 | strict free-only coding adapter & headless mission integration | synthetic coding mission, immutable output, no unapproved external effects |
| B4 | legacy workload/adapter/memory and domain migration | all effects route through the same authorized boundary; old histories read-only |
| B5 | real separate UID/process, service/backup/recovery/host checks | independent custody, enforced isolation, exact source and CI; no automatic deployment |

Legacy code is **not** made safe by this slice. It must not be exposed as a
vNext effect route. No old path imports vNext or inherits its authority.
New ingress refuses unknown operations. Existing deployment and production
status remain HOLD. B2 must not pretend the fixture receipt or local database
can prove an external API's exactly-once behavior.

## Regression matrix

| Finding | Actual B1 test | Closure scope |
|---|---|---|
| A4 | concurrent independently opened SQLite connections, real single fixture row plus one OBSERVED event | model-free |
| R-b | wrong worker, unauthorized role, arbitrary adapter field, mismatched signed body/manifest, logical collision | synthetic registered capability only |
| F2-1/F2-2/R-a/BRIDGE | revoke before claim; revoke after committed claim before broker release; revoke after actual fixture commit; legacy/submit requests denied | local transaction, no live provider |
| F2-3 | restore database snapshot with missing revoke; fake live W refuses and persists negative; challenge replay and W outage/future/stale tests | fixture rollback domain only, production B2/B5 open |
| TERM/EVID | no observed effect, wrong evidence, forged role can't finalize; genuine typed decision positive | fixture only, real oracle B2 |
| LEGACY/MEM/F7 | unknown ingress kinds denied and original paths unchanged | full migration and external oracle still open |

Run `python -m pytest -q tests/dr_reset` and the existing strict six-layer
architecture gate. The full suite must remain intact, and exact candidate CI
must be checked. Do not weaken existing tests or treat CI as production proof.
