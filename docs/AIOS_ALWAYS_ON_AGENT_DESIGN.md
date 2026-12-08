# AIOS Always-On Agent Architecture (WIP)

Status: DESIGN / NOT IMPLEMENTED / NOT AUTHORIZED FOR PRODUCTION

Branch: `wip/aios-always-on`

Reference: Anthropic, "Building always-on agents" (2026-11-13),
https://claude.com/fr/resources/articles/building-always-on-agents

This document adapts the event-driven lifecycle described by Anthropic to
AIOS's existing authority, evidence, durable-state, and six-layer contracts.
It is not an adoption of Claude APIs or Claude Managed Agents. Execution
provider selection remains an AIOS deployment decision (currently Gemini
where configured).

## 1. Objective

Make AIOS capable of resuming bounded work across independent runs without
requiring a continuously running model process. The system sleeps while idle,
wakes on durable events or due timers, performs one governed run, persists
its outcome, and returns to idle.

"Always-on" describes service availability, not an indefinitely executing
agent loop. Every run remains bounded by immutable policy, budget, lease,
authority, and terminal conditions.

## 2. Non-negotiable invariants

1. The inbox/event ledger is the source of truth; notifications only wake
   workers and are never the only record of work.
2. Event delivery is at-least-once. Processing must be idempotent at the
   event/attempt boundary; do not claim exactly-once execution.
3. A worker must acquire a durable lease before processing. Expired leases
   are recoverable, but recovery must reconcile any in-flight external effect
   before considering a retry.
4. An ambiguous external effect remains UNKNOWN. Never replay it merely
   because a worker crashed or a lease expired.
5. Every retry is a new attempt with immutable lineage. No reuse of a prior
   attempt's receipt, result, or evaluation.
6. Agent memory is contextual data, not authority, evidence, or truth.
   Policy, permits, evidence, and terminal decisions remain outside agent
   control.
7. No event, timer, memory entry, model output, or outbox message can grant
   permission or promote a capability.
8. Missing, malformed, contradictory, stale, or unauthenticated evidence
   fails closed to BLOCKED or INCONCLUSIVE/UNKNOWN as specified by the
   governing contract; it never defaults to PASS.
9. The agent cannot edit policy, budgets, evidence requirements, acceptance
   predicates, permission rules, or terminal conditions.
10. No automatic push, merge, deploy, credential disclosure, or other
    externally visible side effect without a separately authorized permit.

## 3. Component mapping to AIOS

| Always-on primitive | AIOS ownership | Intended responsibility |
|---|---|---|
| Event inbox | L5 durable state + event ledger | Append events, deduplicate, claim, lease, record terminal handling |
| Scheduler/timers | L4 graph orchestrator + L5 timer records | Convert due timers into inbox events |
| Agent/session loop | L3 loop controller | One bounded run; observe, plan, act, verify, persist |
| Harness/worker | L2 harness adapter | Execute only permitted work in an isolated runtime |
| Model/tools | L1 | Reasoning and tool execution; no authority ownership |
| Permissions | L6 authority/evidence | Authorize each material effect; defer or block |
| Memory | L5 durable task state | Resume pointers, task progress, user instructions, prior notifications |
| Outbox | L5 durable delivery ledger + dispatcher | Persist messages before delivery; retry delivery idempotently |

This is an ownership mapping, not a claim that every component already exists.
Existing durable-loop and L5 facilities must be audited and reused rather than
duplicated.

## 4. Event inbox state machine

Proposed event states:

- PENDING: durably accepted and eligible for claim.
- CLAIMED: worker holds a valid lease.
- WAITING_APPROVAL: execution is deferred pending an authorized user decision.
- DONE: run completed and its terminal record is durable.
- BLOCKED: policy, authority, or evidence prevents execution.
- INCONCLUSIVE: the run cannot establish a reliable outcome.
- DEAD_LETTER: bounded delivery/processing policy exhausted; retained for
  operator review, never silently discarded.

Required event envelope fields (final schema subject to L5 audit):

- event_id (stable source identity or deterministic idempotency key)
- tenant/user scope and source identity
- event_type and schema_version
- received_at and optional source_occurred_at
- payload digest and durable payload reference
- correlation_id / task_id / session_id where applicable
- status, attempt_id, lease_owner, lease_expiry
- policy/contract reference and append-only transition history

Deduplication must be scoped by trusted source identity and source event ID.
Payload equality alone must not collapse distinct events. A reused event ID
with a different payload digest is a conflict and must be quarantined/blocked.

A worker must atomically claim one eligible event under a lease. A second
worker must not process the same active lease. Lease expiry permits recovery
only after inspecting the run and reconciling any in-flight effects.

## 5. Timers and scheduling

Timers are durable records, separate from ready-to-run inbox events.

Timer types:
- FOLLOW_UP: one-shot deadline created under an authorized task contract.
- SCHEDULE: recurring schedule with an explicit timezone and recurrence
  definition.

A scheduler claims due timers transactionally, records the firing identity,
and inserts a deterministic inbox event. Repeated scheduler passes must not
create duplicate events for the same timer occurrence. Recurrence advancement
and event insertion must be atomic or recoverably linked.

No timer may extend a task's budget, change policy, or authorize a side effect.
Missed schedules follow explicit catch-up policy; do not silently execute an
unbounded backlog.

## 6. Session and memory model

Durable task progress should store:
- task/contract reference and immutable policy digest;
- current lifecycle state and next safe checkpoint;
- completed step/attempt references;
- in-flight effect references requiring reconciliation;
- evidence and artifact references (not copied claims);
- unresolved questions and approval requests;
- last user-visible notification reference;
- bounded continuation budget and expiry.

Store only information needed to resume or avoid repeated communication.
Source-of-truth data remains in its owning subsystem; memory stores references
and digests. Treat retrieved external content as untrusted data.

A new run loads a small task index and the relevant task progress. It must not
trust model-generated summaries as substitutes for event history, receipts,
or immutable execution records.

## 7. Permission and deferred approval

Before every material tool/effect call:
1. resolve actor, task, capability, context, and current policy;
2. request/validate the required permit;
3. enforce scope, expiry, budget, and one-time use;
4. execute only through the authorized adapter;
5. persist the receipt and observation;
6. independently verify and reconcile before terminal transition.

If approval is required, persist a WAITING_APPROVAL request and end the run.
The user's response returns as a new inbox event bound to the exact request.
Timeout or cancellation must not be interpreted as approval.

Credentials stay outside model-visible memory and worker payloads. A narrow
credential broker/proxy may inject credentials only after policy authorization.

## 8. Outbox and delivery

The run writes a durable outbox record before delivery. Suggested states:
PENDING, DISPATCHING, DELIVERED, RETRYABLE_FAILURE, BLOCKED.

Each message carries a stable message_id, task/run reference, destination,
content digest, creation time, and delivery-attempt history. Delivery is
at-least-once unless the destination provides a verified idempotency contract.
Do not claim delivery from a successful enqueue. Do not repeat user messages
without checking the delivery ledger.

Only verified outcomes and explicit BLOCKED/INCONCLUSIVE notices should be
reported as such. A draft, plan, or unverified agent assertion must be labeled.

## 9. Failure Fingerprint + Targeted Test Runner

This is a parallel efficiency workstream and should be implemented before
broad always-on scheduling.

Pipeline:
1. Capture failure evidence: command, exit status, test node IDs, traceback,
   environment digest, commit, and relevant logs.
2. Normalize unstable values (temporary paths, line numbers where safe,
   random IDs) without erasing meaningful error identity.
3. Compute a versioned fingerprint from exception class, normalized stack,
   failing assertion signature, and subsystem ownership.
4. Cluster failures by fingerprint and identify likely shared root cause.
5. Select targeted tests from explicit test-to-module mappings and dependency
   metadata; record why each test was selected.
6. Run targeted tests in an isolated worktree/runtime with bounded time and
   resource budgets.
7. Run required neighboring regression tests after a targeted fix.
8. Run full regression when policy requires it; targeted green is not a
   substitute for required full-suite evidence.
9. Persist all commands, outputs, skips, deselections, environment identity,
   and test-result provenance.
10. Keep UNKNOWN/BLOCKED distinct from PASS. A missing runner, incomplete
    collection, skipped required test, or unavailable dependency cannot count
    as success.

The fingerprint is a routing hint, not proof of root cause. A human or
independent verifier must confirm root cause and closure criteria.

## 10. Rollout plan and gates

### A0 — Audit and contracts (current)
- Inventory L5 event/state stores, transaction boundaries, leases, and
  recovery behavior.
- Inventory existing L3 durable loop, continuation contracts, and resume
  validators.
- Inventory existing outbox/notification and scheduler facilities.
- Produce a gap matrix; no parallel store or schema until ownership is clear.

### A1 — Failure fingerprint + targeted runner
- Deterministic fingerprint schema and golden tests.
- Explicit test ownership/index; no guessed test selection.
- Reproducer, targeted test execution, and evidence artifact.
- Mutation tests for omitted failures, wrong clustering, false PASS, and
  incomplete test selection.

### A2 — Durable inbox MVP
- Append, deduplicate, claim, lease, recover, and terminalize.
- Crash injection at every persistence boundary.
- Concurrency tests proving one active lease per event.
- Duplicate delivery and payload-conflict tests.
- In-flight external effect recovery must reconcile before retry.

### A3 — Timers and resumable task memory
- One-shot timers first; recurring schedules only after idempotent firing.
- Restart/replay and missed-deadline tests.
- Verify policy digest and budget immutability across runs.

### A4 — Permission-aware outbox
- Deferred approval round-trip through inbox.
- Delivery retry/idempotency tests.
- No credentials in prompts, logs, memory, or worker environment.

### A5 — Shadow operation
- Read-only or no-side-effect tasks only.
- Compare expected and actual wakeups, event handling, resume, and delivery.
- No automatic provider side effects or production enablement.

Each phase ends in PASS, BLOCKED, or INCONCLUSIVE with retained evidence.
No phase is promoted because documentation exists or CI is green alone.

## 11. Required adversarial and crash tests

- Duplicate source event, same ID/same digest.
- Duplicate source event, same ID/different digest.
- Two workers racing to claim one event.
- Worker death before claim commit, after claim, during action, after receipt,
  before terminal persistence, and after terminal persistence.
- Lease expiry while an external effect is UNKNOWN.
- Replay after successful effect; assert no duplicate external effect.
- Timer firing race and scheduler restart.
- DST/timezone boundary and missed recurring schedule.
- Approval response for wrong request, expired request, duplicate response,
  and cancellation.
- Outbox crash before send, after send but before acknowledgement, and during
  retry.
- Memory corruption, stale policy digest, and cross-task/session leakage.
- Agent attempts to alter budget, authority, acceptance criteria, or evidence.
- Targeted test selection omits a required dependency or a second failure
  sharing the same root cause.
- A skipped or uncollected required test is never reported as PASS.

## 12. Definition of Done

The MVP is not complete until:
- event acceptance survives process restart;
- duplicate delivery is harmless and conflicting identity is blocked;
- concurrent workers cannot hold overlapping valid leases;
- expired leases recover without replaying ambiguous external effects;
- timer occurrences create one durable event each;
- task progress resumes from durable records, not model recollection;
- every action is authorized and receipt/evidence-bound;
- deferred approval resumes only the exact pending request;
- outbox delivery is recoverable and accurately reported;
- crash, concurrency, mutation, and adversarial tests pass in a declared
  environment;
- all required test evidence is retained and independently inspectable.

Production always-on enablement remains BLOCKED until the above evidence,
deployment isolation, operational ownership, and independent review exist.


## 13. Repository implementation map and current status (2026-12-08)

This section supersedes any assumption that the rollout phase is complete merely
because the earlier design items exist.

| Primitive | Existing AIOS component | Current boundary |
|---|---|---|
| Durable execution loop | `core/durable_loop.py`, `core/wal_state_store.py`, `core/durable_wal.py` | Durable run state and replay exist; not a general scheduler |
| CI event inbox | `core/ci_supervisor.py:DurableCIInbox` | WAL-backed idempotent receive and rebuildable event projections; no worker lease/claim |
| Continuation contract | `core/continue_contract.py` | Constrains legal next actions; grants no authority |
| Governed memory | `core/governed_memory.py` | Persisted under AIOS authority and evidence references; memory is not execution evidence |
| Worker lifecycle | `core/worker_lifecycle.py` | In-memory transition/checkpoint model; not a durable multi-worker lease manager |
| Runtime bridge | `core/durable_runtime.py`, `core/orchestrator.py` | Provider-neutral submit/resume/retry contract; no always-on dispatcher |
| Timers | `core/durable_timers.py` | WAL-backed one-shot scheduling, due queries, atomic claims/leases, completion/cancel; no background scheduler or worker dispatcher |
| Outbox | No durable approval-aware outbox found | NOT IMPLEMENTED |
| Failure fingerprint | `core/failure_fingerprint.py` | Deterministic log identity; routing hint only |
| Targeted-first tests | `core/targeted_test_selection.py`, `scripts/ci_repair_run_trusted_tests.py` | Targeted test first, mandatory full suite after targeted PASS; test execution still pending |

### Current phase status

- A0 audit/contracts: source inventory expanded; remaining lease/timer/outbox semantics are explicit gaps.
- A1 fingerprint/targeted runner: code and regression tests added; no test execution evidence yet.
- A2 inbox: durable deduplication, conflict detection, rerun identity and projection recovery added; worker event claims/leases, terminalization and crash/concurrency test execution remain open.
- A3 timers: one-shot WAL queue and claim/lease primitives implemented; scheduler, wake dispatcher, recurring timers and integration tests remain open.
- A4 outbox/deferred approval: not implemented.
- A5 shadow operation: not started.

The inbox uses `DurableTransitionLog.append_once` for cross-process idempotency.
The JSON event files are compatibility projections, not the source of truth.
A duplicate event with a different payload is rejected. GitHub `run_attempt`
is part of the event identity; the first attempt preserves the legacy ID.

Do not wire an event directly to a provider call. The next implementation
boundary is an atomic claim/lease transition with a compare-and-append operation
inside the WAL lock. A lease only arbitrates worker ownership; it cannot grant
a permit, authorize a provider effect, or make an UNKNOWN effect replayable.


### Timer implementation note

`DurableTransitionLog.append_if` provides a cross-process compare-and-append
boundary for trusted, bounded predicates. `DurableTimerQueue` uses it to
arbitrate one-shot claims. The queue does not run a background scheduler and
does not execute task effects. A reclaimed timer lease must inspect/reconcile
the task's AIOS effect ledger before any retry; lease expiry alone is not
evidence of non-submission.


### Governed policy propagation follow-up

Source audit found and patched a policy propagation gap in
`core/orchestrator.py`: the governed bridge now retains every caller-supplied
`LoopPolicy` control that is not authority-bound, including execution-receipt
requirements and validators, fix-plan gates, acceptance predicates,
continuation-contract projection, blocked continuation, and state-patch
validation. Contract-bound digest, terminal states, and resume reauthorization
remain owned by the orchestrator.

A regression test captures the effective policy and checks propagation of the
receipt, acceptance, continuation, state-patch, fix-plan, and blocked-continuation
controls. Source/test are committed; execution remains unverified because no
runner result is available.
