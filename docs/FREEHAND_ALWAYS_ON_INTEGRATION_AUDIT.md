# FreeHand + Always-On Integration Audit

Status: WIP / DESIGN AND SOURCE AUDIT ONLY / NOT RUNTIME-IMPLEMENTED
Audit date: 2026-12-08
Target branch: `wip/aios-freehand-always-on`
Upstream: https://github.com/microsoft/FreeHand
AIOS baseline: `main` was read for the documented architecture and durable-loop reference.
Related design: `docs/AIOS_ALWAYS_ON_AGENT_DESIGN.md`

## 1. Decision

Adopt FreeHand as an optional model-facing execution harness behind an AIOS-owned L2 adapter. Adopt the event-driven, sleep/wake lifecycle pattern as an AIOS L4/L5 concern. Keep AIOS L6 as the only authority, evidence, reconciliation, and promotion plane.

This is an integration, not a replacement of AIOS's loop, event ledger, policy, or worker isolation. Do not fork FreeHand or copy its source into AIOS. Pin an upstream release/commit and package hash before any runtime deployment.

## 2. Source audit findings

The following upstream files were read from the Microsoft FreeHand repository:

- `README.md`: describes FreeHand as an alpha harness with one bash tool, model-managed context, session resume, and runtime metering. It explicitly says FreeHand has no sandbox and commands run with the invoking user's permissions.
- `docs/security.md`: commands can read/write all files available to the account, use the network and credentials; repository instructions and tool output are untrusted; session files are plain text; the pre-bash hook can refuse commands but is not a security boundary.
- `docs/container.md`: recommends placing FreeHand itself in a container/VM, mounting only the project and a dedicated FreeHand home. The documented container still has network access; project contents can be sent to the model. It warns against mounting home, SSH, Docker socket, or SSH-agent sockets.
- `docs/usage.md`: supports headless `freehand -p`, continuation `-c`, and multiple provider choices.
- `docs/config.md`: supports `openai-chat`, endpoint/key configuration, command timeout and retry settings.
- `docs/acp.md`: ACP has no permission-request mechanism; commands still run through FreeHand's bash tool.
- `src/freehand/runtime/agent.py`: runtime is a ReAct loop with a session directory containing task, transcript, journal/logs, outputs and state; it edits its own transcript.
- `src/freehand/runtime/providers.py`: provider protocol layer supports OpenAI-compatible Chat Completions; Anthropic SDK is lazy-loaded for the Anthropic provider.
- `src/freehand/prompt.md`: the model is explicitly given control over bash and context management; this is not an authorization policy.
- `src/freehand/cli.py`: provider presets include Gemini through the Chat Completions provider family; the Gemini service preset uses `GEMINI_API_KEY`. Vertex is also listed as a separate Google-authenticated option.

Source links:
- https://github.com/microsoft/FreeHand/blob/main/README.md
- https://github.com/microsoft/FreeHand/blob/main/docs/security.md
- https://github.com/microsoft/FreeHand/blob/main/docs/container.md
- https://github.com/microsoft/FreeHand/blob/main/docs/usage.md
- https://github.com/microsoft/FreeHand/blob/main/docs/config.md
- https://github.com/microsoft/FreeHand/blob/main/docs/acp.md
- https://github.com/microsoft/FreeHand/blob/main/src/freehand/runtime/agent.py
- https://github.com/microsoft/FreeHand/blob/main/src/freehand/runtime/providers.py
- https://github.com/microsoft/FreeHand/blob/main/src/freehand/prompt.md
- https://github.com/microsoft/FreeHand/blob/main/src/freehand/cli.py

The source was inspected on upstream `main`; this audit does not claim a pinned upstream commit, a reproducible package build, or a runtime test.

## 3. Integration boundary

### L1 — Model

- Gemini remains the only enabled execution provider for this integration.
- Use FreeHand's Gemini Chat Completions preset or a verified AIOS Gemini gateway endpoint.
- No Claude API, Claude Managed Agents, DeepSeek API, or secondary model fallback.
- Provider identity, exact model ID, endpoint identity, and adapter version must be recorded in the attempt provenance.
- A model name returned by discovery is not proof that inference is supported; run a non-sensitive provider conformance check before workload use.

### L2 — FreeHand adapter and isolated worker

AIOS owns the adapter and the isolation boundary. FreeHand is an untrusted workload process.

The adapter must:
1. receive an immutable task/attempt contract from L3/L6;
2. create a fresh isolated worktree for that attempt;
3. mount only that worktree and a dedicated, scoped FreeHand session home;
4. run FreeHand as a dedicated unprivileged UID;
5. pass only the Gemini credential through a narrow secret injection mechanism;
6. exclude signer, authority, evidence-signing, GitHub, GitLab, SSH, cloud, and host credentials;
7. apply filesystem, process, memory, CPU, wall-clock, output-size, token/cost and retry limits outside the model;
8. apply egress policy that allows only the configured Gemini endpoint and explicitly required package sources during a separately authorized setup phase;
9. capture stdout, stderr, exit status, process identity, environment digest, command trace, output digests and worktree diff;
10. terminate the entire process group/container on cancellation or budget exhaustion;
11. return an untrusted execution result; never mark it PASS or VERIFIED.

A FreeHand `pre_bash` hook is defense-in-depth only. It is not the enforcement point. ACP permission prompts are not available and must not be assumed.

### L3 — Loop controller

AIOS L3 remains the owner of Plan -> Execute -> Observe -> Verify and bounded retry/resume. FreeHand's internal ReAct loop is nested inside one bounded AIOS attempt. FreeHand must not own AIOS task lifecycle or terminal states.

Failure Fingerprint and Targeted Test Runner are AIOS-controlled stages around the harness:
- capture and normalize failure observations;
- compute a versioned fingerprint;
- select tests only from explicit ownership/dependency metadata;
- record selection rationale and omitted/unknown coverage;
- execute targeted tests in a separate bounded attempt;
- require policy-defined regression tests after a patch;
- preserve every retry as a new attempt with new IDs.

A fingerprint is a routing hint, not proof of root cause. Missing test ownership or uncertain dependency coverage must widen the test selection or produce INCONCLUSIVE; it must not silently omit tests.

### L4 — Orchestrator

L4 may dispatch a worker only after L6 authorization and a durable L5 claim/lease. L4 handles wakeups, due timers, worker routing and outbox dispatch. It cannot turn a timer or notification into a permit.

Prefer provider/job completion events over LLM polling. If no event API exists, use bounded external backoff and a hard deadline; never use model turns as a polling clock.

### L5 — Durable state and event ledger

AIOS already documents deterministic event IDs and atomic entity+event commit/recovery in its M1.5 foundation, and a governed durable loop in `core/durable_loop.py`. Therefore:

- Audit and reuse the existing state/event mutation boundary first.
- Do not create a parallel inbox database, event-ID namespace, or second durable loop before proving a concrete gap.
- Add inbox states, leases, timer occurrences, task checkpoints and outbox records only through the existing validated mutation boundary or a separately reviewed extension to it.
- Keep working memory separate from append-only evidence/history.
- Memory stores references/digests and resume hints; it is not evidence, receipt, permit, or authority.
- A session transcript is untrusted model context, not the durable task record.
- Persist attempt ID, effect ID, provider job/session ID, worktree/commit identity, policy digest, lease, deadline, budget and evidence references.

Lease expiry does not authorize replay of an ambiguous effect. Reconcile first; if effect status cannot be established, remain UNKNOWN/INCONCLUSIVE.

### L6 — Authority and evidence

- L6 issues narrowly scoped permits and controls terminal decisions.
- The model cannot edit policy, acceptance predicates, evidence requirements, budgets, authority state or terminal conditions.
- FreeHand's exit code, final answer, transcript, test summary or claimed diff is not sufficient evidence for PASS.
- Independent verification must inspect the actual worktree, test artifacts and provenance, and bind to exact effect/attempt/receipt IDs.
- Promotion eligibility is computed only after evidence verification and reconciliation.
- Push, PR creation, merge, deployment, signer use and policy modification remain outside this integration and require their own explicit authorization.

## 4. Provider and credential policy

FreeHand's CLI source has a Gemini service preset backed by the Chat Completions provider family and `GEMINI_API_KEY`; the usage docs also describe OpenAI-compatible endpoints. This supports a Gemini-only integration path, subject to live conformance testing against the actual configured Gemini endpoint.

Credential handling:
- Inject one narrowly scoped Gemini credential only.
- Do not put credentials in prompts, task files, environment dumps, shell history, transcripts, artifacts or logs.
- Do not mount `~/.ssh`, host home, Docker socket, SSH-agent socket, Git credential store or cloud CLI configuration.
- Use a dedicated `FREEHAND_HOME` volume with restrictive permissions and a retention/erasure policy.
- Treat FreeHand session files and outputs as sensitive because they can contain source code, tool output and accidental secrets.
- Do not reuse a FreeHand home across tenants or unrelated tasks.

## 5. Instabox deployment gate

Prior context indicates Instabox has limited namespace/cgroup capabilities and has previously denied user-created cgroups and direct unshare operations. This is not enough to conclude that the proposed FreeHand isolation is available.

Before installing or executing FreeHand, run a read-only capability probe in the intended Instabox worker:
- effective UID/GID and capabilities;
- Docker/Podman availability and daemon/socket access;
- rootless container availability;
- user/mount/pid/network namespace behavior;
- cgroup v2 delegation and resource-limit enforcement;
- read-only root filesystem and mount isolation;
- outbound network allowlist enforcement;
- ability to run as a dedicated non-root UID;
- process-tree termination and cleanup after forced worker death.

If any mandatory isolation or resource-control property is unavailable, FreeHand execution is BLOCKED on that worker. Do not fall back to running FreeHand directly on the host. Do not spend time retrying unsupported privilege operations without new environment evidence.

## 6. Phased implementation

### P0 — Source pin, adapter contract and sandbox proof (current)

- Record upstream release/commit and package hash.
- Add AIOS adapter interface and a non-executing contract test first.
- Prove the Instabox isolation boundary with capability probes.
- Prove Gemini-only inference with a harmless, non-sensitive request.
- Prove no host credentials or signer material are visible to the worker.
- Prove command, filesystem, network, resource and wall-clock limits are enforced externally.
- No unattended source mutation, commit, push or PR creation.

Exit: independently inspectable sandbox and provider evidence; otherwise BLOCKED.

### P1 — Always-on lifecycle MVP

- Reuse existing AIOS event/state mutation boundary.
- Durable event intake, dedupe, claim and lease.
- Worker wake/suspend/resume.
- Durable task checkpoint and exact attempt lineage.
- One-shot timers before recurring schedules.
- Durable outbox with delivery-attempt history.
- Crash injection at every state/effect boundary.
- No duplicate external effects after replay.

Exit: crash/concurrency/replay tests and evidence; no promotion based on documentation or CI status alone.

### P2 — Autonomous repair workload

- Failure fingerprint schema and golden corpus.
- Explicit test ownership map and dependency expansion.
- Targeted test runner with bounded resources.
- FreeHand/Gemini patch attempt in disposable worktree.
- Independent diff review, targeted tests, required regression and mutation tests.
- Preserve negative/unknown results.

Exit: measured benchmark against the existing harness on the same frozen issue set and environment.

### P3 — Authority integration and shadow mode

- Exact evidence binding and independent verification.
- Permit enforcement for each material effect.
- Reconciliation and terminal decision by L6.
- Shadow operation on read-only/no-side-effect tasks first.
- Human approval for any external side effect.

Production enablement remains BLOCKED until all gates pass.

## 7. Benchmark protocol

Compare baseline AIOS harness and FreeHand adapter using the same frozen issue/test corpus, commit snapshots, Gemini model/endpoint, prompts/task contracts, resource limits and network policy.

Report raw per-task records, not only averages:
- time-to-first-valid-patch and time-to-verified-fix;
- first-attempt verified success;
- targeted tests selected/run and required regression coverage;
- regression introduced;
- crash recovery outcome;
- token usage and provider cost where actual usage is available;
- worker CPU/memory/wall time;
- retries and model calls;
- false PASS (must be zero in the conformance corpus).

Do not infer speed or cost improvements from FreeHand's upstream benchmark. AIOS results must be measured locally. Do not invent unavailable cost/usage data.

## 8. Current status

- FreeHand source/security/provider docs: READ.
- FreeHand Gemini provider path: SOURCE-CONFIRMED, runtime not yet tested.
- FreeHand isolation: NOT PROVEN in Instabox.
- AIOS durable-loop and M1.5 state/event foundations: DOCUMENTED; exact inbox/lease implementation still requires source-level inventory.
- Adapter runtime code: NOT IMPLEMENTED.
- Integration tests: NOT RUN.
- F7 workload: candidate only; existing F7 blockers remain separate and unchanged.
- Production always-on: BLOCKED.

No claim of PASS is made by this document.


## 10. Follow-up source audit and implementation progress (2026-12-08)

A deeper inspection of the existing repair path found that AIOS already has:
- `core/repair_agent.py` and `core/agent_repair_worker.py` for bounded repair proposals and AIOS-authorized patch application;
- `scripts/ci_repair_propose.py` for failure-log context assembly;
- `scripts/ci_repair_run_trusted_tests.py` for isolated full-suite execution;
- `core/repair_reconcile.py` and `scripts/ci_repair_reconcile.py` for patch/receipt/test reconciliation.

This means a second autonomous repair loop would duplicate existing ownership and is not proposed.

### Implemented on this WIP branch

- Added `core/failure_fingerprint.py`. It deterministically extracts pytest failed node IDs, observed exception type names, and `core/` or `scripts/` source paths, then computes a SHA-256 fingerprint over those normalized observations. It preserves a separate raw-log digest.
- Updated `scripts/ci_repair_propose.py` to attach the AIOS-derived fingerprint to the provider request context. If no pytest node ID is recognized, status is `UNKNOWN`; no synthetic failure identity is invented.
- Corrected a command identity mismatch: the trusted-test runner recorded `sys.executable -m pytest -q`, while `core/repair_reconcile.py` accepts only the canonical argv `python -m pytest -q`. The runner now executes and records the same AIOS-owned argv constant, and a regression test locks this contract.

### Still not implemented / not verified

- Failure fingerprint is currently a routing/indexing hint only. It does not prove reproduction, select tests, establish dependency coverage, or authorize a repair.
- Targeted test selection is not yet implemented. The trusted runner still runs the full pytest suite. Until a conservative selector and its reconciliation contract exist, full-suite execution remains the only accepted test evidence.
- No repository test suite or CI workflow was executed for these commits in this session. Source changes are WIP and must not be treated as PASS.
- The existing autonomous-repair workflow contains a publish stage that pushes a candidate branch and opens a draft PR after reconciled PASS. It was not dispatched. Do not trigger it without separate authorization.
- The existing TRY provider client is a TRY-owned endpoint client, not a FreeHand/Gemini adapter. No provider credential was used here.
- FreeHand runtime execution remains BLOCKED until its exact source revision is pinned and OS isolation is independently demonstrated on the intended runner. No host-execution fallback is permitted.

The next safe implementation increment is a targeted-first test phase that consumes only AIOS-stamped failed node IDs, stops early on a targeted failure, and still requires the full suite to PASS before reconciliation can produce `REPAIR_E2E_PASS`. Any missing, malformed, or ambiguous selector must fall back to the full suite rather than silently omit tests.


## 11. Targeted-first trusted test implementation (2026-12-08)

The first implementation slice of Failure Fingerprint + Targeted Test Runner is now present on this WIP branch.

### Runtime behavior

1. `ci_repair_propose.py` computes the fingerprint from the captured failed-CI log and stamps it onto the proposal artifact after the provider response. The model cannot choose or overwrite the selector.
2. `core/targeted_test_selection.py` accepts only a bounded list of syntactically strict pytest node IDs whose test files exist inside the extracted trusted base tree and do not traverse symlinks.
3. Unknown fingerprints, missing files, unsupported parameter syntax, unsafe paths, or excessive selector counts fall back to the full suite.
4. `ci_repair_run_trusted_tests.py` runs the selected node IDs first. A targeted failure stops that attempt and is recorded as FAIL. A targeted PASS is followed by the full suite; only a full-suite PASS can produce test status PASS.
5. `core/repair_reconcile.py` validates the fingerprint digest, proposal/fingerprint equality, exact targeted argv, and the required subsequent full-suite argv. Legacy evidence is accepted only as exactly one full-suite command.

### Added tests (not yet executed)

- Selector: exact node, unknown fallback, missing file, unsafe selector, symlink, parameterized node.
- Runner: targeted PASS then full suite; targeted FAIL stops; UNKNOWN runs full suite only.
- Reconciliation: targeted+full accepted; targeted-only rejected; selector/proposal mismatch rejected.

### Verification status

These are source changes and test cases only. No GitHub Actions run, local test run, or Instabox run has executed for this implementation. The branch must remain WIP until the tests execute in an environment capable of satisfying the required OS sandbox. The autonomous repair workflow was not dispatched; its publish job can push a candidate branch and open a draft PR after reconciled PASS.

Targeted selection is not allowed to create PASS on its own. The final authority remains the existing AIOS reconciliation path.


## 12. Existing CI wake inbox hardening (2026-12-08)

The repository already had `core/ci_supervisor.py:DurableCIInbox`; a second inbox implementation would be redundant. The existing implementation used an existence-check followed by an atomic file replacement, but the check/write sequence was not cross-process atomic. Two workers could race, and a reused event identity with a different conclusion could silently return stale state.

The existing inbox has now been hardened in place:

- Uses the existing `DurableTransitionLog.append_once` cross-process idempotency boundary as the durable source of truth.
- Keeps per-event JSON files as compatibility projections, recoverable from WAL after a crash between WAL commit and projection replacement.
- Rejects a reused event identity whose persisted event payload differs, and validates that the persisted wake action is exactly derived from the received conclusion.
- Adds `run_attempt` to the event identity so GitHub reruns of the same workflow run do not collapse into the first attempt. Attempt 1 preserves the legacy event ID for projection compatibility.
- Rejects boolean/non-positive run IDs, run attempts and PR numbers.

Regression tests were added for duplicate delivery, conflicting conclusions, rerun identity, missing-projection recovery, concurrent duplicate delivery, and boolean identity fields. These tests have not yet been executed.

### Remaining Always-on lifecycle gaps

- A WAL-backed one-shot timer queue and atomic lease claims have now been added; no polling scheduler/wakeup loop or recurring schedule engine is implemented.
- `core/worker_lifecycle.py` remains an in-memory lifecycle/checkpoint model; the new timer lease queue is separate and does not yet integrate worker execution/resume.
- `core/governed_memory.py` and `core/wal_state_store.py` provide governed memory persistence, but memory remains contextual and cannot replace source evidence or execution receipts.
- A general outbox with delivery-attempt identity, idempotent dispatch, and reconciliation was not found in the inspected modules.

Do not infer that timers, leases, or outbox delivery are implemented merely because a durable WAL and CI inbox exist. The next safe lifecycle design step is to specify a WAL-backed lease/claim transition contract before writing a scheduler; a timer must never create an AIOS permit or bypass the authority checks.


## 13. WAL-backed one-shot timer queue (2026-12-08)

Added `core/durable_timers.py` using the existing `DurableTransitionLog` and
new atomic `append_if` primitive.

- One-shot schedule records are idempotent by `timer_id`; conflicting schedule
  data is rejected.
- Due-time queries are read-only. A timer becomes claimable only after both
  `created_at` and `due_at`.
- Claim arbitration runs under the cross-process WAL lock. Concurrent workers
  racing for the same due timer can append only one active claim.
- Claims carry monotonically increasing generations and deterministic claim
  digests. A new generation is permitted only at/after the previous lease
  deadline; an old worker is fenced from completion after a new claim.
- Completion requires the current worker/claim and a live lease. Cancellation
  is blocked while a live claim exists.
- The timer stores a `contract_id` reference, not a permit. Timer scheduling,
  due status, and lease ownership do not authorize provider effects or imply
  task success. The worker must re-authorize with AIOS and reconcile any
  ambiguous prior effect before resubmission.

Regression tests were added for due-time behavior, duplicate schedule/conflict,
concurrent claims, lease expiry/reclaim, stale-worker fencing, completion,
cancellation, pre-creation time rejection, and restart replay. They have not
been executed.

### Still open

- No background polling/scheduler process is wired to this queue.
- No timer-to-worker dispatcher, durable worker claim/lease integration, or
  recurring timer semantics are implemented.
- Timer claim expiry is only scheduler ownership recovery; it must not be used
  as proof that an earlier external effect did not occur.
- Outbox and deferred approval delivery remain unimplemented.


## 14. Governed orchestrator policy propagation hardening

A source audit found that `run_governed_execution()` reconstructed a `LoopPolicy`
while forwarding only a subset of its fields. This silently dropped receipt
requirements and validators, acceptance predicates, continuation-contract
builders, and state-patch validation at the governed orchestration boundary.

The WIP branch now forwards the complete set of policy controls while still
overriding authority-bound fields from the loaded contract and binding the
resume validator to the current contract/permit. A regression test captures
the effective policy and asserts that receipt validation, acceptance
predicates, continuation projection, and state-patch validation survive this
boundary.

**Status:** source and regression test committed; not executed in this environment.
No CI run was returned for the new commit. This is not a PASS claim.


## 15. Fail-closed terminal projection on authority-binding mismatch

A further resume-path audit found that `run_governed_execution()` blocked a
persisted state whose contract/permit binding differed from the current
authority context, but saved only `status` and `block_reason`. It omitted the
terminal-evidence projection required by the durable loop's own restart
validator. The first invocation returned BLOCKED, while a later restart would
treat the saved terminal state as malformed.

The WIP fix now persists a matching `terminal_evidence` record when taking
this binding-mismatch block path. The regression test checks the exact
projection and invokes the terminal-evidence validator against the returned
state. Existing in-flight metadata is not cleared: an unresolved external
attempt remains unresolved and is not represented as reconciled.

**Status:** source and regression test committed; not executed. No CI run or
runtime PASS is claimed.


## 16. Local execution evidence and targeted-runner reconciliation fix (2026-12-09)

Executed locally (Linux, CPython 3.13, pytest 9.1, pinned harness-gateway
ec6a2b5 for HARNESS_GATEWAY_CLI). This is a developer-environment run, not a
CI pipeline result and not OS-sandbox evidence.

- Baseline at bc72e63: 5 failed / 955 passed / 20 skipped.
- Root causes:
  1. Producer/consumer format drift: `build_failure_fingerprint` emits
     `sha256:<hex>`; `reconcile_repair` required a bare 64-char digest, so
     every TARGETED_THEN_FULL bundle was rejected (fail-closed, but the
     targeted path could never reconcile). Fixed by a shared
     `verify_failure_fingerprint` that recomputes the producer's digest.
  2. Stale tests after 6db0a9b / c9910f7 message and parser changes; one
     fixture aliased a single fingerprint dict across proposal and selection,
     so the unbound-selector test passed for the wrong reason.
- Hardening found during the fix: `returncode=False` and completion
  `generation=True` passed integer equality checks; both now require exact
  ints.
- After fixes: full suite 0 failed (see report for exact counts/commit).
- Section 12 statement "targeted test selection is not yet implemented" is
  superseded: selection + reconciliation exist and are now exercised by
  executed tests. Targeted PASS is still never terminal; full suite remains
  mandatory.

Still open (unchanged, not resolved by this work): scheduler/wake loop,
timer-to-worker dispatch, outbox, FreeHand sandbox evidence, F7 trust anchor
and key custody. Bool-vs-int equality on persisted `attempt` fields in
gateway_effect_adapter/effect_authority/runtime is unaudited.


## 17. Review follow-up: diagnostic-only triage, containment, exact counters (2026-12-09)

Local developer-environment execution only (Linux, CPython 3.13, pytest 9.1,
HARNESS_GATEWAY_CLI = harness-gateway ec6a2b5). No CI pipeline ran for these
commits; nothing here is a CI PASS claim.

- `scripts/ci_failure_triage.py` is DIAGNOSTIC_ONLY. `--run-targeted` never
  exits 0 (targeted PASS exits 10, TARGETED_PASS_NOT_FINAL). Reports carry
  `final_verdict: false` and `full_suite_required: true`; a session that was
  interrupted, truncated, internally errored or count-inconsistent is UNKNOWN.
- `is_safe_nodeid(nodeid, test_root)` now enforces containment and rejects
  symlinked components, sharing one helper with `select_pytest_targets`.
- Exact-type audit of attempt / fence / generation / execution fences across
  gateway_effect_adapter, effect_authority, runtime, repair_reconcile found
  and fixed bool/float look-alike acceptance, including a Gateway response
  with `replayed=1, execute_allowed=True` being treated as a fresh executable
  attempt. Pre-existing `int(current["attempt"])` sites in effect_authority
  operate only on effects already validated as exact ints by
  `_validate_persisted_effect`; they were left unchanged.

Still BLOCKED, unchanged by this work and not to be marked resolved without
independent evidence: F7 trust anchor, HMAC/Ed25519 key custody (KMS/HSM +
external append-only high-water anchor), FreeHand OS sandbox isolation,
scheduler/wake loop, timer-to-worker dispatch, outbox.


## 18. Review round 3 (2026-12-09)

Local developer-environment execution only; no CI pipeline ran. Not a CI PASS.

- `gateway_retry_dispatch` validates persisted `attempt_fence` and `attempt`
  as exact positive ints before `+ 1` arithmetic, independent of the loader.
- `GatewayCLITransport.begin_effect` requires an exact-bool `replayed`.
- Failure triage schema v3 keeps one evidence item per FAILED/ERROR summary
  line with its own phase, exception and root frame; unattributable ERRORs
  are UNKNOWN rather than borrowing another phase's traceback.
- Parse-mode exit contract: without `--pytest-exit-code` exit 20; a non-zero
  pytest code propagates unchanged; exit 0 only when pytest exited 0 and the
  log shows no failures or anomalies (otherwise 21). `--run-targeted` never
  exits 0. Triage output remains DIAGNOSTIC_ONLY.

F7 trust anchor, key custody and FreeHand OS sandbox isolation remain BLOCKED.


## 19. Review round 4 (2026-12-09)

Local developer-environment execution only; no CI pipeline ran. Not a CI PASS.

- ERROR phase attribution is evidence-based: a setup/teardown phase is
  assigned only when the summary exception matches exactly one unclaimed
  traceback section of that phase. Ambiguous or unevidenced ERRORs stay
  UNKNOWN. The previous alphabetical pairing is removed.
- CLI invalid input exits 21 in parse mode and 13 in targeted mode; argparse
  exit 2 and `--help` exit 0 can no longer occur.

F7 trust anchor, key custody and FreeHand OS sandbox isolation remain BLOCKED.
