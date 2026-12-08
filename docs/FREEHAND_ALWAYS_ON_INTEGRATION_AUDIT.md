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
