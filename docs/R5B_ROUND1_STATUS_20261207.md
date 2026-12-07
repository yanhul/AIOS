# R5b Round 1 — implementation status (2026-12-07)

Status: **WIP CODE IMPLEMENTED / SOFTWARE TEST JOB PASS / DEPLOYMENT BLOCKED / NOT VERIFIED**

## Source and change control

- Repository: `yanhul/AIOS`
- Source branch: `wip/r5b-round1-no-hmac`
- Code/docs HEAD immediately before this status report: `583f7a6874c2b714908137b33099cf66abb9f18d`.
- This status report was then committed as `fd2427d1fb0173418eca2deacb9220b08263be2b`.
- Exact source SHA tested by final GitLab run: `1cb9175074d4deef2ed59e99bec19293677dc1a8`
- The difference between tested SHA and current HEAD is documentation-only (`docs/R5B_INDEPENDENT_AUTHORITY_MIGRATION.md`).
- `main` baseline remains `665e73a1c4a9a8c283d28becd0a15adc6efd0f17`; WIP compare is ahead-only, no main changes.
- No PR created, no merge, no deployment, no provider/TRY side effects.

## Implemented on WIP

1. **Protocol v2** — `aios.authority.ipc/v2` with `ISSUE_EXECUTION_PERMIT`. Protocol v1 `ATTEST_EXECUTION_PERMIT` is disabled.
2. **Service-owned issuance** — worker sends a canonical contract request; daemon derives issuer from kernel peer UID, derives contract identity and permit, and signs the binding. Caller-supplied issuer strings do not establish authority.
3. **Service-owned issuer policy** — protected JSON allowlist maps each worker UID to exact allowed actors, scopes, policy digests, capabilities, effects, evidence requirements, terminal states, and maximum attempts. Missing/malformed/out-of-policy entries fail closed.
4. **Service-owned policy/capability resolution** — service resolves its own policy and active capability registry; worker-local artifacts are not authoritative inputs.
5. **Atomic issuance batch** — contract, permit, Ed25519 attestation, request-ID ledger, and audit event are committed in one authority-store batch.
6. **Replay behavior** — stable request ID for the same canonical contract; exact replay returns the committed bundle; same ID with changed content is rejected. The daemon serializes concurrent duplicate requests within its single process.
7. **Worker cache** — worker caches only the returned service-signed contract/permit/attestation. Authorization verifies the pinned public key and also retains local capability/policy checks as extra fail-closed revocation checks.
8. **Caller migration** — the active CI repair and product crash/recovery callers no longer call `persist_contract()` before requesting a permit.
9. **Tests** — added coverage for issuance, UID allowlist denial, atomic bundle records, altered replay, commit-then-lost-response replay, concurrent duplicate requests, and gateway binding. Legacy HMAC authority API remains disabled.

## GitLab test evidence

- GitLab project: `msc-group3811244/AIOS`
- CI harness branch: `wip/r5b-ff225894-ci`
- Final pipeline: `3164721518`
- Tested source SHA: `1cb9175074d4deef2ed59e99bec19293677dc1a8`
- Job: `18721181322` (`r5b-round1-no-hmac`) — **SUCCESS**
- Full pytest: **948 passed, 25 skipped, 0 failed, 1 warning**
- `compileall`: passed
- GitHub workflow YAML parsing: both workflows valid
- Source identity check: expected SHA equals checked-out SHA.

The GitLab **aggregate pipeline status is FAILED despite its only listed job being SUCCESS**. The aggregate failure remains unexplained; therefore do not label the pipeline PASS. The successful job proves the pinned source passed this software test suite only. It is not proof of independent service isolation or production authority authenticity.

Skipped tests include platform- or harness-dependent cases (Windows Job Object, Linux namespace tooling, configured Gateway CLI, KiCad CLI, and non-root/OS-isolation MiniMind roles). Their skips are not PASS evidence.

## Remaining blockers

- The daemon is not deployed on an independently administered host.
- No real authority UID, worker UID, protected Ed25519 private-key path, service-owned state tree, or protected issuer-policy file has been provisioned and verified on the target.
- Current transport is same-host Unix socket plus `SO_PEERCRED`; there is no authenticated cross-host transport/workload identity. GitHub proposal/apply/publish jobs run on separate ephemeral hosts and cannot share a local socket or per-job temporary directory.
- Real OS-boundary tests (worker cannot read key/write service state or policy/control daemon), service restart, process-crash windows, and cross-process concurrency have **NOT RUN** against a deployed daemon. The current lost-response test is an in-process fault injection after durable commit; the concurrency test uses threads in one service process.
- CI repair and product crash/recovery workflow gates remain BLOCKED. Do not enable TRY/provider side effects.
- Evidence, effect, provider, artifact, and retry signing domains remain separate later migration work.

## Verdict

**Round 1: BLOCKED / DEPLOYMENT NOT PROVISIONED / AUTHENTICITY NOT VERIFIED.**

The service-side v2 issuance implementation and its software regression tests are now present on WIP. This is progress beyond design-only, but it is not an independent production authority deployment, not a full R5b PASS, and not promotable.
