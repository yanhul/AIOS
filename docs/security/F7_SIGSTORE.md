# AIOS F7 — independent trace attestation

## Decision and current status

**F7 remains BLOCKED. Targeted test narrowing remains disabled.**

The canonical development and verification repository is GitHub
`yanhul/AIOS`. All implementation changes and primary CI verification belong
on the GitHub WIP branch. GitLab Lab is supplementary historical evidence
only; it is not the development source of truth. Do not create another GitLab
project or spend additional GitLab runner minutes for this work.

The current runner deliberately ignores caller-supplied attestation context
and selects `FULL_SUITE` whenever independent attestation is unavailable.
This is the required fail-closed behavior, not an implementation success.

## Evidence already obtained

- GitLab OIDC + Cosign smoke was a synthetic-metadata test, not real trace
  signing by an independent attestor.
- The historical Supabase nonce endpoint was designed around GitLab claims;
  it is not yet a GitHub attestation trust service.
- GitHub Actions run `48302473781`, commit
  `39aa4f0fd2bc13ace866867d931ede4ef153be1e`, passed 78 focused F7 and
  targeted-runner regression tests.
- The full-suite job in that run was skipped. The 78-test result does not
  prove independent signing, real trace provenance, replay resistance, or
  full-suite health.

## Candidate GitHub attestor flow — not implemented

A possible GitHub-native flow is a separate `workflow_run` attestor workflow
whose workflow definition is loaded from the repository's default branch.
After an eligible worker workflow completes, the attestor would independently
retrieve the source run, jobs, and raw job logs through the GitHub API. It
would not accept trace bytes, status, commit identity, or workflow metadata
supplied by the worker as authoritative.

The attestor would validate at least:

1. Exact repository identity and source workflow ID/path.
2. Source run ID, job ID, job-to-run linkage, conclusion, and completion.
3. Exact commit SHA, ref, event, and allowed source ref policy.
4. Approved workflow identity and workflow configuration digest.
5. Raw trace digest and byte length computed from the independently fetched
   logs, with bounded size and canonical encoding.
6. A fresh nonce, issue time, expiry, and one-time consumption.

The attestor would obtain its own GitHub OIDC identity and create a Sigstore
keyless bundle for a canonical payload binding all validated metadata and the
raw trace digest. It must never reuse or accept a worker-forwarded OIDC token.

The verifier would validate the real Sigstore bundle, transparency proof,
Fulcio issuer, exact attestor certificate identity, attestor workflow/ref,
payload schema, all source-run bindings, expiry, and nonce. The expected
identity policy and nonce authority must be pinned outside the worker
repository and the worker's mutable CI context.

## Trust boundary limitation

A `workflow_run` workflow from the default branch can separate the attestor
workflow definition from an untrusted worker branch. It does **not** make the
attestor independent of the same repository owner, GitHub administrators,
default-branch maintainers, or GitHub's OIDC/Sigstore trust chain.

The WIP branch is not a trust anchor. A verifier or identity policy that can
be changed by the same worker branch cannot authorize targeted narrowing.
Before enabling the flow, establish and document who can modify the attestor,
its workflow, protected environment, verifier policy, and nonce authority.
If those controls remain under the same mutable trust domain, F7 remains
BLOCKED.

No trusted `workflow_run` implementation has been deployed or validated.
The existing GitHub workflow currently runs regression tests only; it does
not fetch and sign independently retrieved worker traces.

## Runner enforcement and fail-closed rules

The runner must not narrow tests unless every verification step succeeds
against independently pinned trust material. Caller-provided keys, callbacks,
trace text, and context must never authorize narrowing.

Missing verifier, malformed bundle, wrong identity/issuer/ref/commit/workflow
digest, untrusted source workflow, expired provenance, missing transparency
proof, raw-trace mismatch, nonce replay, or unavailable nonce service must
result in `FULL_SUITE` or `BLOCK`, never targeted narrowing.

A targeted test pass is not a release signal; it must be followed by the full
suite. A full-suite pass is test evidence only and does not make F7
attestation PASS.

## F7 exit criteria

F7 can move from BLOCKED only after all of the following are evidenced:

- An attestor workflow with a demonstrably separate and protected trust
  boundary, not merely a second job in the worker pipeline.
- Independent GitHub API retrieval of actual source run/job metadata and raw
  logs, with strict source identity and workflow policy checks.
- Attestor-owned OIDC identity and a real Sigstore bundle over the canonical
  trace-bound payload.
- Verifier policy pinned outside worker-controlled code, validating issuer,
  exact signer identity, workflow/ref, transparency proof, payload bindings,
  and trace digest.
- External atomic one-time nonce issuance/consumption and replay rejection.
- Positive and negative end-to-end tests on GitHub Actions, including forged
  worker metadata, wrong signer, wrong repo/ref/SHA, altered trace, expired
  payload, missing transparency proof, and nonce replay.
- A demonstrated fail-closed result for every invalid or unavailable trust
  input, with no targeted narrowing.
- A successful full AIOS test suite after the focused tests.

Until every criterion is met, keep targeted narrowing disabled and report F7
as BLOCKED.


## CI execution policy

Pushes to `wip/f7-attestor-gitlab-sync` run the focused F7 regression job first and then the full AIOS pytest suite. A skipped or unavailable full-suite job is not PASS evidence.
The WIP workflow does not cancel an in-progress full-suite run when a newer push arrives; queued verification must finish rather than being silently superseded.
