# AIOS F7 — Sigstore keyless signer integration

## Status

This is a Lab-only, non-authoritative integration smoke. The job
`aios-sigstore-keyless-smoke` demonstrates that a GitLab.com OIDC identity can
obtain a short-lived Fulcio certificate, sign a file with Cosign, and verify
the bundle against the expected certificate identity and issuer.

It is deliberately not wired into `scripts/targeted_test_runner.py`. A job
that creates a trace and signs it inside the same mutable CI pipeline is not
an independent attestor. The signature proves the workload identity in the
certificate; it does not prove trace truth or independently authorized CI
configuration.

## Lab policy

- Project: `88352511` (`msc-group3811244/AIOS`)
- Smoke ref: `wip/targeted-runner-hardening-lab`
- OIDC issuer: `https://gitlab.com`
- Smoke token audience: `sigstore`
- Expected smoke identity:
  `https://gitlab.com/msc-group3811244/AIOS//.gitlab-ci.yml@refs/heads/wip/targeted-runner-hardening-lab`
- Cosign: `v3.1.6`

The smoke verifies a valid bundle, rejects a modified payload, and rejects
the same bundle under a wrong certificate identity. It signs synthetic
metadata, not the actual job trace. Sigstore transparency metadata may be
publicly observable. No signing private key is persisted by AIOS.

## Independent attestor architecture — not implemented

A viable GitLab-hosted separation model is a **dedicated attestor project**
with a separately governed repository, protected default branch, protected
CI configuration, restricted maintainers, and no untrusted contributions
allowed to change the signer job. This separates the signer identity and
policy from the worker project's mutable pipeline, but it still trusts the
GitLab control plane. It is not independent of GitLab itself.

The attestor pipeline must:

1. Receive only a request identifying the source project, pipeline, and job.
   Treat every caller-supplied field as untrusted.
2. Independently fetch the source pipeline, job metadata, and raw job trace
   through the GitLab API using a narrowly scoped, read-only API credential
   stored only as a protected secret in the attestor project. Never accept
   caller-supplied trace bytes or status as authoritative.
3. Validate the source project ID/path, allowed ref and ref type, commit SHA,
   pipeline/job IDs and statuses, job-to-pipeline linkage, and approved CI
   configuration identity/digest. Reject jobs from unapproved refs or
   unapproved CI configuration.
4. Obtain a **new OIDC token for the attestor project's own protected
   workload**, with the Sigstore audience. Do not sign using the worker's
   forwarded OIDC token: that would make the certificate identify the worker,
   not the independent attestor.
5. Construct a canonical payload binding the independently fetched raw trace
   digest and byte length to project/pipeline/job IDs, commit, ref, CI config
   identity/digest, issue/expiry times, and a one-time nonce.
6. Sign that payload with Cosign keyless using the attestor workload token.
   The runner must pin the exact attestor certificate identity and issuer,
   validate the bundle/transparency proof and every payload binding, then
   atomically consume the nonce in the external registry.
7. Keep the attestor's policy and signer job outside the worker project's
   branch and pipeline control. A mutable WIP branch is never a trust anchor.

A GitLab-hosted attestor project gives separation from the worker project's
CI job, not independence from GitLab administrators, GitLab availability, or
GitLab's OIDC/Fulcio trust chain. If the threat model requires independence
from GitLab itself, host the attestor on a separately governed platform with
a workload identity provider trusted by Fulcio; prove that identity path
works before integrating it. Do not assume a Supabase Edge Function has a
Fulcio-compatible OIDC identity merely because it can validate GitLab tokens.

## Runner enforcement

The verifier must use a public key/identity policy pinned outside the worker
repository, verify the real Sigstore bundle, validate the signed payload
against independently fetched GitLab metadata and raw trace, and consume the
nonce atomically. Caller-provided keys, callbacks, trace text, and trust
context must never authorize narrowing.

Missing verifier, malformed bundle, wrong identity/issuer, wrong project/ref,
wrong commit/config digest, stale provenance, missing transparency evidence,
or nonce replay must result in `FULL_SUITE` or `BLOCK`, never targeted
narrowing. A successful full suite is test evidence only; it does not make F7
attestation PASS.

## Current F7 decision

- GitLab OIDC + Supabase nonce issue/atomic consume/replay rejection:
  previously exercised successfully in Lab.
- Sigstore keyless: PASS for synthetic Lab smoke only (pipeline
  `3173478244` also passed the smoke job).
- Independent attestor, separately governed signer identity/policy, and
  real-trace signing: not implemented.
- Runner integration with a real independent Sigstore bundle and negative
  end-to-end tests: not implemented.

**F7 remains BLOCKED.** Do not treat a passing smoke or test pipeline as an
independent trust anchor.
