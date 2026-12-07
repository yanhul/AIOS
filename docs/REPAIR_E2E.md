# AIOS autonomous repair E2E trust chain

The autonomous repair workflow is fail-closed. A deploy or provider health check is not a repair result.

## Required GitHub Actions configuration

Configure these repository settings before dispatching the repair workflow:

- `TRY_REPAIR_PROVIDER_URL` (repository secret): base URL of the deployed TRY repair worker.
- `TRY_REPAIR_PROVIDER_TOKEN` (repository secret): Bearer token accepted by that worker. This is distinct from Gemini credentials.

The workflow maps these existing names to its internal `TRY_REPAIR_WORKER_URL` and `TRY_PROVIDER_TOKEN` environment variables. Do not create duplicate secrets under the old internal names.

## TRY operation receipt trust

The TRY Worker signs `TRY_PROPOSAL_OPERATION_RECEIPT_V1` with Ed25519. Configure
`TRY_OPERATION_RECEIPT_PRIVATE_KEY` (base64 PKCS#8 DER private key) and
`TRY_OPERATION_RECEIPT_KEY_ID` as Cloudflare Worker secrets. Configure AIOS deployment
variable `AIOS_TRY_OPERATION_KEYRING` with only the corresponding raw 32-byte public key
(base64), pinned to issuer `try.repair`, key ID, and scope
`try.operation.receipt.verify`, for example:

```json
{"try.repair":{"key_id":"try-op-ed25519-v1","public_key":"<base64-raw-32-byte-public-key>","scopes":["try.operation.receipt.verify"],"revoked":false}}
```

Never put the private key in AIOS, Git, CI artifacts, or the Worker response. Do not configure
the former shared HMAC secret: HMAC receipts are no longer accepted. Rotate by pinning the
new public key in AIOS before switching the Worker to the matching private key and key ID;
revoke the old public key after the transition.

## Required GitHub Actions secrets

The former `AIOS_AUTHORITY_ATTESTATION_SECRET` is removed and must not be configured or used. Permit authority requires an independently running Ed25519 authority service. The caller expects `AIOS_AUTHORITY_SOCKET`, `AIOS_AUTHORITY_UID`, and `AIOS_AUTHORITY_ED25519_PUBLIC_KEY`, and validates that the socket is live, owned by the configured distinct authority UID, and located under a protected canonical parent.

**Deployment status: BLOCKED.** A root `authority_boundary_preflight` job intentionally fails before `propose1`, so the workflow cannot call TRY or create repair proposals while this boundary is unimplemented. This workflow does not provision or start the authority daemon, create its protected private-key path, or provision an authority-owned state directory. The current apply caller also creates its state directory as the runner identity, while `run_server()` requires the state directory to be owned by the authority UID. The proposal, apply, and publish jobs use separate hosted runners, so a local Unix socket and per-job temporary state cannot form one shared authority service boundary across those jobs. Do not work around this by sharing a worker-writable state directory or placing the private key in GitHub Secrets. Contract/permit creation and cross-job state/IPC must move behind a deployable authority service before this E2E can be enabled.
- `AIOS_PROVIDER_SIGNING_KEYS`: JSON object containing the `repo_patch` HMAC signer key, for example `{"repo_patch":"<deployment-key>"}`.
- `AIOS_PROVIDER_KEYRING`: verifier keyring JSON containing `repo_patch` with the same HMAC key and the `provider.receipt.sign` scope, for example `{"repo_patch":{"secret":"<deployment-key>","scopes":["provider.receipt.sign"]}}`.

The provider signer and verifier entries must match because the current `repo_patch` receipt contract uses HMAC-SHA256. Keep the key only in GitHub Secrets; never commit it or place it in artifacts. The apply script checks the signer/verifier match before it mutates the checkout.

## Execution stages

1. The trusted AIOS client stamps the provider proposal with repository, failed CI run ID, base SHA and attempt.
2. Intended flow: the authority service validates and commits policy/capability/contract/permit state, issues the Ed25519 attestation, and exposes only public verification material to the worker. **The current workflow does not yet implement this service-owned persistence flow and is therefore not runnable as a successful repair path.**
3. The `repo_patch` adapter applies the exact proposal through `runtime.execute()`. The apply step stops unless the persisted effect reaches `OBSERVED_SUCCESS` with a provider-authenticated receipt.
4. Trusted pytest runs in a separate GitHub Actions step. That step receives no authority attestation, provider signing/verifier, TRY, SCM or deployment secrets. The patch adapter also rejects `tests/`, `test/`, test modules, pytest configuration, `conftest.py`, and Python startup hooks, so a proposal cannot rewrite the test suite or its discovery configuration.
5. The reconciliation step verifies the persisted contract/permit/attestation, effect state, receipt signature and bindings, AIOS-minted evidence, proposal file hashes, test command/result digest and repository/run/base lineage.
6. The authority store is uploaded as a run-scoped artifact. Publish downloads the authority artifact and selected result, repeats reconciliation, then materializes the already-verified proposal and creates a candidate commit/PR. It does not invoke the provider or create a second effect.

## Status semantics

- `PATCH_APPLIED_RECEIPTS_ACCEPTED`: apply stage only; not a repair PASS.
- `REPAIR_ATTEMPT_TEST_FAIL`: patch receipt accepted but trusted tests failed; eligible for another bounded proposal attempt, not publishable.
- `REPAIR_E2E_PASS`: receipt/effect, trusted tests and reconciliation all passed for the same repository, run, base SHA and proposal set.
- `PUBLISHED_CANDIDATE`: verified patch was materialized as a candidate commit/PR. This does not mean the PR's full CI passed, it was merged, or production was deployed.

Missing or invalid authority, receipt, test or reconciliation evidence blocks publication. An ambiguous external effect remains `UNKNOWN`; it is never upgraded from a provider claim or test PASS alone. Until the service-owned state path is implemented and independently tested, the apply stage must remain blocked.
