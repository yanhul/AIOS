# F7 EEA — Production Trust Bootstrap (PR #198)

Status: **production remains `UNKNOWN`.** This document is a deployment design, a schema and a
checklist. It creates no pin, key, credential, KMS response or attestation. Nothing here may be read
as evidence that any production trust component exists.

Vocabulary: `ATTESTED` means execution facts were verified cryptographically against pinned anchors; it
is not a test `PASS`. CI green is not production security. `UNKNOWN` is not `PASS`.

Related: `docs/F7_EEA_PRODUCTION_RUNBOOK.md` (operational steps), `docs/F7_EEA_IMPLEMENTATION_STATUS.md`,
`docs/F7_EEA_SECURITY_AUDIT.md`.

## 1. Trust chain

```
independent trust pin (outside repo)  ──►  eea/trust_anchors.json @ locked base commit (digest-pinned)
                                             ├─ keys / allowed_custody        → evidence signer (KMS/HSM)
                                             └─ runner_attestation_keys        → infrastructure authority
run authorization (authorizer key, held by the signer service config, not the runner)
runner_attestation/v3 statement (infrastructure key)  ──►  binds launcher, Supervisor, toolchain,
                                                           interpreter, locked baseline, repo, env, run, nonce
verifier (separate process) recomputes baseline from the base commit, re-verifies every signature,
consumes nonces in its own durable ledger.
```

The candidate cannot reach any root of this chain: the pin is outside the repository and outside every
candidate root (`trust_pin._read_file` walks descriptors, refuses candidate roots → `BLOCKED`); anchors
are read as a git object at the locked base commit and must match the pin digest (mismatch →
`BLOCKED`); the baseline is recomputed by the verifier (`baseline.compute`), never taken from the
request or evidence.

## 2. P0 — Independent trust pin `eea-production`

### 2.1 Current implementation (`aios.eea.trust_pin/v1`, `core/eea/trust_pin.py`)

Binds: `repository_id`, `environment`, `anchors_sha256`, `issued_at`, `expires_at`. The anchors file
it pins carries the signer keys and custody (`keys`, `allowed_custody`) and the runner attestation
authority (`runner_attestation_keys`). The Supervisor identity is bound through the verifier baseline
(`supervisor_code_digest` recomputed from the base commit) and the toolchain policy through
`eea/toolchain.json` at the base commit (covered by `baseline.locked_digest`). So every item the task
requires is bound, but **indirectly** (via the anchors digest and the base commit), and the pin itself
is **not signed**: its authenticity rests on the protected GitHub environment variable or a root-owned
file. Missing / malformed / ambiguous / stale / legacy → `UNKNOWN`; other repository or candidate-root
file → `BLOCKED`. There is no fallback to a test anchor (`eea/trust_anchors.json` in this repository
pins no key).

### 2.2 Design: signed pin `aios.eea.trust_pin/v2` (NOT implemented)

Not implemented because the authority that would sign it does not exist yet; implementing the parser
alone would add code paths with no real key behind them. Schema for when it does:

```json
{
  "schema": "aios.eea.trust_pin/v2",
  "repository_id": 0,
  "repository_full_name": "owner/name",
  "environment": "eea-production",
  "sequence": 1,
  "anchors_sha256": "<64 hex>",
  "baseline_policy": {"base_ref": "refs/heads/main", "locked_baseline_digest": "<64 hex | null>"},
  "signer": {"key_id": "ed25519:<hex>", "custody": "kms:<provider>"},
  "runner_attestation_authority": {"key_id": "ed25519:<hex>"},
  "launcher_policy": {"source_sha256": "<64 hex>"},
  "supervisor_policy": {"code_digest": "<64 hex>"},
  "toolchain_policy": {"pin_sha256": "<sha256 of eea/toolchain.json>", "attestation_required": true},
  "issued_at": 0, "expires_at": 0,
  "pin_authority_key_id": "ed25519:<hex>",
  "signature": "<hex, over b\"aios.eea.trust_pin/v2\\0\" || canonical(fields)>"
}
```

| Concern | Design |
| --- | --- |
| Who creates | A pin authority: an Ed25519 key in a KMS/HSM owned by the infrastructure/security owners, distinct from the evidence signer, the authorizer and the runner attestation key. Not a repository maintainer acting alone. |
| Creator identity | KMS IAM principal + KMS audit log entry for the `Sign` call; the pin carries `pin_authority_key_id`; the authority public key is provisioned to verifiers out of band (verifier host config / protected environment), never from the repository. |
| Approval | Two-person rule: GitHub environment `eea-production` required reviewers (≥ 2, excluding the PR author) approve the deployment that publishes the pin; the KMS key policy requires the publishing workflow's OIDC identity restricted to `main`. |
| Rotation | New pin with `sequence + 1`; overlap window ≤ 24 h during which verifiers accept `sequence` and `sequence + 1`; anchors rotated in a `main` commit first, pin second, so there is never a gap where no valid pin names the in-force anchors. |
| Revocation | Revocation list `aios.eea.trust_pin_revocations/v1` signed by the pin authority, listing revoked pin digests and the minimum acceptable `sequence`; a verifier that cannot fetch a fresh (≤ 24 h) list returns `UNKNOWN`. |
| Anti-rollback | Verifier keeps a durable high-water mark of `sequence` per (repository, environment); a pin with a lower sequence → `BLOCKED`; the revocation list's minimum sequence also raises the mark. |
| Audit | Keep ≥ 1 year: KMS audit log, GitHub environment audit (`environment.update`, approvals), every published pin and revocation list (append-only storage), verifier high-water-mark changes. |
| Failure semantics | Missing / malformed / unverifiable signature / expired / revoked / sequence below mark → `UNKNOWN` (unverifiable) or `BLOCKED` (revoked, rollback, other repository). Never a fallback. |

Until v2 exists, the v1 pin's rollback protection is only its `expires_at` (≤ 400 days) plus the anchors
digest: a rolled-back pin naming older anchors is `BLOCKED` once the base commit's anchors change
(test: `test_anchor_rollback_to_other_digest_blocked`). A rollback of the pin to an older, unexpired pin
naming the same anchors is **not detected** by v1 — that is an open item (status `UNKNOWN` below).

## 3. P0 — Production signer and authorization

### 3.1 Interfaces present (`core/eea/signing.py`)

* `SigningAuthority` (runs in the signer service, never on the runner). In production it refuses any
  backend whose custody is not `kms:` / `hsm:` / `signer-service:` with a non-`test*` provider, so
  `ci-runner-file` and test signers are refused at construction.
* `KmsBackend(provider, key_ref, public_key_hex, sign_fn)`: `sign_fn` is the provider's Sign call. No
  provider SDK is bundled and none is called in this repository.
* `RemoteSigner`: Supervisor-side client, holds no key, https with pinned CA, no proxies/redirects,
  verifies the returned signature against the pinned key.
* Run authorization `aios.eea.run_authorization/v3` (this PR, finding F2): signed by a pinned
  authorizer key; binds repository, **environment**, PR, head, merge base, run id, Supervisor code
  digest; TTL ≤ 6 h; single use (authorization ledger); evidence nonce single use (nonce ledger);
  evidence digest checked by `serve_request`.

### 3.2 Refusals (code + tests)

| Case | Where | Test |
| --- | --- | --- |
| test signer / `ci-runner-file` in production | `SigningAuthority.__init__`, `is_production_custody` | `test_production_authority_refuses_non_production_custody`, `test_production_custody_rejects_test_and_runner_file` |
| expired authorization | `sign` | `test_signing_refuses_bad_authorization[expired]` |
| wrong evidence digest | `serve_request` | `test_signer_refuses_wrong_supervisor_and_wrong_digest` |
| wrong environment | `sign` (F2) | `test_f2_authorization_binds_environment`, `test_f2_production_authority_signs_only_eea_production` |
| wrong Supervisor identity | `sign` | `test_signer_binds_authorized_supervisor_code`, `test_signer_refuses_wrong_supervisor_and_wrong_digest` |
| reused authorization / nonce | ledgers | `test_signer_refuses_reused_authorization_and_nonce` |
| KMS unavailable | provider error propagates, no signature, authorization burned | `test_kms_unavailable_yields_no_signature` |
| signer service unavailable | `RemoteSigner` → `SigningRefused` | `test_remote_signer_unavailable_is_refused` |

Binding to the evidence nonce: the authorizer cannot know the Supervisor-generated nonce in advance.
One authorization signs exactly one evidence body because the authorization id and the evidence nonce
are both consumed in the same `sign` call. Design option (not implemented): the authorizer issues the
evidence nonce inside the authorization and the signer requires equality.

### 3.3 KMS/HSM adapter needed (NOT implemented — no credentials, no access)

A thin service wrapping `KmsBackend` with the provider SDK (e.g. AWS KMS `Sign` with
`SigningAlgorithm` for Ed25519, GCP KMS `asymmetricSign`, or a PKCS#11 HSM `C_Sign`), key
non-exportable, only the service principal may `Sign`, ledgers on durable storage writable only by the
service. Private keys never reach the runner, logs, CI artifacts or fixtures. All tests in this
repository use in-process throwaway keys and `custody` values that production refuses.

## 4. P0 — Infrastructure runner attestation `aios.eea.runner_attestation/v3`

Fields (signed over `b"aios.eea.runner_attestation/v3\0" || canonical(FIELDS)`), after this PR
(finding F3 added the last five):

| Field | Bound to | Checked by |
| --- | --- | --- |
| `runner_id`, `image_digest` | infrastructure runner identity | recorded; verifier requires evidence equal to the signed values |
| `kernel` | `platform.release()` | Supervisor |
| `cgroup_delegated_root`, `cgroup_controllers` | delegated cgroup v2 subtree and controllers | Supervisor; controllers also verifier |
| `launcher_sha256` | launcher binary built from base | Supervisor (`confirm_launcher`) and verifier (= `init_digest`) |
| `supervisor_code_sha256` | base-commit Supervisor code | Supervisor and verifier (= baseline) |
| `trust_anchors_sha256` | pinned anchors | Supervisor and verifier |
| `run_id`, `nonce` | run, one-time nonce | both; nonce consumed in durable ledgers on both sides |
| `issued_at`, `expires_at` | validity ≤ 1 h | both (verifier at evidence start time) |
| `delegation_source` | must be `infrastructure` | both |
| `key_id` | `runner_attestation_keys` in pinned anchors | both |
| `repository_id` | requested repository | both |
| `environment` | trust-pin environment | both |
| `toolchain_sha256` | `toolchain_digest(evidence.toolchain.components)` | verifier |
| `interpreter_sha256` | evidence `interpreter_sha256` | verifier |
| `baseline_digest` | `baseline.locked_digest` recomputed by the verifier | verifier |

A `status: attested` label, a workflow label (`AIOS_EEA_DELEGATION_SOURCE=workflow`) or unsigned JSON
never yields `ATTESTED` (tests: `test_production_verifier_rejects_self_declared_runner_attestation`,
`test_f3_statement_with_status_attested_label_only_is_not_attestation`).

No infrastructure authority exists. `eea/trust_anchors.json` pins no `runner_attestation_keys`, so every
production run is `UNKNOWN`.

## 5. P1 — Toolchain and interpreter measurement

Three states are kept separate:

| State | Meaning | Where |
| --- | --- | --- |
| measured | the Supervisor hashed the binaries it actually executes (driver, `cc1`, `as`, `ld`, `libc.a`; interpreter) at fixed paths, root-controlled, no fallback | `core/eea/toolchain.py`, `core/eea/runtime.py`, recorded in signed evidence |
| policy-pinned | the measured set equals an entry of `eea/toolchain.json` at the base commit | `baseline.compare` (mismatch → `BLOCKED`) |
| independently attested | the infrastructure statement names the same toolchain/interpreter digests | `runner_attestation.verify_in_evidence` (F3; mismatch → `UNKNOWN`) |

Callers cannot declare a trusted digest: the verifier ignores request digests in production and
recomputes from the base commit. Static libraries beyond `libc.a`, runtime shared objects of the
interpreter and the build configuration are not individually measured (the launcher is static; the
interpreter's dependency closure is fixed by `eea/requirements.lock`): open item.

TPM / confidential-VM quote: **`NOT_AVAILABLE`**. Design: the quote's `nonce`/`report_data` field
carries `sha256(canonical({run_id, nonce, launcher_sha256, supervisor_code_sha256, toolchain_sha256,
interpreter_sha256, baseline_digest}))`, PCRs/measurement registers are checked against a reference
policy pinned in the anchors, and the quote is embedded in the infrastructure statement. No quote is
simulated anywhere.

## 6. Verifier hardening review

Flow `Contract → Plan → Execute → Observe → Verify → Reconcile → Promote/Block → Persist`:

| Property | Result |
| --- | --- |
| Candidate does not control the trust root | holds (pin outside repo, candidate-root pin `BLOCKED`, anchors digest-pinned) |
| Caller cannot replace the baseline | holds (R3; request digests ignored in production) |
| Supervisor identity not self-reported | holds for code digest via baseline; attested only with an infrastructure statement |
| Environment cannot be overridden | holds (pin → evidence → signer authorization v3 → statement) |
| Evidence digest immutable after signing | holds (signature over canonical body) |
| Nonce not replayable | **defect F1 fixed**: production without a ledger now `UNKNOWN` |
| Authorization not reusable | holds (ledger); environment binding added (F2) |
| Pin rotation without trust gap | design only (§2.2) |
| Missing evidence never success | holds (`UNKNOWN`) |
| `ATTESTED` ≠ policy `PASS` | holds (verifier refuses any `PASS` value; reason text says so) |

## 7. Findings

| ID | Root cause | Reproducer | Fix | Regression test | Close criteria |
| --- | --- | --- | --- | --- | --- |
| F1 | `verify()` guarded every nonce check with `nonce_ledger is not None`; production did not require a ledger | same production evidence verified twice with `nonce_ledger=None` → `ATTESTED` both times | production verifier returns `UNKNOWN` without a durable nonce ledger | `test_f1_production_verifier_requires_a_durable_nonce_ledger` (fails on `2f9a81a`), `test_f1_production_replay_blocked_with_ledger` | test passes; production deployments configure a durable ledger |
| F2 | run authorization v2 had no environment field; signer never compared evidence environment | authorization issued with no environment → signer signed evidence with `environment="eea-staging"` | authorization v3 binds `environment`; signer refuses mismatch; production authority signs only `eea-production` | `test_f2_authorization_binds_environment`, `test_f2_production_authority_signs_only_eea_production` | tests pass; authorizer issues v3 |
| F3 | runner statement v3 did not bind repository, environment, toolchain, interpreter, locked baseline | statement without those fields accepted; nothing independent vouched for toolchain/interpreter | five fields added to v3 and checked (Supervisor: repo/env; verifier: all) | `test_f3_*` (fail on `2f9a81a`) | tests pass; infrastructure authority issues statements with all fields |

On `2f9a81a` the F1-F3 tests fail (9 failures: F1 returned `ATTESTED` twice for the same evidence; F2 signed `environment="eea-staging"` evidence; F3 field set lacks the five bindings). On the fix commit they pass.

## 8. Production readiness checklist

| Requirement | Evidence required | Actual evidence | Status |
|---|---|---|---|
| Independent trust pin | Infrastructure-controlled signed pin | v1 unsigned pin parser + checks exist; no production pin configured; v2 signed pin is design only | UNKNOWN |
| Production signer | Real KMS/HSM identity | `KmsBackend`/`SigningAuthority` interfaces only; no KMS key, no credentials; anchors pin no key | UNKNOWN |
| Authorization key | Independently controlled key | authorization v3 verification code + tests with throwaway keys; no authorizer key provisioned | UNKNOWN |
| Runner attestation v3 | Infrastructure-signed statement | schema + verifier + negative tests; no infrastructure authority; anchors pin no `runner_attestation_keys` | UNKNOWN |
| Launcher identity | Independently attested digest | measured and baseline-checked (source digest); not attested by infrastructure | UNKNOWN |
| Supervisor identity | Independently attested digest | code digest recomputed from base by verifier; not attested by infrastructure | UNKNOWN |
| Toolchain identity | Signed measurement | measured + policy-pinned + in signed evidence; independent attestation not available | UNKNOWN |
| Interpreter identity | Signed measurement | measured + policy-pinned + in signed evidence; independent attestation not available | UNKNOWN |
| Nonce protection | Durable one-time ledger | `NonceLedger` (O_EXCL files) + F1 enforcement in tests; no production ledger storage deployed | UNKNOWN |
| Environment binding | Verified `eea-production` | pin → evidence → authorization v3 → statement, tests only; no protected environment run | UNKNOWN |
| Production run | Real authorized execution evidence | none; no production execution was triggered | NOT_RUN |

No row is `PASS`: code, schemas, mocks and unit tests are not production evidence.
