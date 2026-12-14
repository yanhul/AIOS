# F7 EEA production runbook (B06)

This runbook says what an operator does outside the repository so that a production verifier can
return `ATTESTED`. None of these steps has been carried out. This repository holds no production pin,
signer or runner attestation. Every value below is a placeholder, and no file in this repository is
one. Until each step is done and independently checked, production verification stays `UNKNOWN`.

## 1. Protected GitHub environment `eea-production`

Settings → Environments → New environment `eea-production`:

| Setting | Value |
| --- | --- |
| Required reviewers | at least 2 people (or a team) who are **not** maintainers able to merge EEA code alone |
| Prevent self-review | on |
| Allow administrators to bypass | off |
| Deployment branches and tags | **Selected branches: `main` only** (no tags, no pattern wider than `main`) |
| Wait timer | optional; 0 is acceptable |
| Environment variable `AIOS_EEA_TRUST_PIN` | the pin JSON (section 2) |
| Environment secrets | signer client mTLS key and run-authorization client credentials (section 4); never the signing key |

Workflow rules:

* Only a job on `push` to `main` or on `workflow_dispatch` from `main` may name `environment: eea-production`.
* A job triggered by `pull_request`, `pull_request_target` or by a fork must not name it.
* The job that runs candidate code must not hold the environment secrets. Signing goes over the network to the signer service (section 4), and the job receives a signature, never a key.
* Changes to `.github/**` and to the environment are reviewed by the same reviewers. CODEOWNERS covers `.github/**`, `core/eea/**`, `eea/**` and `docs/F7_EEA*`.

Independent check, done by a reviewer and not by the runner: `GET /repos/{o}/{r}/environments/eea-production` shows the protection rules above. For each production run, `GET /repos/{o}/{r}/deployments?environment=eea-production` plus its statuses names the approver and the `main` SHA. The verifier records both responses next to the evidence.

## 2. Trust-anchor digest and pin

1. Anchor content (`eea/trust_anchors.json` at a `main` commit) lists:
   - `keys`: the signer service's Ed25519 public keys;
   - `allowed_custody`: for example `["kms:gcp"]`;
   - `runner_attestation_keys`: the infrastructure owners' keys.
   
   The change goes through the protected-path rules (EEA reviewers).
2. Compute the digest from git objects, not from a working tree: `git cat-file blob <main-sha>:eea/trust_anchors.json | sha256sum`. Two reviewers compute it independently and compare the results.
3. Pin JSON (`aios.eea.trust_pin/v1`):
   ```json
   {"schema":"aios.eea.trust_pin/v1","repository_id":<numeric id>,"environment":"eea-production",
    "anchors_sha256":"<digest from step 2>","issued_at":<unix>,"expires_at":<unix, ≤ issued_at+400d>}
   ```
   `repository_id` is the numeric id from `GET /repos/{o}/{r}`, not the name, so a renamed or forked repository cannot reuse the pin.
4. Store the pin only as the `eea-production` environment variable `AIOS_EEA_TRUST_PIN`, or as a root-owned 0644 file named by `AIOS_EEA_TRUST_PIN_FILE` on an infrastructure-managed runner. Never store it in the repository.

## 3. Rotation, expiration, revocation, audit

| Event | Action | Effect in code |
| --- | --- | --- |
| Routine rotation (≤ 400 days) | New pin with new `issued_at`/`expires_at`, same or new anchors digest | An old pin past `expires_at` gives `UNKNOWN` |
| Signer key rotation | PR to `main` adding the new key (`revoked:false`) to the anchors; new pin over the new digest; the old key stays until all in-flight evidence is verified, then is set to `revoked:true` with another new pin | Evidence signed by a key absent or revoked in the pinned anchors gives `UNKNOWN` |
| Compromise | Set the key `revoked:true`, re-pin immediately, delete or disable the key in the KMS, invalidate outstanding run authorizations (TTL ≤ 6 h) | The verifier refuses it at once (the pin digest changes) |
| Pin compromise | Rotate the environment variable; rotate the anchors so the old digest no longer matches `main` | The old pin gives `BLOCKED` (digest mismatch) once the base moves |
| Audit | Keep the following for 1 year: the GitHub environment audit log (`environment.update`, approvals), deployment records, signer-service request logs (authorization id, evidence digest, key id), the EEA evidence ledger, the runner-attestation nonce ledger | Not checked by code; a reviewer obligation |

## 4. Production signer (KMS / HSM / signer service)

Topology: the runner is the Supervisor. It talks to `RemoteSigner` over HTTPS. The signer service runs `SigningAuthority` with `KmsBackend` and calls the KMS `AsymmetricSign` operation (Ed25519).

* **Key.** Ed25519, non-exportable, in a KMS or HSM. Only the signer service identity has `sign`; nobody has `export` or `import`. The public key goes into the anchors `keys`, and the custody string is `kms:<provider>`.
* **Authorizer.** A separate key, held by the trigger (for example a `main`-only workflow in `eea-production` or a GitHub App). It signs one `aios.eea.run_authorization/v3` per run: repository id, environment (`eea-production`; the signer refuses evidence for any other environment, and a production authority refuses any authorization for another environment), PR, head, merge base, run id, `supervisor_code_digest` (computed from the base commit with `core.eea.baseline.supervisor_code_digest`, never taken from the runner), TTL ≤ 6 h. That authorizer key appears in the signer service's configuration, not on the runner.
* **Client (`RemoteSigner`).**
  - `https` only, `ca_file` = the signer's CA bundle (pinned; the system store is not used), hostname verified, TLS ≥ 1.2.
  - Optional mTLS client certificate from the environment secrets.
  - Environment proxies ignored, redirects refused, timeout ≤ 60 s, response ≤ 4 KiB.
  - Signatures are verified against the pinned public key.
  - Every transport or service error gives `SigningRefused`, and the run is never `ATTESTED`.
* **Service (`SigningAuthority`).** Signs only when all of these hold:
  - the authorizer signature is valid and the authorization has not expired;
  - the authorization is single-use (authorization ledger);
  - evidence nonce single-use (nonce ledger);
  - the evidence digest equals the request's `evidence_digest`;
  - the schema-exact fields match;
  - the status is an EEA status (no `PASS`; `ATTESTED` only with units);
  - the evidence binding equals the authorization;
  - the key id and custody are the service's own.
  
  The ledgers must sit on durable storage that only the service can write.
* **Supervisor.** Refuses before running any candidate (`UNKNOWN`) if the external signer's key id or public key is not in the pinned anchors, or if its custody is not in `allowed_custody`.

Production verification of custody needs, from the KMS owner:
- the key resource name;
- the protection level (HSM / software);
- the IAM policy showing sign-only for the service identity;
- the public key as returned by the KMS API;
- one KMS audit-log entry per signed evidence digest.

None of this exists, so **production custody is UNKNOWN**.

## 5. Infrastructure runner attestation (`aios.eea.runner_attestation/v3`)

The infrastructure owner, not the workflow, issues one statement per run and signs it with a key listed in the anchors' `runner_attestation_keys`. The signature covers `b"aios.eea.runner_attestation/v3\0" || canonical_json(fields)`:

| Field | Meaning | Checked by the Supervisor |
| --- | --- | --- |
| `runner_id` | infrastructure identity of the runner VM/host | recorded (claim) |
| `image_digest` | `sha256:` digest of the runner image | format; recorded (claim) |
| `kernel` | `uname -r` | equals this host |
| `cgroup_delegated_root` | path of the subtree delegated by infrastructure (e.g. systemd `Delegate=yes`) | equals the root used |
| `cgroup_controllers` | sorted controllers available in that root | equals `<root>/cgroup.controllers` |
| `launcher_sha256` | digest of the launcher built from the base commit | equals the binary the Supervisor builds |
| `supervisor_code_sha256` | digest of the Supervisor code the infrastructure measured and launched (R5) | equals the base-commit Supervisor digest; the verifier recomputes it from its own baseline |
| `trust_anchors_sha256` | anchors digest the infrastructure attests to | equals the pinned anchors digest |
| `run_id`, `nonce` | per-run binding, nonce ≥ 32 hex | `run_id` equals the request; nonce single-use |
| `delegation_source` | `"infrastructure"` | must be exactly that |
| `issued_at`, `expires_at` | validity ≤ 1 h | in window |
| `key_id` | infrastructure key | pinned, not revoked |
| `repository_id` | repository the run is for | equals the request |
| `environment` | deployment environment | equals the trust-pin environment |
| `toolchain_sha256` | `runner_attestation.toolchain_digest` of the compiler components the infrastructure measured | verifier only: equals the toolchain in signed evidence |
| `interpreter_sha256` | interpreter binary the infrastructure measured | verifier only: equals evidence `interpreter_sha256` |
| `baseline_digest` | `baseline.locked_digest` of the verifier-owned baseline at the base commit | verifier only: equals its own recomputation |

The Supervisor copies the signed statement (fields plus signature) into the evidence. The production verifier re-checks it independently: the signature against `runner_attestation_keys`, the run id, the anchors digest, that the launcher digest equals the evidence `init_digest`, repository, environment, toolchain, interpreter and locked-baseline bindings, validity at the evidence start time, and that recorded fields equal the signed ones. It also consumes the statement nonce in its own ledger; a production verifier without a durable nonce ledger returns `UNKNOWN` (finding F1). A `status: attested` claim without a verifiable statement gives `UNKNOWN`.

Delivered as a file named by `AIOS_EEA_RUNNER_ATTESTATION_FILE`, written by the infrastructure agent and not by the workflow. `AIOS_EEA_DELEGATION_SOURCE=workflow` is a self-declared label and is never accepted as attestation.

Fields the Supervisor cannot check (`runner_id`, `image_digest`) rest on the infrastructure key alone. A stronger form backs them with a platform quote (TPM / confidential-VM attestation) or image provenance, and the verifier checks that quote independently.

Nothing of this exists for the current GitHub-hosted runners, so **runner attestation is unattested**.

## 6. Production boundary (R1–R7)

* **Environment (R4).** The trust pin must carry `environment: "eea-production"` exactly. Missing, `eea-test`, `dev`, any variant (case, spaces, suffix) → `UNKNOWN`. The Supervisor copies the environment from the pin only; the evidence field must equal the pin's, otherwise `BLOCKED`. The value is inside the signed evidence.
* **Verifier baseline (R3).** In production the verifier needs a `core.eea.baseline.Baseline` computed by the verifier itself from the base commit (`baseline.compute(git_dir, merge_base, anchors)`). It covers the test bundle, resource policy, trust anchors, runtime lock, interpreter and toolchain pins, launcher source, sandbox policy (controllers, environment allowlist, pytest arguments, launcher, resources) and Supervisor code. The caller's request digests are not used in production. No baseline, or one for another commit or other anchors → `UNKNOWN`; any mismatch → `BLOCKED`.
* **Toolchain (R2).** The launcher is compiled only by a toolchain listed in `eea/toolchain.json` read from the base commit. Driver, `cc1`, `as`, `ld` and `libc.a` are resolved through the driver with a fixed `PATH=/usr/bin:/bin` and a minimal environment, each must be root-owned along its whole path, and every digest must match one pinned entry. No match → no build → `UNKNOWN`. There is no fallback. The digests are *measured* on the runners named in the file. They are not attested by the infrastructure owner, who should publish and sign them.
* **Exclusive execution (R1).** Every run takes `flock` on `<AIOS_EEA_LOCK_DIR>/cgroup-<sha256(domain)>.lock` (directory 0700, owned by root or the Supervisor) before the self-test runs. A second run on the same delegated domain gets `UNKNOWN` before any candidate starts. A crashed holder frees the lock with its descriptor. The next holder kills leftover populated leaves with `cgroup.kill` and refuses if any stay populated. The lock is not released while a leaf under the domain still has processes.
* **Trust-pin path (R6).** The pin is opened by walking from `/` with `O_PATH|O_NOFOLLOW` descriptors. Every directory must be owned by root or the Supervisor user, and group- or world-writable only if it is root-owned and sticky. The file must be regular, `nlink == 1`, not group- or world-writable, owned by root or the Supervisor user, and outside the candidate tree. Its mount (via `/proc/self/fdinfo` `mnt_id`) must not be FUSE, NFS, CIFS, 9p or sshfs. Bytes are read from the verified descriptor, so a later replace or rename does not affect the run. Rotation means writing a new file and `rename(2)` it over the old one, owned by root.
* **Semantics (R7).** `ATTESTED` means the execution facts are cryptographically verified. It does not mean the tests are correct: test results are recorded as facts. A policy layer outside EEA decides `PASS`. `BLOCKED` is an explicit violation. `UNKNOWN` means evidence is unavailable.

The infrastructure owner must provide:

1. the `eea-production` trust pin, written by the infrastructure;
2. the production signer (KMS/HSM) and the authorizer key;
3. a per-run `runner_attestation/v3` statement covering the launcher digest and the Supervisor code digest;
4. signed toolchain and interpreter measurements, ideally backed by a platform quote.

A process's own report of its identity is not remote attestation. Until these exist, production stays `UNKNOWN`.
