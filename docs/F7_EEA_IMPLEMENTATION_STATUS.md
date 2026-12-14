# F7 EEA implementation status (B06)

Design: PR #197 rev 6. No path yields `PASS`. Autonomous repair stays disabled. `ATTESTED` means
execution facts only; a production verifier refuses `ci-runner-file` custody.

## Implemented and executed

| Part | Module | Runs where |
| --- | --- | --- |
| Trusted launcher + PID 1 init + probe (C, static): clone3 with user/mount/PID/net/IPC/UTS/cgroup namespaces, optional `CLONE_INTO_CGROUP`, two-entry UID/GID maps written by the launcher and read back by the Supervisor before a gate is released, tmpfs root, read-only binds via `mount_setattr(AT_RECURSIVE)`, `/proc` of the new PID ns, minimal `/dev`, `pivot_root` + detach old root, read-only root, non-dumpable init, probe as candidate UID, candidate only after explicit GO, `kill(-1)` + reap, `PDEATHSIG` crash cleanup | `core/eea/native/eea_launch.c` | local + CI |
| Probe verification (identity, `no_new_privs`, fds, processes, netns loopback down, host identities, exact mount set, init unreachable) | `core/eea/sandbox.py` | local + CI |
| Unit runner: concurrent drain with cap, cgroup event polling, STOP on timeout / `pids.max` / `oom_kill`, emergency `cgroup.kill` => UNKNOWN | `core/eea/sandbox.py` | local + CI |
| cgroup v2 delegation (`D/eea/units/<leaf>`), empty internal nodes, controller enable, limit write + byte read-back | `core/eea/cgroup.py` | CI only |
| UID/GID lease pool (create-exclusive leases, no release or reuse while any host process uses the ids) | `core/eea/idlease.py` | local + CI |
| Runtime from `eea/requirements.lock` (real PyPI hashes, cross-checked with PyPI JSON), `--require-hashes --no-deps --no-index`, inventory = lock, RECORD re-hash, tree digest, seal re-hash | `core/eea/runtime.py` | local + CI |
| Executable capability selftest (PASS/FAIL/UNKNOWN) gating the Supervisor | `core/eea/selftest.py`, `scripts/eea_capability_probe.py` | local + CI |
| Supervisor integration: preflight -> selftest -> base inventory in sandbox -> per-node units on the candidate tree (from git objects) with base tests mounted read-only -> seal -> signed evidence -> ledger | `core/eea/execute.py`, `core/eea/supervisor.py` | CI only (needs cgroup) |

## Trust pin (P0) — `core/eea/trust_pin.py`

The pin is configuration outside the repository. Exactly one source:

* `AIOS_EEA_TRUST_PIN_FILE`: regular file (no symlink), owner root or runner UID, not group/world
  writable, parent directory likewise, outside every candidate root.
* `AIOS_EEA_TRUST_PIN`: inline JSON, set only as a **GitHub Environment variable** of a protected
  environment (proposed name `eea-production`) with: required reviewers who are not PR authors,
  deployment branches restricted to `main`, "prevent self-review" on, admins not bypassing. Jobs
  that run on `pull_request` must not reference this environment.

Schema `aios.eea.trust_pin/v1`: `repository_id`, `environment`, `anchors_sha256`, `issued_at`,
`expires_at` (validity <= 400 days). Missing / malformed / ambiguous / expired / future / bare
legacy digest: UNKNOWN. Other repository, pin file in a candidate root, anchors digest mismatch:
BLOCKED. Evidence carries `trust_pin_digest`; a production verifier requires it to equal the pin in force.

What the code cannot prove: that an environment variable really came from the protected
environment. That needs external evidence: the GitHub deployment record for the job (environment
name, approver, ref) obtained by the verifier from the GitHub API, not from the runner.

## Key custody (P0) — `core/eea/signing.py`

* `SigningAuthority` runs in the signer service, never on the runner. It signs only evidence with a
  valid, unexpired (<= 6 h), single-use **run authorization** signed by a pinned authorizer key, whose
  repository / PR / head / merge base / run id equal the evidence's; schema-valid, EEA status, no PASS,
  ATTESTED only with units, fresh nonce, own key id and custody.
* Backends: `KmsBackend` (provider Sign call injected; custody `kms:<provider>`), `RemoteSigner`
  client (holds no key; checks the returned signature against the pinned public key).
* Production custody = `kms:` / `hsm:` / `signer-service:` with a non-`test` provider. `ci-runner-file`
  and any `test*` provider are refused by the production verifier and by a production `SigningAuthority`.
* No KMS/HSM or signer service exists for this repository: **production custody UNKNOWN**.

## Runner attestation (P1) — `core/eea/runner_attestation.py`

Three different things:

| Kind | Example | Trust |
| --- | --- | --- |
| Workflow-created delegation | `sudo mkdir /sys/fs/cgroup/eea-delegated` in `eea-supervisor.yml` | Self-declared (`AIOS_EEA_DELEGATION_SOURCE=workflow`); never upgrades trust. |
| Infrastructure-provided delegation | systemd unit with `Delegate=yes` in a reviewed runner image | Only with a signed statement (below). |
| Independently reviewed runner configuration | image digest + provisioning config reviewed by infra owners | Same statement, key held by infra owners. |

External evidence required: `aios.eea.runner_attestation/v1` statement (`runner_id`, `image_id`,
`kernel`, `cgroup_delegated_root`, `delegation_source: "infrastructure"`, validity) signed by a key
listed in the trust anchors' `runner_attestation_keys` (held by the infrastructure owners, not the
repository). Ideally backed by platform attestation (TPM / confidential-VM quote, runner image
provenance). None exists: evidence records `runner_attestation.status = "unattested"` and a
production verifier returns UNKNOWN.

## Preconditions

| Item | State |
| --- | --- |
| Independent trust-anchor pin (protected environment) | Not configured. Repository anchors pin no key: the Supervisor refuses to run in production. |
| Production key custody (HSM/KMS/signer service) | None. Only `ci-runner-file`. |
| cgroup v2 delegation + `clone3(CLONE_INTO_CGROUP)` | Proven only on the CI runner where the workflow delegates a subtree as root (see CI artifact `eea-evidence`). Not available in the development container (cgroup v1 hybrid). |
| Unprivileged launcher | Not feasible on the measured runner (CI @61a04c1, kernel 7.0.0-azure). Outside mode: newuidmap/newgidmap/subid/delegation PASS, `clone3` as `runner` fails EACCES (13), so no namespace. Inside mode (Supervisor moved into the delegated subtree, a deviation from the design rule that the Supervisor stays outside D): clone3 and two-entry maps PASS, `setgroups`=allow, init fails at `ns_ids` with EPERM. Isolation is not weakened; the Supervisor keeps the root launcher. |
| AIOS tests inside the sandbox | Lock v2 pins the closure of pytest, PyYAML, cryptography (9 dists, CPython 3.12/3.13 manylinux x86_64, hashes re-checked by `scripts/eea_lock_check.py`). F7 targeted files run via `tests/test_eea_aios_in_sandbox.py`. Measured: 4 files and 57 tests; 3 files exit 0. `test_authority_ed25519.py` exits 1 because `os.chown` to an unmapped uid returns EINVAL under the two-entry map. That is an environment incompatibility, recorded as the expected exit; neither the test nor the sandbox was changed. |
