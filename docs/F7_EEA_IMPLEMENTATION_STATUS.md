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
  client. The client holds no key and checks the returned signature against the pinned public key. Its transport rules are enforced and tested against a real loopback TLS server:
  - `https` only, with a pinned `ca_file` (the system store is not used);
  - hostname verified, TLS >= 1.2, optional mTLS;
  - environment proxies ignored, redirects refused;
  - timeout capped at 60 s, response capped at 4 KiB.
  
  Plain http is allowed only with `insecure_loopback_for_tests` to a loopback address.
* Before any candidate runs, the Supervisor refuses (UNKNOWN) an external signer whose key or custody is not pinned by the anchors.
* Production custody = `kms:` / `hsm:` / `signer-service:` with a non-`test` provider. `ci-runner-file`
  and any `test*` provider are refused by the production verifier and by a production `SigningAuthority`.
* No KMS/HSM or signer service exists for this repository: **production custody UNKNOWN**.
  Procedure: `docs/F7_EEA_PRODUCTION_RUNBOOK.md` section 4.

## Runner attestation (P1) — `core/eea/runner_attestation.py`

Three different things:

| Kind | Example | Trust |
| --- | --- | --- |
| Workflow-created delegation | `sudo mkdir /sys/fs/cgroup/eea-delegated` in `eea-supervisor.yml` | Self-declared (`AIOS_EEA_DELEGATION_SOURCE=workflow`); never upgrades trust. |
| Infrastructure-provided delegation | systemd unit with `Delegate=yes` in a reviewed runner image | Only with a signed statement (below). |
| Independently reviewed runner configuration | image digest + provisioning config reviewed by infra owners | Same statement, key held by infra owners. |

External evidence required: a per-run `aios.eea.runner_attestation/v3` statement signed by a key in
the trust anchors' `runner_attestation_keys`, held by the infrastructure owners. It binds:
- runner id and image digest (claims);
- kernel; delegated cgroup root and its controllers;
- launcher binary digest (compared with the binary the Supervisor builds from base);
- trust-anchor digest; run id;
- a single-use nonce (sibling ledger `<ledger>.runner-attestation-nonces`);
- validity <= 1 h.

Field table and procedure: `docs/F7_EEA_PRODUCTION_RUNBOOK.md` section 5. None exists: evidence records
`runner_attestation.status = "unattested"` and a production verifier returns UNKNOWN.

## Candidate identity inside the sandbox

The candidate runs as namespace id **1000**, not 65534. Host files whose owner is unmapped appear
with the kernel overflow id (65534). A candidate running as 65534 would therefore see every host file
as its own, and `stat`-based ownership checks (for example the AIOS signer's "key owned by the signer
account") would pass for foreign files.

The launcher (`CAND_NS_ID`), the probe identity check and the map read-back use 1000. `verify_probe`
refuses if the candidate id equals the host overflowuid or overflowgid. Kernel access checks were never
affected; the isolation guarantees are unchanged.

## Ed25519 test compatibility

`tests/test_authority_ed25519.py::test_signer_rejects_key_owned_by_another_uid` runs
`os.chown(key, euid + 1)` and handles only `PermissionError`. Inside the sandbox the candidate has no
`CAP_CHOWN`, and only two ids are mapped. Reproduced by `test_eea_sandbox.py::test_candidate_id_is_not_overflow_id_and_foreign_files_are_not_its_own`:
- `chown` to the unmapped `euid + 1` gives **EINVAL**, because the kernel rejects an unmapped id before any capability check;
- `chown` to the mapped id 0 gives **EPERM**.

So the test needs either `CAP_CHOWN` with a wider id map, or an unprivileged host where `chown` fails with EPERM. This is not a sandbox defect. The sandbox is not widened, and the original test is unchanged.

`tests/test_authority_ed25519_sandbox_profile.py` checks the same property without `chown`: the signer refuses an existing regular file owned by another uid. Inside the sandbox that is any host file, which shows as the overflow id. It skips where every candidate file is owned by the process, for example host root; the original test covers that case.

`test_eea_aios_in_sandbox.py::test_ed25519_failure_is_attributed_to_one_node` runs both files node by node in the sandbox and requires that exactly that one node exits non-zero.

## Preconditions

| Item | State |
| --- | --- |
| Independent trust-anchor pin (protected environment) | Not configured. Repository anchors pin no key: the Supervisor refuses to run in production. |
| Production key custody (HSM/KMS/signer service) | None. Only `ci-runner-file`. |
| cgroup v2 delegation + `clone3(CLONE_INTO_CGROUP)` | Proven only on the CI runner where the workflow delegates a subtree as root (see CI artifact `eea-evidence`). Not available in the development container (cgroup v1 hybrid). |
| Unprivileged launcher | **Not feasible; root-only operation retained.** Measured by `scripts/eea_rootless_repro.c` (one syscall per step) on CI @9ad3285. See "Rootless syscall findings". |
| AIOS tests inside the sandbox | Lock v2 pins the closure of pytest, PyYAML, cryptography (9 dists, CPython 3.12/3.13 manylinux x86_64, hashes re-checked by `scripts/eea_lock_check.py`). F7 targeted files run via `tests/test_eea_aios_in_sandbox.py`. Measured: 4 files and 57 tests; 3 files exit 0. `test_authority_ed25519.py` exits 1 because `os.chown` to an unmapped uid returns EINVAL under the two-entry map. That is an environment incompatibility, recorded as the expected exit; neither the test nor the sandbox was changed. |

## Rootless syscall findings (CI @9ad3285)

Runner `runner` (uid 1001):
- subuid/subgid `165536:65536`;
- `newuidmap`/`newgidmap` setuid root;
- kernel `7.0.0-azure`;
- `kernel.apparmor_restrict_unprivileged_userns = 1`;
- the workflow delegates `/sys/fs/cgroup/eea-rootless` (owner runner; controllers `cpuset cpu io memory pids`; subtree_control `cpu memory pids`). Root `cgroup.procs` is `root:root 0644`.

| Step | Outside the delegated subtree (shell in `/system.slice/hosted-compute-agent.service`) | Inside (shell moved into `<D>/supervisor`) |
| --- | --- | --- |
| `clone3(CLONE_INTO_CGROUP)` without any namespace | **EACCES (13)** | OK |
| `clone3(CLONE_NEWUSER)` | OK | OK |
| `newgidmap` / `newuidmap` (0→165536, 1000→165537) | OK, maps read back | OK |
| child `CapEff` after maps | `000001ffffffffff` | same |
| child AppArmor label | `unprivileged_userns (enforce)` | same |
| child `setgroups(0)` / `setresgid(0)` / `setresuid(0)` / `unshare(CLONE_NEWNS)` | **EPERM (1)** each | **EPERM (1)** each |
| `clone3(CLONE_NEWUSER\|CLONE_INTO_CGROUP)` | **EACCES (13)** | OK |

Attribution:

* **`clone3` EACCES** is cgroup v2 migration permission. Moving a process into `D` requires write access to `cgroup.procs` of the common ancestor of source and destination. Here that is the root cgroup, owned by root, so unprivileged access is refused. The refusal is independent of namespaces. The only rootless way out is to start the Supervisor inside `D`. That breaks the design rule that the Supervisor stays outside the subtree the candidate's units live in.
* **`ns_ids` EPERM** comes from Ubuntu's AppArmor user-namespace restriction. An unconfined process that creates a user namespace is moved to the `unprivileged_userns` profile, which denies capability use inside the namespace although `CapEff` is full. That is why `setgroups`, `setresgid`, `setresuid` and `unshare` all fail. The same binary passes every step in a container without that restriction, which confirms the cause. Allowing it needs an AppArmor profile for the launcher installed by the host administrator, which is infrastructure policy. This work does not attempt it and does not bypass it.

Decision: rootless cannot meet the existing invariants on this runner. **Root-only operation is formally retained.** A rootless path would need two infrastructure-provided pieces, both attested per runbook section 5:
1. a delegated subtree that already contains the Supervisor's own cgroup, while keeping the Supervisor outside the unit leaves;
2. an AppArmor profile for `eea-launch`.

## Production boundary hardening (R1–R7)

See `docs/F7_EEA_SECURITY_AUDIT.md` (table) and runbook §6. R1–R4 and R6 are implemented and tested. For R5 the binding is implemented, but the Supervisor identity is still unattested. Production stays `UNKNOWN`.
