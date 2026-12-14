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

## Preconditions

| Item | State |
| --- | --- |
| Independent trust-anchor pin (protected environment) | Not configured. Repository anchors pin no key: the Supervisor refuses to run in production. |
| Production key custody (HSM/KMS/signer service) | None. Only `ci-runner-file`. |
| cgroup v2 delegation + `clone3(CLONE_INTO_CGROUP)` | Proven only on the CI runner where the workflow delegates a subtree as root (see CI artifact `eea-evidence`). Not available in the development container (cgroup v1 hybrid). |
| Unprivileged launcher | Not supported: writing two-entry maps needs CAP_SETUID/CAP_SETGID in the parent namespace (root or newuidmap). The launcher runs as root. |
| AIOS's own suite inside the sandbox | Not possible yet: the lock pins only pytest and its deps (no PyYAML/cryptography). |
