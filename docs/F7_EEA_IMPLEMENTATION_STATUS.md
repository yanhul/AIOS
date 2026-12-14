# F7 EEA implementation status (B06)

Design: PR #197 rev 6. This change implements the fail-closed parts only. No path yields `PASS`.
Autonomous repair stays disabled.

## Implemented (runs, tested in `tests/test_eea_supervisor.py`)

| Part | Module |
| --- | --- |
| Supervisor preflight gate; candidate never launched | `core/eea/supervisor.py`, `scripts/eea_supervisor.py` |
| Reads base only as git objects (no candidate checkout, no hooks/config/textconv) | `core/eea/gitread.py` |
| Supervisor self-integrity vs `base_commit` blobs | `supervisor._self_integrity` |
| Protected paths (section 6.1) incl. dependency shadowing; wired into `is_protected_test_path` | `core/eea/protected.py` |
| Trust anchors from `<base>:eea/trust_anchors.json` + external pin `AIOS_EEA_TRUST_ANCHORS_SHA256` | `core/eea/trust_anchor.py` |
| Key custody checks (0600, runner UID, not in candidate/repo roots); Ed25519 sign/verify | `core/eea/signer.py` |
| Evidence schema `aios.eea/v1`, canonical JSON | `core/eea/evidence.py`, `canonical.py` |
| Verifier: signature, pinned key, custody, expiry, request binding, replay (nonce), plan partition, lifecycle/resource consistency | `core/eea/verify.py` |
| Hash-chained, create-exclusive evidence ledger; nonce ledger; crash leaves only temp files | `core/eea/ledger.py` |
| Concurrent stdout/stderr drain with cap and full-stream digests | `core/eea/output_drain.py` |
| Read-only runner capability probe | `core/eea/capability.py`, `scripts/eea_capability_probe.py` |

## Not implemented (design only)

- OS sandbox launcher: userns two-entry maps, mount/PID/net namespaces, `pivot_root`, `eea-init` PID 1,
  self-probe by mount identity, `clone3(CLONE_INTO_CGROUP)`, cgroup leaf setup. `launch_candidate` always
  refuses; `SANDBOX_LAUNCHER_IMPLEMENTED = False`.
- Runtime build from `eea/requirements.lock` (file intentionally absent: no pinned wheel cache exists).
- UID/GID lease allocator (13.1 item 3).
- Signing of real run evidence (no run happens). Verifier tests use a throwaway test key.

## Preconditions (13.1)

| Item | State |
| --- | --- |
| 1 Trust-anchor pin in protected deployment environment | Not configured. `eea/trust_anchors.json` pins no key. Result: `UNKNOWN`. |
| 2 Runner capability (userns, cgroup v2 delegation, clone3) | Not proven. Probe output retained as CI artifact `eea-evidence`. |
| 3 ID allocation | Not implemented. |
| 4 Output drain regression | Test exists and runs (24 MiB per stream, 1 MiB cap). |
| 5 Missing capability → candidate not run, `UNKNOWN` | Implemented and tested. |

Custody is `ci-runner-file` at best; a production verifier refuses it. No external attestation or
production key custody is claimed.
