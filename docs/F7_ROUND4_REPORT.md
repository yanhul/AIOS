# F7 Round 4 — remediation of Round 3 findings + independent audit

Implementation commit: `8e303865540bc05155509febc70a0000c75a73bf`, tree `50d3bc7c7f2d6e55eb6706e1d8da9c6131f25ccc`
(base `c82561e`; intermediate `c79c10f` superseded: its mutation run had 1 survivor, kept in `evidence/f7-runtime/superseded-c79c10f`).

## Fixes
1. **Host mode** (`core/sandbox_supervisor.py`): the supervisor, in phase `policy`, before creating a cgroup or forking, refuses
   `rootfs=host` unless the config is exactly the signer defined by the root-owned `/etc/aios/signer-host-policy.json`. That means a fixed
   interpreter, a fixed `core.attestation_signer` entry, a fixed signer UID/GID and fixed env/cwd, with no binds and no lease. A missing
   or untrusted policy disables host mode. Callers can no longer build a generic host config
   (`worker_sandbox.build_config` and `independent_oracle.sandbox_run` refuse it), and `spawn_signer` now uses `build_signer_config`.
   The policy is installed with `scripts/install_signer_host_policy.py`.
2. **Mutation aggregation**: the runner now emits one structured document. `scripts/f7_mutation_result.assess` recomputes every status and
   count from raw records against the committed plan and the runner's exit status, and returns UNKNOWN on any gap or inconsistency.
   `f7_evidence.py` is now schema v2 with run kinds and tool provenance. Mutation runs are no longer counted from pytest summaries.
3. **F3**: the test now uses a barrier and events instead of timing sleeps. It asserts invocation order `[first, second]` and completion
   order `[second, first]`, and checks that run IDs, base SHAs and worker UIDs stay distinct. The result remains `TestEvidenceUnknown`.

## Test matrix (evidence `evidence/f7-runtime/bound-8e30386`, `f7_evidence.py verify` → BOUND)
| label | command | exit | result |
|---|---|---|---|
| host_mode_policy | pytest tests/test_f7_host_mode_policy.py | 0 | 40 passed |
| f3_concurrency | pytest tests/test_f7_02_run_isolation.py -k concurrent_real_signing | 0 | 2 passed |
| f702_tests | pytest tests/test_f7_02_run_isolation.py | 0 | 48 passed |
| mutation_aggregation | pytest test_f7_mutation_aggregation.py test_f7_evidence_integrity.py | 0 | 53 passed |
| f7_all | pytest all test_f7_*.py + test_f6_f7_trusted_test_evidence.py | 0 | 470 passed |
| inventory_check | build_test_inventory.py --check | 0 | OK |
| test_audit_gate | test_audit_gate.py --base c82561e | 0 | PASS (warnings only) |
| mutation | f7_runtime_mutation.py (kind=mutation) | 0 | PASS 60/60 killed, control PASS |
| full_suite | pytest tests | 0 | 1519 passed, 24 skipped |
| nonroot_sandbox_tests (UID 65534, no sudo) | 3 Round-4 files | 1 | 1 failed (pre-existing `test_allocated_ids_are_unused_and_distinct`), 47 passed, 72 skipped |

Environment: root container, Linux 6.18 x86_64, Ubuntu 24.04, Python 3.13.18, pytest 9.1.1, git 2.43.0, cgroups v1.

## Independent audit (`evidence/f7-runtime/audit-8e30386/AUDIT_REPORT_8e30386.md`)
Open findings: **R4-H1 P1**: the sandbox-mode bind setup follows symlinks in bind destinations as root, which allows root file
create/truncate on the host (present before Round 4 too). **R4-H2 P2**: binds bypass parent-directory DAC. **R4-H3 P2**: in the signer
entry, `sys.path.append` lets an earlier `core` package shadow the verified code. **R4-H4 P2**: the policy accepts any trusted
code_root, so a downgrade is possible. **R4-M1 P2**: the evidence tool does not bind the producing command, so a forged document can be BOUND/PASS.
**R4-F1 P3**: the F3 test does not prove the signer processes overlap. **R4-N1 P3**: non-root runs fail or skip.

## Status
Round 3 findings are **NOT CLOSED**: the independent audit reports an unresolved P1 (R4-H1) in changed scope (`core/sandbox_supervisor.py`).
F7-02 is not VERIFIED. F7-01 and F7-05 remain BLOCKED. F7-03 is unchanged. Evidence authenticity is NOT ESTABLISHED: the auditor
independently re-ran the mutation suite, the Round-4 files as root and as non-root, and F3, but not full_suite, f7_all or the gates.
