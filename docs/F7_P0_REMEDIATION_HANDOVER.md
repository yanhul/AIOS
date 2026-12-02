# F7 P0 remediation — HANDOVER (work in progress, NOT verified)

Worktree: `/home/user/aios-p0`, local branch `f7-p0-remediation-local` (never pushed).
Base: `1337f10` (contains audited baseline `bcfb923`, tree `57a5ad6aeda4bdd949bb924ba82299ef55fddd37`).
Baseline clone for reproducers: `/home/user/base-bcf` (detached at `bcfb923`).
Audit reproducers: `/tmp/claude-0/-home-user-AIOS/7989be5b-13c0-5a13-aec4-ddec0a18f41b/scratchpad/audit/`
(`ipc_repro.py`, `runner_kill_repro.py`, `survive_repro.py`, `limits_probe.py`, `mount_probe.py`,
`f703_probes.py`, `link_probe.py`). Scratchpad is ephemeral: copy them before the container is reclaimed.

## Done (Phase 1, path 1 — reproduced before/after)
- `core/run_isolation.py` rewritten: helper stays PID 1; private ipc/mnt/net/pid/uts namespaces verified
  against host ns ids passed by the launcher; per-execution cgroup (pids/memory, caller can only tighten);
  candidate dropped to its UID in-process, verified from outside (uid/gid/groups/caps/NoNewPrivs/Seccomp)
  before exec; runner death detected via POLLERR on stdout/stderr write ends -> whole tree killed;
  atomic never-reused UID leases (`/var/lib/aios/uid-leases`, O_EXCL, root-owned) + single-use
  `consume_lease`; subuid ranges excluded; mountinfo unescape fixed (non-ASCII); `/proc` exemption exact;
  stale empty cgroup sweep; CLI `--lease N | --consume UID | --remove-cgroup TOKEN | --sweep-cgroups`.
- `scripts/ci_repair_run_trusted_tests.py`: `unshare ... --ipc --uts`, no setpriv, leases via helper,
  cgroup removal in `finally`, sweep at start, isolation report fields, truncated-output -> UNKNOWN.
- `core/trusted_test_evidence.py`: `_bounded_communicate` (32 MiB/stream cap, `output_truncated`).
- Reproducers: IPC baseline `B reads RUN-A-SECRET` -> fixed `ABSENT`, no host object;
  runner SIGKILL baseline 27 procs survive -> fixed 0 (early and late).
- `tests/test_f7_02_run_isolation.py`: +13 tests (IPC SysV+POSIX mq concurrent, no-private-ipc fail-closed,
  runner SIGKILL x2, bounded pids/memory with concurrent run, output bound, non-ASCII/space mounts,
  leases, limit ceilings, verify_child, cgroup sweep). 23/23 passed here (root).

## Partially done (Phase 2, path 2)
- `core/independent_oracle.py`: worker AND oracle UIDs leased per run; explicit values accepted only as
  unused leases (`_run_uids`, BLOCKED otherwise); `run_worker`/`run_blackbox_case`/oracle eval no longer
  default to 65534. Signer UID stays fixed (key custody) — documented residual.
- Tests adapted (no weakening: worker-UID-survivor checks now use the run's leased UIDs via
  `sup.leased_since`; probes assert "DEDICATED" UID).
- **7 tests still FAIL** (signer-path fixtures build identities/results with fixed `io.WORKER_UID` while
  workers run under leased UIDs): `test_f7_f6_independent_oracle.py::{test_signer_rejects_forged_*,
  test_signer_crash_after_ledger_write_*, test_concurrent_duplicate_signing_requests_* x3,
  test_replaced_public_keyring_*}`, `test_f7_audit_remediation.py::test_correctly_signed_runner_claim_*`
  (line ~214 still uses `io.WORKER_UID`). Fix: use the run's leased worker UID consistently
  (see `sup.LAST_WORKER_UID` pattern in `tests/f7_audit_support.py::signing_request`).

## Not started
- Phase 3 (F7-03): class-scope names, `pytest` rebinding, conftest/imports mutating pytest, imported
  param fixtures, `__test__`; dependency-closure hashes; trusted sandboxed runtime-collection cross-check
  in the verifier; pytest version allowlist + provenance; evidence schema v2 with pytest version.
- Mutants for new F7-02 code; inventory regen after all changes (`build_test_inventory.py --write`);
  audit gate; full suite (NOT concurrently with mutation); non-root run; bound evidence; final report.

## Verdicts unchanged until verified
F7-01 BLOCKED, F7-02 FAIL (path 1 fixes reproduced only on this root Linux VM; path 2 incomplete),
F7-03 FAIL, F7-04 VERIFIED (test-only), F7-05 BLOCKED, F7-06 UNKNOWN.
Evidence integrity != evidence authenticity.
