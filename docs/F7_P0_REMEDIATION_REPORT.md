# F7 P0 remediation report (after the independent audit of bcfb923)

Local branch `f7-p0-remediation-2` (never pushed by this session; `wip/f7-p0-remediation` = 1bbb35e was pushed on request earlier).
Environment of every result below: Ubuntu 24.04.5, Linux 6.18 x86_64, **root (uid 0)**, Python 3.13.18, pytest 9.1.1.
Nothing here generalizes beyond that environment.

## 1. Baseline and commits
| Role | Commit | Tree |
|---|---|---|
| Audited baseline | bcfb923180a43cc20973f21c796c89c612de5cd3 | 57a5ad6aeda4bdd949bb924ba82299ef55fddd37 |
| Handover WIP (F1-F3 found in its diff) | 1bbb35e8eda123a1c815aa2a59489ccb2da0ef03 | 955c64505041006c5a850b606131f866b9a6c370 |
| This remediation (code) | 0b3ef1ca373b7b71fe1d40382d4e923665e38a76 | db3b6e0defa9d3f054f628f6b2b1ddb022bb0066 |

Handover check: packaged `1bbb35e.patch` applied to 1337f10 reproduces tree 955c6450 exactly; its hash differs from a
freshly generated patch only in abbreviated blob ids (repository was unshallowed in between).

## 2. Findings, root cause, fix
| ID | Root cause (1bbb35e) | Fix (0b3ef1c) |
|---|---|---|
| F1 | `scripts/ci_repair_run_trusted_tests.py` ignored the `--sweep-cgroups` exit code and its `busy` list; the sweep removed any EMPTY aios-run-* cgroup, including one a live run had just created. | `core/run_isolation.py`: owner lock (flock on /run/aios-cgroup-locks/<token>, taken before mkdir, held by the helper, read-only fd); sweep/cleanup act only on cgroups whose lock they can take; rmdir success proves emptiness; states removed / in_use / leaked / unreadable / unverified; any of the last three -> rc 125. Launcher: `_sweep_problem()`; if not clean no sandbox starts and the result is UNKNOWN. |
| F2 | Leases were taken but never consumed on the path-1 execution path; a UID could run twice or unleased. | Lease = {owner token, expiry}; the path-1 helper calls `consume_lease(uid, token)` before anything runs (O_EXCL, owner and expiry checked, single use). Path 2: `_run_uids` leases and consumes per run token; `sandbox_run` asserts the UID was consumed by this run's token for every worker/oracle launch; explicit UIDs need their lease owner token. |
| F3 | `tests/f7_audit_support.LAST_WORKER_UID`: module-level run identity read by signing fixtures. | Removed; `lease_run()` returns a per-run (uids, token); `raw_blackbox(..., run_identity=)`; signing requests carry their own identity. Test-only, but it decided which identity a fixture declared. |

Residuals (not fixed): the path-2 **supervisor itself** does not check leases (the check is in its only trusted caller,
`sandbox_run`); a lease without an owner lock (ownerless cgroup) blocks all new sandboxes until an operator clears it;
host disk usage of the bound run directories is bounded only per file (RLIMIT_FSIZE).

## 3. Reproducers (bound evidence `docs/evidence/f7-runtime/bound-0b3ef1c`)
| Reproducer | 1bbb35e | 0b3ef1c |
|---|---|---|
| F1a ownerless cgroup with a live member | sweep rc 0, launcher would start a sandbox | rc 125 (unverified), launcher blocks |
| F1b empty cgroup of a live run | deleted | in_use, untouched |
| F2 same UID twice | ran twice | second: rc 125 "already used" |
| F2 unleased UID | ran | rc 125 "not leased" |
| IPC (`ipc_repro.py`) | (bcfb923: B read A's shm) | **NOT RUN at 0b3ef1c**: script uses removed `allocate_ids`; property covered by `test_ipc_objects_of_one_execution_are_invisible_to_a_concurrent_one` |
Earlier (1bbb35e, unbound session logs): runner SIGKILL left 27 candidate processes on bcfb923, 0 after the fix.

## 4. Tests (bound evidence, commit 0b3ef1c)
| Run | Exit | Result |
|---|---|---|
| f702_tests (`tests/test_f7_02_run_isolation.py`) | 0 | 36 passed, 0 skipped |
| inventory_check | 0 | OK |
| test_audit_gate --base 1bbb35e | 0 | PASS |
| mutation | 0 | CONTROL_PASS + 48/48 KILLED (11 new F1/F2/P1 mutants); "P1 runner death not detected" is killed only by the killed-while-running case |
| full_suite | 0 | 1435 passed, 0 failed, 24 skipped (skips are environment: Windows, kicad, gateway CLI, OS-isolation e2e, non-root UID) |
Manifest SHA256: f533127b35f0b32f966930e2141ef84b0daec5352627c9ec5aa6931be3c0915c. `python3 scripts/f7_evidence.py verify docs/evidence/f7-runtime/bound-0b3ef1c/manifest.json` -> BOUND.

## 5. Signer threat model (audit, no code change)
- Signer runs through the supervisor in host mode under the fixed key-custody UID (default 61002), shared by all runs.
- Workers/oracle run in a pivot_root sandbox (no host filesystem, private mnt/net/pid/ipc/uts, seccomp keyrings,
  leased per-run UIDs); they cannot read the key, the ledger, sockets or other runs' files (existing tests
  `test_worker_cannot_reach_oracle_signer_key_tree_network_or_secrets`, `test_oracle_identity_cannot_read_enumerate_or_replace_signer_material` pass).
- The signer binds run nonce, identities (now per-run worker/oracle UIDs), tested patch, envelope and re-evaluated raw
  runs; duplicate requests sign at most once (tests pass). It does NOT authenticate the orchestrator beyond file
  ownership, and one signer key serves all runs: a compromised signer process (e.g. a parsing bug on candidate-influenced
  oracle output) can sign for any run. Per-run signer UIDs would not change that (one key). Proper fix = separately
  administered signing service/HSM with authenticated requests -> belongs to F7-05 (BLOCKED).

## 6. Evidence: integrity != authenticity
The manifest proves integrity and internal consistency of logs bound to commit/tree/argv/environment. It does not prove
that the runs happened: this session (root) could fabricate a consistent set. No independent runner or trust anchor exists.

## 7. Verdicts
| Item | Verdict |
|---|---|
| F1 | Code changed, reproduced before/after, regression + mutants: **VERIFIED in this environment only**; NOT RUN non-root |
| F2 | same as F1 (supervisor-level lease check absent: documented residual) |
| F3 | VERIFIED in this environment (test-only fixture; concurrency test added) |
| Signer cross-run isolation | Worker->signer isolation demonstrated by existing tests; shared signer authority across runs remains: **BLOCKED (F7-05)** |
| F7-01 | BLOCKED |
| F7-02 | **NOT VERIFIED**: non-root NOT RUN, signer shared authority open, disk usage bound partial |
| F7-03 | **FAIL / NOT RUN**: Phase 3 (5 fail-open patterns, dependency hashes, runtime collection cross-check, pytest pinning) not started |
| F7-04 | VERIFIED (test-only seam) |
| F7-05 | BLOCKED |
| F7-06 | UNKNOWN |

## 8. Not run / blocked
Non-root (needs a dedicated user with passwordless sudo; not provisioned), Python 3.12, aarch64, GitHub runner, Phase 3.

## 9. Re-verification by an independent auditor
```
git checkout 0b3ef1ca373b7b71fe1d40382d4e923665e38a76
sudo python3 -m pytest -q -p no:cacheprovider -rs tests/test_f7_02_run_isolation.py
sudo python3 scripts/f7_runtime_mutation.py
sudo python3 -m pytest -q -p no:cacheprovider -rfEs
sudo python3 docs/evidence/f7-runtime/bound-0b3ef1c/f1f2_repro.py <checkout-of-1bbb35e>   # expect the 1bbb35e column
sudo python3 docs/evidence/f7-runtime/bound-0b3ef1c/f1f2_repro.py <checkout-of-0b3ef1c>   # expect the 0b3ef1c column
python3 scripts/f7_evidence.py verify docs/evidence/f7-runtime/bound-0b3ef1c/manifest.json
```
Do not run mutation and the full suite concurrently (shared cgroups, locks and lease registry).

---

# Round 3 (scope requested after review of 0b3ef1c)

Code commit `4b1db0cbfb0ec7c004d5e6528a43bcd8c68e9df9` (tree `aa14889f0b33405be36ca8bad3ab7a07099420de`), parent `46502e0`.
Same environment (root, Linux 6.18 x86_64, Python 3.13.18, pytest 9.1.1). Evidence: `docs/evidence/f7-runtime/bound-4b1db0c` (manifest SHA256 0bf2bc025cec7abacff0e022fe06b665e5d37f9ef56c9b4571151707b9f7bd7f, BOUND).

| Item | Root cause at 46502e0 | Change | Reproducer 46502e0 -> 4b1db0c |
|---|---|---|---|
| F1 discovery | `sweep_stale_cgroups` skipped unlistable cgroup hierarchies (`except OSError: continue`); `_cgroup_paths` used `os.path.isdir`, which answers False on errors | Only ENOENT means absent; listing errors -> `unreadable`; existence checks via stat; any error in `_clean_token` -> `unreadable` | listdir denied: reported clean -> unreadable; stat denied without lock: clean -> unreadable |
| F2 supervisor | lease verified only in the `io.sandbox_run` wrapper; the supervisor ran any UID | `sandbox_supervisor.check_lease` (stdlib, own implementation): token format, allocation range, uid == gid, root-owned registry, O_NOFOLLOW, owner == `lease_token`, malformed -> refuse; host mode refuses a worker lease | supervisor run directly as 65534 without lease: ran ("RAN") -> refused ("lease: ...") |
| UID allocator | `_used_ids` ignored every OSError (account files, /proc) | Only absence tolerated (missing file, exited process); anything else -> IsolationError, no lease | /proc status unreadable: 80 ids returned silently -> refused |
| F3 | request-level test only | `test_concurrent_real_signing_keeps_each_runs_identity`: two runs signed concurrently by the real signer, completion order reversed, repeated; each attestation binds its own worker UID; verifier still UNKNOWN (F7-RT-01) | new test (F3 code fix was already in 0b3ef1c) |

Bound results at 4b1db0c: f702 tests 47 passed / 0 skipped; inventory OK; audit gate PASS; mutation CONTROL_PASS + 53/53
KILLED (5 new R3 mutants); full suite 1446 passed, 0 failed, 24 skipped (environment skips, not passes).

Post-evidence finding (fixed in the following commit, not covered by the bound evidence): the supervisor-lease test only
checked that a rejection reason contained "lease"; with the lease branch removed, the host-mode branch still rejected
token-bearing requests, so the mutant was killed by only 2 of 7 cases. The assertion now requires each case's exact
reason; the same mutant now fails 7 of 7 cases (manual run).

Residuals: the signer still uses one shared key-custody identity (F7-05, BLOCKED); an ownerless cgroup blocks all new
sandboxes until an operator clears it; non-root NOT RUN; F7-03 (Phase 3) NOT RUN.
Verdicts unchanged: F7-01 BLOCKED, F7-02 NOT VERIFIED, F7-03 FAIL/NOT RUN, F7-04 VERIFIED, F7-05 BLOCKED, F7-06 UNKNOWN.
Evidence integrity is not evidence authenticity.
