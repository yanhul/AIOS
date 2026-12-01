# F7-AUDIT-01..06 remediation report (independent audit of PR #184 @ e1c4f4b)

Branch `ccr-73db9de8-0g3on1`, started from `claude/black-box-oracle-remediation-1memmp` @ `e1c4f4b`.
`main` and the PR #184 branch are untouched. Nothing merged, deployed or published. Production
workflows stay `if: false`. Production key custody stays **BLOCKED**.

Trust model and diagram: `docs/SECURITY_L5_F3_F4_F6_F7.md`, section "F7-AUDIT remediation: trust boundaries".

## 1. Remediation matrix

| Finding | Root cause (e1c4f4b) | Remediation | Status |
|---|---|---|---|
| F7-AUDIT-01 oracle/signer trust | oracle spawned without `setpriv` (orchestrator UID, root) → reads signer key/ledger; oracle holds the HMAC session key → can authenticate forged results | oracle = UID 61001 in its own pivot_root sandbox (only trusted `core/` mounted, no net); MAC/session key removed; signer re-parses raw worker bytes itself; statements carry `execution_attestation = RUNNER_CLAIM_NOT_INDEPENDENTLY_ATTESTED`, verifier requires `INDEPENDENTLY_ATTESTED` | **PASS** (filesystem denial, distinct identities, no shared signing authority, explicit trust model). Execution attestation itself: **UNKNOWN** (residual, documented) |
| F7-AUDIT-02 worker isolation | mount ns + UID 65534 only; host root visible except one hidden path | `core/sandbox_supervisor.py`: tmpfs root, ro bind of runtime + candidate + stub, pivot_root + detach host root, ro root, minimal `/dev`, no `/proc` `/sys`, noexec size-limited scratch tmpfs, pid/net/ipc/uts/mnt ns, cgroup memory/pids/cpu, rlimits, no_new_privs, credential+namespace verification from outside, PID-1 kill + empty-cgroup proof; fail closed | **PASS** for every listed attack (namespace sandbox, not a VM; kernel exploits out of scope) |
| F7-AUDIT-03 real inventory | no `tests/contracts/` in AIOS; only synthetic fixtures | `tests/contracts/INVENTORY.json`: all 927 statically derived test ids, each classified + justified; 4 tests converted to 26 real contract cases (literal expectations from the tests); verifier/signer re-derive the inventory from git blobs (`ast`, no execution) | **PASS** (complete accounting). Real suite verdict: **UNKNOWN** (923 white-box / security-critical tests) |
| F7-AUDIT-04 verifier-owned contracts | `verify_test_attestation(expected_contracts=...)` trusted the caller's mapping | parameter removed; verifier takes `trusted_repo` and loads contracts + inventory from `base_sha` git objects, recomputes base tree, config digest, contract digest, case + test inventory digests, re-evaluates; `reconcile_repair(trusted_repo=)`, CI scripts pass `AIOS_REPAIR_TRUSTED_REPO` | **PASS** |
| F7-AUDIT-05 identity separation | UIDs configurable, never cross-validated; checks after candidate execution | `core/sandbox_identity.py`: distinct, non-root, in range, ≠ orchestrator, dedicated (no process outside AIOS cgroups); trusted code/.git not writable by them; signer preflight (owner, mode, symlink, hardlink, fstat identity) before any candidate code; supervisor verifies running uid/gid/caps/NoNewPrivs; signer checks `getresuid`; oracle UID swap refused | **PASS** |
| F7-AUDIT-06 non-root cleanup | `chmod` of worker-owned dirs; root-only tests; `ignore_errors=True` hides residue | workers/oracle never write host disk (tmpfs); pinned run root (dev,ino), fd-based no-follow no-cross-mount removal; foreign entries → delegated root helper (`core/cleanup_helper.py`); residue/crash → blocker, next run BLOCKED (flock'd in-flight markers) | **PASS** for detection/reporting/blocking; delegated helper via real `sudo -n` from a non-root runner: **UNKNOWN** (not executable here) |

## 2. Changed files

Core: `core/sandbox_supervisor.py` (new), `core/worker_sandbox.py` (new), `core/sandbox_identity.py` (new),
`core/run_cleanup.py` (new), `core/cleanup_helper.py` (new), `core/independent_oracle.py`,
`core/attestation_signer.py`, `core/blackbox_contract.py`, `core/trusted_test_evidence.py`, `core/repair_reconcile.py`.
Scripts: `scripts/ci_repair_reconcile.py`, `scripts/ci_repair_publish.py`, `scripts/build_test_inventory.py` (new),
`scripts/repro_f7_audit.py` (new), `scripts/repro_f7_a1_a5.py`.
Contracts: `tests/contracts/INVENTORY.json`, `tests/contracts/canonical_json.json`, `tests/contracts/protected_test_paths.json`.
Tests: `tests/test_f7_audit_remediation.py` (new, 52), `tests/test_f7_audit_inventory.py` (new, 19),
`tests/f7_audit_support.py` (new fixtures), `tests/test_f7_blackbox_oracle.py`, `tests/test_f7_f6_independent_oracle.py`,
`tests/test_repair_reconcile.py` (adapted to the new API; no assertion weakened — removed MAC cases are replaced by
"legacy MAC envelope refused" and "raw bytes tampered" cases; caller-supplied digests replaced by verifier recomputation tests).
Docs: `docs/SECURITY_L5_F3_F4_F6_F7.md`, this file, `docs/evidence/f7-audit/*.jsonl`. `.gitignore`.

## 3. Adversarial test matrix (all in `tests/test_f7_audit_remediation.py` unless noted)

| Attack | Result | Negative control (vulnerable fixture) |
|---|---|---|
| oracle reads key / lists ledger / lists signer dir / renames key / writes ledger / writes trusted code | ENOENT/EROFS; uid 61001, no groups | same probe with orchestrator (root) identity: ALLOWED |
| compromised oracle forges contract-valid observation | signer refuses ("signer's own parse") | — |
| runner (TCB) forges consistent raw bytes | signed, but verifier UNKNOWN (execution not independently attested) | — |
| oracle launched under another UID | signer refuses | — |
| worker: /etc/passwd, host /tmp secret, other checkout, runner command file, /proc, /sys, /dev, env secrets, writes outside scratch, exec in scratch, mknod, network ext/lo | all denied (exact expected observation PASS) | host-root fixture (no pivot_root): host visible → FAIL |
| fork bomb / disk fill / fd exhaustion | EAGAIN / EFBIG / EMFILE (bounded) | — |
| memory exhaustion | cgroup kill → UNKNOWN | — |
| detached descendants, late writer (`test_f7_blackbox_oracle.py`) | killed; no 65534 process survives | — |
| missing mount / non-root supervisor / no cgroup | isolation not established → worker never executed → UNKNOWN | good config control runs |
| caller supplies forged contracts / digests | `TypeError`; real verifier rejects | e1c4f4b-style caller-trusting verifier: forged buggy run re-evaluates to PASS |
| rebinding base tree / config / contract digest / inventory digest / repository / expiry | rejected | positive control: synthetic attested production statement verifies |
| contract edited after run / working-tree edit / other base | old base unaffected; other base rejected | — |
| reconcile/publish bypass (AST audit of all callers) | only verifier-owned path | — |
| signer=worker, signer=oracle, oracle=0, signer=0, worker=0, malformed, orchestrator-shared, in-use UID | refused before any worker (0 workers started) | — |
| key wrong owner / group-readable / symlink / hardlink / ledger owner / ledger mode | signer preflight BLOCKED before any worker | — |
| signer effective UID ≠ validated identity | refused | — |
| non-root cleanup with worker-owned nested read-only dirs + symlink escapes | reported, delegated (sudo unavailable → failed), BLOCKED; outside files intact; root helper then removes | e1c4f4b cleanup as non-root: crashes with PermissionError, residue silent |
| swapped run root (symlink) | not deleted through; BLOCKED | — |
| crash during initialization / during cleanup | next run BLOCKED | — |
| repeated cleanup, concurrent runs (staggered, shared ledger) | idempotent; distinct roots; signed once | — |
| cleanup after PASS/FAIL/UNKNOWN/timeout/worker crash/oracle crash/signer crash/partial init | verified clean every time | — |
| inventory: delete/duplicate/replace contract, untracked test (function, method), removed/partial/duplicated entry, unclassified/unjustified, security test re-labelled converted, orphan contract, stale digest, missing manifest, base change (`tests/test_f7_audit_inventory.py`) | UNKNOWN (ContractError) | real contracts vs deliberately broken `is_protected_test_path`: FAIL |

## 4. Before/after reproduction

`scripts/repro_f7_audit.py` (root). Raw output: `docs/evidence/f7-audit/`.

| Finding | `vulnerable --tree <e1c4f4b>` (exit 1) | `remediated --tree .` (exit 0) |
|---|---|---|
| 01 | oracle uid 0, read_key ALLOWED, list_state ALLOWED, holds MAC key | uid 61001, ENOENT/ENOENT, no MAC |
| 02 | /etc/passwd, host secret, /proc/1, /sys visible | none visible, PASS |
| 03 | 0 contract cases, no inventory | 927 tests accounted, digest `333ecf09…84ac9` |
| 04 | forged contracts make a buggy run verify PASS | TypeError; own recomputation rejects |
| 05 | signer_uid = worker_uid: candidate code executed before refusal | refused before any worker |
| 06 | non-root cleanup crashes (EPERM), residue silent | residue reported, next run BLOCKED |

## 5. Test results (exact commands, exit codes)

| Command | Result | Exit |
|---|---|---|
| baseline `python3 -m pytest -q -x -p no:cacheprovider` @ e1c4f4b (root) | 1193 passed, 24 skipped | 0 |
| `PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider -rs` (root, final tree) | 1265 passed, 24 skipped | 0 |
| same as UID 61500 via `setpriv`, **no sudo**, `GIT_CONFIG safe.directory` (checkout owned by root) | 1119 passed, 168 skipped, 2 failed | 1 |
| `python3 scripts/architecture_boundary_check.py` | finding_count 0 | 0 |
| `python3 scripts/test_audit_gate.py <changed test files>` | PASS (6 files), 10 warnings | 0 |
| `python3 scripts/build_test_inventory.py --check` | OK, 927 | 0 |
| `python3 scripts/repro_f7_a1_a5.py remediated --tree .` | A1/A5: FAIL, no verifiable PASS | 0 |
| `python3 scripts/repro_f7_audit.py vulnerable --tree <e1c4f4b>` | 6/6 reproduce | 1 |
| `python3 scripts/repro_f7_audit.py remediated --tree .` | 0/6 reproduce | 0 |

Non-root classification: the 2 failures (`test_ci_repair_run_trusted_tests.py::test_trusted_tests_run_in_network_and_pid_sandbox_without_git_metadata`,
`test_minimind_key_isolation.py::test_same_uid_workload_is_not_isolation`) are pre-existing tests that need `sudo` / a passwd
entry; they fail identically on e1c4f4b under the same UID (verified). The 168 skips: 139 sandbox/identity tests need root or
passwordless sudo (UNKNOWN as non-root, never PASS), 12 minimind OS e2e roles not provisioned, 6 F6 sudo sandbox, 4 cross-repo
gateway CLI, 3 Windows-only, 2 L5 root/setpriv, 1 kicad-cli, 1 audited commit absent from a shallow clone. Without the
`safe.directory` override, 18 inventory tests additionally error because git refuses a root-owned checkout for another UID.

## 6. Remaining UNKNOWN / BLOCKED

* **UNKNOWN**: independent execution attestation (no mechanism exists) → no black-box PASS verifies.
* **UNKNOWN**: 923 of 927 AIOS tests (white-box / security-critical) have no independent verdict.
* **BLOCKED**: production key custody (only TEST_ONLY).
* **UNKNOWN**: non-root runner WITH passwordless sudo end-to-end (creating such an account was not permitted in this environment).
* **UNKNOWN**: cgroup v2 path (host is v1 hybrid); GitHub-hosted runner behaviour (workflows disabled, not run).
* Pre-existing defect (reported, not fixed): `tests/test_capabilities.py` defines two tests twice; the first definitions never run.

PR #184 is **not** declared secure: the evidence pipeline is now fail-closed, but it cannot produce a trusted PASS.
