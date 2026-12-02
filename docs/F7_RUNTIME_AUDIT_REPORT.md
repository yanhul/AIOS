# F7 runtime security audit — PR #184 @ `0cb0e35`

Audit branch `f7-runtime-audit` (local only), started from `0cb0e35` on `ccr-73db9de8-0g3on1`.
Nothing pushed, merged, deployed or published; PR #184 untouched; no production key, provider or resource used.

Commits on top of `0cb0e35`:

| Commit | Content | Suite (root) |
|---|---|---|
| `6a5f2ca` | F7-RT-03 inventory fail-closed, F7-RT-04 replace-ref-proof base binding, F7-RT-05 full-credential dedication, F7-RT-06 leaked-cgroup blocker | 1292 passed, 24 skipped, exit 0 |
| `f08af83` | F7-RT-06b supervisor leaves run cgroup; F7-RT-05b dead tasks ignored | 1294 passed, 24 skipped, exit 0 |
| `4b0652d` | F7-RT-01 verifier never accepts runner-self-asserted execution attestation | **1275 passed, 22 failed**, 24 skipped, exit 1 (all 22 = F7-RT-01 gate, see §6) |
| (this commit) | report + evidence | — |

## 0. Evidence status and 2026-12-01 hardening

The test-results artifact below is historical. Its recorded `head` is `4b0652dc1e02b3adba5327e927b9b467929fefc9`,
its branch field is `f7-runtime-audit`, and the downstream-seam runs are labelled only as "seam commit".
Those runs are **not bound to commit `a1c677e7246067374eac16daf9c52ccdf47e7c75` or any descendant**.
The JSON now marks this artifact `HISTORICAL_UNBOUND_TO_CURRENT_BRANCH_HEAD`; its pass counts must not be used
to validate a later branch head. A fresh run must record the exact commit SHA, tree SHA, commands, JUnit SHA256
and result-artifact SHA256.

A separate hardening branch, `fix/f7-seam-audit-hardening-20261201`, was created from `a1c677e`.
It adds a typed `IndependentAttestationUnavailable` reason for the final F7-RT-01 gate, makes the seam catch
that exact exception rather than matching an error-message substring, documents that pytest/environment/request
checks are test-hygiene heuristics rather than a security boundary, adds a subprocess test demonstrating that
those heuristics can be forged, and makes mutation-plan application roll back its own partial writes. A regression
test covers a missing later mutation anchor.

**Verification status of this hardening branch: NOT RUN in this session.** The source changes and regression tests
were committed through the GitHub contents API; no local checkout/runtime was available to execute pytest or the
mutation runner. The new test results must therefore remain UNKNOWN until CI or a controlled local run verifies
the exact branch head. No F7 blocker is closed by these changes.

### 0.1 Independent verification, 2026-12-02 (supersedes the "NOT RUN" note above for the listed commits only)

Evidence: `docs/evidence/f7-runtime/independent-verification-20261202/manifest.json` (Python 3.13.18, Ubuntu 24.04.5,
Linux x86_64, **root**; 24 skips). Results are bound only to the commits named there.

* `2faa466` (tree `cd46af5`): full suite **exit 1 — 15 failed**, 1303 passed, 24 skipped. 10 seam tests still
  referenced the removed `SEAM_GATE`; 2 new tests were missing from `INVENTORY.json` (inventory `--check` DRIFT,
  5 inventory tests fail closed). Mutation runner: CONTROL_FAIL. Its anchors for the seam/F7-RT-01 mutants were
  stale, which would have turned 3 mutants into NOT_RUN counted as success.
* `917df13` (tree `c4ceab1`): fixes the above. Mutation rollback is now bytes-based, attempts every file, reports
  failures (`RollbackIncomplete`) and never overwrites a concurrent edit. Full suite **exit 0 — 1331 passed**,
  24 skipped. Mutation runner 18/18 KILLED. Inventory OK. Test-audit gate PASS.
* Unchanged verdicts: F7-01 BLOCKED (no independent trust anchor), F7-05 BLOCKED. The seam context checks are forgeable
  inside the same process (reproduced). The production verifier still raises the typed F7-RT-01 gate in a forged
  pytest context (reproduced).

### 0.2 F7-03 case-level inventory and bound evidence (commit `56806e2`)

* The verifier now derives every runtime node, including each parametrized case, from the trusted base git blobs
  (`core/static_case_ids.py`, ast only, no import or execution). `INVENTORY.json` schema v2 must equal that
  derivation field by field (source digest, case status, reason, node ids, per-case class, collection provenance,
  case digest). Cases whose id is not fixed by source are UNKNOWN, never guessed, and make
  `verify_test_attestation` and the signer refuse. `static_test_ids` now fails closed on test methods inherited
  from a local class (they were silently omitted before).
* At `56806e2`: 1421 runtime nodes = 1356 statically verified + 65 nodes in 12 tests that stay UNKNOWN; 0 invented,
  0 hidden (cross-checked against `pytest --collect-only`, which is a cross-check, not a trust source).
  **F7-03 remains FAIL/UNKNOWN while those 65 cases exist.**
* Evidence: `docs/evidence/f7-runtime/bound-56806e2/manifest.json` (schema `aios.f7-evidence/v1`), checkable with
  `python3 scripts/f7_evidence.py verify docs/evidence/f7-runtime/bound-56806e2/manifest.json`. Each log embeds its
  label, commit, tree, clean flag, argv, Python, OS/kernel, UID and exit code. This proves integrity, not
  authenticity: only an independent re-run authenticates a result. The `counts` of the `mutation`,
  `collect_only`, `inventory_check` and `test_audit_gate` runs are not pytest test counts; read their logs.
* `independent-verification-20261202/` stays as recorded and verifies as HISTORICAL_UNBOUND.

### 0.3 F7-02 cross-run isolation, F7-03 closure, evidence authenticity (commit `bcfb923`)

Evidence: `docs/evidence/f7-runtime/bound-bcfb923/manifest.json` (verify with `scripts/f7_evidence.py verify`).
Environment: Python 3.13.18, Ubuntu 24.04.5, Linux 6.18 x86_64, **root**. Integrity only (see below).

**F7-02 findings (reproduced on `c66c405`, runs `baseline_c66c405_*`).**
* Host-rootfs trusted-test sandbox (`scripts/ci_repair_run_trusted_tests.py`): every execution ran as the shared
  UID 65534 with the host filesystem visible (`unshare --mount-proc` gives a mount namespace but no private
  `/tmp`). Run B read run A's `0600` secret, modified it while A ran, planted a `conftest.py` into A's tree, read
  the runner checkout, and planted data in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and the per-UID user
  keyring that a later run C read.
* Supervisor sandbox (`core/sandbox_supervisor.py`, pivot_root): filesystem isolated, but the per-UID user
  keyring was a cross-run channel (`isolated: true` reported) and per-UID `RLIMIT_NPROC` let run A starve a
  concurrent run B (0/20 forks).

**Fix (smallest demonstrated boundary).** Dedicated, otherwise unused UID/GID per execution; a private mount
namespace with private tmpfs over `/tmp`, `/var/tmp`, `/dev/shm`, `/run`, only the execution's own directories
writable, runner checkout/workspace/temp hidden, every other mount read-only and verified from mountinfo
(fail closed); new session keyring; seccomp denying `add_key`/`request_key`/`keyctl` (supervisor verifies
`Seccomp: 2` from `/proc`); dedicated worker UID per run in the supervisor path; junit read with
`O_NOFOLLOW`. A unique directory alone was not sufficient (same UID traversed it); a unique UID alone was not
sufficient (world-writable host dirs and `/tmp` remained shared). `tests/test_f7_02_run_isolation.py`: 11
passed, 0 skipped here; it skips without root/passwordless sudo, which is NOT a pass.

**F7-03.** 12 tests (65 nodes) got literal `ids` (no value or body change; all 65 still pass), one imported
skip mark is spelled as `pytest.mark.skipif(*sandbox.args, **sandbox.kwargs)`, one ids callable identical to
pytest's default was removed (node ids unchanged), float `+`/`-`/`*` became derivable. At `bcfb923`:
1434 runtime nodes = 1434 statically verified, 0 UNKNOWN; 2 shadowed definitions are never collected and are
accounted as `NOT_COLLECTED_SHADOWED`.

**Evidence authenticity (Part C): NOT ESTABLISHED.** `f7_evidence.py` proves integrity and consistency, not
that a run happened. Anyone able to run code here (including this auditor, as root) can fabricate a consistent
log + manifest. An independent runner would need: a runner identity the repository cannot assume (e.g. a
GitHub-hosted runner's OIDC token with `job_workflow_ref`/`job_workflow_sha` pinned to a protected ref, or a
separately administered host); a signature by a key the job and the candidate cannot read (Sigstore keyless via
OIDC + transparency log, or an HSM-held key on the independent host); a receipt binding commit SHA, tree SHA,
argv, environment digest, runner image digest, exit code and log digests; and candidate code executing only
inside the isolated sandbox so it cannot rewrite the log before it is digested and signed. None of this exists
or can be enabled from this session (workflows are disabled; no push). Until it exists, every result here is
re-runnable evidence, not authenticated evidence. F7-01/F7-05 remain BLOCKED.

## 1. Executive verdict

**BLOCK.**

* F7-01 (independent execution attestation) is **FAIL at `0cb0e35`**, not UNKNOWN: any registered runner key could
  produce a verifier-accepted PASS without running anything, because the "independent attestation" gate read a field
  the runner key itself signs. Fixed in `4b0652d` by making PASS unreachable; the underlying capability is
  **BLOCKED** (no independent trust anchor exists).
* Five more defects were reproduced at runtime and fixed (F7-03, F7-04, F7-05 ×2, F7-06 ×2).
* No finding can be closed as PASS for the security property PR #184 is meant to deliver: a trusted test PASS.
  The pipeline is fail-closed; it cannot produce a trusted PASS.

## 2. Finding-by-finding status

| Finding | At `0cb0e35` | After this branch | Remaining |
|---|---|---|---|
| F7-01 execution attestation | **FAIL** (self-attestation accepted → PASS) | gate fixed (PASS unreachable) | **BLOCKED**: no independent attestation anchor; 22 downstream tests need an owner decision |
| F7-02 worker sandbox | PASS (runtime, root, cgroup v1) | PASS | **UNKNOWN**: cgroup v2, non-root+sudo runner, kernel exploits |
| F7-03 inventory completeness | **FAIL** (dynamic tests, conftest hooks, inherited unittest escaped) | static-level PASS (fail-closed) | **FAIL** at case level: 93 parametrized tests (476 runtime nodes) have no per-case mapping; 636 security-critical tests UNKNOWN |
| F7-04 provenance / base binding | **FAIL** (`refs/replace` substitutes base tree, contracts and executed code) | PASS | caller-supplied contracts were already removed in `f7c05c4` (re-verified) |
| F7-05 identity separation | **FAIL** (euid/suid/gid holders pass dedication) | PASS | **UNKNOWN**: non-root runner with passwordless sudo; key custody (TEST_ONLY only) **BLOCKED** |
| F7-06 cleanup / crash recovery | **FAIL** (supervisor SIGKILL/OOM leaks cgroup, unreported, next run starts; supervisor OOM-killable 12/12 at 8 MiB) | PASS | **UNKNOWN**: delegated `sudo -n` helper path, cgroup v2 |

## 3. Root causes and reproducers

All reproducers ran on this host against `0cb0e35` code (FAIL) and the fixed code (PASS). Raw results:
`docs/evidence/f7-runtime/adversarial_results.json`.

### F7-RT-01 — runner key self-asserts independent execution (FAIL → gate fixed, capability BLOCKED)
* **Root cause**: `verify_test_attestation` required `statement.execution_attestation == "INDEPENDENTLY_ATTESTED"`
  and `environment.key_custody != "TEST_ONLY"`. Both are fields of the statement signed by the runner key — the
  execution trust domain. The keyring has no notion of attestation or custody. Existing tests even used this as
  their "positive control".
* **Reproducer** (`docs/evidence/f7-runtime/repro/repro01.py`, regression `tests/test_f7_rt01_self_attestation.py`):
  sign a statement with a registered key, `execution_attestation=INDEPENDENTLY_ATTESTED`, custody `PRODUCTION` /
  `ANYTHING`, no worker executed → `0cb0e35`: **verified PASS**; fixed: UNKNOWN. Controls (tampered field,
  unregistered key, other run id, failing observation, honest runner claim) are rejected in both versions.
* **Fix**: after every other binding verifies, the verifier raises UNKNOWN unconditionally (F7-RT-01). The dead
  self-declared custody check is removed. This is not a status rename: no code path returns a PASS.
* **Not done**: no attestor was simulated. Required architecture (to close):
  1. a separate execution-attestation verifier trust anchor (its own keyring/root of trust, disjoint from runner
     keys, configured by deployment, never by the runner);
  2. evidence produced outside the runner host's control — e.g. a remote CI-provider OIDC/provenance statement
     (SLSA-style) binding repository, run, base SHA, patch digest, command and output digests, or hardware-rooted
     attestation (TPM quote / confidential-VM report) of the worker image and measured command;
  3. the verifier checks that evidence against (1) and binds it to the runner statement's digests;
  4. key custody expressed in the trust-anchor configuration (e.g. HSM/KMS-backed key ids), never in the statement.

### F7-RT-03 — static inventory misses runtime-collected tests (FAIL → fail-closed)
* **Root cause**: `static_test_ids` only saw top-level `def test*`/`class Test*` and literal `TestCase` bases;
  `load_from_git` never looked at conftest/pytest configuration.
* **Reproducers** (each committed with an inventory that the old verifier accepted, while pytest collected more or
  fewer tests): conditional `def` in `if`/`try`; `test_x = factory()`; `globals()[...]`; `setattr(module, ...)`;
  `class Checks(Base)` where `Base(unittest.TestCase)`; conftest `pytest_collection_modifyitems` deselecting a
  security test; `pytest_plugins`, `collect_ignore`, `python_functions`, `addopts`, `testpaths`.
* **Fix**: such constructs raise `ContractError` (UNKNOWN); local unittest inheritance and `from unittest import
  TestCase as X` are resolved; conftest files and root pytest config are loaded from the base commit and checked.
  The AIOS inventory is unaffected by the new rules (digest unchanged before new tests were added).
* **Open (FAIL at case level)**: parametrization is not expanded. `scripts/f7_runtime_inventory_audit.py` (real
  `pytest --collect-only`): 942 inventory entries, 940 runtime base ids, 0 missing, 0 unexpected, 2 SHADOWED,
  **93 parametrized tests / 476 runtime nodes without per-case mapping**. The two converted parametrized tests map
  by list order only.

### F7-RT-04 — `refs/replace` substitutes the base commit (FAIL → fixed)
* **Root cause**: trusted git reads honoured replace refs: `rev-parse <base>^{commit}` still returns `<base>` while
  `^{tree}`, `ls-tree`, `cat-file` and `git archive` return the replacement's objects.
* **Reproducer**: `git replace A B` where B changes `calc.py` and a contract → verifier, signer and the worker trees
  all used B under base SHA A.
* **Fix**: `--no-replace-objects` + `GIT_NO_REPLACE_OBJECTS=1` in `blackbox_contract._git`,
  `attestation_signer._git`, `independent_oracle.prepare_trees`.

### F7-RT-05 — identity dedication checked only the real uid (FAIL → fixed)
* **Root cause**: `_process_uids` read the first `Uid:` field only.
* **Reproducers**: process with ruid 4242, euid/suid 61002 (signer UID; can open the 0600 signer key) → accepted;
  process with gid 65534 (= worker gid) → accepted.
* **Fix**: all four uid and gid slots are checked. **F7-RT-05b** (found while verifying): the sandbox PID 1 is a
  zombie (PF_EXITING, already detached from its cgroup) until the supervisor reaps it; it was counted as an
  identity user, BLOCKING concurrent runs intermittently (2/6–4/6). Dead/exiting tasks are now ignored; live
  holders are still refused (regression test covers both).

### F7-RT-06 — supervisor crash leaks the run cgroup silently (FAIL → fixed)
* **Root cause**: the cgroup is removed only in the supervisor's `finally`; on SIGKILL/OOM nothing detected the
  leftover and `RunWorkspace` only tracked the on-disk run root. Worse, the supervisor joined the worker's cgroup
  and stayed there, so the worker's memory limit could OOM-kill the supervisor (**12/12** runs at 8 MiB).
* **Reproducers**: SIGKILL the supervisor mid-run → 3 leaked cgroups, orchestrator not told, next run STARTED;
  memory hog under 8 MiB → supervisor killed, cgroup leaked.
* **Process containment held**: the worker PID 1 dies by PDEATHSIG and the PID namespace is torn down (only a
  zombie remains until host init reaps it).
* **Fix**: `run_sandboxed` checks for `aios-sandbox-<token>` cgroups itself after the supervisor exits; leaks are
  isolation failures and are recorded on the owning `RunWorkspace` (`record_residue`) → cleanup unclean →
  persistent blocker → next run BLOCKED. The supervisor leaves the run cgroup immediately after fork.

### F7-02 — sandbox (no defect found; runtime PASS)
Runtime probes as UID 65534 (`scripts/f7_runtime_probes.py`): `/etc/passwd`, host secret, `/proc`, `/sys`,
`/proc/1/root`, symlink to host path, writes outside scratch, exec in scratch, mknod, `setuid(0)`, `chroot`,
external and loopback network all denied; `/dev` = null, urandom, zero; no inherited fds ≥ 3; no host env leak;
ids (65534,65534,65534), no groups; fork bomb bounded (pids limit hit, 0 survivors, cgroup removed); detached
`setsid` grandchild killed at timeout; stderr overflow → killed, output rejected; memory → cgroup kill.

## 4. Commands and actual results

Full detail, failed node ids and JUnit hashes: `docs/evidence/f7-runtime/test_results.json`.

| Command | State | Exit | Result |
|---|---|---|---|
| `PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider -rs` (root) | `0cb0e35` baseline | 0 | 1265 passed, 24 skipped |
| same | `6a5f2ca` | 0 | 1292 passed, 24 skipped |
| same | `f08af83` | 0 | 1294 passed, 24 skipped |
| same | `4b0652d` | 1 | 1275 passed, **22 failed**, 24 skipped |
| same as uid 61500 (`setpriv`, no sudo, no passwd entry, `safe.directory=*`) | `4b0652d` | 1 | 1129 passed, 18 failed (16 F7-RT-01, 2 pre-existing env: `sudo -n chown`, `getpwuid(61500)`), 174 skipped |
| `python3 -m pytest --collect-only -q` | `4b0652d` | 0 | 1321 nodes, 0 collection errors |
| `python3 scripts/f7_runtime_inventory_audit.py` | `4b0652d` | 1 | FAIL (parametrization only, §3) |
| `python3 scripts/build_test_inventory.py --check` | `4b0652d` | 0 | OK, 942 |
| `python3 scripts/f7_runtime_probes.py` (root) | `0cb0e35` code → `4b0652d` | 1 → 0 | 6/9 → 9/9 PASS |
| `python3 scripts/f7_runtime_mutation.py` | each state | 0 | all non-equivalent mutants KILLED (11 at `4b0652d`) |

A first baseline run (4 failures) was **discarded**: it ran concurrently with sandbox probes using the same worker
UID, so the identity check correctly refused; the 4 tests passed when rerun alone and the clean rerun is recorded.

Mutation (`scripts/f7_runtime_mutation.py`): each mutant re-introduces one root cause; KILLED only if the
regression tests ran and failed (no collection error). Removing only `--no-replace-objects` is an equivalent mutant
(the env var gives the same protection) and is mutated together with it instead. One initially SURVIVING mutant
(tree preparation honouring replace refs) exposed a weak assertion; the test was strengthened, then KILLED.

## 5. Environment and limitations

Linux 6.18.44 (Firecracker microVM), Python 3.13.18, pytest 9.1.1, git 2.43.0, root with full capabilities,
NoNewPrivs 0, no seccomp, **cgroup v1 hybrid**, user/net/pid/mount namespaces available, 4 CPUs, 16 GiB, PID 1 =
`process_api` (reaps zombies lazily).

* **UNKNOWN** — cgroup v2 code path (not available here).
* **UNKNOWN** — non-root runner **with** passwordless sudo (supervisor and cleanup helper via `sudo -n`); creating a
  sudoer was out of scope. Non-root without sudo was run: sandbox/identity tests skip (174, never counted PASS).
* **UNKNOWN** — GitHub-hosted runner behaviour (workflows not triggered, by rule).
* **UNKNOWN** — kernel-level escapes (namespace sandbox, not a VM).

## 6. Remaining blockers

1. **F7-01 BLOCKED** — no independent execution-attestation trust anchor (§3 F7-RT-01 lists what is required).
2. **22 tests red at `4b0652d`** — they test logic *below* the verifier (consumption ledger, replay, publish
   re-check, rebinding, reconcile full chain) and used the self-attested PASS as their vehicle. They were not
   modified, skipped or weakened. Options for the owner: (a) give them an explicit, test-only double that calls the
   real verifier and converts only the final F7-RT-01 rejection (all other bindings verified first); (b) drop
   `4b0652d` and keep F7-01 open as FAIL; (c) implement the attestation anchor. An attempt to apply (a) in this
   audit was refused by the session's safety policy as test modification; it is left to the owner.
3. **F7-03 case-level inventory** — parametrized expansions are not inventoried per case.
4. **Key custody BLOCKED** — only TEST_ONLY keys exist.
5. 636 of 942 inventory entries are SECURITY_CRITICAL white-box tests with no independent verdict (UNKNOWN).
6. Pre-existing: `tests/test_capabilities.py` shadows two tests (inventoried as `[SHADOWED@...]`).

## 7. Exact close criteria

* **F7-01**: an execution-attestation evidence type verified against a trust anchor disjoint from runner keys;
  a test that a runner-key-only statement is UNKNOWN (exists) and one where valid independent evidence for a
  *different* run/patch/output digest is rejected; end-to-end on a real runner. Owner decision on the 22 tests.
* **F7-02**: probe matrix PASS on cgroup v2 and on a non-root runner using `sudo -n`.
* **F7-03**: inventory entries per runtime node (or a verifier-checked expansion rule) and
  `scripts/f7_runtime_inventory_audit.py` exit 0; inventory audit run in CI against the base commit.
* **F7-04**: PASS now; keep `test_replace_ref_cannot_substitute_the_base_commit` and the AST caller audit green.
* **F7-05**: PASS now as root; repeat on the non-root+sudo runner; production key custody (HSM/KMS) designed.
* **F7-06**: PASS now as root on v1; repeat supervisor-kill/OOM probes on v2 and via `sudo -n`; delegated cleanup
  helper exercised end-to-end.
* **Merge gate**: full suite green with no skipped security test counted as PASS, all of the above with evidence
  produced independently of the runner. Until then: **BLOCK**.

## 8. Addendum — owner decision: isolated downstream test seam (option 1)

The owner chose option 1 for the 22 downstream tests made red by `4b0652d`. Delivered as a separate commit;
`0cb0e35..4b0652d` and the findings above are unchanged. **F7-01 remains BLOCKED; verdict remains BLOCK.**

**Production verifier unchanged**: `git diff --stat 4b0652d -- core` is empty; `core/trusted_test_evidence.py`
sha256 `eb117a2c…88ac78` at `4b0652d` and at HEAD. Only `scripts/f7_runtime_mutation.py` (audit tooling) changed
outside `tests/`.

**Seam** (`tests/downstream_seam.py`, fixture `downstream_test_only_attestation` in `tests/conftest.py`):
* calls the real `verify_test_attestation` with the caller's arguments; converts only an exception containing
  `(F7-RT-01)` — the verifier's last statement, reached only after every binding verified — and only for a
  statement claiming `INDEPENDENTLY_ATTESTED`; returns `dict(statement)` (the signed statement as the pre-F7-RT-01
  verifier returned it). It creates no signature, key, custody, attestation, receipt or ledger record;
* activation only inside a running pytest test item whose file is under `tests/`; refused outside pytest, from a
  plain Python process, for a non-test path, when any `AIOS_REPAIR_*` (repair/reconcile/publish) variable is set, and
  on double install; process-local `monkeypatch`, reverted after the test;
* every test using it carries JUnit property `evidence_class=DOWNSTREAM_TEST_ONLY` (and
  `downstream_seam_intercepted=<attestation id>` per interception). These outcomes are never F7-01 PASS.

The 22 downstream tests (12 functions) only gained the fixture parameter; no assertion, parametrization or skip was
changed.

**Negative tests** (`tests/test_f7_downstream_seam.py`, 19):
* self-attestation: production verifier still raises F7-RT-01; a separate process verifying the same attestation
  while the seam is active in the parent gets UNKNOWN (F7-RT-01);
* before the seam: re-signed base tree, protected config, contract digest, test inventory, case inventory, oracle
  identity, runner claim, unsandboxed env, expired window; call-side base SHA, patch digest, repository, run id,
  expiry, missing trusted repo; tampered signature; unregistered key; failing observation — all rejected with their
  own message, zero interceptions;
* activation: repair/publish env, no `PYTEST_CURRENT_TEST`, non-`tests/` path, non-item request, plain Python
  process, double install — all refused; AST/text audit: no file in `core/`, `scripts/`, `cli/`, `adapters/`, …,
  `aios.py` or `.github/` imports or names the seam (audit tooling `scripts/f7_runtime_mutation.py` may name it as
  text only; the import check still applies);
* consumption: a reconcile run under the seam writes a consumption record; once the seam is reverted the publish
  re-check (`verify_consumed`) and a fresh reconcile are both UNKNOWN (F7-RT-01); the seam's output fed back as an
  attestation is rejected.

**Results**

| Command | Exit | Result |
|---|---|---|
| `PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q -p no:cacheprovider -rs --junitxml=…` (root) | 0 | 1316 passed, 24 skipped; 36 tests labelled DOWNSTREAM_TEST_ONLY (22 downstream + 14 seam tests), all passed |
| same as uid 61500 (`setpriv`, no sudo) | 1 | 1164 passed, 2 failed (pre-existing env: `sudo -n chown`, `getpwuid(61500)`), 174 skipped (UNKNOWN); 30 DOWNSTREAM_TEST_ONLY passed |
| `python3 scripts/f7_runtime_mutation.py` | 0 | unmutated control 46/46 passed; 18/18 mutants KILLED (incl. 6 seam mutants and F7-RT-01 acceptance) |
| `python3 scripts/build_test_inventory.py --check` | 0 | OK, 953 |
| `python3 scripts/test_audit_gate.py <6 changed test files>` | 0 | PASS, 11 warnings |

While the seam tests were added, the first full run failed 1 test: the no-import audit flagged the mutation script
(audit tooling naming the seam as text). It was resolved by an explicit, justified tooling allowlist (import check
kept), and an unmutated control run was added to the mutation runner so that a pre-existing failure can no longer
be counted as a kill.

**Unchanged blockers** (merge gate): F7-01 independent execution-attestation trust anchor (BLOCKED); F7-03 runtime
inventory per parametrized case (FAIL); F7-05 production key custody (BLOCKED); cgroup v2, non-root+sudo runner,
GitHub-hosted runner (UNKNOWN). **Verdict: BLOCK.**
