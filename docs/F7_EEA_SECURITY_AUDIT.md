# F7 EEA security audit (PR #198)

- **Scope.** Adversarial review of `core/eea/**`, `scripts/eea_*`, `.github/workflows/eea-supervisor.yml` and the tests.
- **Audited baseline.** `a64b42b` (CI green, PR #198 draft, PR #197 at `fa4ba72`, B09 files unchanged).
- **Fixes.** Commit `3ad232d`, plus this report.
- **Production status.** Production stays **UNKNOWN**: there is no independent trust pin, no production signer and no infrastructure attestation.

## Findings

| # | Severity | Location (at a64b42b) | Status |
| --- | --- | --- | --- |
| F1 | High | `core/eea/verify.py:105-109` | Fixed in 3ad232d |
| F2 | Medium | `core/eea/protected.py:116-133` (shadowing by distribution name), `core/eea/execute.py` | Fixed in 3ad232d |
| F3 | Low | `core/eea/ledger.py:95-110`, `core/eea/signing.py:125-130` | Fixed in 3ad232d |
| F4 | Low | `core/eea/canonical.py:30-33` | Fixed in 3ad232d |
| F0 | Medium | candidate ran as ns id 65534 = overflowuid (`eea_launch.c`) | Fixed earlier in 9ad3285 |

### F1: production verifier trusted the runner's own attestation verdict

- **Threat.** A runner that is not attested holds a run authorization; that runner is either compromised or running a modified workflow. The signer service signs any schema-valid evidence that binds the authorized run. The runner puts `"runner_attestation": {"status": "attested", "delegation_source": "infrastructure"}` into the evidence.
- **Reproducer (before the fix).** Evidence built from the `_evidence` fixture with the bound pin digest and that dict, with production custody substituted. `verify(..., production=True)` returned **ATTESTED**.
- **Impact.** Once a production signer exists, the runner-attestation requirement could be met by a self-declaration. No production signer exists, so it was not exploitable today.
- **Fix.** The Supervisor carries the signed statement (fields plus signature) in the evidence. The production verifier re-verifies it through `runner_attestation.verify_in_evidence`:
  - the signature against `runner_attestation_keys`;
  - schema and `delegation_source`;
  - `run_id` against the request;
  - the anchors digest against the pinned anchors;
  - `launcher_sha256` against the evidence `init_digest`;
  - validity at `started_at`;
  - that the recorded fields equal the signed ones.
  
  The verifier also consumes the statement nonce once in its own ledger.
- **Regression.** `tests/test_eea_trust.py::test_production_verifier_rejects_self_declared_runner_attestation` and `::test_production_verifier_rechecks_statement_bindings_and_replay`.

### F2: dependency shadowing checked distribution names, not import names

- **Threat.** The candidate adds a top-level `yaml.py`, `py.py`, `_pytest/` or a stdlib name such as `json.py`. Because AIOS has `tests/__init__.py`, pytest prepend mode puts `/work` first on `sys.path`, so the candidate module replaces PyYAML, pytest internals or the stdlib in base test files that never import candidate code.
- **Reproducer.** With the lock names, `protected_hits(["yaml.py", "py.py", "_pytest/x.py", ...])` returned only `pytest.py` and `iniconfig/x.py`.
- **Impact.** The candidate can influence the exit facts of protected-only test files. There is no containment impact: the code still runs inside the sandbox.
- **Fix.** After the runtime is built and verified, `execute` derives import names from the installed site-packages (`runtime.top_level_names`) together with `sys.stdlib_module_names`. A changed top-level path that matches one of them gives **BLOCKED** before any unit runs.
- **Regression.**
  - `tests/test_eea_runtime.py::test_top_level_names_and_shadow_hits`;
  - `tests/test_eea_supervisor.py::test_end_to_end_module_shadowing_candidate_is_blocked_before_execution` (real sandbox, CI root job; requires the sentinel not to be written).

### F3: runner-controlled nonce used as a path in signer ledgers

- **Threat.** The evidence `nonce` comes from the runner. `NonceLedger.consumed/consume` joined it into a path.
- **Reproducer.**
  - `consumed("..")` returns True (an existence oracle outside the ledger).
  - `consume("/etc")` and `consume("a/../../x")` raise `FileNotFoundError` rather than a refusal, and do so after the run authorization has already been burned.
  - No write outside the ledger was achievable, because the temporary name embeds the nonce.
- **Fix.** Ledger names must match `^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$` (`ledger.safe_name`), otherwise `LedgerError`. The signer refuses unsafe nonce or authorization ids before touching either ledger. The verifier turns `LedgerError` into a verdict.
- **Regression.** `test_signer_refuses_path_like_nonce_without_touching_ledgers` (7 cases) and `test_nonce_ledger_rejects_unsafe_names`.

### F4: lone surrogates crashed canonical encoding

- **Reproducer.** `canonical_bytes(json.loads('{"a":"\\ud800"}'))` raised `UnicodeEncodeError`, so `verify()` raised an exception instead of returning a verdict.
- **Fix.** It now raises `CanonicalError`, which the signature check maps to BLOCKED.
- **Regression.** `test_verifier_lone_surrogate_is_a_verdict_not_a_crash`.

## Candidate execution boundary (actual effects, real sandbox; CI root job)

| Attack | Evidence |
| --- | --- |
| Modify protected source or launcher | Static BLOCKED (`test_protected_path_patch_blocked` parametrized). The launcher is compiled from the base blob, and the Supervisor's own files are byte-compared to base. |
| Replace runtime files | `test_runtime_and_bundle_read_only`; seal re-hash of venv and bundle. |
| Read signing material, modify ledger | `test_signing_key_and_evidence_unreachable`; the e2e attacking candidate (key bytes unchanged, ledger chain intact). |
| Forge completion | Protocol `END` comes only from the non-dumpable init over a CLOEXEC pipe closed before exec (`close_range(3,..)`). The probe verifies the init is unreachable. Candidate stdout is an untrusted digest. |
| Manipulate output | `test_output_flood_bounded` (cap, digest of total). |
| Leave descendants | `test_descendants_killed_and_reaped`; e2e `survivors_killed >= 1`; lease release refused while ids are in use. |
| UID ownership ambiguity | `test_candidate_id_is_not_overflow_id_and_foreign_files_are_not_its_own`. |
| Host repository data | `test_filesystem_and_host_repo_escape`, forbid identities, mount set equality. |
| Module shadowing | F2 e2e. |

## CI assumptions

- The workflow sets only `AIOS_EEA_DELEGATION_SOURCE=workflow`, which is a label.
- `evaluate()` returns `attested` only for a statement signed by a key pinned in the anchors. The repository anchors pin none.
- Tests that produce `attested` use throwaway keys created in the test.
- With F1 fixed, even a forged status field is not accepted by a production verifier.
- No test or document promotes the workflow-created delegation to infrastructure evidence.

## Remaining risks (not fixed: no demonstrated exploit; listed for review)

- **R1.** There is no run-level mutual exclusion. Leases live in a per-run directory and leaf names are deterministic (`u0000`). Two concurrent runs on one delegation fail with an uncaught `CgroupError` (fail closed, no evidence). An operator must serialize runs per delegated root.
- **R2.** `build_launcher` resolves `cc` from the Supervisor's `PATH`. That is the runner's own trust domain, not the candidate's.
- **R3.** `verify()` compares runtime, sandbox-policy and bundle digests only when the caller supplies them. A production verifier must pass its own locked baselines.
- **R4.** The pin's `environment` field is not required to equal `eea-production`.
- **R5.** The signer signs what an authorized Supervisor sends. Correct execution facts rest on Supervisor integrity on an attested runner. There is no remote attestation of the Supervisor process itself.
- **R6.** Trust-pin file checks cover the file and its parent directory only.
- **R7.** Exit codes of test files that import candidate code are candidate-influenced by design. `ATTESTED` means execution facts only.

## Production boundary hardening (R1–R7)

| Item | Status | Code | Regression tests |
| --- | --- | --- | --- |
| R1 exclusive cgroup lock | implemented | `core/eea/runlock.py`, `supervisor.run` | `tests/test_eea_runlock.py`: real two-process contention, SIGKILL crash recovery, unkillable leftover refused, release kept while populated, lock-dir/symlink checks, real cgroup leftover kill (root job) |
| R2 trusted compiler | implemented; digests measured, not attested | `core/eea/toolchain.py`, `eea/toolchain.json`, `sandbox.build_launcher` | `test_eea_sandbox.py` builds through the pin; toolchain mismatch → baseline `BLOCKED` |
| R3 verifier-owned baseline | implemented | `core/eea/baseline.py`, `verify.py` | `test_production_baseline_mismatch_blocked` (9 fields), `..._caller_cannot_weaken_or_replace_baseline`, `..._missing_forged_or_for_another_commit_unknown`, `test_baseline_compute_refuses_incomplete_base` |
| R4 `eea-production` only | implemented | `verify.py`, `supervisor.py` | `test_production_requires_exact_eea_production_environment`, `..._environment_substitution_and_injection`, `test_supervisor_takes_environment_only_from_the_pin` |
| R5 Supervisor identity | binding implemented; identity **unattested** (no infrastructure statement exists) | AUTH v2 `supervisor_code_digest`, RA v3 `supervisor_code_sha256` | `test_signer_binds_authorized_supervisor_code`, `test_supervisor_code_digest_matches_verifier_baseline`, the RA test where the statement names another Supervisor |
| R6 pin path integrity | implemented (descriptor walk) | `trust_pin._read_file` | symlinked or writable ancestor, hard link, foreign owner (root), replace during read, untrusted file system |
| R7 semantics | documented in `verify.py` and the runbook | — | existing status tests |

Production is still `UNKNOWN`. None of these are present: an independently controlled `eea-production` pin, a production signer, an infrastructure-attested Supervisor/launcher/runner, or signed toolchain measurements.
