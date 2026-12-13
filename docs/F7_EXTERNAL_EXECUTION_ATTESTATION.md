# F7 External Execution Attestation (EEA): threat model and Supervisor contract

Status: DESIGN, revision 2 (decisions of 2026-12-13 applied). No code in this change.
Autonomous repair stays disabled. Nothing in this design produces `PASS`.

## 1. What EEA is, and is not

EEA lets a Supervisor outside the candidate's OS sandbox prove **execution facts**
about a trusted test run: which base, patch, test bundle, runtime and sandbox policy
were used; which execution units it launched; how each process actually ended (exit
status, signal, timeout); and digests of what they wrote. The Supervisor signs
evidence it built itself from its own observations.

EEA does **not** prove that a candidate is correct or safe, and does not prove that
any test body or assertion ran. Any test that executes candidate code shares a
process with that test's assertions, so the candidate can forge or cut short the
outcome (`os._exit(0)`, patching pytest, writing JUnit, emitting reporter records).
Therefore:

- `PASS` is never derived from EEA. EEA has its own status set (section 7).
- F7 `evaluate_completion` keeps returning `UNKNOWN` for candidate-tainted runs.
- An F7 test that runs candidate code stays `UNKNOWN` even when it ran in its own
  process.
- Green CI never becomes `PASS`.

Out of scope for this PR: rewriting repair modules to run behind IPC, enabling
apply/propose/publish, moving F7 to `PASS`, and any claim of production-grade key
custody.

## 2. Decisions (2026-12-13)

| Topic | Decision | Condition |
| --- | --- | --- |
| Missing evidence with tamper signs | `BLOCKED` | Only with reliable, independent evidence of a violation (section 7). Loss without such evidence is `UNKNOWN`. |
| Process granularity | Full suite: one process per **test file**. F7 targeted suite: one process per **test node**. | Evidence records each unit's granularity. A per-file unit never claims per-node execution. |
| Bundle lock base | The PR's merge base | Resolved to an immutable commit SHA when the run is created and recorded in evidence. A branch name is never a bundle identity. A changed merge base is a new baseline: new run, new evidence. |

## 3. Actors and who controls what

| Asset | Controlled by | Candidate access |
| --- | --- | --- |
| Supervisor code | Base tree at the locked `base_commit` SHA, run by the runner UID | None; never loaded from the candidate tree or patch |
| Test bundle (tests, conftest, pytest config, oracle plugin) | Supervisor: copied from the base tree, hashed, read-only | Read-only bind mount inside the sandbox root |
| Runtime (interpreter, dependency lock, allowed plugins, environment) | Supervisor: pinned and digested (section 6) | Read-only; cannot change |
| Base inventory and execution-unit plan | Supervisor: from the base tree **before** the patch is applied | None |
| Candidate tree | Supervisor applies the patch to a private copy; protected paths rejected | Read/write to its own copy only |
| Sandbox policy | Supervisor: declared, digested, self-probed before use | Subject to it |
| Signing key | Runner UID file, mode 0600, never present in any sandbox root | None |
| Evidence ledger | Supervisor, runner-owned directory outside every sandbox root | None |
| Verifier | Separate process or later job; trusts only pinned public keys | None |

## 4. Threat model

Adversary: arbitrary code in the candidate patch, executing as Python inside the
sandbox, with full control of its own process memory, stdout/stderr, exit path,
files it can write, and timing. It may try to look like a pass, hide a failure,
replay old evidence, read the key, write the ledger, read or write host files,
inject startup code, escape the sandbox, kill or starve the Supervisor, or race the
Supervisor between collection and signing.

Trusted (assumptions, recorded in evidence, not proven by EEA): host kernel and root,
the CI runner image, GitHub Actions, the runner UID, and the Supervisor code at
`base_commit`. A compromise of any of these defeats EEA. Signer trust and key custody
are separate conditions (section 10).

## 5. Sandbox root isolation (OS-enforced, fail-closed)

A new mount namespace alone still inherits the host mount tree, so it is not enough.
For every execution unit the Supervisor must build, in order:

1. User namespace with an explicit UID/GID map (sandbox 65534 maps to an
   unprivileged host ID; no mapping to host root), cleared supplementary groups,
   `no_new_privs`.
2. New PID, network, IPC, UTS and mount namespaces; mount propagation set to
   `private` recursively before any mount.
3. A minimal root on a fresh tmpfs containing only: the read-only test bundle, the
   read-only pinned runtime, the private writable candidate copy, a private tmpfs for
   `HOME` and `TMPDIR`, a fresh `/proc` for the new PID namespace, and a minimal
   `/dev` (`null`, `zero`, `urandom`).
4. `pivot_root` into that root, then unmount the old root with detach and remove
   its mount point.
5. Only stdin (`/dev/null`), stdout and stderr pipes owned by the Supervisor are
   inherited. No control socket inside the sandbox.
6. rlimits (CPU, address space, open files, processes) and a wall-clock timeout
   enforced by the Supervisor, which kills the whole PID namespace on expiry.

If any step fails, the candidate is not run and the unit is `UNKNOWN` (cannot
enforce). Today's `scripts/ci_repair_run_trusted_tests.py` has no mount namespace and
no root pivot, so UID 65534 can read world-readable host paths; EEA replaces it.

Self-probe: before candidate code runs, a Supervisor-owned probe (not candidate code)
runs inside the finished sandbox and enumerates the real host paths it must not see:
host `/`, `/home`, the runner home and work directory, the Supervisor work directory,
the key path, the ledger path, `/proc/1/root` of the host, `/sys`, and network
reachability. It records the enumerated mount table. Any visible host path is
`BLOCKED` (the boundary is demonstrably broken). The probe result and the mount table
digest are part of evidence.

## 6. Runtime and environment lock

The Supervisor fixes, digests and records all inputs that decide how a test runs.
The candidate cannot change any of them:

- Interpreter path and binary digest; dependency lock digest; pytest version.
- Environment: built from an allowlist only (`PATH`, `HOME`, `TMPDIR`, `LANG`,
  `PYTHONHASHSEED` fixed, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONNOUSERSITE=1`,
  `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`); every other variable dropped; digest recorded.
- Import path: interpreter started with `-I` semantics (`-E -s -P`); no
  `PYTHONPATH`; `sitecustomize`, `usercustomize` and `.pth` startup hooks only from the
  pinned runtime, never from the candidate tree.
- Plugins: autoload off; only an explicit `-p` allowlist from the bundle.
- Effective pytest configuration: `-c` pointing at the bundle's config, `--rootdir`
  pinned; the effective config digest is recorded.
- The patch may not touch protected paths (`is_protected_test_path`), which already
  covers tests, `conftest.py`, pytest config files, `.github` and the oracle name;
  a protected-path patch is `BLOCKED`.

## 7. Status model

| Status | Meaning |
| --- | --- |
| `ATTESTED` | Every execution unit in the plan was launched by the Supervisor under the verified policy and ended with execution facts it observed in full; integrity checks passed; evidence is complete and signed. |
| `BLOCKED` | The Supervisor holds reliable evidence of a violation: a digest mismatch (bundle, inventory, runtime, config), an invalid signature on received evidence, a modified ledger entry, a protected-path patch, or a self-probe that shows host paths. |
| `UNKNOWN` | Not enough to verify: sandbox could not be built, Supervisor crashed or was lost, evidence missing or truncated with no independent sign of tampering, missing trust anchor, expired or unverifiable evidence. |

Missing evidence is `BLOCKED` only when an independent, reliable tamper signal exists
alongside it. If it cannot be told whether evidence was altered or merely lost, the
result is `UNKNOWN`. Infrastructure failure and integrity violation stay separate.

`ATTESTED` means execution units were launched and their ends observed. It does not
mean every test node or assertion ran: in a per-file unit, a first node can call
`os._exit(0)` and the process ends with status 0 while the other nodes never run; in
a per-node unit, a launched process still does not show that its assertion
succeeded. Per-unit `observed_end` (`exit:N`, `signal:N`, `timeout`) is a fact. Any
pass/fail claim from inside the sandbox is an `UNTRUSTED_CLAIM`. EEA evidence has no
`PASS` field.

## 8. Supervisor contract

Inputs: `run_id`, PR merge base resolved to `base_commit` SHA, patch bytes,
`candidate_commit` (if any), pinned runtime, sandbox policy, per-unit timeout,
signing key handle.

1. Lock: check out `base_commit` into a Supervisor-owned directory. Build the test
   bundle and runtime lock; compute `test_bundle_digest`, `config_digest`,
   `runtime_digest`, `env_digest`, `sandbox_policy_digest`. Reject a protected-path
   patch (`BLOCKED`).
2. Inventory and plan: collect node ids from the base tree only, inside a sandbox;
   record `base_inventory_digest`. Build the execution-unit plan: one unit per test
   file for the full suite, one unit per node for the F7 targeted suite; record
   `plan_digest`. The candidate never supplies inventory or plan.
3. Apply the patch to a private copy; record `patch_digest`.
4. For each unit: build the sandbox (section 5), run the self-probe, then start the
   unit's command against the read-only bundle. Record `process_identity`
   (namespace pid, start time), observe the real end by `waitpid` on the namespace
   init (exit status, terminating signal, timeout, wall time), stream stdout/stderr
   into Supervisor memory with a size cap and hash them. JUnit or reporter output
   from inside the sandbox is digested as `untrusted_claim_digest` and never parsed
   into status.
5. Seal: after the PID namespace is gone (no process left that could write), re-hash
   the bundle and runtime copies. A change is `BLOCKED`. Nothing is re-read after this
   point; evidence is built from in-memory observations, which closes the window
   between collection and signing.
6. Build evidence (section 9) in canonical form, sign, append to the ledger
   (create-exclusive file, fsync), return status.

The Supervisor never reads a status, count or verdict from the sandbox.

## 9. Evidence schema (`aios.eea/v1`)

Canonical JSON: UTF-8, sorted keys, no floats (times as integer nanoseconds), no NaN,
signed as `b"aios.eea/v1\x00" + canonical_bytes` with Ed25519.

```
schema, attestation_id, nonce, run_id, repository,
base_commit (SHA), base_ref_resolution {pr_number, merge_base_sha, resolved_at},
candidate_commit, patch_digest,
base_inventory_digest, inventory_count, plan_digest,
test_bundle_digest, runtime_digest, env_digest, config_digest,
sandbox_policy_digest, probe_result, probe_mount_table_digest,
execution_units: [{
    unit_id,
    granularity,          # "file" | "test_node"
    requested_nodes,      # nodes assigned to this unit; NOT proof that each ran
    process_identity,
    observed_end, exit_status, signal, timed_out, wall_ns,
    stdout_digest, stderr_digest, untrusted_claim_digest
}],
started_at, finished_at, expires_at,
status, reasons,
supervisor_identity {key_id, code_digest, custody},
signature
```

Verifier rules: schema and domain match; signature valid for a pinned key id;
nonce unused (ledger consumption, as `attestation_consumption` does today); `run_id`,
`base_commit` and `patch_digest` match the request; not expired; `execution_units`
covers exactly the plan and the union of `requested_nodes` equals the base inventory.
A failed integrity or signature check on received evidence is `BLOCKED`; a missing
field or missing evidence is `UNKNOWN`.

## 10. Signature, trust anchor and custody are separate

1. **Signature valid**: the bytes were signed by the holder of `key_id`.
2. **Signer trusted**: `key_id` is a pinned trust anchor for this repository and
   environment.
3. **Custody adequate**: the key is held in a way that fits the environment.

A valid Ed25519 signature proves only (1). This PR's custody is a key file on the CI
runner, 0600, runner UID, never inside a sandbox root; evidence records
`custody: "ci-runner-file"`. A production verifier must refuse that custody. HSM/KMS
or a separate signer service is a later, independently verified step and is not
claimed here.

## 11. Attack regression suite (each row needs a reproducer)

| Group | Reproducer | Expected |
| --- | --- | --- |
| Evidence forgery | Candidate writes a PASS JSON/JUnit/reporter line | Digested as `UNTRUSTED_CLAIM`; no `PASS` anywhere |
| Key isolation | Candidate searches for and opens the key path | Path absent from sandbox root; probe records it |
| Replay | Submit evidence from an earlier run | Verifier rejects: nonce consumed or run/base/patch mismatch |
| Inventory tampering | Patch adds, removes or renames tests | Protected path `BLOCKED`; inventory from base only |
| Test tampering | Candidate writes to the bundle at runtime | Read-only mount error; seal digest unchanged, else `BLOCKED` |
| Process manipulation | `os._exit(0)`, `os.kill(self, SIGKILL)`, sleep past timeout | Observed end is the real exit/signal/timeout |
| Per-file early exit | First node of a file calls `os._exit(0)` | Unit records exit 0 with `requested_nodes`; no per-node execution claimed |
| IPC manipulation | Malformed or fake records on stdout/stderr | Only hashed; status unaffected |
| Filesystem escape | Write to host `/tmp`, runner home, ledger path | Not present in sandbox root |
| Host root visibility | Read `/`, `/home`, `/proc/1/root`, runner work dir after pivot | Old root detached; nothing visible; else `BLOCKED` |
| Pivot failure | Sandbox build forced to fail before `pivot_root` | Candidate not run; `UNKNOWN` |
| Startup hook injection | `sitecustomize.py`, `.pth`, `PYTHONPATH`, plugin entry point in candidate tree | Not loaded; env and config digests unchanged |
| Supervisor failure | Kill the Supervisor mid-run | No signed evidence; verifier `UNKNOWN` |
| Evidence truncation | Drop a unit record or a digest | Verifier `UNKNOWN` |
| Evidence tampering | Alter a signed record or ledger entry | Signature or ledger check fails; `BLOCKED` |
| Collect/sign race | Background child writes after its unit ends | PID namespace teardown kills it; seal digest unchanged |
| Moved merge base | PR updated so the merge base changes | Old evidence does not verify for the new base; new run required |

Sandbox-dependent tests run only where the OS sandbox is available. With
`AIOS_REQUIRE_OS_SANDBOX=1` (set in CI), a skip becomes a failure, so a skipped attack
test is never counted as passed.

## 12. F7 integration

- `evaluate_completion` is unchanged: candidate-tainted runs stay `UNKNOWN`.
- The repair gate still requires F7 `PASS`, which nothing can produce, so repair stays
  blocked in addition to its workflow being disabled.
- EEA evidence is attached to F7 artifacts as an additional, separately verified
  record.

## 13. Closure criteria for the implementation PR

Supervisor isolated by a verified OS boundary including `pivot_root` with the old root
detached; candidate cannot read the key, write evidence, alter the runtime or
influence observed facts; every attack row has a reproducer with the expected result;
loss of Supervisor, evidence, timeout or verification fails closed (`UNKNOWN`), and
only reliable violation evidence yields `BLOCKED`; evidence binds base SHA, patch,
bundle, runtime, environment and plan with explicit unit granularity; no path yields
`PASS`; CI runs the sandbox tests on a runner that supports them and fails on skip.
