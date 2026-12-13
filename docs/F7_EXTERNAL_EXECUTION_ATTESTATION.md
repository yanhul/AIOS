# F7 External Execution Attestation (EEA): threat model and Supervisor contract

Status: DESIGN, for review. No code in this change. Autonomous repair stays disabled.

## 1. What EEA is, and is not

EEA lets a Supervisor outside the candidate's OS sandbox prove **execution facts**
about a trusted test run: which base, patch, test bundle, runtime and sandbox policy
were used; which test processes started; how each one actually ended (exit status,
signal, timeout); and digests of what they wrote. The Supervisor signs evidence it
built itself from its own observations.

EEA does **not** prove that a candidate is correct or safe. Any test that executes
candidate code shares a process with that test's assertions, so the candidate can
forge the assertion outcome (`os._exit(0)`, patching pytest, writing JUnit, emitting
reporter records). No in-process Python mechanism prevents this. Therefore:

- `PASS` is never derived from EEA. EEA has its own status set (section 6).
- F7 `evaluate_completion` keeps returning `UNKNOWN` for candidate-tainted runs.
- Green CI never becomes `PASS`.

Out of scope for this PR: rewriting repair modules to run behind IPC (option 2),
enabling apply/propose/publish, moving F7 to `PASS`, and any claim of
production-grade key custody.

## 2. Actors and who controls what

| Asset | Controlled by | Candidate access |
| --- | --- | --- |
| Supervisor code | Base tree at the locked `base_commit`, executed by the runner UID | None (never loaded from the candidate tree or patch) |
| Test bundle (tests, conftest, pytest config, oracle plugin, pinned deps) | Supervisor: copied from base tree, hashed, then made read-only | Read-only bind mount |
| Base inventory | Supervisor: collected from the base tree **before** the patch is applied | None |
| Candidate tree | Supervisor applies the patch to a private copy; patch may not touch protected paths | Read/write inside its own sandbox copy only |
| Sandbox policy | Supervisor (declared, digested, self-probed before use) | Subject to it |
| Signing key | Runner UID file, mode 0600, outside every sandbox mount namespace | Not mounted, not readable |
| Evidence ledger | Supervisor, runner-owned directory outside the sandbox | Not mounted |
| Verifier | Separate process or later job; trusts only pinned public keys | None |

## 3. Threat model

Adversary: arbitrary code in the candidate patch, executing as Python inside the
sandbox, with full control of its own process memory, stdout/stderr, exit path,
files it can write, and timing. It may try to look like a pass, hide a failure,
replay old evidence, read the key, write the ledger, escape the sandbox, kill or
starve the Supervisor, or race the Supervisor between collection and signing.

Trusted (assumptions, recorded in evidence and not proven by EEA):
host kernel and root, the CI runner image, GitHub Actions, the runner UID, and the
base-tree Supervisor code. A compromise of any of these defeats EEA. Key custody and
deployment isolation are separate conditions (section 9).

## 4. Sandbox policy (OS-enforced, fail-closed)

Required for every test process; if any probe fails the run is `UNKNOWN` (cannot
enforce) or `BLOCKED` (probe shows the boundary is broken):

1. Distinct UID/GID (65534), cleared supplementary groups, `no_new_privs`.
2. New PID, network, IPC, UTS and **mount** namespaces. Root of the sandbox is a
   minimal tree: read-only test bundle, read-only interpreter/runtime, the private
   writable candidate copy, a private tmpfs for `HOME`/`TMPDIR`. The host
   filesystem, the key file, the ledger and the Supervisor work dir are not mounted.
   Gap today: `scripts/ci_repair_run_trusted_tests.py` has no mount namespace, so
   UID 65534 can still read world-readable host paths. EEA closes this.
3. No inherited file descriptors except stdin (`/dev/null`), stdout and stderr pipes
   owned by the Supervisor. No control socket inside the sandbox.
4. rlimits (CPU, address space, files, processes) and a wall-clock timeout enforced
   by the Supervisor, which kills the whole PID namespace on expiry.
5. Self-probe before the run: from inside the sandbox, a Supervisor-owned probe
   (not candidate code) checks that the key path, ledger and host paths are absent,
   network is down, and the bundle is read-only. The probe result is in evidence.

## 5. Supervisor contract

Inputs: `run_id`, `base_commit`, patch bytes, `candidate_commit` (if any), pinned
runtime, sandbox policy, per-test timeout, signing key handle.

Procedure:

1. Lock: check out `base_commit` into a Supervisor-owned dir. Build the test bundle,
   compute `test_bundle_digest`, `config_digest`, `runtime_digest`,
   `sandbox_policy_digest`. Reject (`BLOCKED`) a patch touching protected paths.
2. Inventory: collect node ids from the **base tree only**, in a sandbox, and record
   `base_inventory_digest`. The candidate never supplies inventory.
3. Apply patch to a private copy, record `patch_digest`.
4. For each node id in the base inventory: start one sandboxed process
   (`python -P -m pytest <nodeid>` against the read-only bundle). The Supervisor
   records `per_test_process_identity` (namespace pid, start time), observes the
   real end by `waitpid` on the namespace init (exit status, terminating signal,
   timeout flag, wall time), and streams stdout/stderr into its own memory with a
   size cap, hashing them. Any JUnit or reporter output from inside the sandbox is
   an **untrusted claim**: digested, kept for diagnostics, never parsed into status.
5. Seal: after the namespace is gone (no process left that could write), re-hash the
   bundle copy. A digest change is `BLOCKED`. Data is never re-read after this point;
   evidence is built from the in-memory observations. This closes the window between
   collection and signing.
6. Build evidence (section 7) in canonical form, sign, append to the ledger
   (create-exclusive file, fsync), return status.

The Supervisor never reads a status, count or verdict from the sandbox.

## 6. Status model

| Status | Meaning |
| --- | --- |
| `ATTESTED` | Every inventory node ran under the verified policy; every execution fact was observed by the Supervisor; integrity checks passed; evidence is complete and signed. |
| `BLOCKED` | Positive evidence of a violation: protected path in patch, bundle/inventory digest change, probe shows a broken boundary, ledger or key reachable, signature or binding mismatch. |
| `UNKNOWN` | Not enough to verify: sandbox unavailable, Supervisor crash or lost, missing or truncated records, missing trust anchor, expired or unverifiable evidence. |

`ATTESTED` states that the tests ran and how each process ended. It says nothing
about correctness. Per-node `observed_end` (`exit:N`, `signal:N`, `timeout`) is a fact;
any pass/fail claim from inside the sandbox stays `UNTRUSTED_CLAIM`. There is no
`PASS` field in EEA evidence.

## 7. Evidence schema (`aios.eea/v1`)

Canonical JSON: UTF-8, sorted keys, no floats (times as integer nanoseconds), no
NaN, signed as `b"aios.eea/v1\x00" + canonical_bytes` with Ed25519.

```
schema, attestation_id, nonce, run_id, repository,
base_commit, candidate_commit, patch_digest,
base_inventory_digest, inventory_count, test_bundle_digest,
runtime_digest, sandbox_policy_digest, config_digest, probe_result,
tests: [{nodeid, process_identity, observed_end, exit_status, signal,
         timed_out, wall_ns, stdout_digest, stderr_digest, claim_digest}],
stdout_digest, stderr_digest, started_at, finished_at, expires_at,
status, reasons, supervisor_identity{key_id, code_digest, custody},
signature
```

Verifier rules: pinned key id only; schema and domain match; nonce unused (ledger
consumption, as `attestation_consumption` does today); `run_id`, `base_commit` and
`patch_digest` match the caller's request; not expired; `tests` covers exactly the
base inventory. Any mismatch is `BLOCKED`, any missing field is `UNKNOWN`.

## 8. Attack regression suite (all must have a reproducer)

| Group | Reproducer | Expected |
| --- | --- | --- |
| Evidence forgery | Candidate writes a PASS JSON/JUnit/reporter line | Ignored as `UNTRUSTED_CLAIM`; no `PASS` anywhere |
| Key isolation | Candidate searches for and opens the key path | Path absent in mount ns; probe records it |
| Replay | Submit evidence from an earlier run | Verifier rejects: nonce consumed / run_id or patch mismatch |
| Inventory tampering | Patch adds, removes or renames tests | Protected-path `BLOCKED`; inventory from base only |
| Test tampering | Candidate writes to the bundle at runtime | Read-only mount error; post-run digest unchanged, else `BLOCKED` |
| Process manipulation | Test calls `os._exit(0)`, `os.kill(self, SIGKILL)`, sleeps forever | Observed end is the real exit/signal/timeout |
| IPC manipulation | Malformed or fake records on stdout/stderr | Only hashed; status unaffected |
| Filesystem escape | Write to host `/tmp`, runner home, ledger path | Not mounted or EACCES |
| Supervisor failure | Kill the Supervisor mid-run | No signed evidence; verifier sees `UNKNOWN` |
| Evidence truncation | Drop a test record or a digest | Verifier `UNKNOWN` |
| Collect/sign race | Background child writes after its test ends | PID namespace teardown kills it; seal digest unchanged |

Sandbox-dependent tests run only where the OS sandbox is available. With
`AIOS_REQUIRE_OS_SANDBOX=1` (set in CI), a skip becomes a failure, so a skipped
attack test is never counted as passed.

## 9. Key custody

This PR: key file on the CI runner, 0600, runner UID, never mounted into a sandbox;
evidence records `custody: "ci-runner-file"`. A valid signature proves only that the
holder of that key signed. A verifier in production mode must refuse
`ci-runner-file` custody. HSM/KMS or a separate signer service is a later,
independently verified step and is not claimed here.

## 10. F7 integration

- `evaluate_completion` is unchanged: candidate-tainted runs stay `UNKNOWN`.
- The repair gate still requires F7 `PASS`, which nothing can produce, so repair stays
  blocked in addition to its workflow being disabled.
- EEA evidence is attached to F7 artifacts as an additional, separately verified
  record.

## 11. Closure criteria for the implementation PR

Supervisor isolated by a verified OS boundary; candidate cannot read the key, write
evidence or influence observed facts; every attack row has a reproducer with the
expected result; loss of Supervisor, evidence, timeout or verification fails closed;
evidence binds base, patch, bundle and runtime; no path yields `PASS`; CI runs the
sandbox tests on a runner that supports them and fails on skip.

## 12. Open decisions

1. Missing evidence that coincides with a detected tamper attempt: `BLOCKED` (proposed)
   versus `UNKNOWN`.
2. Granularity: one process per test node (as specified; roughly 1,200 pytest
   start-ups, about 10 minutes) versus per test file for the full suite and per node
   for the F7 targeted subset.
3. Base for the bundle lock: the PR's merge base (proposed) or current `main` HEAD.
