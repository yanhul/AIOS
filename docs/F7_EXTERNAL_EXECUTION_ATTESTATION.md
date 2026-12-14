# F7 External Execution Attestation (EEA): threat model and Supervisor contract

Status: DESIGN, revision 6 (review of revision 5 applied, 2026-12-14). No code in this change.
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

1. User namespace with explicit two-entry UID and GID maps. Namespace UID/GID 0
   maps to dedicated, unprivileged host IDs reserved for `eea-init`; namespace
   UID/GID 65534 maps to different dedicated, unprivileged host IDs reserved for
   the candidate. None maps to host root, the runner UID/GID, or a host ID already
   allocated to another concurrent unit. Supplementary groups are cleared and
   `no_new_privs` is set before probe or candidate execution.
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
6. Process-tree containment and resource limits (section 5.2), with a trusted
   namespace init as PID 1 (section 5.3).

If any step fails, the candidate is not run and the unit is `UNKNOWN` (cannot
enforce). Today's `scripts/ci_repair_run_trusted_tests.py` has no mount namespace and
no root pivot, so UID 65534 can read world-readable host paths; EEA replaces it.

### 5.1 Self-probe by mount identity

Path names prove nothing inside a sandbox (`/` always exists). Before building the
sandbox the Supervisor records, from the host side, the identities it must never see
again: `(st_dev, st_ino)` of the host root, runner home, work directory, Supervisor
work directory, key file and ledger directory, the host mount IDs from
`/proc/self/mountinfo`, and its own PID namespace inode. It also records the exact
mount set the policy expects inside the sandbox (mount point, filesystem type,
source, read-only flag).

Before candidate code runs, the trusted namespace init (section 5.3) starts a
Supervisor-owned probe (not candidate code) as a child running with the candidate's
UID, so it sees exactly what the candidate would see. The probe reports to the init,
which forwards the report to the Supervisor:

- The full `/proc/self/mountinfo`. It must equal the expected mount set exactly: no
  extra mount, no host mount ID, no unexpected filesystem type, read-only flags as
  declared.
- `stat("/")`: device/inode equal the new tmpfs root and differ from the host root.
- `/proc`: a procfs whose `/proc/self/ns/pid` inode differs from the Supervisor's
  PID namespace, and whose PID 1 is the trusted init (executable device/inode and
  digest match the pinned init).
- Magic links: `/proc/*/root`, `/proc/*/cwd` and `/proc/*/fd/*` of every process in
  the namespace resolve (by device/inode) inside the expected mounts only.
- Open file descriptors of the probe: exactly 0, 1, 2 with the expected targets (the
  init's control pipe is close-on-exec and never visible to children).
- No recorded host device/inode is reachable from any path the probe can stat.
- Network: only a down loopback interface.

The Supervisor compares the report with its own records. A host mount, host root
identity or host-side descriptor that is reachable: `BLOCKED`. A report that is
missing, malformed or cannot decide a check (for example `mountinfo` unreadable or
an unclassifiable filesystem): `UNKNOWN`. The sandbox is never assumed safe by
default. The probe report digest and the mount table digest are part of evidence.

### 5.2 Process-tree containment and resource limits

`RLIMIT_CPU` and `RLIMIT_AS` apply per process, so they are not a budget for a tree.
Limits come from a pinned resource policy file read from `base_commit`
(`eea/resource_policy.json`, a protected path); its digest is in evidence. Resource
policy v1 (accepted 2026-12-14), finite for every unit:

| Limit | File unit | Test-node unit |
| --- | --- | --- |
| `pids.max` | 256 | 128 |
| `memory.max` / `memory.swap.max` / `memory.oom.group` | 2 GiB / 0 / 0 | 1 GiB / 0 / 0 |
| `cpu.max` | `200000 100000` (2 CPUs) | `100000 100000` (1 CPU) |
| Wall-clock timeout | 600 s | 120 s |
| `RLIMIT_FSIZE` / `RLIMIT_NOFILE` / `RLIMIT_CORE` | 256 MiB / 1024 / 0 | 256 MiB / 1024 / 0 |
| tmpfs for `HOME` and `TMPDIR` | 512 MiB | 256 MiB |
| Captured stdout and stderr | 16 MiB each | 16 MiB each |

`pids.max` is the sole process-count limit and containment evidence for an execution
unit. Policy v1 does not set `RLIMIT_NPROC`: it is per real UID rather than per cgroup,
can couple otherwise independent units, and can reject process creation before the
unit reaches its cgroup limit. No unit-level claim relies on `RLIMIT_NPROC`.

Placement has exactly one supported mechanism in policy v1: the Supervisor creates
the unit cgroup, writes and reads back every limit, then starts `eea-init` with
`clone3(CLONE_INTO_CGROUP)`. The first userspace instruction of `eea-init` therefore
runs in the target cgroup; descendants inherit that membership. There is no
pipe-gated or post-spawn placement fallback in policy v1. If `clone3` or
`CLONE_INTO_CGROUP` is unavailable or fails, the candidate is not started and the
unit is `UNKNOWN`.

Controller checks before any candidate code use this fixed topology (paths are
relative to the runner-delegated cgroup-v2 directory `D`):

```text
D/                         # delegated root; no processes may remain here
└── eea/                   # Supervisor-created internal node; no processes
    └── units/             # internal node; no processes
        ├── <unit-a>/     # execution cgroup; eea-init and all descendants
        └── <unit-b>/     # next isolated execution cgroup
```

The Supervisor itself runs outside `D` (for example, in the runner's parent or a
sibling cgroup); it must never be moved into `D`. The runner must delegate `D` to
the Supervisor with permission to create children and configure the required
controllers. Before enabling domain controllers, the Supervisor verifies that `D`
has no processes (`cgroup.procs` empty); it enables `+pids +memory +cpu` in
`D/cgroup.subtree_control`, creates `eea` and `units`, verifies those internal nodes
are empty, and enables the same controllers in `eea/cgroup.subtree_control` and
`eea/units/cgroup.subtree_control` as required for the next level. It then creates a
unit leaf, writes `pids.max`, `memory.max`, `memory.swap.max`,
`memory.oom.group=0` and `cpu.max`, reads each value back byte-for-byte (after
canonical newline handling), and launches
`eea-init` directly into that leaf with `CLONE_INTO_CGROUP`.

The implementation must verify the actual delegated mount and cgroup path, controller
availability at every parent level, empty internal-node `cgroup.procs` files before
controller activation, effective controller files at the unit leaf, the init's
`/proc/<pid>/cgroup`, and the unit's `cgroup.events` state. It records the delegated
root identity, relative cgroup paths, controller enablement/read-back values and
before/after event counters. A controller merely appearing in a parent's
`cgroup.subtree_control` is not sufficient evidence that the leaf is controlled.
Any missing delegation, populated internal node, unavailable controller, failed
read-back, or unexpected cgroup path means no candidate launch and `UNKNOWN`.
After the unit, `pids.events`, `memory.events` (`max`, `oom`, `oom_kill`) and
`cpu.stat` are recorded as before/after deltas. `memory.oom.group` must read back as
`0`, so an OOM event does not intentionally kill the trusted init along with the
candidate. `memory.events:max` alone is not classified as an OOM kill; the
`oom_kill` counter must increase. When the Supervisor observes an `oom_kill` delta during candidate execution,
it sends the init a bounded stop request so the init terminates the remainder of the
unit and reports the observed lifecycle. If the init itself is killed or no report
can be obtained, the unit is `UNKNOWN`.

Every unit also runs with:

- A PID namespace whose PID 1 is the trusted init (section 5.3); when it exits, the
  kernel kills every process left in the namespace.
- A wall-clock timeout enforced by the Supervisor.
- Immediately before candidate launch, the Supervisor snapshots the unit's
  `pids.events` and `memory.events` counters after the trusted probe; only deltas
  after that snapshot can be attributed to candidate execution. For timeout, a
  positive `pids.events:max` delta, or a positive `memory.events:oom_kill` delta,
  the Supervisor sends a bounded stop request over the init's private control pipe.
  The init kills every process in its PID namespace except itself, reaps them, reports
  the observed child status and exits. `memory.events:max` alone does not trigger an
  OOM classification.
- `cgroup.kill` is emergency cleanup only if the init fails to complete its
  controlled shutdown. Because that also kills the init and prevents a trustworthy
  init report, any use of emergency `cgroup.kill` makes the unit `UNKNOWN`; it is
  never used to manufacture an `ATTESTED` termination record.
- After every unit, a check that no process remains in the unit cgroup or PID
  namespace before the next unit starts.
- Output beyond the capture cap is dropped and sets `output_truncated`; see
  section 7.1 for what that does and does not change.

If any controller check, limit write, read-back or placement step fails, the
candidate is not run and the result is `UNKNOWN`.

A process left after termination: the run stops, `UNKNOWN`. Evidence that a unit
process left its cgroup or PID namespace: `BLOCKED`. If the runner lacks cgroup v2
delegation or any required namespace, the candidate is not run (`UNKNOWN`).

### 5.3 Trusted namespace init (PID 1) lifecycle

The candidate never becomes PID 1. Each unit's PID 1 is `eea-init`, a small trusted
program from the Supervisor code at `base_commit`, mounted read-only, whose digest is
in evidence.

1. The Supervisor reserves two host UID/GID pairs from a runner-provided
   subordinate-ID range or another explicitly delegated, unprivileged ID pool. The
   allocator proves they are distinct from the runner UID/GID, each other, and all
   IDs leased to concurrent units; leases are held until the namespace is gone and
   released only after cleanup. `clone3` creates the user, PID and other namespaces
   and places the still-blocked trusted init directly into the target cgroup. The
   init's first action is to wait on a private bootstrap gate; it performs no probe,
   mount, runtime or candidate operation while the mappings are incomplete. The
   Supervisor writes `deny` to `setgroups` before `gid_map` when required by the
   kernel; writes `gid_map` mapping namespace GID 0 to the init host GID and 65534
   to the candidate host GID; writes `uid_map` with the corresponding two UID
   mappings; then reads both maps back and compares exact ranges. Only after the
   mappings and supplementary-group policy are verified does the Supervisor release
   the bootstrap gate. If the runner cannot allocate and verify non-conflicting IDs
   or the mapping order fails, it kills the blocked init, performs cleanup and
   returns `UNKNOWN` before probe or candidate code. The init then builds the root
   (section 5), `pivot_root`s, detaches the old root, sets itself non-dumpable, and
   keeps one control pipe to the Supervisor, close-on-exec.
2. Probe: the init forks the probe as UID 65534 with `no_new_privs`, waits for it,
   and forwards its report and exit status to the Supervisor. The probe exits; the
   init stays alive, so the namespace persists.
3. The init waits for the Supervisor's verdict on the probe. On anything but an
   explicit go, it kills the namespace and exits: no candidate code runs.
4. On go, the init forks the unit command as UID/GID 65534 with supplementary
   groups cleared, `no_new_privs`, the rlimits, a new session, and no inherited
   descriptors except 0, 1, 2. The init
   `waitpid`s that child, records its exit status or signal, and reaps every orphan.
5. When the unit's main process ends, or the Supervisor sends a timeout/`pids.max`
   stop request over the private control pipe, the init records how many namespace
   processes remain, sends `SIGKILL` to every remaining process except itself, reaps
   them, reports `{exit_status, signal, survivors_killed, reaped}` to the Supervisor,
   and exits. The control pipe carries only bounded Supervisor-to-init control
   messages and init-to-Supervisor lifecycle reports; it is never inherited by the
   probe or candidate.
6. The Supervisor `waitpid`s the init, confirms the cgroup is empty and the PID
   namespace is gone, and cross-checks the timeout, stop request and cgroup event
   deltas with its own observations. If the init cannot report or be reaped normally,
   emergency cleanup may use `cgroup.kill`, but the unit is `UNKNOWN`.

The candidate cannot affect the init: different UID, non-dumpable (no `ptrace`, no
`/proc/1/mem`), no access to the control pipe, and signals from inside the namespace
to PID 1 are ignored unless the init installs a handler, which it does not. If the
init dies early, fails the probe, or its report is missing or inconsistent with the
Supervisor's own observations, the unit cannot be `ATTESTED`: it is `UNKNOWN`, or
`BLOCKED` when the inconsistency is itself evidence of tampering (for example a
report that contradicts `cgroup.events`).

## 6. Runtime and environment lock

The Supervisor fixes, digests and records all inputs that decide how a test runs.
The candidate cannot change any of them:

- Interpreter path and binary digest; dependency lock digest; pytest version.
- Runtime: built from the lock and verified before use (section 6.2).
- Interpreter flags: `-I -B` (isolated mode implies `-E -s -P`; `-B` writes no
  bytecode). Because `-I` includes `-E`, every `PYTHON*` variable is ignored. No
  `PYTHON*` variable is set or relied on, and the contract does **not** promise a
  fixed hash seed: each process gets a random seed, and evidence records
  `hash_seed: "random"`. A custom launcher that sets `PyConfig.hash_seed` is out of
  scope for the first Supervisor.
- Environment: built from an allowlist only (`PATH`, `HOME`, `TMPDIR`, `LANG`,
  `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`; `PYTEST_ADDOPTS` and every other variable
  dropped); digest recorded. Pytest still reads `PYTEST_*`, so those are fixed here.
- Import path: no `PYTHONPATH` (ignored anyway); `sitecustomize`, `usercustomize`
  and `.pth` startup hooks only from the pinned runtime, never from the candidate
  tree.
- Plugins: autoload off; only an explicit `-p` allowlist from the bundle.
- Effective pytest configuration: `-c` pointing at the bundle's config, `--rootdir`
  pinned; the effective config digest is recorded.
- The patch may not touch any protected path (section 6.1); a protected-path patch
  is `BLOCKED`.
- The lock is taken by the Supervisor before launch and recorded as the launch
  configuration. Changes the candidate makes inside its own process (`os.environ`,
  `sys.path`, config objects) cannot alter that record and do not carry into the
  next unit, which starts from the locked runtime.

### 6.1 Protected paths

Checked by an explicit list, not only by a generic helper. A patch touching any of
these is `BLOCKED`:

| Component | Paths |
| --- | --- |
| Supervisor implementation | `core/eea/**` (new), `scripts/eea_supervisor.py` (new) |
| Sandbox launcher and self-probe | `core/eea/sandbox*.py`, `core/eea/probe*.py` (new) |
| Evidence builder and signer | `core/eea/evidence*.py`, `core/eea/signer*.py` (new) |
| Evidence verifier | `core/eea/verify*.py` (new) |
| Existing F7 runner and evidence | `core/trusted_test_evidence.py`, `scripts/ci_repair_run_trusted_tests.py` |
| Trust-anchor configuration | `docs/TRUST_ANCHORS.md`, the pinned key-id file the verifier reads (new) |
| Workflows that start the Supervisor | `.github/**` (all workflows, actions and CODEOWNERS) |
| Test bundle and bootstrap | `tests/**`, any `conftest.py`, `pytest.ini`, `pyproject.toml`, `setup.cfg`, `tox.ini`, `sitecustomize.py`, `usercustomize.py`, any `*.pth` |
| Runtime and policy | `eea/requirements.lock` (new), `eea/resource_policy.json` (new), `eea/trust_anchors.json` (new) |
| Dependency shadowing | Any new top-level module or package whose import name matches a distribution in the lock (for example `pytest.py`) |

`is_protected_test_path` is extended to include this list, and a unit test asserts
that every listed pattern is rejected.

### 6.2 Runtime built from the lock, then verified

A digest of the lock file proves only that the file is unchanged. The Supervisor
therefore builds and verifies the runtime itself, outside any sandbox and before any
candidate code:

1. Create a fresh virtual environment from the pinned interpreter (binary digest
   recorded).
2. Install with `pip install --require-hashes --no-deps --only-binary=:all:
   --no-index --find-links <pinned wheel cache> -r eea/requirements.lock` (or pull a
   pinned image by digest and skip the build; the image digest is then recorded).
3. Runtime inventory: list every installed distribution from the environment's own
   metadata (name, version, `RECORD` file hashes). The set must equal the lock
   exactly: no extra distribution, none missing, versions equal. `pytest` and every
   `-p` plugin on the allowlist must be present at the locked versions.
4. Re-hash every file listed in each `RECORD` and compute `runtime_tree_digest`
   over all files in the environment (path and SHA-256). Record
   `runtime_inventory_digest` and `runtime_tree_digest`.
5. Mount the environment read-only into every sandbox. At seal, re-hash the tree.

A build or inventory mismatch before any candidate code is infrastructure, not
tampering: `UNKNOWN`, and no candidate runs. A tree digest change at seal, after
candidate code ran: `BLOCKED`.

## 7. Status model

| Status | Meaning |
| --- | --- |
| `ATTESTED` | Every execution unit in the plan was launched by the Supervisor under the verified policy and ended with execution facts it observed in full; integrity checks passed; evidence is complete and signed. |
| `BLOCKED` | The Supervisor holds reliable evidence of a violation: a digest mismatch (bundle, inventory, runtime, config), an invalid signature on received evidence, a modified ledger entry, a protected-path patch, or a self-probe that shows host paths. |
| `UNKNOWN` | Not enough to verify: sandbox could not be built, Supervisor crashed or was lost, required execution evidence missing or truncated with no independent sign of tampering, missing trust anchor, expired or unverifiable evidence. Output-stream truncation is handled separately by section 7.1. |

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

### 7.1 How a unit ended is a separate outcome

Each unit carries `termination_outcome`, one of `exited`, `signaled`, `oom_kill`,
`pids_max`, or `timeout`, set by the Supervisor from independent observations:
`waitpid`, the init report, before/after `memory.events` and `pids.events` counters,
and its monotonic wall-clock timer. `output_cap` is not a termination outcome: it is
represented only by `output_truncated`. A unit that ran out of memory, hit
`pids.max` or timed out can still be `ATTESTED` when the Supervisor observed the
whole execution, the cause of the end and the integrity of the evidence. Such an
`ATTESTED` result records execution facts only; it is never a test pass, a repair
pass or input to one.

Truncated output and lost execution evidence are different:

- Execution evidence is the process identity, `observed_end`, exit status or
  signal, `termination_outcome`, cgroup events and the init report. If any of it is
  missing for a unit, the run is `UNKNOWN`.
- Captured output is stdout and stderr. The Supervisor uses nonblocking reads (or
  an equivalent concurrent drain loop) for both pipes and continues draining until
  EOF even after the retention cap is reached; it must never stop reading merely
  because the cap was reached. It stores at most the first 16 MiB per stream, updates
  a streaming SHA-256 over **all** bytes observed, records total byte counts, and
  separately digests the retained prefix. Bytes beyond the cap are discarded without
  buffering. Thus `stdout_digest` and `stderr_digest` cover the complete observed
  streams, while `stdout_retained_digest` and `stderr_retained_digest` cover only the
  retained prefixes. If a stream cannot be drained to EOF after the namespace is
  confirmed gone, or the byte count/digest cannot be finalized, execution evidence
  is incomplete and the run is `UNKNOWN`. If execution evidence is complete,
  truncation alone does not prevent `ATTESTED` of execution facts.
- Policy v1 sets `output_required_for_attestation: false`, because EEA verifies no
  test result. Any consumer that needs complete output to judge a test result,
  including F7, treats a truncated unit as `UNKNOWN` for that judgement. A policy
  that sets the field to `true` makes truncation `UNKNOWN` for the run. In no case does
  truncation lead to `PASS`.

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
base_commit (SHA, equals merge_base_sha),
base_ref_resolution {repository_id, pr_number, pr_base_sha, pr_head_sha,
                     merge_base_sha, resolved_at},
candidate_commit (equals pr_head_sha when the candidate is a PR), patch_digest,
hash_seed ("random"),
base_inventory_digest, inventory_count, plan_digest,
test_bundle_digest, runtime_digest, env_digest, config_digest,
sandbox_policy_digest, resource_policy_digest, probe_result, probe_mount_table_digest,
init_digest, runtime_inventory_digest, runtime_tree_digest, trust_anchors_digest,
execution_units: [{
    unit_id,
    granularity,          # "file" | "test_node"
    requested_nodes,      # nodes assigned to this unit; NOT proof that each ran
    process_identity,
    observed_end, exit_status, signal, timed_out, wall_ns,
    stdout_digest, stderr_digest, # full-stream digests
    stdout_retained_digest, stderr_retained_digest,
    untrusted_claim_digest,
    termination_outcome,  # exited | signaled | oom_kill | pids_max | timeout
    output_truncated, stdout_bytes_total, stderr_bytes_total,
    cgroup_events {pids_max, memory_max, oom_kill},
    init_report {exit_status, signal, survivors_killed, reaped}
}],
started_at, finished_at, expires_at,
status, reasons,
supervisor_identity {key_id, code_digest, custody},
signature
```

Verifier rules:

- Schema and domain match; signature valid for a pinned key id; nonce unused
  (ledger consumption, as `attestation_consumption` does today); not expired.
- `repository_id`, `pr_number`, `pr_base_sha`, `pr_head_sha`, `merge_base_sha`,
  `run_id` and `patch_digest` match the request. The Supervisor computes
  `merge_base_sha` from `pr_base_sha` and `pr_head_sha`. If the PR's head or base
  changes, or the merge base moves, old evidence is not reused: a new run is needed.
- The plan is an exact partition of the base inventory: every node is in exactly
  one unit; no node is missing; no node appears twice; no node is outside the
  inventory; every `unit_id` is unique in the run; `plan_digest` equals the digest of
  the locked plan. This proves the plan was not altered or misdeclared. It does not
  prove that any test body ran.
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

### 10.1 Where the verifier gets its trust anchors

A key file is not a trust anchor just because it is in the repo. The verifier
accepts a `key_id` only when both hold:

1. The anchor file `eea/trust_anchors.json` is read from the trusted base commit as a
   git object (`<base_commit>:eea/trust_anchors.json`) in a verifier-owned clone,
   never from the candidate workspace or any checkout the candidate can write.
2. Its SHA-256 equals a digest pinned in configuration managed independently of the
   repository (a protected deployment environment setting for CI, or the
   verifier's own deployment config), which changes only through a separate review.

Pin missing: `UNKNOWN` (missing trust anchor). Digest mismatch, or anchors supplied
from the candidate workspace: `BLOCKED`. The anchors digest is in evidence.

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
| Host root visibility | Compare device/inode and mount IDs of `/`, `/proc/1/root`, magic links and open fds with the host identities recorded before pivot | No host identity reachable; else `BLOCKED`; undecidable probe `UNKNOWN` |
| Pivot failure | Sandbox build forced to fail before `pivot_root` | Candidate not run; `UNKNOWN` |
| Startup hook injection | `sitecustomize.py`, `.pth`, `PYTHONPATH`, plugin entry point in candidate tree | Not loaded; env and config digests unchanged |
| Supervisor failure | Kill the Supervisor mid-run | No signed evidence; verifier `UNKNOWN` |
| Evidence truncation | Drop a unit record or a digest | Verifier `UNKNOWN` |
| Evidence tampering | Alter a signed record or ledger entry | Signature or ledger check fails; `BLOCKED` |
| Collect/sign race | Background child writes after its unit ends | PID namespace teardown kills it; seal digest unchanged |
| Moved merge base | PR updated so the merge base changes | Old evidence does not verify for the new base; new run required |
| Process-tree escape | Candidate spawns a daemonised child that outlives the unit's main process | Whole unit killed via PID namespace and `cgroup.kill`; no survivor before the next unit, else run stops `UNKNOWN` |
| Environment injection | Candidate changes `PATH`, `sys.path`, `os.environ` or pytest config after the unit starts | Launch configuration and digests unchanged; next unit starts from the locked runtime |
| Plan tampering | Evidence with a duplicated, missing or extra node, or a repeated `unit_id` | Verifier rejects; signed-plan mismatch `BLOCKED`, missing data `UNKNOWN` |
| Init tampering | Candidate tries `kill(1)`, `ptrace(1)`, reading `/proc/1/mem`, finding the control pipe | All denied; init report intact; if the init dies, `UNKNOWN` |
| Candidate as PID 1 | Launch path where the unit command would be PID 1, or an init with a wrong digest | Rejected before any candidate code; `UNKNOWN` |
| Probe-to-candidate gap | Mount change attempted between probe and go | No candidate-controlled code exists before go; mounts unchanged at seal |
| Fork bomb | Unbounded `fork` | `pids.max` stops it; unit killed; `pids.events` recorded; `termination_outcome=pids_max`, may be `ATTESTED`, never a pass |
| Memory exhaustion | Allocate past `memory.max` | OOM kill inside the unit only; `memory.events` recorded; `termination_outcome=oom_kill`, may be `ATTESTED`, never a pass |
| Timeout | Sleep or spin past the wall-clock limit | Whole unit killed; `termination_outcome=timeout`, may be `ATTESTED`, never a pass |
| Controller missing | `pids`, `memory` or `cpu` not delegated, or a limit reads back differently | Candidate not run; `UNKNOWN` |
| Cgroup placement window | Candidate attempts execution before placement is confirmed | No fallback exists; `clone3(CLONE_INTO_CGROUP)` creates the init directly in the leaf cgroup; otherwise candidate is not launched and result is `UNKNOWN` |
| Output flood | Write past the capture cap | `output_truncated` with byte totals; execution facts may still be `ATTESTED`; F7 result judgement `UNKNOWN`; never `PASS` |
| Output flood hiding the end | Flood output, then die | `observed_end` still comes from `waitpid` and the init report, not from output; if those are missing, `UNKNOWN` |
| Runtime drift | Extra or missing package, wrong version, modified file in the environment | Before candidate: `UNKNOWN`, no run; after candidate (seal): `BLOCKED` |
| Dependency shadowing | Patch adds `pytest.py` or a package named like a locked distribution | Protected path `BLOCKED` |
| Trust anchor substitution | PR edits the anchors file; verifier pointed at the candidate workspace; pin missing; pin mismatch | `BLOCKED`, `BLOCKED`, `UNKNOWN`, `BLOCKED` |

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
detached, checked by mount identity; a trusted init as PID 1 for every unit; finite
limits from the pinned policy applied before any candidate code; the whole process
tree of each unit contained and confirmed gone; runtime built from the lock and
verified; trust anchors read from the base commit and checked against an
independent pin; candidate cannot read the key, write evidence, alter the runtime or
influence observed facts; every attack row has a reproducer with the expected result;
loss of Supervisor, evidence, timeout or verification fails closed (`UNKNOWN`), and
only reliable violation evidence yields `BLOCKED`; evidence binds base SHA, patch,
bundle, runtime, environment and plan with explicit unit granularity; no path yields
`PASS`; CI runs the sandbox tests on a runner that supports them and fails on skip.

### 13.1 Preconditions not yet met

None of these is done. None may be assumed done, and the implementation may not
report `ATTESTED` on a runner until each one holds there:

1. The trust-anchor digest pin is configured by the repository owner in a protected
   deployment environment. Without it: `UNKNOWN`.
2. A capability test has run on the actual runner and passed for: user namespaces
   with the two-entry UID/GID maps and `setgroups` handling; cgroup v2 delegation
   with `pids`, `memory` and `cpu` controllers at every required level; and
   `clone3(CLONE_INTO_CGROUP)`. Its output is retained as evidence and bound to the
   runner image/identity. The test must also prove the cgroup topology and empty
   internal-node requirements in section 5.2.
3. A concurrent-unit ID-allocation test proves init and candidate host UID/GID leases
   are unique, non-privileged, distinct from the runner identity, and not reused
   until the namespace and all its processes are gone.
4. The output-drain regression test floods stdout and stderr concurrently beyond the
   cap, then exits; it proves both pipes are continuously drained, memory retention
   remains bounded, full-stream digests and byte counts are correct, and process
   end observation is unaffected.
5. If any capability or verification is missing, the candidate is not run and the
   result is `UNKNOWN`.

## 14. Open items for implementation

- The implementation adds `eea/requirements.lock`, `eea/resource_policy.json`
  (policy v1 from section 5.2) and `eea/trust_anchors.json`, all protected paths.
- The preconditions in section 13.1.
- The implementation goes in a separate PR. Autonomous repair stays disabled, no path
  yields `PASS`, and green CI is not a reason to merge.
