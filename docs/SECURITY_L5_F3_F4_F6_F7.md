# L5 / F3 / F4 / F6 / F7 — threat model and enforced invariants

Status: **BLOCKED for production promotion** until an external Ed25519 `repo_patch`
provider and a CI runner key/sandbox exist (see Residual risks). Code paths fail closed.

## Threat model

| Actor | In scope | Out of scope |
|---|---|---|
| Candidate patch / test code | Arbitrary code in the test process, arbitrary stdout/stderr/JUnit/result JSON, `os._exit`, signals, child processes, edits to any patched path | Kernel/sandbox escape from the `unshare`+`setpriv` (UID 65534) sandbox |
| Agent / caller of `observe()` | Fabricated, replayed, rebound, expired, cross-store receipts | Holder of a provider private key |
| Store reader/attacker | Crash at any step, concurrent writers, symlink/traversal tricks in journals | **Same UID as the store owner, or root** (can rewrite any file and any digest beside it) |
| Storage | fsync/open errors, unsupported directory fsync | **Power loss on storage that lies about fsync** (not tested) |

## L5 durable journal (`core/mutation.py`)

* POSIX only (`O_DIRECTORY`, `O_NOFOLLOW`, directory fsync, `flock`); otherwise `DurabilityError`.
* Every file fsync and directory open/fsync failure is fatal (`DurabilityError`).
* Protocol: `mkdir`(+fsync dir, +fsync parent) → temp payloads (fsync) → journal temp (fsync) →
  rename to `journal.json` (**commit point**) → fsync batch → rename each payload (+fsync dest parent)
  → fsync batch → rename batch to `done-<id>` (+fsync staging) → unlink journal (+fsync) → rmdir (+fsync staging).
* Journal v2 records `prior` digest per op. Recovery validates the whole journal first (schema, version,
  batch id, canonical bytes, confinement, no `.staging` targets, safe parents, single-link regular files,
  device, prior/new digests, no unexpected entries) and only then rolls forward with inode re-checks.
* Ambiguous state (no journal, tampered journal/payload, diverged/deleted destination) raises
  `RecoveryQuarantineError`, is preserved, and blocks further commits (UNKNOWN). Nothing is deleted.
* Digests here detect corruption/protocol violations; they are **not** an independent trust anchor.

## F3/F4 receipts (`core/effect_authority.py`, `core/authority_store.py`)

* Each store has a create-once identity `authority/store_identity.json` (`AS-<32hex>`); optional
  out-of-band pin `AIOS_AUTHORITY_STORE_ID`. Effects persist `store_id`; HMAC and Ed25519 receipt
  payloads sign it. Cross-store replay fails signature verification; copied effects fail store binding.
* `observe()` writes a create-once ledger entry `provider_receipts/<receipt_id>.json` in the **same
  journaled batch** as the transition (CAS on effect + create-once precondition under the store lock).
  Loading an OBSERVED effect requires the exact ledger record.
* Promotion (`reconcile_repair`) accepts only Ed25519 receipts. HMAC receipts remain for
  non-promotion observation of legacy providers but can never authorize promotion (the repair
  job holds both HMAC signer and verifier secret: self-attestation).

## F6/F7 test evidence (`core/trusted_test_evidence.py`, `scripts/ci_repair_run_trusted_tests.py`)

> **PR #184 independent audit (on 3c1d976): F7 BLOCKED, contained.** Candidate *source* code
> (no protected path touched) forged a fully consistent PASS for a failing suite in five ways:
> registering a hook wrapper on the live `Config` (via `gc`), rebinding the oracle's `_emit`,
> shadowing the `pytest` package through `PYTHONPATH` (`-P` only drops cwd), a `sitecustomize.py`
> executed before the oracle, and a `.pytest.ini` (`addopts = -p <plugin>`). With a runner key
> configured, the sandboxed runner **signed** that forged PASS and `verify_test_attestation`
> accepted it. The in-process oracle is therefore a crash/truncation detector, not a trust boundary.
>
> Enforced now:
> * the runner records `environment.oracle_isolation = IN_PROCESS_WITH_CANDIDATE` and never signs
>   (UNKNOWN reason "F7"); the verifier rejects any statement without
>   `oracle_isolation = INDEPENDENT_PROCESS` — a claim no runner in this repository can make;
> * the test interpreter starts as `python -I <runner-owned bootstrap>`: no `PYTHONPATH`, cwd or user
>   site; pytest and the oracle are imported before the candidate tree is appended to `sys.path`;
> * protected paths add `.pytest.ini`, `pytest.toml`, `.pytest.toml`, `sitecustomize.py`,
>   `usercustomize.py`, `*.pth`, and top-level `pytest`/`_pytest`/`pluggy`/`py`/`iniconfig`/`packaging`
>   and the oracle/bootstrap names; `oracle_plugin_sha256` covers plugin + bootstrap.
>
> Unblocking F7 requires an oracle that observes outcomes outside the candidate interpreter
> (e.g. per-test verdicts computed by a separate trusted process from artefacts the candidate
> cannot write). Not available here; not faked.

* Completion oracle: runner-owned plugin (loaded first, `python -I` bootstrap, autoload disabled) emits
  nonce-tagged start/collected/report/finish records on a dup of the original stderr; nonce arrives
  over stdin. The runner requires a complete, consistent lifecycle, the trusted base inventory
  (collected from the unpatched base tree), matching exit status and JUnit totals. Otherwise UNKNOWN.
* Candidate patches touching tests/config/CI (`is_protected_test_path`) → UNKNOWN / not promotable.
* PASS requires an Ed25519 runner attestation (key file private to the runner UID, never in the
  sandbox env) binding repository, run, base SHA/tree, cumulative patch digest, command, test-config
  digest, inventory digest, oracle plugin digest, environment, output digests and validity window.
  The verifier holds only `AIOS_TEST_RUNNER_ED25519_KEYRING`; attestation is consumed once in the store.
* Without sandbox or key, the runner emits UNKNOWN; outer JSON `status`/`digest` are never trusted.

## Residual risks

1. Same-UID/root attacker on the store or runner host: out of scope.
2. Power-loss durability: not tested (only exception injection and SIGKILL).
3. F7: any candidate code in the test interpreter can forge oracle records with ordinary Python
   (not only "memory introspection"). Contained by the never-sign / verifier gate above; F7 BLOCKED.
4. Runtime receipt/attestation expiry is enforced on every load and at reconcile and publish time
   (live clock). Consequence: an OBSERVED effect stops loading once its receipt expires (<= 1 h) and
   publish must happen within the attestation TTL. Retained fail-closed (see below).
6. Pre-commit crash (journal-less `batch-<id>`) quarantines the store until operator review, although
   the protocol makes that state unambiguous. Availability cost, not an integrity gap.
7. Attestations are not bound to a store identity; an attestation for the same repository/run/base/
   patch could be consumed once in each of two stores. Each store still needs its own Ed25519 receipts.
8. `base_tree`, `test_config_digest`, `inventory_digest` and `environment` are runner-asserted; the
   verifier checks format, not an independent recomputation.

## Receipt expiry state model (proposal, not implemented)

Distinguish (a) verifying a new receipt (live clock, as now), (b) loading a durable observation,
(c) authorizing a new side effect (live clock, as now). (b) could verify signature and bindings with
`now = observed_at`, where `observed_at` is written into the create-once consumption ledger in the
same journaled batch and checked `issued_at - skew <= observed_at <= expires_at`. `observed_at` would
be store-owner asserted, i.e. no stronger than the store itself; it is not implemented because it
cannot be proven safer than the current fail-closed behaviour without an independent time anchor.
5. No CI attestation exists yet; `ci-autonomous-repair.yml` jobs remain disabled (`if: false`).

## F7 independent oracle / F6 signer boundary (P0, `core/independent_oracle.py`, `core/attestation_signer.py`)

> **Superseded** by "F7-AUDIT remediation: trust boundaries" below (identities, sandbox, no MAC).
> The table and diagram in this section and in "Trust boundaries" further down describe e1c4f4b.

| Role | Process | Identity | Runs candidate code | Observes completion | Writes evidence | Signs | Verifies |
|---|---|---|---|---|---|---|---|
| Orchestrator | trusted runner code | runner UID (root locally) | no | no | read-only trees, nonce, session key | no | no |
| Oracle | separate `python -I` | runner UID | **no** | **yes** (owns pipes, `wait`, timeouts) | HMAC-authenticated result | no | no |
| Worker (one per base test) | `unshare --pid --net --mount-proc --kill-child` + `setpriv --no-new-privs` | UID 65534 | **yes** | no | its report channel only (structural input) | no | no |
| Signer | separate `python -I` | UID 61002, key 0600 | no | no | create-once ledger | **yes** (TEST_ONLY key) | oracle MAC |
| Verifier | reconcile / publish | — | no | no | consumption record | no | **yes** (public keyring) |

Enforced: oracle-chosen inventory (base tree, one worker per node id), read-only runner-owned
trees, per-test nonce + strict sequence, detached children die with the PID namespace, exit
status vs session status, HMAC envelope bound to a run nonce, signer recomputation of base
commit/tree (git), test-config digest (git blob ids), patch digest and protected-path policy
(proposal files), inventory vs base-commit test files, `tested` base/patch binding (closes
proposal TOCTOU between oracle and signer), create-once ledger before signing, key/state privacy.

**Not resolvable here (F7 stays BLOCKED):** a pytest verdict is computed inside the worker,
which executes candidate code; candidate code can rewrite it (A1 hookwrapper, A5 reporter
rebinding). No oracle outside the interpreter can corroborate "assertion did not fail" for
white-box tests that import candidate modules. Results carry
`verdict_provenance = CANDIDATE_INTERPRETER`; the verifier requires
`INDEPENDENT_OF_CANDIDATE` (last check) and also rejects `key_custody = TEST_ONLY`.
FAIL and UNKNOWN from this oracle are sound. Lifting the block needs black-box tests whose
assertions run in a trusted interpreter and reach candidate code only through a data-only
process boundary.

## L5 availability (operator abort)

Automatic recovery is unchanged (journal-less batch => quarantine). `classify_pending_batches`
reports COMMITTED / UNCOMMITTED / AMBIGUOUS without writing; `abort_uncommitted_batch` (operator +
reason required) moves only a provably uncommitted batch, with a digest manifest, to
`<store>.l5-quarantine/`. "Provably" assumes honest fsync ordering, which is why it is not automatic.

## CI boundary (P1): UNKNOWN

Not validated on a GitHub-hosted runner: writability of `$GITHUB_ENV`/`$GITHUB_OUTPUT`/runner
command files and `_temp` by UID 65534, sudoers `closefrom` behaviour, workspace ownership, artifact
directories. Workers get `env -i` with an allowlist and `close_fds`; locally they see only their own
PID namespace, no network, read-only trees and no signer key. Signing, secrets and
`ci-autonomous-repair.yml` stay disabled.

## F7 black-box oracle remediation (A1/A5) — `core/blackbox_contract.py`

### Root cause

On 3c1d976 (and still for pytest-mode on 32d3bc2) the per-test verdict is computed by pytest
*inside the interpreter that imports candidate code*. Every channel the oracle reads (hook
reports, reporter records, session exit status, JUnit XML, process exit code) is produced by
that interpreter. Candidate-controlled Python state therefore reaches PASS through:

| Path | Example |
|---|---|
| pytest hook/plugin state | A1: `gc` finds the live `Config`, registers a `makereport` hookwrapper rewriting `rep.outcome` |
| reporter module state | A5: rebinding `_emit` of the oracle plugin / worker reporter, rewriting `outcome`/`exitstatus`/`testsfailed` |
| session/exit status | `atexit` + `os._exit(0)`; `exitstatus` field of the finish record |
| JUnit XML | written by the same interpreter; candidate rewrites it via `--junitxml` path in `sys.argv` |
| test counts / completion | `collected`/`finish` records, `testscollected`/`testsfailed` |

Reproduced: `python3 -I scripts/repro_f7_a1_a5.py vulnerable --tree <3c1d976 checkout>` prints
`verifiable_pass: true` for A1 and A5 (exit 1). Separating the oracle *process* (32d3bc2) does not
help: the verdict is still computed in the candidate interpreter (`CANDIDATE_INTERPRETER`).

### Protocol (black-box contracts)

* Contract = data in the trusted base commit: `tests/contracts/*.json` (protected path), schema
  `aios.blackbox-contract/v1`, each case `{id, module, callable, args, kwargs, expect}` with
  `expect = {"returns": <json>}` or `{"raises": "<ExceptionName>"}`.
* The oracle loads contracts from **git objects** of the tested base (never a tree), removes
  `tests/contracts/` from every worker-visible tree, and hides the trusted repository from each
  worker with an empty read-only mode-000 tmpfs mounted in the worker's mount namespace before
  the UID drop.
* One worker per case. Worker receives `{nonce, case_id, module, callable, args, kwargs}` only.
  It may return exactly one line `{nonce, case_id, kind, value | exc_type}`, `kind ∈ {returned,
  raised, unserializable}`. No verdict/assertion/count/completion field exists; any extra key,
  second record, partial record, other nonce/case, NaN/Infinity, duplicate key, nesting > 32,
  response > 64 KiB or stderr > 1 MiB ⇒ that case is UNKNOWN.
* Termination is observed by the oracle only: deadline/oversize ⇒ SIGKILL to the process group
  (PID namespace dies, `--kill-child`); pipes drained to EOF; a valid observation is accepted only
  with exit status 0. Exit status never substitutes for an observation.
* Trusted assertion: `evaluate_case` in the oracle interpreter (separate `python -I`, never imports
  candidate code), typed structural equality (`True != 1`, `1 != 1.0`).
* Signer (own UID) reloads contracts from git and re-evaluates every observation; refuses if the
  oracle's verdicts differ, if inventory/contract digest differ, or if white-box tests exist.
* Verifier: PASS with `INDEPENDENT_OF_CANDIDATE` provenance requires `command =
  aios-blackbox-contract/v1`, `verdict_engine = TRUSTED_ORACLE_INTERPRETER`, **and** contracts
  loaded by the verifier itself (`expected_contracts=blackbox_contract.load_from_git(...)`); it
  re-evaluates the recorded observations. A valid signature alone is never accepted
  (previously a signed `INDEPENDENT_OF_CANDIDATE` label was enough). Test-only key custody stays
  the last rejection.

### Trust boundaries

```
 trusted repo (git objects: contracts, base)        hidden from worker (tmpfs over repo path)
        │ git ls-tree/cat-file                                   ▲
        ▼                                                         │
 ┌──────────────── orchestrator (runner UID) ─────────────────┐   │
 │ read-only trees (contracts removed), nonce, session key     │   │
 └───────┬─────────────────────────────────────────┬──────────┘   │
         │ stdin JSON (trusted)                     │ stdin JSON   │
         ▼                                          ▼              │
 ┌──── oracle: python -I ────┐  HMAC(result)  ┌── signer: UID 61002 ──┐
 │ loads contracts from git  │ ─────────────▶ │ reloads contracts     │
 │ evaluate_case (TRUSTED)   │                │ re-evaluates, ledger, │
 │ owns pipes, wait, kill    │                │ Ed25519 (TEST_ONLY)   │
 └──┬─────────────────▲──────┘                └──────────┬────────────┘
    │ request: inputs │ ONE observation line             │ attestation
    │ (no expected)   │ (≤64 KiB, strict schema)         ▼
 ┌──▼─────────────────┴───────────────────┐   ┌── verifier (reconcile) ──┐
 │ worker: UID 65534, pid/net/mount ns,   │   │ own contract load,       │
 │ no_new_privs, python -I, candidate code│   │ re-evaluation, bindings  │
 │ UNTRUSTED: all bytes it emits          │   └──────────────────────────┘
 └────────────────────────────────────────┘
```

### Attack matrix (before = 3c1d976 / 32d3bc2 pytest mode, after = black-box mode)

| Attack | 3c1d976 | 32d3bc2 | after |
|---|---|---|---|
| A1 gc hookwrapper | **verifiable PASS** | forged PASS, labelled candidate ⇒ UNKNOWN | FAIL (observation `-1`/`1`) |
| A5 rebind reporter (+JUnit rewrite) | **verifiable PASS** | forged PASS, labelled ⇒ UNKNOWN | FAIL |
| monkeypatch `_pytest`/`pluggy`/`pytest.main` | PASS-forgeable | ⇒ UNKNOWN | FAIL (no pytest in the verdict path) |
| forged verdict/status/count fields | n/a | n/a | UNKNOWN (schema) |
| forged/duplicated records | — | UNKNOWN | UNKNOWN |
| malformed / partial / non-UTF-8 / NaN / dup-key / deep nesting | — | UNKNOWN (partly) | UNKNOWN |
| oversized channel / stderr flood | unbounded memory | unbounded memory | killed, UNKNOWN |
| replayed nonce / other case | — | UNKNOWN | UNKNOWN |
| `os._exit(0)` instead of result | UNKNOWN | UNKNOWN | UNKNOWN |
| failure then exit 0 (`sys.exit(0)`, `atexit`) | forgeable | forgeable in-worker | FAIL |
| valid observation, nonzero exit | — | — | UNKNOWN |
| late write from detached child | — | killed | killed, FAIL from real observation |
| shadow `json`/`importlib`, site/usercustomize | partly | blocked | blocked (and signer refuses protected paths) |
| candidate-written contract | — | — | ignored (git-loaded), signer refuses path |
| read answer key from repo / trees | — | — | hidden (probe contract PASS; negative control FAIL) |
| compromised oracle flips verdicts | — | — | signer re-evaluation refuses |
| validly signed PASS with failing observations | accepted | accepted (label only) | verifier re-evaluation rejects |

Commands: `python3 -m pytest -q tests/test_f7_blackbox_oracle.py`; reproduction script above with
`vulnerable` (3c1d976 worktree, exit 1) and `remediated --tree .` (exit 0).

### Classification

| Item | Status |
|---|---|
| A1/A5 against black-box contracts | **PASS** (cannot forge; tested end to end) |
| Black-box contract verdicts (oracle + signer + verifier re-evaluation) | **PASS** (independent of candidate interpreter) |
| Existing white-box pytest tests (import candidate code in-process) | **UNKNOWN** (`WHITE_BOX_NOT_CONVERTIBLE`); presence of any makes the run UNKNOWN, unsignable |
| Pytest-mode oracle (`mode="pytest"`) | **UNKNOWN** for PASS (candidate provenance), FAIL/UNKNOWN sound |
| Production promotion | **UNKNOWN / BLOCKED**: only `TEST_ONLY` key custody; reconcile/publish scripts do not pass verifier-loaded contracts; CI on GitHub-hosted runners unvalidated; workflows stay disabled |

### Residual risks (black-box mode)

1. Overfitting: a candidate that special-cases the contract inputs (e.g. author saw the contract
   in the repo) passes. That is not verdict forgery; mitigations (held-out contracts) are out of scope.
2. The oracle and signer are trusted code on the runner host; a compromised oracle could forge
   observations (MAC-authenticated, not independently corroborable). Signer/verifier re-evaluation
   prevents only verdict/inventory/contract inconsistencies.
3. Only JSON-representable inputs/outputs and exception class *names* are observable; side effects,
   stdout, performance are not asserted.
4. Hiding relies on the trusted repository being the only on-host copy of the contracts readable
   by UID 65534; other copies (e.g. a second checkout) must not be world-readable.


## F7-AUDIT remediation: trust boundaries (F7-AUDIT-01..06, independent audit of e1c4f4b)

Full per-finding matrix, commands and results: `docs/F7_AUDIT_REMEDIATION.md`.
Before/after reproducer: `scripts/repro_f7_audit.py {vulnerable|remediated} --tree <checkout>`.

### Identities (enforced, `core/sandbox_identity.py`)

| Role | Identity | Filesystem view | Network | Holds | Its output is |
|---|---|---|---|---|---|
| Orchestrator | runner UID (root or `sudo -n`) | host | host | nothing secret | trusted relay (TCB) |
| Sandbox supervisor | root (`core/sandbox_supervisor.py`) | host | host | — | trusted status (TCB) |
| Worker | 65534 (default) | pivot_root tmpfs: runtime + `/candidate` + stub, read-only; `/scratch` tmpfs | none | nothing | untrusted bytes |
| Oracle | 61001 (default) | pivot_root tmpfs: runtime + trusted `core/` only | none | nothing (no key, no MAC key) | untrusted **claim** |
| Signer | 61002 (default) | host under DAC (key, ledger, git objects, proposals) | none | Ed25519 key (TEST_ONLY) | signed statement |
| Verifier | caller of `reconcile_repair` | trusted repo git objects | — | public keyring | decision |

Validated before anything runs: all three UIDs pairwise distinct, non-root, in range, not the
orchestrator's UID, not used by any process outside an `aios-sandbox-*` cgroup; trusted code,
trusted `.git` and the signer material's parent directory not owned/writable by them. The signer
preflight (as the signer UID, before any candidate code) checks key and ledger: regular file /
directory, not a symlink (`lstat` + `O_NOFOLLOW` + `fstat` identity), owner = signer UID, mode
`& 077 == 0`, key `nlink == 1`. Every launched process (worker, oracle, signer) is verified from
outside by the supervisor via `/proc/<pid>/status` (all four uids/gids, no groups, no caps,
`NoNewPrivs`) and its namespaces before it is released to `exec`. The signer additionally checks
`getresuid()` against the validated identity; the oracle's self-reported UID must equal the
validated oracle UID (a swapped launch is refused).

### Diagram

```
                 trusted repository (git objects, content-addressed)
                        │ base commit: contracts + INVENTORY.json + tree
     ┌──────────────────┼─────────────────────────────────────┬────────────────────────┐
     ▼                  │                                     ▼                        ▼
 ┌─ orchestrator (runner UID, TCB) ─────────────────┐  ┌─ signer (UID 61002) ──┐  ┌─ verifier ────────────┐
 │ validate identities ─▶ signer preflight ─▶ trees │  │ supervisor host mode  │  │ loads contracts +     │
 │ pinned run root (0700), in-flight lock marker    │  │ reload contracts+inv  │  │ inventory ITSELF from │
 │ relays raw bytes; never interprets a verdict     │  │ RE-PARSE raw bytes    │  │ trusted_repo@base;    │
 └──┬───────────────┬──────────────────────┬────────┘  │ re-evaluate, ledger,  │  │ recomputes tree, cfg, │
    │ sudo -n       │ sudo -n              │ sudo -n    │ Ed25519 (TEST_ONLY)   │  │ digests; re-evaluates │
    ▼               ▼                      ▼            └──────────┬────────────┘  │ execution_attestation │
 ┌ supervisor ┐ ┌ supervisor ┐        ┌ supervisor ┐                │ statement      │ must be INDEPENDENTLY │
 │ cgroup,ns, │ │ cgroup,ns, │        │ cgroup,ns  │                │ (RUNNER_CLAIM) │ ATTESTED -> UNKNOWN   │
 │ pivot_root │ │ pivot_root │        │ host mode  │                ▼                └───────────────────────┘
 │ verify uid │ │ verify uid │        └─────┬──────┘
 └────┬───────┘ └────┬───────┘              └───────────────▶ signer (above)
      ▼              ▼
 worker 65534    oracle 61001
 candidate code  parses + evaluates raw bytes (claim only)
 no host fs/net  no host fs/net, no key, no MAC key
```

### What each component can and cannot establish

* The **signer's re-evaluation proves consistency, not execution.** It proves that the signed
  verdict follows from (a) contracts at the base commit and (b) the raw bytes the orchestrator
  relayed. It does not prove the candidate produced those bytes.
* A **compromised oracle** can only refuse or lie; a lie is detected because the signer re-parses
  the raw worker bytes itself (`tests/test_f7_audit_remediation.py::test_compromised_oracle_forging_the_expected_observation_is_refused`).
* A **compromised orchestrator or supervisor** (root / TCB) can fabricate consistent raw bytes;
  the signer then signs a consistent run. This residual risk is explicit: every statement carries
  `execution_attestation = RUNNER_CLAIM_NOT_INDEPENDENTLY_ATTESTED`, and the verifier requires
  `INDEPENDENTLY_ATTESTED`, which nothing in this repository produces
  (`test_correctly_signed_runner_claim_is_never_independently_attested_execution`). So no PASS
  verifies, independently of the TEST_ONLY key custody gate.
* No claim of oracle-compromise *resistance* beyond that is made.

### Worker sandbox (`core/sandbox_supervisor.py`, `core/worker_sandbox.py`)

Fresh PID/net/IPC/UTS/mount namespaces; tmpfs root with read-only bind mounts of the Python
interpreter, its stdlib/site directory and its shared libraries, `/candidate` (read-only) and the
worker stub; `/dev` with only null/zero/urandom (read-only tmpfs); no `/proc`, `/sys`, `/etc`
(except `ld.so.cache`), host `/tmp`, other checkouts, runner command files; `/scratch` tmpfs
`noexec,nosuid,nodev` with size/inode limits (16 MiB/1024); root remounted read-only after
`pivot_root` + detach of the host root. cgroup (memory 256 MiB without swap, pids 64, CPU 100 %),
rlimits (NOFILE 64, FSIZE 4 MiB, CORE 0, NPROC 64, AS 1 GiB, CPU = timeout). Worker is PID 1: when
it exits the kernel kills the namespace; the supervisor then proves the run cgroup is empty and
removes it. Any failure to establish or verify a step: the worker program is never executed and the
run is UNKNOWN. This is a namespace sandbox, **not** a VM: kernel exploits are out of scope.

### Contract loading (F7-AUDIT-04) and inventory (F7-AUDIT-03)

`verify_test_attestation(test, *, repository, run_id, base_sha, patch_digest, trusted_repo, keyring, now)`
has no parameter for contracts or expected digests. It loads contracts and the inventory from git
objects of `base_sha` in `trusted_repo`, recomputes base tree, protected-configuration digest,
contract digest, case inventory and test-inventory digest, re-evaluates every observation, and
binds repository, run, base, patch. `reconcile_repair(..., trusted_repo=...)` is the only caller;
CI scripts pass `AIOS_REPAIR_TRUSTED_REPO` (unset ⇒ UNKNOWN). `tests/contracts/INVENTORY.json`
lists every statically derived test id (927 at this commit) with an explicit class; 4 tests are
converted to black-box contracts, 623 are SECURITY_CRITICAL and 300 WHITE_BOX_NOT_CONVERTIBLE:
both stay UNKNOWN, so the real AIOS suite cannot PASS in black-box mode.

### Cleanup (F7-AUDIT-06, `core/run_cleanup.py`)

Workers and the oracle never write to the host disk (tmpfs in their mount namespace), so every
host-side path of a run is owned by the orchestrator inside one pinned run root. Removal is
fd-based, never follows symlinks, never crosses a mount, never leaves the pinned (dev, ino).
Foreign-owned entries are not chmod'ed; they go to the delegated privileged helper
(`core/cleanup_helper.py` via `sudo -n`). Residue, a refused/failed helper, a swapped run root, or a
crash at any point (detected through an in-flight marker whose `flock` is no longer held) writes a
blocker record; no further run starts until an operator clears it.

### Residual risks / UNKNOWN (F7-AUDIT)

* Execution is not independently attested (no hardware-rooted attestation): every PASS is UNKNOWN.
* Production key custody: BLOCKED (only TEST_ONLY exists).
* Orchestrator/supervisor/kernel are the TCB; a kernel exploit from the worker defeats the sandbox.
* Non-root runner WITH passwordless sudo: designed for, not executed end-to-end in this environment.
* cgroup v2 code path: implemented, not executed here (host is cgroup v1 hybrid).
* Worker UID 65534 is `nobody`; deployments should use a dedicated UID (configurable).
* Signer reads host files under DAC only (no mount sandbox; it needs git, key, ledger, proposals).
* Static inventory does not expand parametrization ids; dynamically generated tests would be missed
  (cross-checked against pytest collection in CI for this tree).
* Pre-existing defect surfaced: two tests in `tests/test_capabilities.py` are shadowed by later
  redefinitions and never run (classified SECURITY_CRITICAL / UNKNOWN; not fixed here).
