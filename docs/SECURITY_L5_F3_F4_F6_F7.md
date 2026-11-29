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
