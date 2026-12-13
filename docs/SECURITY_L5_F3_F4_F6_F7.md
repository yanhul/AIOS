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

* Completion oracle: runner-owned plugin (loaded first, `python -P`, autoload disabled) emits
  nonce-tagged start/collected/report/finish records on a dup of the original stderr; nonce arrives
  over stdin. These records are still produced inside the candidate-controlled pytest interpreter.
  Candidate code can read the plugin nonce and call its emitter through `sys.modules`, so the
  transcript is forgeable. The evaluator therefore records diagnostics but always returns
  INCOMPLETE/UNKNOWN while candidate and oracle share a process. No runner attestation or PASS is
  issued until the oracle is moved behind a separate process boundary with authenticated IPC.
* Candidate patches touching tests/config/CI (`is_protected_test_path`) → UNKNOWN / not promotable.
* Future PASS (currently disabled) requires an Ed25519 runner attestation (key file private to the
  runner UID, never in the sandbox env) binding repository, run, base SHA/tree, cumulative patch digest,
  command, test-config digest, inventory digest, oracle plugin digest, environment, output digests and
  validity window. The verifier holds only `AIOS_TEST_RUNNER_ED25519_KEYRING`; attestation is consumed
  once in the store.
* Without sandbox or key, the runner emits UNKNOWN; outer JSON `status`/`digest` are never trusted.

## Residual risks

1. Same-UID/root attacker on the store or runner host: out of scope.
2. Power-loss durability: not tested (only exception injection and SIGKILL).
3. The current oracle shares the candidate interpreter. F7 PASS is deliberately disabled
   fail-closed; a separate trusted process and authenticated IPC are required before re-enabling it.
4. Runtime receipt/attestation expiry is enforced at reconcile time (live clock).
5. No CI attestation exists yet; `ci-autonomous-repair.yml` jobs remain disabled (`if: false`).
