# DR-RESET B2 — model-free recovery and independent evidence

Status: **reference fixtures, not production qualification**. This batch extends
B0/B1 on the same review branch and six logical layers. Legacy execution, F7
publication and production provider paths remain unchanged and disabled for the
vNext interface. The vNext version is now v2. A v1 database is refused rather
than silently adopting unbound historical permits; B4 will specify explicit
read-only history migration and authorized reissue.

## One control ledger, independent trust domains

- L6 kernel authorizes immutable store-bound contracts, issuer permits, a
  particular worker, registered capability/receiver instance, manifest, policy,
  source hash, zero USD budget, and one attempt. Role-key registry digest is
  pinned to the store. Replacing a key under the same identity is denied; key
  rotation is not silently inferred. Full verified signed envelopes (contracts,
  permits, claims, W checkpoints, negatives, sends, receipts and decisions) are
  persisted with content digests. No authority is granted by model text.
- L5 remains the only authoritative mission/effect/terminal ledger. The small
  reference state commitment covers exact schema, all rows, proof bytes and
  sequence. It uses an O(n) scan intentionally; real scale requires a separately
  verified incremental commitment, not a weaker hash. Independent fixture
  anchor contains only store/checkpoint heads, pending reservations, negative
  authority facts, receiver-instance registration and one-shot operation
  reservations. It does **not** contain a competing mission scheduler or outcome
  ledger.
- L2 reference JSON ingress and broker expose only fixed local counter and
  cooperative counter fixtures. The cooperative receiver keeps actual
  **provider-side** counter and signed receipt in its own store; that is the
  simulated external effect target, not another AIOS control ledger.
- L6 independent oracle evaluates a pinned content snapshot outside the
  candidate process; candidate exit code and claimed test summary are not
  acceptance evidence. The owner binds both exact trusted suite and runner
  manifest in an artifact-required contract.

## Checkpoint protocol: reserve is not effect

For an anchored store, the trusted service explicitly provisions its initial
head once. Opening an old or missing independent journal does not bootstrap it.
For a local transition:

1. Begin local ledger transaction and verify its exact state against the
   independent current head. If a prior pending head exists, only an exact
   matching new state can be finalized. A pending marker with the old state
   is ambiguous (commit may have happened and been rolled back), so block.
2. Validate current permit, both revocation domains, fresh challenge-bound W,
   registry, and signed request. Compute the exact candidate state digest.
3. Independently reserve predecessor → candidate digest *durably before local
   commit*. This is not authorization to execute an external effect.
4. Acquire independent negative-writer fence, recheck negative authority for
   admitted claims/effects, and recheck expiry. Hold the fence through actual
   local DB commit. Finalize the reserved candidate head only after local
   commit. If the process dies between local and independent commits, a later
   observation of the exact reserved new head finalizes; it never executes
   the effect again.

A trusted local negative is not contingent on an ACTIVE witness: persist it
locally even if the independent anchor is unavailable, and record the negative
in independent storage whenever reachable. Unanchored negative commits make
the local head divergent, stopping future normal transitions. Loss/rollback of
**both** independent and local negative state, or a trusted source concealing a
negative before any independent durable acceptance, cannot be solved by this
fixture. Quarantine and independent recovery ceremony are necessary; no
automatic discard of pending commitments, no rebootstrap, no blind retry. W's
synthetic fixture timestamp bound is not a production TTL guarantee.

For non-anchored mode we retain the original local counter fixture only; it
cannot register the cooperative capability. This is intentionally model-free
development, not a selectable fallback for real external effects.

## Cooperative receiver / lost receipt

```
CLAIMED -> SUBMITTING (persist immutable exact operation; NO RECEIVER EFFECT)
  -> receiver one-shot reservation (separate independent journal)
  -> fresh W + receiver negative fence -> receiver commits counter + signed receipt
  -> OBSERVED -> independently verified TERMINAL
```

SUBMITTING on restart is not proof the receiver was called or not called. An
authenticated broker may classify it UNKNOWN_AFTER_SEND; querying the
registered receiver's receipt is read-only. A new submit request on SUBMITTING
or UNKNOWN gives no new grant. A one-shot operation reservation before receiver
commit means an absent receipt, even after receiver store rollback, cannot be
interpreted as permission to send again. No retries in this reference.
The registered receiver key/instance is bound to the contract and operation,
and its effect store is separate from the canonical ledger and anchor.
A receiver-side gate holds both the canonical transaction and independent
negative fence while the receiver transaction actually commits, with freshness
checked immediately before commit. An accepted negative before that gate
prevents insertion; a negative writer arriving during the gate serializes
after that actual commit. A signed receipt binds store, effect, operation,
receiver instance, immutable submission hash, exact observed evidence digest
and outcome. Duplicate matching receipts are idempotent; mismatches are denied.
Historical observation after revoke is not a new send.

**Scope constraint:** this is a same-host synthetic cooperative receiver;
actual external services must implement an authenticated equivalent receiver
fence/idempotency service. An object whose name matches a provider, a successful
HTTP response, or a local start log is not such a proof. The reference can
perform no network provider, Git publication, code-agent or shell effect.

## External fixture oracle

The black-box verifier is trusted configuration with a fixed allowlist of
known synthetic Python fixture source hashes; it refuses arbitrary candidate
code. The content-tree digest covers single-file path, SHA256 and length.
It freezes a nonempty unique case inventory, pins the runner executable hash,
version, command, minimal environment and timeout, copies the exact bytes to
a temporary snapshot, and runs a separate interpreter for each case. It checks
the actual process stdout digest against the trusted expected output, plus
return status; snapshot identity is rechecked before/after every execution.
No candidate test count, self-reported PASS, atexit handler or exit code alone
can authorize success. The oracle separately reads the actual receiver effect
and signature using its configured read-only receiver DB and public key, before
and after tests. It signs typed exact effect, receipt, evidence, artifact tree,
suite, runner and individual case observations. The kernel recomputes the
pinned suite/runner digests, verifies inventory and pass/fail predicates and
rejects missing, skipped, forged, wrong-tree or mismatched evidence. The simple
counter verdict path cannot satisfy an artifact-required contract.

This is an independent *fixture execution path*, not a production independent
oracle service: source is known/allowlisted, trust keys are test fixtures,
process UID separation, read-only protected trusted suite storage, immutable
actual Git tree checkout, complete dependency closure and kernel-enforced
sandbox are B3/B5 qualification work. Existing F7 external runner remains
fail-closed; this fixture does not flip it on.

## Acceptance evidence

- Real SIGKILL of child immediately after durable reservation before local
  commit: old state retained, pending marker retained, future effect blocked.
- Real SIGKILL after local commit before anchor finalization: exact new state
  is recovered, counter cardinality stays one.
- Real SQLite allocator SQLITE_FULL on fixture insert: local rollback,
  independent head unchanged, no effect.
- Restore prior canonical DB snapshot: independently anchored head refuses
  mutation. Restore receiver DB to pre-effect snapshot: independent operation
  reservation prevents a new external fixture effect.
- Revocation after reservation or submission before actual effect commit
  prevents both local and cooperative receiver effects; expiry rechecked at
  final boundary. Trusted negative when W/anchor unavailable never grants new
  ACTIVE. Exact key registry/store/receiver instance mismatch denied.
- Real SIGKILL after separate receiver DB commit before returning receipt:
  one actual receiver insertion, SUBMITTING → UNKNOWN, reconcile read-only signed
  receipt → OBSERVED → independent signed decision.
- External registered positive fixture actually passes both trusted cases;
  fake PASS and exit-zero trap actually fail the independent output check.
  Missing/duplicate/skip/false result, wrong tree/suite/runner/receipt, and
  missing actual receiver evidence rejected.

No production claim about independent key custody, concealed negatives,
compromised host, real W split view, arbitrary third-party API or arbitrary
untrusted candidate execution. G2 is **model-free only**; actual W/reconciliation
policy under partition, key rotation, independent service boundaries and F7
production remain open. B3 coding worker integration must stay isolated and
free-only; no production publication or main-branch changes.
