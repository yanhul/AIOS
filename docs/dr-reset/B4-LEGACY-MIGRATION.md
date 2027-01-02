# B4a — Legacy proposal ingress and evidence-linked memory

Status: model-free migration gate. Six logical layers remain unchanged: L6
owns authority, admission and evidence; L5 holds the one canonical ledger;
the L2 reference endpoint is the only signed vNext request interface. No
external domain capability has been silently activated.

## Legacy central runner retirement

The prior central runner issued its own structural permit, executed the
caller-selected adapter, accepted arbitrary claimed evidence and reused an
optional caller-selected receipt path. Earlier audit reproduced fake PASS and
duplicate execution on receipt loss. The current `scripts/run_workload_adapter.py`
is a data-only proposal builder: it never imports signing/legacy authority
or subprocess, never executes adapter bytes, never reads or writes the
caller-selected receipt file, and returns BLOCKED for every workload.
The three-workload script now inventories proposals and blocks execution.
The reviewed catalog hash and all eleven capability identities are enumerated.
External legacy manifest paths are pinned; descriptor identity, version,
declared verification/terminal classes, and bounded plain-file bytes are
checked with path traversal, symlink and hardlink rejection. The signed owner
`legacy-proposal` request checks the exact raw manifest and adapter bytes
against the digest and descriptive catalog; proposal identity is store,
tenant, project, workload and execution ID. Identical replay is idempotent;
different bytes with same identity reject. It records only a BLOCKED proposal
on the canonical event ledger, never a permit/effect/receipt. All unknown
routes are denied. Actual domain migration still requires a new immutable
contract and separately qualified capability; old capability catalog cannot
grant execution by itself.

The old runner's positive execution tests intentionally change contract:
instead of running undeclared/unverified providers they now verify exact
proposal binding and that even legitimate declared interpreter and adapter
remain **nonexecuting**. Historical old assertions remain in pinned base
`98ffb7757f4a7d764c32f977d35d238b1abe0cd9`. Negative receipt-loss, forged PASS
and path tests are strengthened with actual write markers and no receipt
mutation. The prior spawn inventory test now verifies these retired scripts
contain no subprocess or authority imports; it does not drop that security
invariant. No permissive legacy-execution flag is introduced.

## Memory is data, not a permit

`memory-promote` requires signed owner intent for an exact anchored store,
existing terminal effect and valid current permit. It independently resolves
actual contract, claim, permit, send/submission, signed receiver receipt (if
cooperative), actual observed fixture result and signed oracle decision.
Artifact decisions must match the pinned candidate tree, trusted suite and
runner, with complete successful case inventory. A claimed status, fabricated
effect, nonexistent reference or altered digest cannot promote memory.
Projection fields are derived from the actual validated record, not free text.
The stable identity hashes store, tenant, project, capability, target and
exact signed source. Append-only version and predecessor checks prevent
silent overwrites. Expiry cannot exceed source authority. The same L5 anchored
transaction and independent negative fence govern actual promotion commit;
revocation before commit prevents memory persistence.

`memory-read` requires signed worker, matching existing contract and signed
permit, exact scope/source and a live source permit with verified evidence.
Both read and source freshness are checked with the independent W/fence.
Stale, revoked, wrong context or missing proof fails closed. Retrieval returns
a typed observed fact labelled `authority=NONE`; nothing in retrieval can
mint a permit or cause an effect. Historical entries remain on the canonical
event ledger. `legacy-history` imports exact bounded bytes as
ADVISORY_UNVERIFIED with their content hash in an owner-signed record.
Only the owner can read exact raw history. Legacy declared PASS, receipt IDs,
permit text and memory claims are not reissued or promoted.

## Remaining boundary work

This batch retires the directly demonstrated legacy workload runner bypass
and implements evidence-linked memory and import/proposal lifecycle without
another database or schema migration. Other legacy Python domain utilities
remain historical/test references; B4b must inventory and retire all public
effectful entrypoints and ensure new service wiring cannot dispatch old effect
adapters. No arbitrary legacy capability is available in the vNext kernel.
B5 must qualify real independent service identities/host, W custody and
production routes. This is not permission to deploy or publish.

## B4b — operational retirement and isolated reference distribution

The route registry `contracts/vnext/ROUTES.json` enumerates the signed ingress,
all qualified **fixture** capabilities, proposal-only workloads, retired
operational commands/workflows, excluded historical authority modules, and
an exact reference-bundle file allowlist. Every unknown route is denied.

- Repair apply/attempt/propose/publish/reconcile/trusted-runner CLI, legacy
  authority signer/key reissue CLI, PCB durable/adapter CLI, MiniMind signer CLI,
  research/absorption CLIs and legacy snapshot writer now explicitly return
  BLOCKED before executing an old provider or writing legacy authority state.
  Read-only inspect and readiness probes remain advisory. No environment flag
  or CLI argument restores old execution.
- Old positive/negative fixture helpers are retained under
  `tests/legacy_reference/` (historical pre-B4a source is pinned by commit
  `98ffb7757f4a7d764c32f977d35d238b1abe0cd9`, with operational commands retired).
  This includes prior physical-evidence RX50 conformance, legacy signer
  cross-process tests, and trusted-runner false-positive regressions.
  Tests intentionally import/copy historical code in isolated test fixtures;
  the MiniMind distinct-UID test copies the original signer into its
  **disposable CI fixture**, not a deployable provider. No historical fixture
  is included in the new runtime bundle.
- Legacy workflows that minted production-like credentials, invoked/scheduled
  remote repair, published, cancelled/reran workflows, dispatched notifications
  or ran unmigrated live workloads have a manual BLOCKED gate with no checkout,
  secrets, automatic trigger, or remote writes. Former workflow authorization
  and kill-switch assertions test the archived workflow. New tests prove that
  the actual review-branch workflow has no automatic entry or operational
  steps. Product E2E keeps real vNext fixture/crash/migration tests while its
  unmigrated registered-domain gate explicitly fails BLOCKED; it does not
  claim historical product conformance as a new PASS. F7 tests and existing
  main-branch provenance gate remain as prior, no live publication enabled.
- `python -m scripts.dr_reset_build_bundle --output <new-file.zip>` creates a
  deterministic **reference-only** distribution, exact allowlisted vNext
  source files, contracts and docs, per-file SHA256 inventory, no legacy core
  authority/runtime/adapter modules, no historical test code, no Git metadata,
  no credentials. Static import/dynamic-load checks and actual independent
  subprocess test verify imports and the headless synthetic fixture from
  the isolated extracted distribution. This is not an OS sandbox or
  production installation; a worker that can run arbitrary Python in the
  full repository is not confined by Python import conventions. The trusted
  service package/runtime separation is a required B5 boundary.

The signed vNext API now offers actual store-bound evidence memory and inert
legacy import/proposal routes. Consumer-visible operations outside the
explicit allowlist are not a supported execution path. The three-workload
live runner cannot repeat an old effect after receipt loss. Unqualified
specialized domains (PCB/physical RX50, Android, research, MiniMind etc.)
remain BLOCKED, not falsely marked migrated/available. B5 must still qualify
real separate principals, socket, independent witness and verifier, host
limits and full dependency lock. No deployment or main merge authorized.

## B46 — TRY proposal declaration compatibility

The public TRY manifest at `cfe92d7efc6ee399cb0c63d67db80934f029f95f`,
`aios/workload.json` (Git blob `3ad6279ef585cc7ee19448863ba58c581a9b45f6`),
declares five additional verification labels beyond the four in the reviewed
AIOS catalog. Its exact bytes previously failed the data-only proposal parser.
Recognize only these five known declaration labels for `try.research@1`
proposals; unknown and cross-capability labels still fail closed. The catalog,
catalog digest, verification requirements and activation rules are unchanged.
The additional labels are not verification evidence, authorization, new
terminal conditions or an activation route. The CLI still returns BLOCKED with
`authority=NONE`; it never executes the adapter or reads legacy receipts.
The regression includes the exact public manifest bytes, an inert adapter
fixture, digest mismatch, unknown labels and the retired CLI's nonexecution.
No TRY research, external provider, trading or fresh held-out evaluation runs.
