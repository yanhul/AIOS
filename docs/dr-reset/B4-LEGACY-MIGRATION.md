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
