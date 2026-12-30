# Independent receiver identity enrollment

Before this migration a cooperative receiver was provisioned by calling
the in-process kernel/anchor object. The peer-authenticated witness service
had no receiver enrollment path, so a separate UID could not own its store
without being given access to authority storage.

The product now has explicit commands:

```sh
# Receiver UID, with its own registered private key and fresh mode-0700 root.
python aios.py receiver init --config /absolute/service.json \
  --receiver receiver --state-root /absolute/receiver-state --key /absolute/receiver.key
# Read-only exact descriptor recovery (same identity, not a new instance).
python aios.py receiver describe --config /absolute/service.json \
  --receiver receiver --state-root /absolute/receiver-state --key /absolute/receiver.key
# Owner UID, using a packet with the receiver-signed descriptor and
# separately owner-signed witness-receiver-enroll endorsement.
python aios.py receiver enroll --config /absolute/service.json < endorsement-packet.json
# Receiver UID: read its own status and compare W's retained proof.
python aios.py receiver check --config /absolute/service.json \
  --receiver receiver --state-root /absolute/receiver-state --key /absolute/receiver.key
```

The receiver descriptor signs the exact store, receiver principal,
random immutable instance and pinned public key. No key leaves its UID.
The owner separately signs store, receiver, instance and the canonical
descriptor digest. W verifies both signatures, registry and owner peer
UID, then commits the identity and both proof envelopes atomically.
A repeated enrollment, different instance or legacy registration with
missing proof is denied. The receiver's status request is signed and
restricted to its own exact instance; it cannot issue W checkpoints,
reserve operations, read the kernel ledger or access witness state.
Kernel-only W receiver identity/reservation/fence paths revalidate the
immutable enrollment proofs before use. Existing in-process fixture
receipts retain their previous local-anchor behavior.

An enrollment acknowledgment is **identity only**, not a permit,
model launch, one-shot operation reservation, provider acceptance, or
provider cancellation. Lost acknowledgment is reconciled by the signed
status query; no re-registration. The kernel may bind a correct
registered receiver to an independently signed contract but the worker
must still hold an exact permit, a current W checkpoint, graph authority
and a separate operation reservation. The remote worker/broker/receiver
send protocol and production deployment are still separate gates.

The disposable Linux CI exercises the actual ninth UID, separate private
receiver DB/key, owner-signed enrollment over authenticated W socket,
kernel contract binding, rejected peers/re-enrollment and persistence
across W restart. No receiver effect or external model is launched.

## Receipt-only recovery

After a process restart or uncertain receipt delivery, the independently
enrolled receiver can reconcile an exact historical operation:

```sh
python aios.py receiver reconcile --config /absolute/service.json \
  --receiver receiver --state-root /absolute/receiver-state --key /absolute/receiver.key \
  --effect <effect-digest> --operation <operation-digest>
```

The signed, UID-bound kernel status request matches the exact authoritative
submission and immutable witness reservation. The receiver reads its existing
private `applied` row, verifies the retained signature and authoritative
submission digest, and delivers **only** that exact receipt. When the authenticated status already shows a matching committed receipt,
recovery skips delivery; concurrent deliveries remain kernel-idempotent. Missing receipt,
missing reservation, conflicting evidence and an uncertain response never
grant a resend or launch: missing evidence is HOLD, not proof of no provider
effect. Recovery survives revocation because it records a historical fact,
not a new effect. Independent oracle verification still determines the final
decision. The cross-role provider launch fence remains unresolved; this
command cannot create a receipt, reserve an operation or call a provider.


## Broker-to-receiver handoff

After `aios mission submit` freezes the exact one-shot operation, the
broker signs `receiver-handoff` with the effect, operation and canonical
submission digest and submits it through `aios mission handoff`. The
kernel binds the broker to its authoritative SUBMITTING row, checks the
enrolled instance and W, and anchors exactly one handoff proof.

The enrolled receiver invokes `aios receiver accept-handoff` using its
own role key, state root and exact effect/operation. It obtains and checks the
authoritative immutable submission and broker proof over peer-authenticated
IPC, then stores a unique canonical handoff in its private database.
Repetition cannot replace the proof. Wrong role, STOP, revoked or expired
authority and a pre-existing W reservation refuse fresh delivery. A
previously retained handoff is preparation metadata with authority NONE and
provider_launch NOT_AUTHORIZED, **not** a reservation or permission to
start an external model. Historical receipt reconciliation remains separate.


## Transferable local effect fence (Linux)

`aios receiver execute-local` is restricted to the exact cooperative
counter capability, a retained signed broker handoff and the enrolled
receiver UID. Kernel and W acquire distinct file-description locks around
their existing private SQLite transactions. All ledger/witness transactions
use the same respective lock inode, including negative authority writes.
The authenticated kernel passes two CLOEXEC file descriptors over Unix
SCM_RIGHTS after one-shot W reservation and the final ACTIVE/STOP check.
The receiver verifies both descriptor owners and immutable submission,
commits its one private counter row, closes (never explicitly unlocks) the
descriptors and returns its signed receipt. If the ACK is lost, the
existing receipt-only reconciliation applies; no second execution.

The lock description remains held by the receiver even if either
originating service or socket dies. This is a same-host trusted-role
property; it assumes the trusted receiver uses the exact bounded
transaction, does not explicitly unlock before commit, and the
service-owned lock inodes are not replaced. A stuck holder may delay a
negative commit; a timed-out STOP is UNKNOWN, not confirmed. No descriptors
may be inherited by agent subprocesses. Current qualification is a local
transaction only, not authority to run arbitrary programs or network
providers; external provider acceptance and cancellation still require
a separate contract. Do not mix older processes that do not use these
locks with a transferred-fence store.

### Opt-in public Timon local launch (source checkout only)

The earlier local-CLI receiver is retained for model-free reference fixtures.
It is not an operational fallback: the source entrypoint
`python -m scripts.dr_reset_timon_receiver` now requires
`native-backend` mode and the exact backend profile described below.
The reference uses an owner-signed exact B13 public writer plan, a graph-bound submission, and an
already retained authenticated broker handoff. Kernel and receiver configuration
must pin the same `public_timon_review` plan digest; absent configuration denies
both start and observation requests. The reference bundle does not contain this
new entrypoint. Provision the existing pinned strict-free Timon installation and
a fresh approved workspace independently. Do not install or start it from a
model-proposed command. The receiver credentials and receipt DB are outside the
workspace, and the source file is anonymously checked against the pinned public
GitHub commit before sending its bytes.

A single durable local attempt precedes all preparation; after one W reservation,
both transferred locks are retained through the exact CLI Popen, with close_fds
and an expiry check. The signed watch request tests the exact graph, handoff,
permit, issuer and reservation; on loss of authority the receiver interrupts
local polling and requests scoped agent stop. Only a verified matching zero-cost
complete turn and checked source-projection artifact can become a retained
proposal receipt. The independent oracle remains required; no publication or
execution authority follows from the receipt. Lost ACK requires historical
reconciliation, never a second spawn.

**HOLD for a live production provider:** this fence covers local CLI creation,
not Timon's asynchronous backend launch, restart/resume paths, or remote model
acceptance. Timon 0a18594 invokes `host.spawn` after awaited route/preflight
operations in `agent.ts` 2890–2906; a local CLI's return or stop is not proof
that the backend never ran. The exact daemon launch point and restart paths
require independent one-shot admission, and remote cancellation is unconfirmed.
There is no automatic owner approval, model call, or production unlock here.

### Native backend boundary (separately pinned Timon review build)

The new `native-backend` mode does not consume the W reservation at the
CLI request. It observes a pending graph with **no authority**, and the
one-shot grant is available only to `receiver-exec-public-timon` after
Timon has prepared the strict free route and kernel fence. The source-only
controller requires `--backend-profile` and exact root-owned profile with
a signed review envelope, immutable operation and agent name
`aios-fenced-<24 operation hex>`, exact root-owned Timon source and binary
pins, explicit local unit/API, receiver identity and workspace.

The trusted Python shim runs *inside* the optional resource scope, before
the native Landlock launcher. It verifies the approved handoff, the live
controller PID and process-start identity, the exact daemon mission and
private policy digest, and consumes a durable local backend attempt before
asking K/W for their two locked open descriptions. An immutable sealed
memfd carries the actual policy. The patched native launcher receives those
descriptions, marks them CLOEXEC, applies Landlock and seccomp, rechecks
the deadline, and execs the resolved provider executable. The inherited
authority descriptors, policy FD and local deadline environment do not
reach the provider process. An EOF or lost response is not success.

Timon retains the protected mission identity across rename/delete/reboot;
a second native attempt, resume or restart cannot obtain the single W
reservation. A verified completed turn must bind to that same native
mission before a proposal receipt is retained. STOP or revoked/expired
authority before final native admission denies launch; subsequent STOP
requests are ordered against committed negatives at the local exec
boundary. Remote acceptance, retries inside the provider, termination and
cancellation **remain unconfirmed**.

The native profile is not enabled by default. The protected daemon
also refuses follow-up input, steer, model/backend switching, resume and
rewind, permission-mode changes, extra-folder widening, and approval
allow/paste that would extend authority outside the one signed plan.
Cancellation and denial remain possible. It requires explicit
operator-provisioned root-owned release (including source/dependencies,
native binary, shim, profile and owner plan), trusted Timon daemon/receiver
UID, separately provisioned K/W, and actual Linux qualification. The
ordinary reference bundle excludes both new source-only backend scripts.
The current installed Timon is not modified or authorized by these
changes. Tested local exec is not deployment, a model result or permission
to publish.

Operational local stop requires a **verified kernel cgroup-v2 mission scope**.
The native shim captures its actual membership, exact mission-derived scope
name and inode/device before reserving W, then checks it again before exec.
The controller retains and watches the kernel `cgroup.events` descriptor,
not merely a CLI stop acknowledgement or a process-name scan. It must
observe `populated 0` and the exact terminal Timon mission row before
reading any mutable candidate artifact. A disappeared or rebound scope
without prior observed zero is UNKNOWN, not success. The signed proposal
receipt includes this local stop fact, required by the native service.
Missing systemd scope or observation failure blocks the proposal; it is
not evidence that the external provider accepted or cancelled a request.
Read the exact durable Timon mission row and result events within one
SQLite snapshot independent of the CLI response. Before stopping, require
a running or clean completed row with no interruption. Historical scoped
stop readback requires terminated/killed and the exact persisted end time.
After native scope quiescence, accept only clean completed or terminated/killed
with durable successful zero-cost results before reading mutable artifacts.
A missing row or result, contradictory event count, error, unexpected status,
unknown reason or conflicting stop time denies observation. Neither a stale
clean CLI result nor an empty local cgroup can override persistent negative
evidence. The daemon's durable `free_route_quota` and `free_route_unknown`
remain distinct negative-only vetoes; quota text alone is unconfirmed.
No additional attempt, remote acceptance or HTTP 429 is inferred. Legacy
model-free reference protocols do not gain this operational authority.

All Timon proposal lanes now persist the exact live result-row digest and
event-ID watermark in a private, write-once, fsynced controller stop intent
before issuing STOP. A stop reply is not success: wait for native scope
quiescence when configured, then read the final mission and result snapshot;
any late result or diagnostic, changed result row, or non-terminal/negative
state denies observation. Persist a matching stop-confirmation record only
after those checks. Only then retain turn evidence and inspect artifacts.
Historical readback requires both exact controller records, the recorded
terminal row/end time, unchanged result digest and watermark, and the
original workspace baseline. Daemon STOP text cannot establish existence or
time of the stop. Old unjournaled unknown attempts cannot mint new evidence;
already retained signed receipts are not invalidated and remain read-only
reconcilable.

For the isolated operator profile, daemon environment keys are now explicitly
allowlisted from the verified VPS unit and named native configuration; unknown
keys deny before any request. The trusted native shim independently allowlists
the pinned Timon anonymous process/identity/OpenCode route keys, validates the
anonymous authentication/config, and removes the scoped local Timon API token
before provider exec. This is a local environment boundary, not proof of
remote provider behavior.

For an isolated native **staging-only** package, use
`python scripts/dr_reset_build_bundle.py --native-staging --output native.zip`.
This explicitly includes the receiver, shim and backend support modules;
the default model-free reference package still excludes them. The native
manifest remains production HOLD and grants no execution or publishing
authority. Build from the exact reviewed tree and verify the manifest.

Set the trusted daemon's `TIMON_ORCH_URL` to the same explicit
`http://127.0.0.1:<port>` as the native profile and operator CLI. Timon's
mission identity derives its URL from this setting, not `TIMON_API`;
without it, the default `localhost` spelling fails the exact shim binding.
The receiver preflight rejects a missing or different URL before creating
an agent or sending the one-shot request.


### Public-writer launch mode and ledger compatibility (v3)

All three public-writer boundaries (native exec, local CLI and in-process
reference) now commit an exact `public-launch-mode` proof and event in an
independent anchored transaction **before** reserving W or handing over
any executable authority. The later grant revalidates the full submission,
permit, graph, handoff and anchored mode. A duplicate request, a different
mode, or crash after mode commitment is no second attempt; no downgrade,
retry or renewed reservation. A new native receipt requires the exact
local-scope proof at the kernel even if the service restarts in another
mode. The receiver-signed scope fact is not independent host custody or
proof of remote acceptance.

Fresh ledgers use schema v3, and the kernel checks the exact schema and
guard inside every transaction. Version 2 or a nonempty unversioned main
file (including an old committed SQLite WAL not yet checkpointed) refuses
before opening SQLite, preserving the existing main/WAL/SHM bytes. There is
**no automatic live migration** and no mixed-version support. In particular,
an old non-anchored process already holding a ledger cannot be controlled by
a newer binary's check: all old processes must be stopped and verified
before an independently approved offline migration. No live migration or cutover tool is provided or executed here.

When a separately qualified offline migration exists, its anchored cutoff
must quarantine all pre-binding public-writer operations. Do not infer mode,
backfill grants or reissue receipts for pending historical attempts; a
reservation without a mode is also quarantined. An already retained exact
signed receipt remains historical evidence, never new execution authority.
The offline migration must preserve the original ledger and anchor, advance
the independent head consistently and prove recovery before any cutover.
The v3 code and fresh fixture evidence do not authorize upgrading the
running service or declaring production GO.

### Offline candidate preparation (no cutover)

`python -m scripts.dr_reset_ledger_migration_prepare` operates on a separately
collected **offline snapshot**, never the running service path. It copies the
main and any WAL to a new private staging directory before opening SQLite,
retains hashes of the original main/WAL/SHM, checks the exact v2 schema,
foreign keys and integrity, and compares the canonical v2 commitment with the
caller-supplied store and witness predecessor. It then adds only the v3 schema
guard and cutoff at the highest historical event sequence, preserves all
prior rows and the SQLite sequence, and emits a standalone v3 candidate and
manifest (status CANDIDATE_ONLY, production HOLD). A directory without the
manifest is incomplete and must not be used. A conflicting predecessor,
unknown schema, unexpected rollback journal, symlink or hardlink, or changing
snapshot blocks preparation. No source file or witness is opened for write.

The expected commitment is **supplied**, not authenticated by this utility.
Snapshot consistency, exclusive stop of **every** old process, independently
authenticated W head/pending state, immutable backup and recovery are separate
operator/witness gates. The candidate must not be activated or accepted as
proof of authority. A future independently approved cutover protocol must
reserve the candidate digest at the original W, publish only the exact
prepared candidate, and reconcile its committed head; an ambiguous pending
transition stays HOLD, with no rollback/rebootstrap or second provider call.

#### Read-only witness predecessor observation

The reference owner can run `aios authority ledger-witness-status --config
<fixture-config>` with an already-signed `witness-ledger-status` envelope
containing exactly `store` and a newly generated 256-bit `challenge`. The
configured owner UID and signature are checked independently by W; W returns
a signed `witness-ledger-status-receipt` containing the exact head and pending
head (if any), request digest, owner, challenge, observation time and
`authority: NONE`. The client verifies the pinned W key and binding and rejects
observations older than 30 seconds or from the future. The observation does not
resolve a pending head, reserve anything, grant authority, or require the kernel
to be online. A fresh challenge must be generated for every new observation.
A later independently approved cutover would still require an exclusive stop
and an exact compare-and-reserve; a signed observation alone does not guarantee
that the head remains current. Reference UID separation is not production
independent failure-domain custody.

#### Candidate and observation preflight (reference, no effect)

`python -m scripts.dr_reset_ledger_cutover_preflight` takes the reference
configuration, the offline v2 snapshot, a completed candidate directory, a
separately retained fresh challenge, and the signed owner request plus W
receipt as a bounded JSON packet on stdin. It verifies the pinned W key and
freshness, requires no observed pending head, binds the exact predecessor,
checks the candidate file hash/manifest and rebuilds the expected v3 state
from the original snapshot. Tampered historical facts or cutoff cannot pass
by simply rehashing the modified candidate. Source and candidate are copied
before opening SQLite; no W network call or mutation is made. The output is
`PREFLIGHT_EVIDENCE_ONLY`, `authority: NONE`, `production: HOLD`, and binds
the exact candidate-byte and manifest hashes for a later separate approval.

#### Offline v2->v3 cutover through W (disposable reference only)

`python -m scripts.dr_reset_ledger_cutover {cutover|recover} --mode offline-reference`
implements the cutover against the real W reservation protocol. It is
**refused for production**: `verify_cutover_approval` and the W service both
reject any approval whose mode is not `offline-reference` or whose stop proof
is not the labelled local observation `{"kind":"offline-reference-local-scan",
"independent":false}`. No independent exclusive-stop verifier or production W
failure domain exists, so production fails closed rather than self-asserting.
W refuses every cutover operation unless its config sets
`witness_cutover_mode: "offline-reference"` (default `disabled`).

Owner approval (`ledger-cutover-approval`, owner key, owner UID peer) binds:
release identity (hash of the cutover/ledger/anchor/W source files), store,
exact predecessor and new head, candidate and manifest byte hashes, cutoff,
target path identity, mode, stop proof and an owner-chosen `expires` (no
default is supplied; it gates reservation only, not reconciliation).

Steps, each durable before the next:

1. Hold the target's ledger fence for the whole run (no waiting) and observe
   that no other process has the ledger main/WAL/SHM open. Processes whose
   descriptors cannot be read are counted in the output; this is a LOCAL
   observation, not independent proof that old principals are stopped.
2. Require the live target to be byte-exact to the prepared predecessor
   (main/WAL/SHM hashes from the manifest) with the approved v2 commitment,
   and the candidate bytes/manifest/logical head to match the approval.
   Stage the exact candidate (O_EXCL, fsync) and run the SAME predicate as
   `cutover_preflight` (`verify_reconstruction`) on the staged bytes: copy the
   predecessor files into an independent private read-only v2 snapshot,
   reconstruct the expected v3 state and cutoff from it, and require the
   staged bytes, manifest and approval to match exactly. Self-declared
   digests certify nothing; a rehashed history or cutoff edit is refused.
3. Signed W status must be exactly (predecessor, no pending). This is a
   precondition only, never a lease.
4. W `ledger-cutover-reserve` performs the anchor's atomic compare-and-reserve
   predecessor -> new head and, in the same anchor transaction, persists the
   exact approval digest and the whole cutover identity (one per store,
   immutable). An explicit W refusal removes only the staged file; an
   uncertain reply returns `HOLD_RECONCILE`. Step 2's predicate is re-run on
   the exact staged bytes immediately before publication.
5. Publish once: move WAL, SHM, then main into `<name>.v2-retained/`, rename
   the staged candidate into place, fsync directories, and recompute the
   published commitment.
6. W `ledger-cutover-finish` closes exactly that pending transition only for
   the exact reserved approval digest, identity and new head (idempotent
   after a lost acknowledgement). Any other approval, even validly signed
   with another expiry or target, is refused. Regular W operations
   (`verify`, `finish`, `fence`) refuse to resolve a pending cutover.

`recover` first reads W's signed `ledger-cutover-reservation` and requires the
presented approval to be exactly the reserved one; it never reserves or
recomputes a binding. Before completing an unfinished publication it re-runs
the reconstruction predicate; once published, the v2 source is not needed.
It reconciles forward only: committed new head + exact candidate is
`ALREADY_COMMITTED`; exact pending + exact predecessor or candidate (from the
union of target and retained locations) completes the single publication and
finish. Anything else is HOLD: no W clear, rebootstrap, predecessor restore,
backfill, automatic retry or provider call. Restoring the old snapshot after
commit is rejected (v3 kernel refuses the v2 header; W head has advanced).
Tests run W as a separate process over its socket with fixture keys.

Production remains HOLD until those failure-domain, exclusivity, cutover and
real-provider gates are independently qualified and explicitly authorized.
