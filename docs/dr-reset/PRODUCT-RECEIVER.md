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
