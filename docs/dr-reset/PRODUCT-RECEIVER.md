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
