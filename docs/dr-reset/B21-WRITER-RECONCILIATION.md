# B21: recover a committed public-writer result, never respawn

B13 may lose the response after the receiver has durably committed its signed
receipt, actual projected source and evidence. Before B21 that outcome stayed
UNKNOWN even when the exact durable receipt existed. This command recovers only
that same existing effect; it does not instantiate Timon, seek an ACTIVE
checkpoint, read a mutable agent workspace, or request any new model call.

The original private anchored ledger and receiver SQLite store must exist.
One read-only receiver transaction joins the exact operation's committed
submission, signed receipt, source bytes, evidence and OBSERVED attempt. It
checks the receiver instance, exact submission/operation, mission, bounded
artifact hash and source scope against the pinned Git base. The canonical
kernel verifies the signature and existing witnessed one-shot reservation.

If no independent proposal observation exists, a fresh Git-object assembly
and the original pinned review suite/runner are required; the independent
verifier produces an actual decision. If an observation already exists,
the exact observed candidate Git object store must be provided, never build
another commit with the same tree and different identity. Existing review
and terminal proofs are replayed idempotently. Expired plans cannot begin
new observation or review. Missing, partially committed or corrupt receipt,
lost candidate object, or unavailable anchor remains HOLD with no resend.

Reference invocation, on an authorized private copy of the original B13
controller state:

    python -m scripts.dr_reset_timon_writer_reconcile \
      --root /private/original-run \
      --source-git-dir /private/pinned-source.git \
      --evidence-root /private/new-empty-0700 \
      --candidate-git-dir /private/original-run/candidate.git \
      --orchestra-git-dir /private/pinned-orchestra.git \
      --deps /private/pinned-oracle-dependencies

Omit candidate-git-dir only when no observation has been recorded. Runner and
dependency paths can be omitted only on replay of an existing verified decision.
This is the B13 reference fixture trust model, not a production key
custodian, real external provider receipt, or acceptance fence.
