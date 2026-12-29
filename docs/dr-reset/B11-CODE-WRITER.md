# B11: bounded public code writer with behavioral acceptance

B9 and B10 remain unchanged as the exact-byte document canary and its negative
reconciliation. B11 adds a distinct, one-shot capability for one existing public
AIOS source module (`core/vnext_ipc.py`), fixing nonfinite floats produced by
JSON numeric overflow in `recv_frame`. No desired output hash is supplied to the
model. The owner's pinned `source` is the exact acceptance suite digest, not the
resulting file hash. The strict, anonymous, zero-cost Timon workspace sees only
that public file, never the repository, independent suite, or signing keys.

Preflight runs the same suite against the original, two distinct valid fixes,
and an over-restrictive bad fix. The unchanged original and bad fix must fail;
both correct approaches pass. Scope checks do not execute candidate code, and
permit only changes to `recv_frame` plus an optional math import. Actual bytes
are captured after confirmed scoped stop, signed by the receiver, and assembled
as a direct child of the pinned real review base. The oracle runs the owner-pinned
behavioral suite in Orchestra's read-only sandbox. The result is bound to the
actual received SHA, tree, base, suite and runner. No approval by model summary,
no substitute implementation, no memory promotion or publication authority.

The pilot is bounded, not proof of arbitrary code correctness against an
adversarial implementation tailored to tests. Production independent custody,
external provider acceptance fencing and generic code execution remain HOLD.
