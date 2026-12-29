# B13: plan-bound public source writer

This is a new reference capability, not a reinterpretation of B11 or B12.
An owner-signed review plan adds an explicit writer contract: exact initial
source digest, exact prompt digest, permitted existing top-level function
names, permitted new simple imports, and cache policy. The signed plan also
pins the real repository/base/tree/path, behavioral suite, independent runner
and byte budget. The canonical kernel binds a distinct zero-cost one-attempt
capability to that plan. Public source is verified anonymously against the
exact Git object before any provider call. No full repo or private source is
sent. The model never sees the trusted suite or signing keys.

After confirmed scoped stop, immutable Git metadata and exact inventory are
checked. Only actual source bytes are projected into the candidate. A single
CPython cache is permitted only when the plan expressly allows it, the path
is exact, it is regular/unlinked, and a compile-only reproduction matches it
byte-for-byte. It is retained, hashed and excluded from the candidate. No
other byproduct or metadata change is admitted. Structural scope is checked
without importing the source. This is not a proof against every malicious
implementation; the independent sandbox and behavioral suite remain required.

Receiver proof binds exact prompt, policy, actual source digest and byproduct
inventory. Independent Orchestra verification and anchored decision bind the
actual direct-child tree to the original suite/runner. No automated publication,
no memory promotion, no retry on unknown, no production or remote acceptance
fencing claim. Old exact-byte and exact-inventory canaries remain unchanged.
