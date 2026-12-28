# B8: independent exact-candidate review decision, never effect authority

B7's owner-scoped plan and signed Git observation remain inert until the
designated oracle presents a decision on that exact observation. The signed
plan pins the SHA-256 of the actual bounded trusted suite bytes and the digest
of a bounded runner manifest: exact Orchestra review commit/tree, control
oracle digest, actual dependency inventory, trusted adapter and Python binary.
The decision contains actual suite bytes (canonical base64), exact observation
proof digest, base/candidate/tree, verifier evidence ID, report and snapshot
digests, readonly and unchanged source flags, and complete ordered case
observations. The AIOS kernel derives a review-only verdict by comparing actual
stdout hashes against the expected stdout in the owner-pinned suite. Empty,
missing, skipped, mismatched scope, runner or suite, unproven isolation or
candidate mutation cannot qualify. The result is signed, anchored, immutable
and idempotent; conflicting verdicts are denied. Status rereads both stored
signed proofs. PASS is a bounded independent review result, not an effect,
confirmed memory, production acceptance or publication authority.

The independent oracle adapter independently captures exact Git objects
again; extracts the pinned Orchestra source into a fresh private directory;
runs its actual strict verifier with only an operator-provisioned readonly
dependency path bound in the sandbox; and checks the persisted verifier
record, exact candidate identity, trusted suite and oracle identity, and
actual stdout log bytes. No candidate-produced report can raise a verdict.
A partial failure, timeout, skip, transport loss, dependency mutation or
nonmatching evidence yields no signed acceptance; reconcile owner status.
No provider request or publish action is present. The suite and dependency
store, Git object store and oracle key are trusted operator inputs, never
chosen by a worker. This local test model does not establish production
independent custody, external effect revocation, or exhaustive F7.

The trusted oracle may obtain runner identity before the owner signs using
`python -m scripts.dr_reset_repo_verify manifest --orchestra-git-dir /trusted/orchestra/.git --deps /trusted/site-packages`.
Pin the exact suite file digest and returned runner digest in the owner plan.
After a signed B7 observation is recorded, launch the trusted oracle under
its distinct UID with a fresh mode-0700 root:
`python -m scripts.dr_reset_repo_verify verify --config /absolute/fixture.json --git-dir /trusted/candidate/.git --orchestra-git-dir /trusted/orchestra/.git --deps /trusted/site-packages --suite /trusted/suite.json --root /private/fresh-run --oracle-key /private/key < signed-packet.json`.
The packet contains exactly the already-signed owner plan and already-signed
oracle observation. The verified output is tied to the exact source tree,
case inventory, actual stdout logs and dependency digest. No automatic retry
or fallback on a missing result. The current fixture contract requires a
complete ordered decision inventory; partial FAIL/SKIP/TIMEOUT is retained
in the external evidence directory but the AIOS review stays unqualified.
