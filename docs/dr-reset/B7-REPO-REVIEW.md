# B7: real Git repository review intake (not execution authority)

B3's fixed synthetic writer stays unchanged. B7 admits an exact immutable
repository proposal for review without pretending that a writer ran correctly.
The owner signs a plan in the anchored AIOS ledger: canonical repo name, base
commit and tree, exact allowlist of add/modify paths, changed-byte cap, trusted
suite and runner digests, designated independent oracle and expiry. Plans have
no effect authority. The oracle captures actual Git objects from an
operator-provisioned, trusted, non-writer-writable object store already
populated with the pinned base and candidate. The signed observation binds the
whole plan, candidate commit/tree, both complete inventory digests and actual
before/after file bytes' SHA-256, modes and Git object IDs. One observation per
plan; conflicting candidate or replay with another plan is refused. Owner
status returns only signed anchored facts.

Capture verifies raw SHA-1 Git object identities, reads file bytes from the
objects rather than the mutable checkout, requires the candidate to be a
direct single-parent child of the exact base, and enumerates all tree entries.
Deletion, unapproved path, type/mode change, symlink, submodule, nonportable
path, oversized or no-op change is refused. New files must be non-executable.
The reader is bounded, uses an explicit local Git binary and denies protocol
access. It does not fetch, checkout, execute candidate code or write refs.
Trusted provisioning of the Git directory and its config/object storage is
a prerequisite: never point capture at a worker's mutable .git directory.
The plan's repository identity is an owner assertion; acquisition of the
exact named public repo and SHA is an independent operator responsibility,
not proof from an arbitrary path. SHA-1 Git identity plus SHA-256 inventories
are recorded, not a claim of cryptographic collision impossibility.

`OBSERVED_REVIEW_ONLY` means scoped object evidence is recorded. The oracle
has not executed or approved the candidate, and the kernel cannot promote
this to an effect, terminal PASS, confirmed memory, or publication. The
suite/runner digests bind a future independent review; no test result is
accepted by this intake. Production is HOLD. Real Timon general-repo dispatch
requires a separate bounded provider and isolated exact-candidate test
contract; never broaden B3's existing fixture route or launch on ambiguous
status. No live provider, Git publication, or production deployment here.

## Headless operator and independent observation

Under the provisioned owner UID, register an already-signed plan:
`python -m scripts.dr_reset_operator review-plan --config /absolute/reference.json < signed-plan.json`.
Under the distinct oracle UID, use the already-provisioned private hex key
(mode 0600) and trusted object store:
`python -m scripts.dr_reset_repo_observe --config /absolute/reference.json --git-dir /trusted/repo.git --candidate <40-hex> --oracle-key /private/oracle.key < signed-plan.json`.
The oracle verifies the owner's actual signature against the config registry,
checks its own UID and key, and captures Git objects before signing and sending
the observation to the kernel. The kernel independently requires the signed
plan already be registered, designated oracle and exact store. The owner can
query with `review-status` and a signed {store, plan} body. No model or candidate
execution occurs. Any unknown response is reconciled via owner status, not
blindly retried. The observer's local Git directory is chosen only by the
trusted operator, not by an agent or via a signed request body.
