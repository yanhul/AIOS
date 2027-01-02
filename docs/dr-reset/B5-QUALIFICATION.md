# B5: Linux reference qualification and packaging

Status: **MODEL-FREE REFERENCE ONLY; production HOLD.** The six logical
layers are unchanged; the fixture splits the kernel, witness and role keys
across actual OS principals rather than merely labelling in-process keys.

## Reproducible gate

The review-branch GitHub Actions Linux job provisions eight distinct,
non-root UIDs on a disposable hosted runner. It extracts the allowlisted
reference ZIP, generates private Ed25519 keys under their respective role
UIDs, provisions an independent witness database and a local fixture ledger,
and starts two Unix socket services. SO_PEERCRED binds each request to the
configured role UID, separate from envelope signature verification. Calls to
the witness are kernel-only except signed negative operations of the owner
and witness. A bounded frame, a bounded pool, strict JSON parsing and
fail-closed error handling apply. No TCP, generic commands or model requests.

The gate checks peer impersonation and private file access, a real local
counter increment with oracle receipt and no duplicate dispatch, negative
authority while the kernel is down, witness loss, restart, and rejection
of an old ledger restored under the actual kernel UID. The witness keeps
its own head. Tests report actual effect counts and explicitly label scope.

## Supply chain and service examples

Build with `python -m scripts.dr_reset_build_bundle --output <fresh.zip>`.
The distribution lists and hashes its files and excludes historical runtime
routes. Install the reference runtime on a disposable Linux x86-64 environment
with Python 3.12.16 using the provided
`pip install --require-hashes --only-binary=:all: -r contracts/vnext/REFERENCE-RUNTIME-DEPENDENCIES.txt`.
The hashes pin the approved wheel files, not all platforms. CI uses its
separate hash-locked test dependency manifest and SHA-pinned actions.

The two systemd examples are **not installed or qualified systemd units**.
They require root-provisioned UID identities, root-owned immutable config
and release files, independent private storage under each service account,
and shared-group socket access (not shared key/data access). Set exact
paths and bind principal IDs to actual UIDs. The operator must explicitly
initialize the fresh ledger, sign the short-lived owner fixture grants,
and initialize W with that exact genesis. Never reinitialize missing
production authority data or delete stale sockets unless the process is
confirmed stopped. Do not run the disposable root CI script on a shared VPS.
The actual CI runs processes directly, not systemd.

## Remaining gates and threat model

* W is a separate UID and process **on the same runner**, not independently
  administered production infrastructure. Root, the trusted release owner,
  kernel compromise and separate issuer/witness key custody need distinct
  production contracts. The fixture grant is pre-provisioned, bounded and
  short-lived, not a production issuer lifecycle.
* The witness fence is held across a live local socket session. Witness
  process death or connection loss during local commit can interrupt the
  fence; this does not prove global atomicity or revocation against an
  external provider. Unknown effects must reconcile, never resend blindly.
* The actual oracle here observes a deterministic local counter; B3's
  separate Timon proposal is evidence of one staged coding run, not blanket
  provider or repository publication authority.
* External W/negative availability, provider-side acceptance fencing,
  independent external F7 oracle, systemd deployment and host provenance,
  domain adapters, operational rotation/backup/recovery and production
  deployment approval remain HOLD. Retired routes remain blocked. No
  migration of legacy receipts into new authority is permitted.

## B47 — exact merged-main reference qualification

The disposable Linux/SSH reference job previously ran only on pushes to
`dot/aios-dr-reset`; a push to main silently skipped that evidence even if
the merged SHA differed from the reviewed candidate. Require the identical
reference gate for pushes to main as well as the review branch. It still
refuses pull requests, manual dispatch and every other ref; it stays on
GitHub-hosted Ubuntu with contents-read permissions and no provider calls,
and never runs on a shared VPS. Its verdict remains reference-only.
The registered-domain Product E2E HOLD and main-only F7 attestation scope
are unchanged. No production qualification or merge is established by this
workflow change.

## B48 — actual native scope observation, no provider

The source tests previously used synthetic cgroup files to exercise
scope identity and population. The review/main disposable Linux reference
job now launches only a harmless, fresh systemd scope under the original
non-root runner UID. It verifies real mission membership and the actual
cgroup inode independently, retains the kernel events descriptor using
the existing ScopeObserver, rejects wrong mission and inode, and releases
the child only after observing that the scope is populated. An actual
kernel populated-zero observation is required; disappearance or a missing
scope is not success. The dedicated evidence record is included in the
Linux reference artifact. Failure is not converted to skip or PASS.

This is the native OS observation gate, not a provider-launch qualification.
The script never starts Timon, obtains a permit, executes model output,
writes production state or contacts a provider. The separate native
launcher, durable Timon result/cancellation, independently administered
custody and host deployment gates remain HOLD. It refuses execution on
the ordinary developer host and uses only the disposable CI runner.

## B49 — actual K/W grant to the pinned native C launcher

The disposable OS gate uses a distinct, owner-signed public-writer fixture
with a real local Git base, exact graph contract, separate role keys and
authenticated broker handoff. A test-only receiver accepts the actual
native grant from K/W over the existing peer-UID socket and receives two
distinct-owner kernel lock descriptors with SCM_RIGHTS. It compiles the
pinned Timon C launcher and invokes one harmless static executable with
sealed policy bytes and the exact deadline. The harmless executable checks
that the three authority/policy descriptors and control environment are
absent and no-new-privileges is set. Wrong peer, downgraded route and replay
remain denied; the actual W reservation remains, with no receipt, and
owner STOP is retained.

This links the real admission/descriptor path to the pinned native
executable, not a production driver. The test driver deliberately does not
start the Timon daemon, operational shim, a provider or any external model;
no durable Timon result or remote acceptance/cancellation is claimed.
The cgroup observer is qualified separately by B48. No real repo content
is sent or modified. The real provider plus independently administered
production custody remain HOLD.

The witness fixture grant limit is nine. B49's first combined run was refused
before any launch because it appended a tenth grant. B49.1 runs the unchanged
nine-grant OS reference and a fresh isolated, one-grant native fixture as
separate bounded invocations. The witness limit and all prior checks stay
unchanged; fixture stores are never reused and no previously refused attempt
is retried.

## B50 — actual operational shim, real local cgroup and one-grant store

Retain the existing B49.1 direct test and separately provision a new
one-grant store, root-owned native staging package and exact signed review
profile. A live, non-root fixture controller records the real local
attempt. The **actual** operational shim reads the authentic handoff and
profile, seals the exact policy, obtains K/W's distinct-owner descriptors,
and execs the pinned native C launcher inside a real transient systemd
scope. The harmless local executable checks UID, no-new-privileges, absent
authority FDs and removed synthetic local API token, then waits until the
observer confirms the populated scope. The actual shim-retained scope
must match live kernel membership and inode; only a retained kernel FD
observation of populated zero permits this reference result. Replay and
STOP checks remain real; W reservation remains, with no receipt.
No Timon daemon is started: the root-owned profile's loopback API and
unit name are fixture metadata only. No provider/model call, real repo
write, durable Timon result, remote acceptance or production approval is
claimed. The actual Timon daemon preflight, native profile integration,
durable result/stop and independently administered custody remain HOLD.

## B51 — actual daemon preflight and protected-agent preparation, no spawn

In a fresh one-grant disposable store, build the exact reviewed Timon
commit and copy it with its Git identity and lockfile dependencies into
a root-owned runtime on disk. Use the exact CI Node release, root-owned
native launcher, signed native profile and the enrolled receiver's real
systemd user manager. The distinct user's slice blocks non-loopback
traffic, and a kernel-refused connect to a reserved TEST-NET address
must be observed before proceeding. Start the actual local daemon
with only explicitly allowed native settings. Exercise the existing
PublicWriterCLI.prepare (including real strict host doctor/preflight)
against the daemon and check the protected agent exists and the daemon
has zero mission rows. The actual W reservation and receipt remain
absent and owner STOP is retained.

There is no spawn, provider call, synthetic provider response, generated
artifact or invented durable result. The live provider route, launch
integration with daemon's actual queue and durable result/stop plus
independent external custody still require qualification. No production
or deployment claim follows.

B51.1: the first run stopped before daemon startup because the cgroup
IP-filter probe did not prove egress denial. Preserve that failure; it
does not establish whether the filter or probe was at fault. Replace the
probe environment with an independently verified systemd PrivateNetwork
namespace for the uniquely created receiver user manager. Require a
different kernel namespace identity, only a live loopback interface, no
non-loopback routes, and actual refused IPv4/IPv6 TEST-NET connections.
The daemon PID and preparation client must use that exact namespace.
The transient override is limited to this disposable CI user's manager
and removed during cleanup. Any unverified condition refuses startup.

B51.2: the actual B51.1 namespace and daemon startup passed, but the
existing doctor command returned nonzero. Its source treats missing
LLM backend as a blocker, and the disposable image had not provisioned
the exact tested OpenCode binary. Install only the immutable public
v1.19.5 baseline archive, with the SHA-256 from the upstream GitHub
release API pinned in CI (17c200fd4b2289954cc01552559f9b6d03ec157b2ddfb5eb54144f491656333d).
Extract only the regular binary, copy it to the root-owned runtime,
and verify its version as the non-root receiver in the same private
namespace. The real doctor exit gate remains mandatory; if it still
refuses, retain only safe diagnostic categories. No inference request
or paid credential is enabled or attempted.

B51.3: B51.2 verified the immutable archive checksum, but the non-root
OpenCode version probe refused before daemon boot. Running the exact
verified binary locally reproduces exit 1 with an unwritable/nonexistent
home (EROFS while creating the directory); a private home and private XDG
directories return 1.19.5, exit 0. The fresh system receiver UID intentionally
has no writable system home. Provision only a receiver-owned disposable
HOME/XDG set for this version probe, use an empty authentication config
and disable auto-update. The actual private network namespace and every
daemon/doctor/graph gate remain mandatory. No inference is performed.

B51.4: the private version environment now gets through version and the
actual doctor returns exit 0 with no blockers, but strict daemon host
evidence is absent. The pinned Timon CLI's isLocalDaemonUrl compares the
explicit API to its home configuration (otherwise localhost:3000), while
the fixture selected an ephemeral port only through environment overrides.
The exact pinned cli-api module reproduced local=false with that missing
config and local=true only after independently binding the same loopback
port; wrong port and wrong host are still refused. Provision the exact
receiver-owned daemon.listen host/port before startup. This aligns the
actual CLI and daemon, not a relaxation of the strict doctor gate.
