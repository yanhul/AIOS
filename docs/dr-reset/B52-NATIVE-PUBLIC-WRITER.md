# B52: live public B13 native writer qualification (review-only)

B51.4 qualified the actual strictly fenced Timon daemon and protected agent
creation with zero provider calls. B52 adds a separate bounded public-source
qualification. Normal review-branch pushes test only actual restricted HTTPS
source/catalog reads and native preparation: zero missions and zero inference.
The live job requires an explicit first-attempt manual workflow dispatch on the
review branch with `b52_live_public_writer=true`; no push, PR or rerun can call
it. Authorization for live dispatch is intentionally separate from CI approval.

The historical public input is AIOS 2cc0eae16d66544fcd1c65e0a513d0ccd5f647d7,
tree c5bf0c376eef47bc48eaf1d7e02bda8677534531, exact `core/vnext_ipc.py` bytes
and existing B13 prompt/suite. Anonymous HTTPS source recheck and a fresh
catalog GET require the exact OpenCode model, exact HTTPS endpoint, numeric
zero advertised text/cache prices and tool support. Neither metadata nor a
zero-cost report proves external billing. No credentials or paid fallback.
The dedicated hosted CI private network has no default route or DNS access;
root-pinned public IPv4 HTTPS routes are limited to the three public hosts
needed for source/catalog/model metadata. Shared CDN addresses are not an
independent host-identity fence. Exact TLS and strict native model route remain
required. Other external failure is HOLD, never automatically retried.

The manually authorized mission must pass actual native receiver admission,
retained one-shot reservation and receipt, real Timon writer result, scoped
stop and exact public artifact projection. A separate Oracle UID constructs the
actual candidate from the public Git objects and observes it, runs the pinned
Orchestra evaluator and B13 suite, then signs the actual decision and binds it
to the receipt. The graph must be TERMINAL_PASS for PASS. Any failed/unknown
path retains owner-witnessed STOP and does not resend. CI retains only public
candidate/plan/receipt/decision metadata, not private state or credentials.

This is not general production authority, external acceptance fencing, remote
cancel proof, independently hosted custody or release approval. Production HOLD.

B52.1: the first metadata qualification reached the real pinned source and
Orchestra manifest, then correctly refused an empty dependency inventory.
Provision the existing hash-pinned binary runtime wheel set into a separate
read-only dependency store and bind its actual inventory; the existing
nonempty verifier requirement is not changed.
The original reference-only CI invariant remains exact: the original four
jobs plus one separately gated manual job, whose branch, event, first attempt,
false default, read-only permission and unique live invocation are asserted.
A push, an enabled-by-default flag, or a live call in a reference job fails
that contract. No reference-job trigger or provider authorization is relaxed.

## B52.2 — one live dispatch, preflight refusal and operational parity

The one authorized manual run at `67ec3ae74076cfc245427d274eb782c53fb88f74`
([53351173207](https://github.com/yanhul/AIOS/actions/runs/53351173207))
failed at the trusted CLI `doctor` command, inside preparation, before the
receiver calls `launch`. The free-route/source metadata was validated;
no candidate or receipt was produced. Full suite: 2,425 passed / 20 skipped /
15 subtests; dedicated B32 gate 1 passed, zero skipped. Do not rerun the
manual workflow based on this failure. Provider billing is not independently
verified. The native writer remains HOLD.

Source comparison identified two mismatched preparation inputs: the
successful offline probe overrode the CLI search path with the immutable
runtime directory while operational receiver preparation retained its generic
system PATH; the operational receiver home was under its /run journal while
the actual workspace was on disk. Native preparation now uses the identical
client factory in both paths: a fresh per-operation private service-disk
home and the verified daemon's root-controlled executable search path.
Relative, empty, user-owned, writable and unsafe symlink-hop paths are
refused. The same-device check, STOP, durable attempt and one-shot launch
guard remain unchanged. Live exception diagnostics report only bounded
counts/finite attempt states, never provider data or credentials.

CI on ordinary push runs only no-inference actual preparation using this
same factory; a new mission requires a separate explicit approval.

B52.3: push CI 53352435090 confirmed the new tests (2,437 passed,
20 skipped, 15 subtests) but correctly refused a mutable/missing executable
search path before provider use; native reference preparation did not pass.
The disposable CI daemon now searches only its immutable runtime copy
and /usr/bin, excluding hosted-runner /usr/local paths. Verify the daemon
PATH before even invoking native Git commands. Refusals include only safe,
bounded search-entry/tool and reason labels. The exact failing path is
not independently established from the earlier generic diagnostic.
