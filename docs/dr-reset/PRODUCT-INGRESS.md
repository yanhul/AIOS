# AIOS operational migration — product ingress

The source checkout's real entrypoint is `python aios.py`. The isolated
allowlisted reference distribution uses the **same** command dispatcher via
`python -m cli.vnext`; it excludes the old CLI and legacy execution modules.
This is the first cutover of the user-facing application from historical
M1 routes to the new control plane, not a replacement of the six layers.

## Real commands

```sh
python aios.py routes
python aios.py mission plan --config /absolute/service.json < owner-plan.json
python aios.py mission bind --config /absolute/service.json < owner-contract.json
python aios.py mission claim --config /absolute/service.json < worker-claim-and-issuer-permit.json
python aios.py mission submit --config /absolute/service.json < broker-submit.json
python aios.py mission status --config /absolute/service.json < owner-status.json
python aios.py mission next --config /absolute/service.json < owner-status.json
python aios.py mission stop --config /absolute/service.json < owner-stop.json
```

Each request is signed before transmission under its own role and delivered
over peer-UID-authenticated local IPC to the same authority/ledger. Owner,
issuer, worker, broker, receiver and oracle identities stay separate.
`mission next` is read-only advice, not an execution grant;
`mission submit` reserves a one-shot effect, it does not itself launch a
provider. `mission dispatch-fixture` is limited by the kernel to the
existing registered fixture. `mission receipt`, `mission evidence`,
`mission decide`, `mission decide-artifact`, and `mission unknown` expose
the existing independent evidence/reconciliation states, never a self-PASS.
The relay rejects mismatched signatures, role, caller UID, wrong store,
arbitrary operation strings, and unbound mission contracts; the kernel
retains all actual authority checks. Transport/reply failure returns
UNKNOWN, not automatic retry.

The real source-review command family exposes `review plan`,
`review observe`, `review manifest`, `review verify`, `review status`,
and `review finalize-writer`, plus the operational `review run` path,
backed by the existing pinned Git capture
and independent Orchestra verifier, not a new raw shell interface.
`review run` consumes a registered owner plan with `execution_mode:
one-shot-oracle-v1`; the separate oracle captures exact Git objects, obtains
one durably anchored admission, runs the existing strict pinned Orchestra
verifier and retains the signed decision before submission. The kernel
requires the exact admission proof and shows UNKNOWN while admitted only.
A new local root or nonce cannot re-admit the same plan. An uncertain reply
is reconciled using owner status; an already-signed retained decision can
be explicitly submitted via `review reconcile-decision` without rerunning
the verifier. See [operational review](PRODUCT-REVIEW.md).
`task-control provision/serve` uses the pre-bound OpenDuet owner bridge.
`receiver init/describe/enroll/check` provides independent receiver identity
with immutable dual-signed W enrollment; this is not a provider launch grant.
See [receiver enrollment](PRODUCT-RECEIVER.md).
`experiment`, `memory` and `authority` expose only the explicit
signed roles shown by `routes`. No commands for arbitrary providers,
untrusted external tools, secret provisioning, publication or deployment
are added. AI Horde remains a public synthetic lane, not a generic writer.

Historical `inspect` remains read-only in the source checkout;
`snapshot` stays BLOCKED. The old Python `run_snapshot` writer is
removed from the CLI. Existing retired workflows stay retired. No
production service is installed.

## Cutover gates and remaining implementation

1. **Product ingress**: one command registry, real role-bound IPC, existing
   immutable real-repo review and OpenDuet task-control entrypoints, no
   legacy imports on vNext routes.
2. **Operational execution**: connect separate worker/broker/receiver
   service to the registered adapter and exact signed graph operation,
   with durable send and lost-receipt reconciliation. Do not substitute
   local fixture launchers for this boundary.
3. **Actual domain migration**: use the same control plane for TRY's
   deterministic research adapter; independent input/data/suite custody,
   IS-only selection and one-shot locked holdout. Do not revive old
   workflows or claim fresh OOS from known historical data.
4. **Deployment qualification**: independent custody, real OS/process
   peer proof and explicit owner deployment approval. Production HOLD.

The existing disposable Linux CI gate exercises the packaged command
dispatcher with actual separated UIDs, signed graph plan/bind/claim,
dispatch, evidence, terminal decision, restart/status and OpenDuet bridge;
the source entrypoint and package are also tested directly. This proves
the application ingress, not generalized production adapter execution.


## Independent graph STOP

`aios mission stop` first writes the exact owner-signed, monotonic graph
negative to the independent W service. If the kernel is unreachable it
returns `STOPPED_WITNESSED`, not local or provider cancellation confirmation.
`aios mission stop-witness` explicitly contacts only W. Both requests bind
the store and graph; the owner peer UID and signature are checked. The
negative may arrive before a graph is registered. It is never reset or
dependent on an ACTIVE permit.

Claim, dispatch, memory admission and the receiver's local effect fence
check the graph negative. The W commit fence repeats the check under its
transaction lock, including a STOP between the earlier ACTIVE check and
commit. A restarted kernel observes W-only STOP as HOLD_UNKNOWN, with no
new scheduler dispatch. An explicit owner reconciliation writes the local
STOP event and cancels only CLAIMED effects; submitted/observed historical
receipts remain reconcilable. OpenDuet's bound owner bridge forwards STOP
to W even when the kernel is down or the bridge lock is busy; its older
strict reply format remains UNKNOWN until local STOP is confirmed.

This closes graph-level negative delivery across the local separated role
boundary, not the distributed remote provider acceptance/cancellation
boundary. No launch grant is added; a previously in-flight request is
not declared cancelled.
