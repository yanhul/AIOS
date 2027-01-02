# B26: explicit one-task owner control bridge

A separately provisioned owner UID exposes only the exact owner-signed plan,
status, and stop messages of a single graph to one separately configured
nonroot controller UID. The socket is Linux AF_UNIX, SO_PEERCRED, bounded
framed JSON. OpenDuet never receives the signing key, arbitrary envelopes,
provider credentials, or kernel socket authority. Binding checks signature,
same owner, store and graph digest before serving. No TCP or remote shell.

The request is exactly schema `aios.task-control.v1`, task and operation
(plan/status/stop); the reply is bound to task, graph, operation, and
authority NONE. Provision private state once. Plan intent is fsynced before
send; no second plan after unknown. Status reconciles through the owner-signed
kernel status query. Stop intent fences future starts even if the kernel is
unavailable. Only the actual anchored STOPPED_LOCAL reply confirms a local
graph fence. Provider cancellation always NOT_CONFIRMED; a lost reply, busy
lock, wrong UID, missing store or malformed response must never mean stopped.
An authenticated STOP received by a running bridge reaches the independent
witness before the bridge opens its local lock. If local lock or state access
fails, the bridge returns UNKNOWN without claiming a local fence. This does
not certify a bridge that cannot start; the separate owner witness command
remains available. A repeated explicit STOP is an idempotent kernel stop
request, not a retry of a provider effect. No task generation, worker permit creation, provider launch,
external scheduler or model call is granted by this bridge.

This is a local reference control lane. The disposable CI graph still runs
via existing independently signed owner, issuer, worker, broker and oracle
roles; no new provider run or production install is claimed. Real host
custody, stop/drain for remote providers and multi-host identity remain HOLD.

Cross-repository CI pins OpenDuet commit
423914f569ed56cba0a5195b17d7ae616096c269 and SHA256
3b48767bccb12d102f23204e960ab15e9e4e607826ef4f2b6ca11cd271cdfff6
for its actual Python control transport. The separate nonroot controller UID
executes that helper against the actual owner bridge and anchored kernel,
not a mock response. This qualifies local control interoperability, not
the OpenDuet web server's production sandbox or external writer launch.
