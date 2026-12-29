# B14: durable mission graph and bounded scheduler

L4/L3 are now explicit reference interfaces rather than placeholders. An
owner signs a bounded DAG whose nodes are named, have explicit predecessors
and bind exact contract-template digests. Templates exclude only the graph
ID and graph node ID, avoiding a hash cycle. Each signed contract explicitly
binds its graph/node; its effect ID includes these fields. The kernel checks
the exact graph, tenant/project/owner/template and single assignment before
registering the contract. Legacy standalone reference contracts retain their
old identities and are not retroactively enrolled.

The existing anchored L5 event ledger stores the graph plan, one binding per
node, and STOP. L6 enforces dependency terminal PASS at claim, local send,
cooperative submission and actual receiver fence. OBSERVED, UNKNOWN, FAIL,
missing or cancelled predecessor cannot authorize a dependent node. Direct
worker/broker calls cannot skip dependencies. No new dispatch is admitted
after graph expiry or committed local STOP. STOP cancels only CLAIMED effects;
SUBMITTING, in-flight or unknown effects remain unresolved for reconciliation,
never reported as remotely cancelled. A failed anchor commit is an error,
not a stop confirmation. This is not an externally administered graph fence.

L4 deterministically selects a ready node from the canonical status; L3
returns a bounded request-to-claim decision, never an execution grant.
The reference driver uses separately signed roles and actual local fixtures,
reopens the kernel/ledger between turns, and demonstrates a branching/joining
mission. The scheduler holds on a known failure or unknown result, not a blind
retry. Production external witness custody, real provider acceptance fences,
external services and unqualified workload adapters remain HOLD.
