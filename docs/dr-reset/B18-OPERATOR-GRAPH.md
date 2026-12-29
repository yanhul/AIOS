# B18: signed operator interface for DAG and adapter evidence

The existing B6 peer-UID client now supports graph and experiment operations
without asking the operator to read a SQLite database. Input remains one
already-signed bounded envelope on stdin; keys are not loaded by the client.
The owner role and configured owner UID are required for graph and experiment
plans, status, stop and freeze. Only the configured oracle UID can forward a
signed domain-stage evidence envelope. No generic command forwarding.

Commands under the provisioned reference service:

- `graph-plan`, `graph-status`, `graph-stop` for signed mission graph messages;
- `graph-next` accepts the same signed status query, makes one read-only
  request and derives the L4/L3 next action with authority NONE;
- `experiment-plan`, `experiment-status`, `experiment-freeze` are owner-only;
- `experiment-stage` is oracle-only and bound to exact signed evidence.

Example: `python -m scripts.dr_reset_operator graph-next --config /absolute/fixture.json < signed-graph-status.json`.
The returned next action is a proposal, never a capability or execution
permission. UNKNOWN suggests reconciliation of the exact existing operation,
not dispatch. Transport failure returns UNKNOWN; no retries or alternate
endpoint. STOP records local committed state only, not provider cancellation.
The disposable OS CI gate exercises the graph plan/status/next/stop CLI using
actual distinct UID/process transport. No production service is installed.
