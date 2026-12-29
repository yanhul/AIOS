# B17: real read-only TRY diagnostic through AIOS domain graph

This operator reference task is a deliberately narrow integration of TRY as
an external domain adapter, not a live trading or new search run. It uses
fixed historical public TRY commit `cfe92d7efc6ee399cb0c63d67db80934f029f95f`,
public dataset SHA256 `69959f8163ba2124b87f4536128f04026df3140d61080f8a2b9b4d6a6286379b`,
and two preselected historical controls BC468 (validation-passed but weak IS)
and BC471 (zero-signal). Source Git objects are verified by identity. Only the
IS slice, first 2,174 historical bars, relevant source and actual selected
candidate are mounted into a strict read-only/no-network Orchestra sandbox.
The controller does not expose validation/OOS partitions or raw historical
holdout metrics to this evaluator. There are no provider, trading, or model
calls. The old data is diagnostic only and not a fresh holdout.

A B16 domain graph gates each local model-free admission fixture. The actual
trusted evaluator reconstructs the historical predicate, measures signal
availability, and for a nonzero signal case evaluates the pinned IS split.
The independent reference oracle checks output completeness, readonly
snapshot integrity, actual stdout bytes, exact historical IS metrics and
recomputes the historical validation-quality thresholds as a *diagnostic
comparison*, not a new approved IS selection policy. The actual observation
hash is bound to the terminal fixture effect and exact domain subject by a
separate oracle role. A zero-signal or poor IS result blocks the domain graph.
The operator stops even a successful diagnostic before freeze/validation/OOS.
No candidate is accepted for trade or deployment. A missing sandbox or a
mismatched metric is HOLD, never a domain success or a new model attempt.

This qualification does not yet give TRY production authority: local counter
fixtures are reference admission, not a real external effect permit; independent
external custody, actual evaluator integration, fresh untouched data and
preregistered selection criteria remain required. Do not run OOS on the reused
historical data or manufacture a candidate by weakening the gate.
