# B16: TRY adapter evidence contract (offline reference)

TRY remains a domain adapter, not a new issuer, scheduler or verifier. A
specialization of B14's signed graph declares `try-offline-experiment-v1`
and exact compile → signal → IS → validation → OOS dependencies. The owner
must separately bind the experiment before any graph node contract can be
registered. Exact code commit/tree, candidate, protocol, cost model, feature
manifest and dataset identities, designated independent oracle, and three
ordered nonoverlapping partition ranges with distinct content digests are
signed. Each existing graph contract's source is the stage subject digest;
no second scheduler or generic effect capability is added.

Existing graph terminal PASS alone is insufficient: the designated oracle
must sign domain stage evidence for the exact graph effect, terminal decision,
immutable subject and evidence digest. Domain FAIL blocks later stage claims.
IS-only selection evidence must pass and the owner must explicitly freeze its
exact proof before validation/OOS. The scheduler requests independent domain
review or owner freeze rather than auto-signing either. OOS reserves the holdout
content digest atomically with the first authorized claim, before any send,
and never releases it for a different experiment, even after cancellation or
unknown outcome. No artificial threshold changes, OOS feedback or model retry
is authorized. Owner status exposes outcomes/proof IDs, not raw holdout metrics
to workers. Independent evidence can only be recorded after the exact graph
node is terminal; a graph FAIL cannot become domain PASS.

This is a deliberately model-free **reference interface**. Only existing local
or cooperative fixture effects can use this domain graph. The actual TRY engine
needs a separately qualified deterministic adapter and independent evaluator;
external data custody must prove partition digests are canonical and actual
bytes match, enforce no OOS access by search workers, and supply reproducible
raw evidence, not a self-generated JSON hash. No market data or financial order
is executed in these tests. Production, live research, external W and provider
acceptance gates remain HOLD. Historical reusable holdout outputs are diagnostic
only, not certification of a candidate.
