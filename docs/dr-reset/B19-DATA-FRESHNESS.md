# B19: offline experiment freshness and prior exposure

This is a model-free reference admission gate, not an investment strategy,
market-data provenance service, real provider permit, or production qualification.

- Missing mode in an existing B16 plan means **synthetic-reference** only.
  Its former digest-based one-use semantics remain for old fixture tests.
- **historical-is-only** cannot freeze, claim validation, or claim OOS,
  even with a legitimate independent IS PASS. B17's actual public TRY
  diagnostic is now explicitly in this mode. The pinned full public CSV
  digest is denied under fresh-offline.
- **fresh-offline** pins a canonical series identifier, bar duration, feature
  lookback and label horizon, and three disjoint UTC epoch intervals with
  cardinality matching the ordinal partitions. The conservative protected
  range includes lookback and horizon; adjacent partitions need sufficient gap.
- Independent oracle experiment-exposure records are signed and anchored,
  append-only. Any declared fresh IS/validation range is conservatively treated
  as exposed from plan registration. The designated oracle must attest an
  exact coverage digest and current per-series inventory digest, with a
  nonzero evidence digest and explicit completeness. Owner cannot attest.
- The OOS claim atomically reserves exact bytes and protected time coverage.
  Abandoned/cancelled claims remain consumed. A changed packing, candidate,
  or dataset hash cannot evade overlapping coverage on the same canonical
  series. A newly signed exposure or newly registered plan invalidates an
  earlier inventory proof; overlapping exposure blocks permanently. Admission
  is rechecked at send/receiver boundaries; already-started external work
  cannot be retroactively cancelled.
- Operator status reports REFERENCE_ONLY, HISTORICAL_ONLY, UNKNOWN,
  BLOCKED_OVERLAP or ATTESTED_REFERENCE, never production approval. A waiting
  graph can request independent coverage attestation, not a dispatch permit.

The public historical BTCUSDT_1h CSV covers 2026-01-01 through 2026-05-31
UTC; all those historical bars are known exposed. Independent external
provenance must establish canonical series/venue identity across aliases and
sources, register that exposure and all other known exposures, and verify
timestamp continuity, actual feature/label dependencies and untouched holdout
bytes. The model-free reference does not establish completeness of real
market history, verify the oracle's external data, or prevent colluding
principals. It performs no real OOS run, market-data fetch, trading, model
call, or production deploy. Production remains HOLD.
