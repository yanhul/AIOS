# B6: owner control-plane status and explicit revocation (reference only)

The normal operator does not need to open the SQLite ledger. The owner may
sign `effect-status` with exact store, contract and effect digests and call the
same authenticated kernel endpoint. The view is an anchored snapshot, not
a permit or a scheduler. Registered-but-unclaimed, claimed, submitting,
unknown-after-send, observed, terminal and cancelled-before-send remain
distinct. The operation survives restart; only a stored terminal oracle
decision supplies PASS/FAIL. Receipt and decision digests identify the
evidence without exporting raw output. Negative authority observed at W is
reported separately from local cancellation. NOT_OBSERVED is not ACTIVE.
Witness loss or rollback refuses the view rather than reading unverified
state. Status changes no ledger facts; normal anchor verification may
complete an already-prepared exact transition.

Use the separate reference distribution under the provisioned owner UID:
`python -m scripts.dr_reset_operator status --config /absolute/fixture.json < signed-status.json`.
The input is a signed envelope, not a raw capability command or private key.
Transport authenticates the configured server UID and the kernel checks
both caller UID and signature. For a pre-signed owner revocation, explicitly
choose `revoke-kernel` or `revoke-witness` using the same client. The latter
uses the independent W negative journal even with the kernel offline.
An acknowledged negative is not a confirmed provider stop. After a lost
response, inspect status/reconcile the existing effect; the client never
automatically retries or chooses an alternate endpoint. An exact request
may be replayed only according to the existing kernel contract.

Only B5's provisioned fixture mode and capabilities are supported. This
does not implement production W, network provider cancellation, arbitrary
repository execution, or publication. No changes to the retired routes.
