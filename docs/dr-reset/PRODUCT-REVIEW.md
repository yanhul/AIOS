# Actual independent review operation

The owner registers a signed review plan with
`"execution_mode":"one-shot-oracle-v1"` in addition to the existing
immutable repository/base/scope/suite/runner/oracle fields. This opt-in mode
is review-only (not the old public writer plan). The independent oracle UID
then invokes the product entrypoint:

```sh
/usr/bin/python3 aios.py review run \
  --config /absolute/service.json --oracle-key /absolute/oracle.key \
  --git-dir /absolute/candidate/.git --candidate <full-candidate-SHA> \
  --orchestra-git-dir /absolute/pinned-orchestra/.git \
  --deps /absolute/read-only-deps --suite /absolute/trusted-suite.json \
  --root /absolute/fresh-private-root < owner-signed-plan.json
```

The owner computes the runner manifest using `aios.py review manifest`
before signing the new plan. The existing pinned verifier adapter source is
unchanged; the operational driver binds admission to its independently
signed decision without rewriting the historical runner identity.

Before creating an intent or consuming an admission, the command checks the
actual pinned system Python interpreter and its sandbox-visible standard
library, then checks namespace creation. A private Python runtime outside
`/usr` may create namespaces successfully but fail importing `resource`
after chroot. Such a known incompatibility is rejected before any admission.
Provision runtime dependencies for the system Python in the qualified oracle
environment; do not fall back to unsandboxed execution. Preflight is not a
guarantee that a later sandbox run will succeed.

The oracle verifies its configured peer identity and key, pins immutable
inputs, retains an intent and signs real Git observation. Before admission,
it materializes the two exact verified Git commits and complete trees into a
fresh private writable object store (no original writes, config, hooks,
alternates or remote). Orchestra needs to write hash objects while checking
the read-only candidate snapshot. The original repository stays untouched.
It verifies the kernel's exact response. It obtains a one-shot signed admission recording
the plan, observation proof and local run nonce in the anchored ledger.
One plan cannot obtain two admissions, even with a different local root
or process restart. The request, acknowledgment and signed decision are
persisted in mode-0600, exclusive files and fsynced in the private journal.
The actual verifier remains the existing strict, pinned Orchestra path,
not an arbitrary command runner or model. Its decision must bind the
admission and pass the existing source/suite/runner/case checks.

If a response is lost, state is UNKNOWN and no automatic retry occurs.
The owner checks `aios review status`; if the independent oracle has
already retained the exact signed decision, it may explicitly submit that
decision with `aios review reconcile-decision` (no second test execution).
If admission was consumed but evidence was unavailable, the plan remains
blocked, not re-admitted. Verifier/runtime exceptions retain a HOLD summary
with the exact phase and no retry grant. No provider call, publishing, trading or
production authority is introduced. This is the actual review workflow
migration; arbitrary external worker execution and deployment qualification
are separate gates.

The independent oracle principal is trusted for verified test execution.
The admission gate prevents duplicate **AIOS-authorized** runs; it does not
prevent a compromised oracle from executing code outside the product
workflow or prove a global provider-side effect fence.
