# B3 — strict free-only Timon proposal pilot

The B2 model-free control kernel remains the authority and evidence owner.
B3 adds exactly one explicitly synthetic proposal capability in the existing
L1/L2 boundary. No new layer and no duplicate scheduler or authority ledger.
This is not a general Timon tool API, production release or self-modification
permission. Main/PR/merge/publish are not exposed.

## Contract and one-shot protocol

The owner contract pins the input artifact tree (known public three-line Python
fixture), expected output artifact tree, one target candidate.py, suite and
runner identity, registered receiver instance, zero USD, a single operation,
and the exact Timon capability manifest. The staged adapter accepts no
caller-supplied model, provider, arbitrary prompt or target path.
CLI preflight verifies the deployed pinned Timon commit
`0a185945df9a5fbd0956e4729d1c4bb1de8f26ac`, source tree, actual managed service
and strict-free/MCP flags, private local token, native Landlock fence, clean
tracked source and staging disk reserve. Before creating a mission, the adapter verifies the workspace is a dedicated child of the daemon's existing retaining-route allowlist. It never widens that allowlist. It creates a fresh synthetic local
repository, no remote, and a unique scoped agent with the anonymous OpenCode
model `opencode/deepseek-v4.1-flash-free`, no account connectors, excluded
InstaBox/desktop MCP and a fixed one-file prompt.

AIOS commits SUBMITTING and reserves a one-shot operation independently before
the local CLI launch. The operation digest is passed as Timon's idempotency key.
The adapter durably records a returned mission ID; timeout, loss of response,
quota refusal or unexpected result never causes another spawn. Observation
uses Timon's status polling via its pinned CLI, and checks its actual turn state,
strict route log, durable free_only flag, successful end_turn and reported
zero cost. A running mission whose turn completed is only output-ready, not
an accepted AIOS result. Poll timeout does not prove cancellation/nonexecution.
The adapter stops only the unique staging agent; no blind retry or fallback.

The local launch fence is **not** an atomic fence at Timon's remote model
acceptance. The provider does not enforce an AIOS revocation epoch at that
boundary. This capability is limited to the explicitly operator-authorized
public synthetic proposal, no production data or publish effects. Revocation
before local launch blocks; cancellation after launch is a best-effort scoped
stop, not proof an already submitted model request disappeared. If that
stronger production guarantee is required, the capability remains BLOCKED
until a cooperating receiver contract exists.

## Acceptance

The worker is not an oracle. AIOS independently verifies the exact regular
file bytes, no extra physical files, the unchanged Git metadata snapshot,
unchanged base commit and no remotes. The receiver signs the typed mission,
input/output tree, strict route/result digests, free-only and turn evidence
and stores exact output bytes, not a raw transcript. Artifact oracle reads the
actual receiver evidence independently and executes only the registered
synthetic output with the trusted black-box cases. Only that signed, exact
result can bring the artifact-required contract to PASS. No real AIOS source,
private repo, credential or user content is sent to the model in this gate.

## Run / gate

`python -m scripts.dr_reset_timon_stage --root <fresh-private-stage-root> --workspace <fresh-dedicated-approved-workspace>
--timon-repo <pinned-service-source> --timon-state <dedicated-service-state>`

Requires the already-qualified dedicated free-only loopback Timon service; use
only a newly provisioned isolated staging root and no production checkout.
The script writes an attempt marker, canonical ledger, independent fixture
anchor, receiver receipt and fixture keys outside the agent workspace.
Test fixture keys do not prove real independent custody. A stage root containing
an attempt must not be rerun. If model quota or endpoint is unavailable,
record HOLD, no alternate model/account/provider. CI tests use a deterministic
fake CLI and actual independent fixture oracle; a real runtime test is a
separate gate with the exact deployed strict-free service.

B3 scope does not qualify production multi-principal service isolation, actual
Git source integration / arbitrary candidate execution, or current provider
availability beyond the single observed run. B4 legacy migration and B5
production service/W/oracle qualification remain distinct gates.
