# B28 — Explicit alternate zero-cost public inference fixture

B27 observed no completed turn by the local Timon observer deadline. A
direct control on the same InstaBox returned the expected text via the
official AI Horde anonymous endpoint in 4.67 seconds. That excludes a
general VPS connectivity failure, but does not prove the specific cause
of the Timon/OpenCode/DeepSeek stall or a quota error.

B28 does not reroute or replay B27. It adds a distinct, graph-bound
`fixture.horde-proposal` capability with its own manifest, policy and
receiver. The trusted fixture pins the endpoint, a specific model,
one synthetic line of Python, prompt, input/output trees, suite, zero
cost, and single attempt. No private code, credential, user input,
tool execution, fallback, publishing or automatic provider selection is
admitted. The child HTTP process disables environment proxies and
redirects, and the receiver marks the attempt before launching under the
existing local authority fence. The network wait is outside the authority
locks. HTTP error, timeout, malformed response, wrong model, unexpected
output or uncertain state remains HOLD; never retry the operation.

The response is treated solely as data. It must return exactly the
expected line, optionally missing its single terminal LF. No markdown
stripping or arbitrary generated code execution. The receiver persists
response bytes, proof, exact artifact and signed receipt atomically.
The existing independent fixture oracle verifies the read-only receipt
and rechecks the retained raw response; it runs three pinned black-box cases on the exact allowlisted artifact.
The graph is terminal PASS only after accepted oracle decision.

Run model-free CI:
```sh
python -m pytest -q tests/dr_reset/test_horde_stage.py
python scripts/architecture_boundary_check.py --strict
```

One explicitly authorized live qualification (private empty root, no
existing task or service changes):
```sh
umask 077
ROOT="$(mktemp -d)"
python -m scripts.dr_reset_horde_stage --root "$ROOT"
```

The model-free reference bundle contains the pure contract validator only,
not the network transport or live stage entrypoint.

Official API: https://oai.aihorde.net/docs . Anonymous volunteer inference
is free but has changing availability and low queue priority. This
reference fixture is not a coding-agent replacement, not a general
adapter for confidential workloads, not an Orchestra or OpenDuet live
integration, and not a production deployment. Local stop/deadline does
not prove remote cancellation or upstream acceptance. Timon policy and
historical receipt verification remain unchanged.
