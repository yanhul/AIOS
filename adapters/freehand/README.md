# FreeHand execution adapter (WIP)

Status: CONTRACT ONLY — no runner implementation; execution is BLOCKED pending sandbox proof.

FreeHand is an external coding harness, not an AIOS authority, verifier, event store, or scheduler. AIOS owns the permit, task/attempt identity, worktree, sandbox, resource limits, evidence capture, verification and terminal decision.

## Intended call boundary

The eventual adapter will implement the existing AIOS `ProviderAdapter` protocol:

```python
execute(*, contract: dict, effect: dict, attempt_id: str) -> ProviderReceipt
```

It must be invoked only after AIOS has created and dispatched the exact effect and validated the permit. It must never create its own task, expand scope, or decide terminal state.

## Required launch contract

- Provider: `gemini` only; no automatic provider fallback.
- Harness: externally pinned FreeHand release/commit and package hash.
- Working directory: disposable per-attempt worktree, never the main checkout.
- Identity: dedicated non-root worker UID, distinct from AIOS signer/verifier identities.
- Mounts: only the task worktree, required read-only toolchain and a dedicated FreeHand session volume.
- Credentials: one narrowly scoped Gemini credential, injected at runtime; no signer, Git, SSH, cloud, CI or host credentials.
- Network: egress restricted outside the harness to the configured Gemini endpoint; package installation is a separate setup action.
- Limits: externally enforced wall clock, CPU, memory, process count, output bytes, token/cost and retry budgets.
- Cleanup: process-tree/container termination must be confirmed; unknown cleanup is not success.
- Output: immutable run metadata, stdout/stderr digests, command trace, worktree diff digest, base/head revisions and exact attempt lineage.

The FreeHand `pre_bash` hook and prompt are defense-in-depth only. Neither is an authorization or sandbox boundary. ACP is not used as a permission boundary because its documented protocol surface has no permission-request mechanism.

## Result semantics

The adapter may report only observations about the harness process and captured artifacts. It must not report AIOS `PASS`, `VERIFIED`, `PROMOTED`, or claim that a fix is correct.

- Exit code 0 means only that the FreeHand process completed successfully.
- A final model summary is untrusted text.
- A missing/invalid result envelope, timeout, output overflow, unknown cleanup, mismatched task/effect/attempt, or missing worktree provenance remains UNKNOWN/BLOCKED.
- A diff is a candidate artifact, not a verified repair.
- Test results must be independently rerun or validated by the AIOS verifier under the task's acceptance contract.

## Why runner code is not added yet

The upstream project explicitly states that FreeHand has no sandbox and runs shell commands with the invoking user's permissions. Its documented container still has network access and can send mounted project content to the model.

AIOS already has a strong bounded-process helper and a specialized MiniMind isolation implementation, but neither fact proves that the current Instabox worker can enforce the required FreeHand container, network and resource boundary. The MiniMind isolation helper protects a different trust model (a dedicated signer/runner UID) and must not be reused as if it were a generic FreeHand sandbox.

Therefore the adapter must refuse to execute until a FreeHand-specific isolation implementation is independently proven on the target worker. Do not add an `UNISOLATED_FOR_TESTS` production path, do not fall back to host execution, and do not mount the Docker socket.

## Acceptance tests before enabling execution

1. Missing isolation object -> refusal before process creation.
2. Host execution fallback -> impossible.
3. Non-Gemini provider -> refusal.
4. Signer/evidence/authority/Git credentials -> absent from child environment and filesystem.
5. Host home, SSH directory, Docker socket and other repositories -> inaccessible.
6. Worktree write succeeds only inside the attempt mount.
7. Network egress to non-allowlisted destinations -> denied.
8. CPU/memory/process/wall-clock/output limits -> externally enforced.
9. Timeout/cancellation -> all descendants terminated and cleanup confirmed.
10. Duplicate/replayed attempt -> rejected by AIOS effect/attempt lineage, never silently rerun.
11. Exit 0 with a model claim of success but no valid test/evidence -> never PASS.
12. Crash after a possible external effect -> reconcile before retry; UNKNOWN remains UNKNOWN.

Until these tests pass with retained evidence, this adapter is a design contract only.
