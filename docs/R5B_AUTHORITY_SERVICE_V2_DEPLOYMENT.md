# R5b Authority Service v2 — deployment contract

Status: **IMPLEMENTED ON WIP / DEPLOYMENT NOT PROVISIONED / NOT VERIFIED**

The v2 Unix-socket service accepts a canonical execution contract request and issues the complete bundle itself. It does not accept worker-created permit IDs for signing.

## Protocol

- Protocol: `aios.authority.ipc/v2`
- Operation: `ISSUE_EXECUTION_PERMIT`
- Request fields: `protocol`, `request_id`, `operation`, `contract`
- Caller identity: kernel `SO_PEERCRED` UID. Caller-supplied issuer strings are not authority.
- Response: service-issued canonical contract, permit, Ed25519 attestation, and replay indicator.

Protocol v1 `ATTEST_EXECUTION_PERMIT` is disabled. A worker cannot submit an existing permit identifier and ask the daemon to sign it.

## Issuance policy

The daemon requires a separate protected issuer-policy file. The file is owned by the authority UID, mode 0400 or 0600, single-link regular file, in a canonical protected parent directory. The worker UID set in this file must exactly match the configured `--worker-uid` set.

Schema:

```json
{
  "schema": "aios.authority-issuer-policy/v1",
  "workers": {
    "1000": {
      "actors": ["ci-repair"],
      "scopes": ["repository"],
      "policy_digests": ["sha256:<64 lowercase hex characters>"],
      "capabilities": ["repo_patch@1"],
      "allowed_effects": ["external_effect"],
      "evidence_required": ["OBSERVED"],
      "terminal_states": ["OBSERVED_SUCCESS", "OBSERVED_FAILURE"],
      "max_attempts": 3
    }
  }
}
```

The values above are an illustrative schema only, not a deployed policy. Replace UID and every allowlist with values independently reviewed for the actual worker. The service fails closed if the UID has no exact rule, any required field is missing, or the contract exceeds an allowlist. Policy and capability artifacts must also exist and validate in the service-owned state tree.

## Atomic issuance and replay

For a new request, the service:

1. Validates the request schema and canonical contract.
2. Maps the peer UID to a service-owned issuance rule and enforces actor, scope, policy digest, capabilities, effects, evidence requirements, terminal states, and max attempts.
3. Resolves policy and active capabilities from its own state tree.
4. Derives contract identity and permit; the issuer is derived from the peer UID.
5. Signs the exact contract/permit binding with the service-owned Ed25519 key.
6. Commits contract, permit, attestation, request-ID ledger record, and audit event in one authority-store batch.

Request IDs are SHA-256 keyed to a ledger filename. Exact replay returns the original committed bundle. Reuse of a request ID with a different request digest is rejected. Issuance is serialized within the single daemon process; do not run multiple daemon instances against one state tree.

The worker's local copy under `authority/cache/` is only a cache of service-signed output. It is not an issuance input or trust anchor. Consumers verify the Ed25519 signature using the deployment-pinned public key and retain local policy/capability checks as additional fail-closed revocation checks.

## Daemon invocation

The daemon requires:
- `--aios-dir`: authority-owned durable state directory.
- `--socket`: Unix socket in a canonical protected parent.
- `--private-key`: authority-UID-owned Ed25519 private key, mode 0400 or 0600.
- `--issuer-policy`: protected issuer-policy JSON file.
- `--authority-uid`: dedicated daemon UID.
- one or more `--worker-uid` values, distinct from the daemon UID.

No private key belongs in GitHub/GitLab secrets or worker state. The deployment must provision the key, policy, capability registry, governing policy artifacts, state directory, and service unit outside the worker.

## Explicit limitations / acceptance still open

- This transport is a same-host Unix socket using `SO_PEERCRED`; it is not a cross-host authenticated API.
- GitHub hosted proposal/apply/publish jobs run on separate ephemeral hosts. Their per-job sockets and temporary directories cannot share this service. A separately provisioned authenticated network transport with workload identity and a durable shared service is still required before the multi-job repair workflow can be enabled.
- The actual daemon has not been provisioned on a separately administered host with distinct OS identities.
- The full real-process restart, crash-window, cross-process concurrency, socket ownership, key custody, and service-store permission tests have not been run against a deployed daemon.
- CI test seams are in-process tests. They prove service logic only; they do not prove an independent OS principal or independent host.
- Workflow gates remain BLOCKED. No provider/TRY side effects, merge, or deployment are authorized by these code changes.

Therefore this implementation is a WIP service-side issuance implementation, **not a production authority deployment or Round 1 PASS**.
