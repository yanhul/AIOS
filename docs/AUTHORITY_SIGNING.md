# AIOS Authority Signing — Ed25519 (attestation v3)

## Trust boundary
- The authority signer holds the Ed25519 private key in a protected key file and runs separately from execution workers.
- Execution processes receive only `AIOS_AUTHORITY_TRUSTED_KEYS`, a public-key keyring. They cannot sign.
- A verifier refuses to authorize if authority signing material is configured in its process.
- Legacy HMAC-SHA256 attestations are rejected after cutover.

## Attestation format
Version 3 binds contract ID, permit ID and issuer, plus a key ID, `issued_at`, `expires_at`, a fresh 128-bit random `nonce`, and an Ed25519 signature over canonical claims with the v3 domain separator.

The default TTL is 24 hours; the verifier rejects a lifetime longer than 7 days, issuance too far in the future, and expired attestations. A nonce makes attestations distinguishable; it is **not** a replay-consumption ledger. One-time use and workflow/run/SHA binding remain separate acceptance requirements.

## Key file handling
On POSIX the signer opens the key with `O_NOFOLLOW`, then validates the opened descriptor: regular file, owner is the signer UID, one hard link, and no group/world permissions. Recommended mode: `0600`. The signer refuses platforms where it cannot safely prevent symlink following.

The signer CLI is `scripts/aios_authority_signer.py`. Key generation prints only the public keyring entry. The private key must remain outside the repository and outside execution/CI jobs.

## Trusted keyring
```json
{"version":1,"keys":{"ed25519:<key-id>":{"public_key":"<64 hex chars>","status":"active"}}}
```
Use `status: "revoked"` to reject a key. Production mode rejects the published non-production test key IDs.

## Permit lifecycle
Permit issuance stores the permit and initial `ACTIVE` lifecycle record in one L5 batch. Revocation increments a lifecycle sequence; authorization fails closed unless the lifecycle is present, valid and `ACTIVE`. This is durable revocation, not single-use consumption: attempt accounting, crash reconciliation and replay prevention remain open.

## Operational limitations
The repository contains the signer CLI and tests, not evidence that a production signer service account, external key custody, protected keyring administration or HSM/KMS has been provisioned. Code tests do not close production key custody.

CI acceptance is evaluated on the exact PR head; a green result on the earlier stacked branch is not reused as evidence for this mainline-based commit.
