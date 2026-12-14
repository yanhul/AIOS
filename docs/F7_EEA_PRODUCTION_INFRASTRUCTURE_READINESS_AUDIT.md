# F7 EEA — Production Infrastructure Readiness Audit (PR #198)

Date: 2026-12-14. Scope: audit only. No pin, key, KMS call, attestation, deployment or production run
was created or triggered. **Production status: `UNKNOWN` (unchanged).** Overall: **`BLOCKED`**.

Evidence classes used: IMPLEMENTED, TESTED (unit/test double), INFRASTRUCTURE_VERIFIED (real service),
PRODUCTION_READY. None implies the next.

## A. Baseline

| Item | Value | Evidence |
|---|---|---|
| Repository / branch | `yanhul/AIOS` / `claude/exciting-lamport-b77ibt` | `git branch --show-current` |
| HEAD = remote | `1617fa3bd018e810676c1a5f7a4418dfb147a79c`, working tree clean | `git rev-parse HEAD origin/...` |
| PR #198 | open, draft, not merged, head `1617fa3` | `GET /repos/yanhul/AIOS/pulls/198` |
| PR #197 | open, draft, head `fa4ba72` (unchanged) | `GET /pulls/197` |
| B09 | `core/process_env.py`, `tests/test_subprocess_env_call_sites.py` blob-identical to `main` | `git rev-parse HEAD:<f>` vs `origin/main:<f>` |
| `eea_launch.c` | unchanged since `2f9a81a` (last change `9ad3285`) | `git diff 2f9a81a HEAD -- core/eea/native/eea_launch.c` |
| CI @ `1617fa3` | full-suite ×2, f7-targeted-tests, eea-tests-and-capability (attempt 2; attempt 1 hit the known nondeterministic OOM test), minimind-* : success. **`attest-f7-evidence`: skipped** | check-runs API, runs 49232910678 / 49232910658 / 49232910766 |

## B. Infrastructure inventory

Values not verified are left `—`. Nothing below was inferred.

| Component | Provider | Owner | Actual identity | Evidence | Status |
|---|---|---|---|---|---|
| Trust pin | — (none configured) | — | — | no workflow references `AIOS_EEA_TRUST_PIN*` or `eea-production`; environments API refused by session proxy (HTTP 403) | UNKNOWN |
| High-water mark | — (not implemented; pin v2 is design) | — | — | `core/eea/trust_pin.py` has no sequence | NOT_RUN |
| Nonce ledger | local filesystem directory (`NonceLedger`) | runner/verifier host UID | — | `core/eea/ledger.py`; no deployed verifier host | UNKNOWN |
| KMS/HSM | — | — | — | `eea/trust_anchors.json`: `keys: []`, `allowed_custody: []`; no KMS connector/credentials in this session | UNKNOWN |
| Authorizer | — | — | — | no authorizer key in anchors or signer config | UNKNOWN |
| Attestation authority | — | — | — | anchors pin no `runner_attestation_keys` | UNKNOWN |
| TPM/confidential VM | — | — | — | GitHub-hosted runners in CI; no quote source | NOT_AVAILABLE (status UNKNOWN) |

Observed repository facts: owner type `User` (personal account; the same identity is repository admin);
rulesets `protect-main` (deletion, non_fast_forward, pull_request, required_status_checks; no bypass
actors) and `protect-absorption-replay-ledger`; classic branch protection on `main`: none.
`f7-targeted-runner.yml` grants `id-token: write` (OIDC available for future workload identity; not used
for any KMS today).

## C. Readiness reports

### C1. Independent trust pin + high-water mark — `UNKNOWN`

* **Implementation:** pin v1 (`trust_pin.py`): unsigned, from protected env var or root-owned file,
  binds repo, environment, anchors digest, expiry. IMPLEMENTED, TESTED.
* **Real infrastructure:** none found. No `eea-production` environment could be confirmed (API 403);
  no workflow uses one.
* **Ownership/access:** the repository is owned by a single personal account that is also admin. There
  is no separate trust-administrator identity; whoever administers the repo can set environment
  variables, so a v1 pin in a GitHub environment variable is **not independent** of the repository
  admin (finding A4).
* **Rollback (v1):** no `sequence`; an older unexpired pin for the same anchors is accepted (open item
  from the bootstrap doc; finding A5). Scenarios 1–4 (replay old pin, snapshot restore, sequence
  decrease, same sequence/different content) are **undetectable in v1**; 5 (revocation) has no
  mechanism; 6–8 (HWM unreachable, trust service down, interrupted rotation) have no component.
* **Pin v2 design review** (`docs/F7_EEA_PRODUCTION_TRUST_BOOTSTRAP.md` §2.2): covers sequence, HWM,
  revocation list, overlap rotation. Gaps to add before implementation: (a) HWM must live in storage
  that has its own anti-rollback (e.g. KMS-signed monotonic record or append-only log with external
  witness) — an HWM in the verifier's local disk is rolled back with the same snapshot (trust cycle C3);
  (b) HWM loss → `UNKNOWN` until re-seeded by a signed pin-authority statement, never auto-reset to 0;
  (c) same `sequence` with a different digest → `BLOCKED`.
* **Missing prerequisites:** pin authority key (KMS), trust administrator identity distinct from repo
  admin, protected environment with ≥2 reviewers, HWM store, audit log retention.
* **Closure:** a v2 pin signed by an out-of-repo key, verified by a verifier holding the authority key
  from out-of-band config, HWM with external anti-rollback, tests for scenarios 1–8 → then
  INFRASTRUCTURE_VERIFIED with real artifacts.

### C2. Durable nonce ledger — `UNKNOWN`

* **Implementation:** `NonceLedger` = one file per nonce, written via temp + `fsync` + `link()`
  (atomic, fails if it exists) + dir `fsync`; directory must be owner-UID 0700 and outside sandbox
  roots. F1 makes a ledger mandatory for production `verify()`. IMPLEMENTED, TESTED.
* **Adversarial reproducers** (scratch script, test doubles, local tmpfs; not committed):

  | Scenario | Result | Assessment |
  |---|---|---|
  | 64 consumers / 16 processes, same nonce | exactly **1** winner | PASS (atomic `link`) |
  | Crash after evidence nonce, before statement nonce, then retry | retry `BLOCKED` | PASS (fail closed) |
  | Stale temp file left by SIGKILL (same PID reused) | consume → `False` (treated as used) | fail closed (false replay) |
  | Read-only / failing storage during consume | `verify` **raises `OSError`**, no verdict | not ATTESTED, but no `UNKNOWN` verdict (A3) |
  | Ledger directory missing | `FileNotFoundError`, not `LedgerError` | same as above (A3) |
  | Delete one entry (truncate / snapshot restore) | nonce **consumable again** | FAIL (A1) |
  | Replace ledger with empty dir | accepted, all nonces fresh | FAIL (A1) |
  | Entry content corruption | irrelevant (existence-only) | n/a |

* **Durability:** local directory only. No replication, backup, or anti-rollback. CI runners are
  ephemeral, so a ledger there lasts one job. There is **no production verifier entrypoint** in the
  repository: no script or service constructs the verifier's `NonceLedger` (only the Supervisor's
  runner-side statement ledger in `supervisor.py`), so its location is undefined (A2).
* **Closure:** a verifier service whose ledger is a transactional store with conditional-put
  (e.g. a DB unique constraint or object-store `If-None-Match`), access limited to the verifier
  identity, point-in-time-restore disabled or detected (monotonic counter checked against a signed
  checkpoint), storage errors mapped to `UNKNOWN`; reproducers above re-run against it.

### C3. KMS/HSM signer + authorization — `UNKNOWN`

* **Implementation:** `KmsBackend`, `SigningAuthority`, `RemoteSigner`, authorization v3. IMPLEMENTED,
  TESTED with in-process keys only.
* **Levels:** interface implemented: yes. Test-double verified: yes. Provider metadata verified: **no**
  (no provider identified, no connector or read-only credential in this session; nothing requested).
  Real signing operation: **no**. Production authorization: **no**.
* **Authorization binding (code + tests):** repository ✔, environment ✔ (v3), run id ✔, Supervisor
  digest ✔, expiry ✔ (≤6 h), single use ✔, evidence digest ✔ (`serve_request`), trusted signer ✔ (key id
  + custody must be the service's own). Evidence **nonce** is not inside the authorization (one
  authorization ↔ one evidence via simultaneous consumption) — design limitation, not a confirmed
  vulnerability.
* **Failure behavior:** staging/other environment refused (F2 tests); expired refused; replay refused;
  wrong Supervisor refused; wrong digest refused; signer unavailable → `SigningRefused`; KMS error →
  exception, no signature, authorization burned. No local fallback exists inside `RemoteSigner`. When
  no external signer is configured, the Supervisor uses the runner file key (`ci-runner-file`), which a
  production verifier rejects as custody → `UNKNOWN`, not success.
* **Missing:** provider choice, account/project owner, non-exportable Ed25519 key, key policy
  (only signer-service identity may `Sign`), workload identity (e.g. OIDC → cloud role), audit log,
  rotation/revocation runbook, authorizer key and issuer.
* **Closure:** read-only provider metadata (key spec, non-exportable, policy, audit enabled) recorded;
  one real `Sign` through `SigningAuthority` verified against the pinned key in a non-production
  environment; then production authorization issued by a separately held key.

### C4. Infrastructure runner attestation authority — `UNKNOWN`

* **Implementation:** `runner_attestation/v3` with all 14 bindings required by the task (repo, env,
  runner id, run id, nonce, issued/expires, kernel, cgroup root + controllers, launcher, Supervisor,
  toolchain, interpreter, locked baseline, anchors). Workflow label and `status: attested` never
  count. IMPLEMENTED, TESTED.
* **Authority identity:** none exists. No issuer, no key, no KMS, no runner identity source, no audit,
  no revocation beyond the anchors' `revoked` flag.
* **TPM/CVM:** `NOT_AVAILABLE` on GitHub-hosted runners; nothing simulated.
* **Note:** kernel, cgroup root and controllers are checked by the Supervisor on the runner only; the
  independent verifier re-checks that evidence equals the signed statement, but the runner-side
  comparison is runner-trusted (acceptable only because the statement itself is infrastructure-signed).
* **Closure:** an infrastructure-operated issuer (self-hosted runner fleet controller or CVM
  attestation service) with a KMS-held key, public key pinned in anchors, per-run statements with
  nonce from the verifier, quote embedded where hardware exists.

## D. Trust chain

```
[MISSING] pin authority ──signs──► trust pin v2 ──► anchors digest @ base commit   (v1 today: unsigned env var; admin = repo owner)
                                     │
[MISSING] authorizer key ──signs──► run_authorization/v3 ──► SigningAuthority  ──[MISSING KMS]──► evidence signature
[MISSING] infra authority ─signs──► runner_attestation/v3 ──► carried in evidence
                                     │
evidence ──► verifier (library only; [MISSING] service/entrypoint) ──► NonceLedger ([local dir, no anti-rollback])
```

| Edge | Issuer | Verifier | Identity / custody | Bound digests | Replay | Failure | State |
|---|---|---|---|---|---|---|---|
| Pin → anchors | repo admin (v1) | `trust_anchor.load_trust_anchors` | env var / root file | anchors sha256 | none (v1) | UNKNOWN/BLOCKED | IMPLEMENTED |
| Authorization → signer | — | `SigningAuthority.sign` | authorizer key: none | repo, env, PR, head, base, run, Supervisor | auth ledger | SigningRefused | IMPLEMENTED |
| Statement → evidence | — | Supervisor + `verify_in_evidence` | infra key: none | 14 fields | statement nonce ledgers | UNKNOWN | IMPLEMENTED |
| Evidence → verifier | Supervisor via signer | `verify` | KMS key: none | full body | evidence nonce | UNKNOWN/BLOCKED | IMPLEMENTED |
| Verifier → ledger | verifier | — | host UID | nonce | local file | OSError (A3) | IMPLEMENTED |

Trust cycles: **C1** (mitigated) CI runner holds `ci-runner-file` key and signs its own evidence —
production rejects that custody. **C2** (open, A4) the v1 pin source (GitHub environment) is
administered by the same identity that controls the candidate repository. **C3** (open, A1) nonce
ledger and any future HWM on the same local disk roll back together. No case found where the signer
trusts a caller without verifying an authorization, or the verifier uses a candidate-writable ledger
(`_check_dir` + forbidden roots).

## E. Findings

| ID | Severity | Root cause | Evidence | Impact | Remediation | Close criteria |
|---|---|---|---|---|---|---|
| A1 | High (production) | `NonceLedger` stores existence only; no integrity chain, counter or external checkpoint | reproducer: delete entry / empty dir → nonce consumable again | replay after storage rollback | transactional store with conditional put + signed monotonic checkpoint; rollback → UNKNOWN | reproducer returns UNKNOWN/BLOCKED against the real backend |
| A2 | Medium | no verifier service/entrypoint; verifier ledger location undefined; CI ledgers ephemeral | `grep NonceLedger(` in core/scripts: only `supervisor.py` | durable replay protection cannot exist yet | verifier service with owned storage | deployed service, ledger survives restart |
| A3 | Low | storage `OSError`/`FileNotFoundError` not mapped to `LedgerError` | reproducer: read-only storage → `verify` raises `OSError` | no ATTESTED (fail closed) but no `UNKNOWN` verdict; callers must not treat exceptions as success | wrap ledger I/O → `LedgerError(UNKNOWN)` | regression test: storage error → `Verdict(UNKNOWN)` |
| A4 | High (production) | v1 pin authenticity = GitHub environment admin = repository owner | repo owner type `User`, admin; no separate identity observed | pin not independent of repo control | pin v2 signed by a key held by a distinct custodian | pin signature verified with out-of-band authority key |
| A5 | Medium | pin v1 has no sequence/revocation | `trust_pin.FIELDS` | older unexpired pin accepted | pin v2 + external HWM | scenarios 1–8 tested against real HWM |
| A6 | Info | KMS, authorizer, attestation authority, TPM absent | anchors pin nothing | production cannot leave UNKNOWN | provision (section F) | INFRASTRUCTURE_VERIFIED artifacts |

A1–A3 are confirmed by reproducers; A4–A5 by configuration/code inspection; none is exploitable today
because production has no keys and always returns `UNKNOWN`. A1 and A3 are not fixed in this audit
(audit scope; fix needs the chosen backend's semantics).

## F. Action ownership

| Work | Owner |
|---|---|
| A3 error mapping; pin v2 parser + HWM interface; verifier service skeleton | repository code |
| `eea-production` environment, required reviewers, branch policy, ruleset review | repository administrator |
| Verifier host, durable ledger store, HWM store, backups with rollback detection | infrastructure administrator |
| Pin authority key, authorizer key, rotation/revocation, two-person approval | security / key custodian |
| KMS/HSM key (non-exportable Ed25519), IAM policy, workload identity, audit logs | cloud/KMS provider |
| Runner attestation issuer, TPM/CVM quotes, runner identity | hardware / attestation provider |

No secret was requested or handled. Credentials must go through the provider's console/IAM, never chat.

## G. Final status

| Component | IMPLEMENTED | TESTED | INFRASTRUCTURE_VERIFIED | Status |
|---|---|---|---|---|
| Trust pin + HWM | v1 yes / HWM no | v1 yes | no | UNKNOWN |
| Durable nonce ledger | local yes | yes | no | UNKNOWN |
| KMS/HSM signer + authorization | yes | test double | no | UNKNOWN |
| Runner attestation authority | contract yes | yes | no | UNKNOWN |
| TPM/CVM | no | no | no | NOT_RUN (NOT_AVAILABLE) |
| Production run | — | — | — | NOT_RUN |

**Overall: `BLOCKED`** — every component lacks real infrastructure. Production remains `UNKNOWN`.

## H. Remediation update (A1–A5)

See `docs/F7_EEA_NONCE_LEDGER_REMEDIATION.md`.

| ID | Change | Status |
|---|---|---|
| A1 | hash-chained ledger + `HighWaterMark` contract; production requires `rollback_protected` | code + tests; no independent mark backend → production `UNKNOWN` |
| A2 | verifier service design | `NOT_IMPLEMENTED` |
| A3 | all ledger I/O → `LedgerError`; verifier returns a verdict; signer refuses | closed in code (tested) |
| A4 | requires a distinct trust administrator / custodian | `BLOCKED` |
| A5 | `trust_pin/v2` + `verify_v2`; production verifier refuses non-v2 pins | code + tests; no pin authority, not wired into `load` → production `UNKNOWN` |

Overall remains **`BLOCKED`** for production; production status **`UNKNOWN`**.

## I. Re-audit at `b348ab2` (A2/A4/A5 against the rewritten code)

`b348ab2` (pushed by the repository owner) replaced the hash-chained ledger with one content-checked file
per nonce and `trust_pin.verify_v2` with `parse_v2` + `FileHighWaterMark`. Findings below are from the new
code; details and the CI root cause are in `docs/F7_EEA_SECURITY_REMEDIATION.md` (follow-up section).

### Flow (current)

`Authorization (signer ledgers) → evidence nonce consume (NonceLedger, local dir, flock + O_EXCL link) →
[no HWM for nonces] → verify(): pin v2 gate, baseline, runner statement, replay checks → consume → Verdict`

| Question | Answer (evidence) |
|---|---|
| Where does the verifier run / who owns the ledger? | Nowhere defined: `verify()` is a library; no service or entrypoint constructs the verifier ledger (`grep NonceLedger(` in `core/`, `scripts/`: Supervisor statement ledger only) |
| Ledger backend | local directory, one file per nonce, content `{"nonce","digest"}` checked → corruption/symlink `BLOCKED`, I/O `UNKNOWN` |
| Two verifiers, same nonce | one winner (flock + `link()`; `test_a1_concurrent_processes_exactly_one_winner`, 96 consumers) — same host/filesystem only |
| Ledger rollback / deletion / restore | **undetectable locally** (`test_a1_local_limit_...`); production refuses the ledger because `rollback_protected = False` (R1 fix) |
| Ledger and HWM rolled back together | no nonce HWM exists; pin HWM is `FileHighWaterMark` on the verifier host → restored together → `independent = False` → production refuses it |
| HWM unavailable | pin: `HwmError(UNKNOWN)`; nonce: n/a |
| Uncertain commit | local `link()` is the commit point; storage errors → `UNKNOWN`; no remote backend to be uncertain about |

### Component status

| Component | Status |
|---|---|
| Verifier service | NOT_IMPLEMENTED |
| Durable nonce ledger | IMPLEMENTED (local) / TESTED / not INFRASTRUCTURE_VERIFIED; not rollback-resistant |
| Independent HWM | NOT_IMPLEMENTED (only `FileHighWaterMark`, not independent; `IndependentHwmDouble` is a test double) |
| Independent trust administrator | BLOCKED (single personal owner/admin; no separate custodian) |
| Trust pin v2 integration | NOT_INTEGRATED (verifier refuses non-v2 / non-independent pins; Supervisor `load()` has no authority keys or HWM; no production entrypoint supplies them) |
| KMS/HSM | NOT_AVAILABLE |
| Infrastructure attestation authority | NOT_AVAILABLE |
| TPM/CVM evidence | NOT_AVAILABLE |

### A4 threat model (single account controls repository and trust configuration)

That account can: change `eea/trust_anchors.json` via PR (ruleset requires a PR and checks, but it is the
only approver), set environment variables/secrets, edit rulesets, and — if it held the pin authority key —
sign a v2 pin and revocation. Therefore no pin it provides can be an independent trust anchor. Minimum
model: pin authority key in KMS/HSM under a custodian who is not a repository admin; two-person approval
for pin signing, rotation and revocation; authority public key delivered to the verifier out of band;
append-only audit of every pin; recovery = custodian-signed revocation with higher sequence plus HWM
re-seed. Code enforces only the cryptographic part (unknown key → UNKNOWN, bad signature → BLOCKED;
`test_a4_*`); independence and approvals cannot be tested in code. **A4 = BLOCKED.**

### A5 checks

| Requirement | Result |
|---|---|
| Production refuses v1 | yes (R1 fix; `test_r1_production_refuses_v1_pin`) |
| v2 cannot be bypassed | verifier gate yes; a caller can still hand `verify()` any `TrustPin` object it constructs (library API; needs the service boundary of A2) |
| No fallback when v2 fails | `load()` routes v2 schema to `parse_v2`; with no keys → UNKNOWN, no v1 retry; `require_v2` refuses v1 |
| HWM unavailable → UNKNOWN | yes |
| Rollback / equivocation → BLOCKED | yes (with a mark) |
| Bad signature → BLOCKED; unknown authority → UNKNOWN | yes |
| Previous-pin digest | **not in the b348ab2 schema** (rotation chaining relies on sequence + HWM only) — gap, not exploitable without the authority key |
| Revocation | `revoked_anchors` inside the new pin only; an old unexpired pin is stopped only by the HWM (no separate signed revocation list) — gap |
| Test double reachable in production | no (`test_r1_no_test_double_reachable_from_core`) |

Overall: **BLOCKED** for production; production **UNKNOWN**.

## J. Status at the follow-up of `88d7e94`

### Production path (traced)

`scripts/eea_supervisor.py → supervisor.run → trust_pin.load(env, repository_id, candidate_roots)` (no
authority keys, no mark, no revocation list) → v2 pin: `parse_v2` with `{}` → UNKNOWN; v1 pin naming
`eea-production` → **execution refused (R2)** → no evidence. Verifier: `verify(production=True)` is a
library with no production caller; it requires `production_pin_ok(pin)` and `nonce_ledger.rollback_protected`.
No fallback from v2 to v1 exists in `load()` or `verify()`. Result: production always UNKNOWN.

### Matrix

| Item | IMPLEMENTED | TESTED | INTEGRATED | INFRASTRUCTURE_VERIFIED | PRODUCTION_READY |
|---|---|---|---|---|---|
| Pin v2 (signature, sequence, previous digest, env) | yes | yes | verifier + Supervisor gate | no | no |
| Signed revocation list | yes | yes | verifier gate | no | no |
| Pin provenance (parse_v2 only) | yes | yes | verifier + Supervisor | n/a | no |
| Pin high-water mark | `FileHighWaterMark` (not independent) | yes | via `parse_v2` | no | no |
| Nonce ledger | local dir (not rollback-protected) | yes | verifier gate refuses it | no | no |
| Verifier service | no | no | no | no | no |
| Trust administrator | no | — | — | no (BLOCKED) | no |
| KMS/HSM signer | interfaces | test doubles | no | no | no |
| Runner attestation authority | contract | yes | verifier | no | no |
| TPM/CVM | no | no | no | NOT_AVAILABLE | no |

### A2 service contract (no vendor chosen)

| Property | Requirement |
|---|---|
| Runtime / identity | dedicated verifier service outside CI runners; its own workload identity; no repository or runner identity can write its state |
| Atomicity | nonce consume = single conditional insert (unique key) in the ledger backend |
| Durability | ack only after the backend confirms a durable commit; unknown outcome → UNKNOWN, no blind retry |
| Concurrency | backend uniqueness constraint, not process locks; multiple verifier instances safe |
| Integrity | entries content-addressed/signed; tamper → BLOCKED |
| Rollback resistance | ledger head (count, digest) checkpointed into the independent mark; head behind mark → BLOCKED |
| Independence | mark in a separate trust domain (different account/credentials/operator), so ledger and mark cannot be restored together by one actor |
| Crash recovery | head exactly one ahead of mark → roll forward; more → BLOCKED |
| Backup/restore | restore only with custodian-approved mark reconciliation; otherwise verifier BLOCKED by design |
| Access control | verifier: ledger RW, mark CAS; operators: read; custodian: mark seed/reconcile; no candidate path |
| Audit / monitoring | every consume, mark change and restore logged append-only; alerts on BLOCKED rollback, CAS loss, UNKNOWN rate |
| Owner | infrastructure administrator (service, ledger); security custodian (mark, pin authority) |

### A4 (unchanged) — BLOCKED

Single personal account is owner and admin. Required: custodian ≠ repository admin, pin/revocation keys in
KMS/HSM under that custodian, two-person approval for pin and revocation signing, out-of-band delivery of
the authority public key to the verifier, append-only audit, documented emergency recovery.

### External owners (not code work)

| Dependency | Owner |
|---|---|
| Verifier service, ledger backend | infrastructure administrator |
| Independent mark, pin authority key, revocation process | security / key custodian (≠ repo admin) |
| Evidence signing key (KMS/HSM), authorizer key | security custodian + cloud/KMS provider |
| Runner attestation issuer, TPM/CVM | hardware / attestation provider |
| `eea-production` environment reviewers | repository administrator + custodian |

Production: **UNKNOWN**. Overall: **BLOCKED** (infrastructure), code-side gaps found in this pass: CLOSED.
