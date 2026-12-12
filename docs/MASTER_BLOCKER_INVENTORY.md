# AIOS Master Blocker Inventory

**Snapshot:** 2026-12-10  
**Repository:** yanhul/AIOS  
**Baseline inspected:** main = 665e73a1c4a9a8c283d28becd0a15adc6efd0f17

> Evidence-indexed snapshot. A fix on an unmerged or stacked PR is not closed on main. Green CI is not proof of an untested capability. Items without fresh evidence remain UNKNOWN/BLOCKED.

## Executive count

| Class | Count | Meaning |
|---|---:|---|
| Confirmed unresolved blockers | 8 | Explicitly open/blocked in GitHub issue/PR evidence; deduplicated by root-cause group |
| Deferred functional integrations | 2 | KiCad and PCB-EDA; intentionally parked by owner direction |
| Audit unknowns requiring fresh verification | 3 | Not confirmed defects; cannot be marked PASS or CLOSED |
| Newly closed by this inventory | 0 | Documentation-only change; no runtime code or blocker state changed |

Do not add these classes into one defect total. The 8 confirmed blockers are the active remediation queue; 2 are deliberately deferred; 3 are verification tasks, not reproduced defects.

## A. Confirmed unresolved blockers

| ID | Priority | Root cause / blocker | Evidence | Close criteria | Status |
|---|---|---|---|---|---|
| AIOS-B01 | P0 | No independent retry-authority issuer. Signing authority must be separated from AIOS runtime, agents, TRY and subprocesses. | [Issue #121](https://github.com/yanhul/AIOS/issues/121); [PR #178](https://github.com/yanhul/AIOS/pull/178) says signer service/queue is not included and no keys were provisioned. | Separate issuer trust domain; signed authorization binds effect/contract/permit/policy/actor/attempt/expiry/nonce; adversarial replay/forgery tests; runtime/verifiers hold no signing secret. | BLOCKED |
| AIOS-B02 | P0 | TRY durable-state lineage is inconsistent and authority-store live E2E is unproven. | [Issue #121](https://github.com/yanhul/AIOS/issues/121) records differing checkpoint sequence and candidate hashes; authenticated issuance/readback and restart recovery are unchecked. | Re-read immutable records; signed reconciliation report; receipt-backed resolution; prove issuer → authorization → immutable readback → mutation → receipt → crash/restart against exact SHAs. TRY remains paused. | BLOCKED |
| AIOS-B03 | P1 | Receipt/store trust is not closed on main. PR #184 branch implements per-store identity binding, receipt-consumption ledger, replay rejection and read-boundary receipt/evidence revalidation; still unmerged and exact-head CI fails for unrelated F7 tests. | [PR #184](https://github.com/yanhul/AIOS/pull/184), branch `security/f3-f4-f6-f7-remediation-rebuild-20261128`, head `3c1d97698641eed8592fa95d397d47adebd0170d`; `core/authority_store.py`, `core/effect_authority.py`, `tests/test_f3_f4_receipt_consumption.py`. | Recompose onto main; pass exact-head CI; verify concurrent one-time consumption and cross-store replay tests; keep BLOCKED on main until integrated. | FIXED-UNVERIFIED on PR branch; OPEN on main |
| AIOS-B04 | P1 | L5 durability hardening is implemented in PR #184 branch: strict directory fsync errors, parent-directory fsync after mkdir/rename/unlink/rmdir, POSIX-only fail-closed behavior and crash-injection tests. Independent OS-owned trust anchor is still absent; real power-loss and non-Linux behavior remain UNKNOWN. | [PR #184](https://github.com/yanhul/AIOS/pull/184), `core/mutation.py` and `tests/test_l5_durability_adversarial.py`; latest PR CI run `46213176413` failed in F7 tests, not durability tests. | Integrate and pass exact-head CI; add independently protected anchor; obtain supported-OS and power-loss evidence. Hashes alone are not an authenticity anchor. | PARTIAL on PR branch; BLOCKED on main |
| AIOS-B05 | P1 | CI autonomous-repair permit lifecycle is not closed. | [PR #181](https://github.com/yanhul/AIOS/pull/181) lists F-05 as open and requiring owner decision. | Specify issuer/consumer lifecycle, expiry/revocation/one-time use, exact workflow/run/SHA binding; adversarial CI tests; demonstrate no apply/publish without valid permit. | OPEN |
| AIOS-B06 | P1 | F7 remains BLOCKED. PR #184 contains a trusted-runner/oracle implementation and adversarial tests, but exact-head CI exposes 3 failures where completion is INCOMPLETE despite pytest returning 0; no PASS can be promoted. PR #189 only issues Sigstore provenance and does not independently verify it. | [PR #184](https://github.com/yanhul/AIOS/pull/184), failed CI run [46213176413](https://github.com/yanhul/AIOS/actions/runs/46213176413): `test_trusted_tests_run_in_network_and_pid_sandbox_without_git_metadata`, `test_sandboxed_genuine_run_is_attested_pass`, `test_sandboxed_candidate_cannot_read_key_or_replace_oracle`; 1,044 passed, 18 skipped, 3 failed. | Reproduce and fix missing/incomplete oracle lifecycle records; rerun exact-head full CI; independently verify runner attestation and bind it to source/workflow/run/commit/test evidence. | BLOCKED |
| AIOS-B07 | P1 | Six-layer boundary hardening is not integrated and verified as one coherent mainline gate. | [PR #186](https://github.com/yanhul/AIOS/pull/186) is open and stacked on fix/f7-worker-runtime-policy, not main; its body reports 3 remaining F7 host-mode policy test failures after inventory regeneration. Five signer/issuer imports are baselined BLOCKED pending F-03/F-04 trust-model decision. [PR #181](https://github.com/yanhul/AIOS/pull/181) says F-14 checker remains report-only. | Rebase/recompose onto current main; resolve failures with evidence; decide signer/issuer ownership; make strict boundary checker required; remove unresolved baselines rather than grandfathering them. | OPEN |
| AIOS-B08 | P1 capability readiness | MiniMind capability is not available at its pinned upstream revision. | [PR #187](https://github.com/yanhul/AIOS/pull/187) says pinned jingyaogong/minimind@6fc918b lacks dataset.py and model.py; readiness receipt is BLOCKED although report-only checker job exits successfully. | Verify compatible upstream revision or revise adapter contract; real capability probe must produce valid receipt. Do not infer readiness from a green report-only job. | BLOCKED |

## B. Deferred functional integrations (not in current fix queue)

| ID | Scope | Evidence gap | Status |
|---|---|---|---|
| AIOS-D01 | KiCad | No verified real kicad-cli run against an actual KiCad project. Fake CLI probes only verify child-process environment isolation. | DEFERRED by owner; NOT COMPLETE |
| AIOS-D02 | PCB-EDA / Altium Audit Kit | No verified real Audit Kit run/receipt against the actual project. Fake kit probes only verify environment isolation. | DEFERRED by owner; NOT COMPLETE |

These are not counted in the 8 active blockers while the owner has explicitly asked to postpone them. They must not be represented as PASS.

## C. Audit unknowns (not confirmed defects)

| ID | Area | What is unknown | Required verification |
|---|---|---|---|
| AIOS-U01 | Provider signing-key boundary | Whether provider-scoped signing material is exposed beyond the intended provider process, and whether signer placement is independently protected. PR #186 proposes scoped key passing, but is not integrated into main. | Trace every provider key source and subprocess/agent environment path; prove only the intended provider receives its scoped key; test sibling-provider and untrusted-child isolation. |
| AIOS-U02 | Ground-truth / mapping corpus | Historical reports mention low mapping coverage and false negatives, but this snapshot has no fresh immutable corpus run or reconciled baseline. | Re-run same pinned corpus; publish per-class precision/recall/FN and compare to immutable prior baseline. Do not reuse historical counts as current. |
| AIOS-U03 | Full registered-workload conformance | Issue #107 still requires exact-SHA live conformance across AIOS, TRY, RX50, authority issuer and COMMIT adapter. Available records do not establish a current complete end-to-end run. | Run each workload against one immutable AIOS SHA; preserve raw receipts, source SHAs, evidence digests, authenticated readback and terminal reconciliation. Physical RX50 claims require physical evidence. |

## D. Items not counted as current blockers without revalidation

- The older resume/replay defect was addressed by merged PR #167. Production adapters still need provider-side reconciliation evidence, but the old AIOS resume_attempt implementation defect is not counted as open here.
- L4 not being an in-repository DAG engine is not automatically a defect: the current roadmap allows an external workflow substrate to own scheduling, provided AIOS retains authority/evidence control.
- Historical test-failure totals (for example, 166 failures in an earlier run) are not blocker counts. Group by root cause and exact commit before counting.
- The older 19-item audit inventory is not treated as current state without reconciliation against current PRs, issues and exact-head CI.

## E. Operating rules

1. One root cause = one blocker ID. Duplicate PRs/issues link to the same ID; they do not increase the count.
2. A PR fix is FIXED-UNVERIFIED until merged/recomposed onto the target baseline and verified on that exact SHA.
3. A green job cannot override a machine-readable BLOCKED/UNKNOWN capability or evidence receipt.
4. A blocker closes only with reproducer, root-cause fix, regression test, exact commit, required CI, and evidence satisfying its close criteria.
5. DEFERRED is not PASS. UNKNOWN is not PASS. BLOCKED is not PASS.
6. Every update records old status, new status, evidence URL, commit SHA and reviewer/owner decision.

## F. Recommended execution order

1. AIOS-B01 + AIOS-B02: independent issuer and TRY state/authority E2E (P0; keep TRY paused).
2. AIOS-B03 + AIOS-B04: receipt/store trust and L5 durability/anchor.
3. AIOS-B05 + AIOS-B06: autonomous-repair permit lifecycle and independent F7 oracle.
4. AIOS-B07: integrate six-layer hardening after trust-model decisions; remove report-only/baselined gaps.
5. AIOS-B08: MiniMind compatibility/readiness.
6. AIOS-U01/U02/U03: close verification unknowns in parallel where independent.
7. Keep AIOS-D01/D02 deferred until explicitly reactivated.


## G. Execution recheck — 2026-12-10

- PR #187 head `5786a165fe7ac36c2d0c42dab213f3ded99feba7`: P0/P1 audit workflow and full CI reported SUCCESS. This is branch evidence only; PR remains Draft/open and MiniMind capability receipt remains BLOCKED because the pinned upstream checkout lacks required files. KiCad and PCB-EDA remain DEFERRED/NOT COMPLETE.
- PR #184 head `3c1d97698641eed8592fa95d397d47adebd0170d`: latest CI run `46213176413` FAILED. Full suite: 1,044 passed, 18 skipped, 3 failed. The failures are all in F7 trusted-test completion: oracle lifecycle is reported INCOMPLETE despite subprocess return code 0. Do not treat this as PASS.
- PR #184 branch code already contains store identity and receipt-consumption ledger tests (F3/F4), plus strict directory/parent fsync and crash-injection tests (L5). These are FIXED-UNVERIFIED until exact-head CI passes and changes are integrated onto main. Independent OS-owned trust anchor and real power-loss evidence remain missing.
- Authority-store repository `yanhul/aios-authority-store` README explicitly says NOT READY / NOT VERIFIED: no issuer is provisioned and no issuance/readback/repair E2E has passed. Therefore B01/B02 remain BLOCKED; TRY stays paused.
- PR #178 documents the Ed25519 signer/verifier split but explicitly does not include a signer service/queue, provisions no keys, and does not establish deployment isolation. B01 cannot close from this PR alone.

## Source links

- [Issue #121 — independent retry issuer and authority recovery](https://github.com/yanhul/AIOS/issues/121)
- [Issue #107 — self-completing governed execution](https://github.com/yanhul/AIOS/issues/107)
- [PR #189 — F7 Sigstore provenance issuance](https://github.com/yanhul/AIOS/pull/189)
- [PR #187 — P0/P1 subprocess and path remediation](https://github.com/yanhul/AIOS/pull/187)
- [PR #186 — six-layer boundary hardening](https://github.com/yanhul/AIOS/pull/186)
- [PR #184 — F3/F4/F6/F7 and L5 hardening](https://github.com/yanhul/AIOS/pull/184)
- [PR #181 — stack audit #177–#180](https://github.com/yanhul/AIOS/pull/181)
- [PR #180 — L3/L5 identity binding and journal hardening](https://github.com/yanhul/AIOS/pull/180)
- [PR #179 — L5 durable event ledger](https://github.com/yanhul/AIOS/pull/179)
- [PR #178 — L6 Ed25519 signer/verifier split](https://github.com/yanhul/AIOS/pull/178)
- [PR #167 — resume without replay](https://github.com/yanhul/AIOS/pull/167)
- [Current roadmap](https://github.com/yanhul/AIOS/blob/main/docs/ROADMAP_CURRENT.md)