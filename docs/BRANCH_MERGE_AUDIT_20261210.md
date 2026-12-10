# AIOS Branch / PR Mergeability Audit — 2026-12-10

## Scope and method

Read-only audit of the GitHub repository branch collection and every open pull request returned by `GET /repos/yanhul/AIOS/pulls?state=open&per_page=100`. Branches were enumerated with three pages of 100. For each open PR, the GitHub pull-request metadata was inspected for `mergeable`, `mergeable_state`, base/head refs, draft state and changed-file count. Selected exact-head GitHub Actions check-runs and base/head comparisons were also inspected.

This is a mergeability/cleanup assessment, not approval to merge. GitHub's `mergeable=true` means no currently detected merge conflict; it does not mean tests, security review, required approvals, deployment evidence or functional readiness are satisfied.

## Repository snapshot

- Default branch: `main`, baseline observed: `665e73a1c4a9a8c283d28becd0a15adc6efd0f17`.
- 279 branches enumerated across 3 pages.
- 232 unique branch head SHAs; 47 branch refs are aliases sharing a head with another branch.
- 81 open PRs enumerated.
- No branch was deleted and no PR was merged by this audit.

## Immediate merge recommendations

### Candidate after normal review

- **PR #190** — documentation-only inventory. Head `ea7a5990cb4273958c0ad664d9e6ec0b58d32d53`, base `main`; GitHub reports `mergeable=true`, `mergeable_state=clean`, one changed file. Exact-head checks `full-suite`, `minimind-key-isolation`, and `minimind-capability-readiness (non-production)` all completed successfully on 2026-12-10. It is still Draft. It is the cleanest candidate to mark ready and merge after owner review. This docs PR does not close any runtime blocker.

### Technically clean, but not yet merge-ready

- **PR #187** — head `5786a165fe7ac36c2d0c42dab213f3ded99feba7`, base `main`; GitHub reports clean/mergeable. Exact-head checks passed: full-suite, Windows, P0 secret leakage + P1 authority path boundary, P1 Windows boundary, MiniMind key isolation and non-production capability-readiness. It remains Draft and requires final code/security review. The passing capability job is not proof that MiniMind is functionally ready; its capability receipt remains BLOCKED due missing pinned upstream files.
- **PRs #177 → #178 → #179 → #180** — a dependency chain, not four independent PRs to merge directly to main:
  - #177 base `main`, head `fix/l6-l3-policy-binding`.
  - #178 base #177 head `fix/l6-l3-policy-binding`, head `feat/l6-ed25519-authority`.
  - #179 base #178 head `feat/l6-ed25519-authority`, head `feat/l5-event-ledger`.
  - #180 base #179 head `feat/l5-event-ledger`, head `feat/l3-l5-identity-binding`.
  GitHub reports these PRs conflict-clean. Their recorded exact-head CI checks passed in late November, but they are stale relative to the present main and need a fresh validation run before merge. Merge only in dependency order after refreshing the chain against current main and reviewing combined behavior. #181 is a further draft audit/remediation stack based on #180; do not merge #181 independently.
- **PR #186** — clean relative to its current base, but its base is `fix/f7-worker-runtime-policy`, not main. The base branch must be reviewed/validated first; PR #186 body reports remaining F7 host-mode policy failures. Not a direct main merge.
- **PR #183** — clean relative to `security/l5-commit-oracle-tmp-lifecycle`, but stacked on a non-main base and Draft. Validate/resolve its parent chain before considering merge.

## Do not merge in current state

- **PR #184** — GitHub mergeability is conflict-clean, but `mergeable_state=blocked`; exact-head CI run `46213176413` failed with 1,044 passed, 18 skipped and 3 F7 trusted-test completion failures. Keep BLOCKED.
- **PR #189** — `mergeable_state=unstable`, Draft; it adds provenance issuance only, not independent verification. F7 remains BLOCKED.
- **PR #185** — although GitHub reports conflict-clean, its one-commit diff contains 191 files, including numerous generated `__pycache__/*.pyc` files. Do not merge this commit as-is; remove generated artifacts and regenerate/review the minimal patch.
- **PRs #173, #165, #154, #152, #148, #142, #140, #136, #135, #134, #132, #131, #128, #127, #126, #122, #120, #118, #117, #105, #101, #98, #63, #62, #61, #60, #56, #55, #54, #51, #50, #49, #32, #23, #22, #19, #18, #17, #16, #14, #13** — GitHub currently reports `mergeable=false` / `mergeable_state=dirty` (detected conflicts). Rebase/reconcile or close as superseded; do not force-merge.
- **Behind but conflict-clean PRs** (including #174, #170, #166, #164, #130, #125, #123, #119, #116, #100, #99, #53, #31, #30, #29) are not merge-ready solely from the metadata. Refresh against main and rerun required checks before deciding. Some are historical feature or test branches and may be superseded.

## Duplicate branch-head groups

These refs currently point to identical commit SHAs. This is strong evidence of redundant branch aliases, but deletion still requires checking whether each ref is referenced by an open/closed PR, workflow, release or external automation.

1. `e7e3ba1714e5d099470b8ab746fafd9ea0be726c`: `absorb/verl-strict-lineage`, `ci-baseline/e7e3ba1`.
2. `41ba258db79328ef4e745e23d4acd63a10289f04`: seven `feat/go-pro-memory-checkpoint*` aliases, four `feat/memory-record-v*` aliases, and sixteen `integration/admission-*` / `integration/cross-workload-admission*` aliases.
3. `8d497c240444571735e1316dbeb8d575e0ceb6e0`: twenty `fix/central-runner*` / `fix/central-workload-runner*` aliases.
4. `43e7a7c78267172c1841c460cc37581be6365230`: `fix/six-layer-boundary-hardening` and `wip/a3a-r5-trust-anchor`. Keep the PR source ref; inspect the WIP alias before deleting it.

## Cleanup plan

1. First decide the small merge set: #190 after review; #187 after code/security review; #177→#180 only as one refreshed dependency chain.
2. Fix #185 by removing generated bytecode and shrinking the diff before any merge decision.
3. Rebase or close the dirty/conflicting PRs; do not force merge.
4. For old Draft PRs, classify as retain (active roadmap), superseded (close PR), or archived evidence (close PR but retain branch only if needed).
5. Before deleting any branch, check all PR states (open, merged, closed), workflow references, and exact branch/head use. Delete only confirmed orphan refs, preserving the canonical branch for each shared SHA.
6. After each merge batch, rerun CI on the resulting main SHA and update the blocker inventory. A green PR check on an old head is not evidence for the new main head.

## Explicit non-actions

No merge, force-push, branch deletion, branch protection change, workflow change, production code change, deployment or external provider effect was performed.
