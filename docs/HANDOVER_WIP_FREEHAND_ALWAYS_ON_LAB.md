# Handover: wip/aios-freehand-always-on-lab (2026-12-09)

Base: `wip/aios-freehand-always-on` @ `bc72e63`. GitLab Lab was unreachable
from the agent environment (proxy 403) and `f4ff410d` was not present on the
GitHub mirror, so work continued from `bc72e63` and is pushed to the GitHub
mirror as `wip/aios-freehand-always-on-lab`. Not merged; main untouched.

## Status

- Local execution only (Linux, CPython 3.13.18, pytest 9.1.1,
  `HARNESS_GATEWAY_CLI` = harness-gateway `ec6a2b5`):
  `python -m pytest -q -p no:cacheprovider --tb=short` -> 1114 passed,
  20 skipped, 0 failed. Baseline at `bc72e63`: 5 failed / 955 passed.
- **No CI run exists for these commits.** `ci.yml` runs only on push to main
  and on PRs into listed branches. Nothing here is a CI PASS claim.

## Commits (oldest first)

| Commit | Change |
|---|---|
| `1aec7e3` | reconcile verifies stamped fingerprints with producer canonical form (`sha256:` format drift blocked every TARGETED_THEN_FULL bundle); exact-int returncode |
| `654cbd6` | regressions; fixture no longer aliases fingerprint dicts |
| `8e9db57` | `.gitignore` for bytecode |
| `eed31ea` | `scripts/ci_failure_triage.py` (fingerprint grouping by exception + root frame) |
| `2824cdb` | timers: reject bool completion generation on replay |
| `ba3bb3e` | audit doc section 16 |
| `baf8833` / `c19933b` | exact-type attempt/fence/execution-fence checks (gateway adapter, effect_authority, runtime, repair_reconcile) + 25 tests |
| `526f41e` | `is_safe_nodeid(nodeid, test_root)` containment + symlink checks shared with selection |
| `85f846e` | triage DIAGNOSTIC_ONLY; `--run-targeted` never exits 0 |
| `ccf99b0` | audit doc section 17 |
| `be36520` | retry dispatch validates persisted fence/attempt before arithmetic; `begin_effect` exact-bool `replayed` |
| `8685171` | triage per-phase FAILED/ERROR evidence; parse-mode exit contract |
| `43b3201` | audit doc section 18 |
| `f354cb3` | ERROR phase attributed from traceback evidence; CLI invalid input exit 21/13 |
| `d163318` | audit doc section 19 |
| `40afd32` | summary/traceback match requires equality unless pytest-truncated (`...`) |

## Triage exit contract (`scripts/ci_failure_triage.py`)

| Mode / input | Exit |
|---|---|
| parse, no `--pytest-exit-code` | 20 |
| parse, `--pytest-exit-code N` (N != 0) | N |
| parse, code 0 and log has no failures/anomalies | 0 (pytest's own 0) |
| parse, code 0 but log shows failures/UNKNOWN | 21 |
| parse, invalid input (args, code value, unreadable log, unwritable output) | 21 |
| `--run-targeted`: PASS / FAIL / no targets / invalid / timeout | 10 / 11 / 12 / 13 / 14 |
| `--help` | 20 (13 with `--run-targeted`) |

Output is DIAGNOSTIC_ONLY (`final_verdict: false`, `full_suite_required:
true`). Targeted PASS is never terminal; the full suite remains mandatory.

## Review history

Independent review (ChatGPT) over rounds 2-5; round 5 finding (untruncated
prefix match) fixed in `40afd32`. Round 5 result not yet re-reviewed.

## BLOCKED (do not mark resolved without independent evidence)

| Item | Evidence required to close |
|---|---|
| CI for this branch | Real pipeline run on these commits (PR into main or dispatch) with run id and job logs |
| Targeted runner end to end | autonomous-repair run producing `TARGETED_THEN_FULL` -> `RECONCILED`, run id recorded |
| F7 trust anchor / key custody | HMAC/Ed25519 keys in KMS/HSM + external append-only high-water anchor + independent review |
| FreeHand sandbox | Pinned FreeHand revision + runner logs proving uid nobody, netns deny, PID namespace, independently verified |
| Always-on lifecycle | Scheduler/wake loop, timer-to-worker dispatch, outbox: not implemented |

## Known limitations

- Triage groups `pytest.raises` message mismatches by the test frame, not by
  the underlying raise site (the actual message is recorded per evidence item).
- `int(current["attempt"])` in effect_authority runs only after
  `_validate_persisted_effect`; left as is.

## Apply elsewhere

```
git fetch <remote> wip/aios-freehand-always-on-lab
# or from the bundle:
git fetch aios-lab-fixes-v5.bundle HEAD && git merge --ff-only FETCH_HEAD   # on top of bc72e63
```
