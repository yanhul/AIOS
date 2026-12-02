# Independent security audit — Round 4 re-audit

- Audited commit: `8e303865540bc05155509febc70a0000c75a73bf`
- Audited tree:   `50d3bc7c7f2d6e55eb6706e1d8da9c6131f25ccc` (verified with `git rev-parse HEAD HEAD^{tree}` before work began)
- Comparison base: `c82561eadefc8db6b7ab4bacb37d54ddb3c7d61c` (`git diff c82561e..HEAD`: 15 files, +2039/-212)
- Environment: Linux container (kernel 6.18.44-fc, x86_64), Ubuntu 24.04.5, root, cgroups v1, Python 3.13.18 (`/usr/local/bin/python3.13`), pytest 9.1.1, git 2.43.0. Non-root runs used `setpriv --reuid=65534 --regid=65534 --clear-groups`.
- Checkout not modified: `git status --porcelain --untracked-files=all` was empty at the end, and HEAD was unchanged. All scripts are in `/home/claude/r4/audit/work/`.

## Commands run (exit codes)

| # | Command | Exit |
|---|---------|------|
| 1 | `git rev-parse HEAD HEAD^{tree}`; `git diff --stat c82561e..HEAD` | 0 |
| 2 | `python3 -I work/h1_bind_symlink_escape.py /home/claude/audit-8e30386` | 1 (VULNERABLE) |
| 3 | same against `git archive c82561e` extract (work/base-c82561e) | VULNERABLE (pre-existing) |
| 4 | `python3 -I work/h2_host_mode_bypass_matrix.py /home/claude/audit-8e30386` | 0 (NO-BYPASS, 21 cases) |
| 5 | `python3 -I work/h3_signer_site_injection.py /home/claude/audit-8e30386` (65534 plants) | 0 (NOT-REPRODUCED: site-packages not writable here) |
| 6 | `python3 -I work/h3_signer_site_injection.py /home/claude/audit-8e30386 --root-plant` | 1 (VULNERABLE: shadow `core` package ran as signer) |
| 7 | `python3 -I work/h4_bind_parent_dac_bypass.py /home/claude/audit-8e30386` (+ against c82561e) | 1 / VULNERABLE (pre-existing) |
| 8 | `python3 -I work/h5_policy_code_root_downgrade.py /home/claude/audit-8e30386 work/base-c82561e` | 1 (DOWNGRADE-ACCEPTED) |
| 9 | git-config exec probe: signer's exact `git rev-parse`/`ls-tree` invocations on a repo with `core.fsmonitor`/`core.pager` | no execution |
| 10 | `python3 -I scripts/f7_evidence.py verify .../bound-8e30386/manifest.json --repo /home/claude/audit-8e30386` | 0 (BOUND, 9 runs) |
| 11 | `python3 -I scripts/f7_evidence.py verify .../bound-8e30386/nonroot/manifest.json --repo ...` | 0 (BOUND, result FAIL) |
| 12 | as 65534: `python3 -m pytest -q -p no:cacheprovider tests/test_f7_host_mode_policy.py tests/test_f7_02_run_isolation.py tests/test_f7_mutation_aggregation.py` | 1 (1 failed, 47 passed, 72 skipped) |
| 13 | root, checkout: `pytest ...::test_concurrent_real_signing_keeps_each_runs_identity` | 0 (2 passed, 3.2 s) |
| 14 | `work/f3_adversarial.sh <go-w copy of HEAD>` | orig 3x pass; mutA 2 failed; mutC 1F/1P, 2P, 1F/1P |
| 15 | `python3 -I -B work/m_mutation_aggregation_adversarial.py /home/claude/audit-8e30386 work/m_evidence` | 1 (all 15 negatives non-PASS; forged doc PASS + BOUND) |
| 16 | `scripts/f7_runtime_mutation.py` in a `git archive` copy (not a git repo) | 1 (CONTROL_FAIL 2 failed -> 60 NOT_RUN, aggregate FAIL) |
| 17 | in a `git clone` at 8e30386: `f7_evidence.py run --kind mutation -- python3 scripts/f7_runtime_mutation.py` | 0 (PASS, 60/60 killed, control 206 passed) |
| 18 | `f7_evidence.py verify work/rerun-evidence/manifest.json --repo /home/claude/audit-8e30386` | 0 (BOUND/PASS) |
| 19 | root, clone: `pytest -q tests/test_f7_host_mode_policy.py tests/test_f7_02_run_isolation.py tests/test_f7_mutation_aggregation.py` | 0 (120 passed) |

## Findings

### R4-H1 — P1 — Root supervisor follows symlinks in sandbox `ro_binds` destinations: it creates and truncates host files and creates host directories as root (pre-existing)
- Location: `core/sandbox_supervisor.py:382-389` (`_build_root`: `target = root + dst`; `os.makedirs(target)` / `open(target, "w")`, run as root before `pivot_root`). Validation at `:132-135` rejects only `..`, `/`, `/scratch` and `/dev`.
- Preconditions: the attacker can start the supervisor as root with a sandbox config. This is the trust boundary that Round 3 finding 1 is about. A non-root runner reaches it through `sudo -n` (`worker_sandbox.priv_prefix`) and gets a valid lease from the same sudo'd `core/run_isolation.py --lease/--consume`. Candidate or worker code cannot reach it: workers have no sudo binary and no_new_privs.
- Reproducer: `python3 -I /home/claude/r4/audit/work/h1_bind_symlink_escape.py /home/claude/audit-8e30386`. Bind 1 is an attacker directory containing `esc -> /victim/dir`. Binds 2-4 use destinations `/a/esc/target`, `/a/esc/created_by_root` and `/a/esc/newdir/sub`.
- Observed: the supervisor reported `ok: true`. Host file `victim/target` was truncated to 0 bytes, `victim/created_by_root` was created with uid 0, and `victim/newdir/sub` was created on the host. Behaviour is identical at c82561e.
- Closure: resolve each destination with `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH)` (or an fd walk with O_NOFOLLOW) inside the new tmpfs root. Alternatively, reject destinations that are nested under another bind, and create mount points only on the tmpfs. Add a regression test that this reproducer fails.

### R4-H2 — P2 — Sandbox `ro_binds` bypass parent-directory DAC (pre-existing)
- Location: `core/sandbox_supervisor.py:382-390`, where root bind-mounts any caller-chosen `src`.
- Preconditions: same as H1.
- Reproducer: `python3 -I work/h4_bind_parent_dac_bypass.py /home/claude/audit-8e30386`
- Observed: uid 65534 got `Permission denied` on a 0644 file inside a 0700 root directory. The leased worker read it through the bind (`H4-SECRET-BEHIND-0700-DIR`), and the status was `ok: true`. The sandbox therefore acts as a reader for any host file that only its parent directory protects.
- Closure: allowlist bind sources (runtime paths, the candidate tree, the stub) inside the supervisor. Alternatively, open the source as the worker UID, or check every ancestor for search permission by the worker UID.

### R4-H3 — P2 — The signer that actually runs is not the policy-verified code: `sys.path.append(code_root)` puts code_root last, and the interpreter's import path is unchecked
- Location: `core/sandbox_supervisor.py:159` (`SIGNER_ENTRY`) and `:246` (only `<code_root>/core` is tree-checked; stdlib, site-packages, `.pth` files and third-party imports such as `cryptography` are not).
- Preconditions: a `core` top-level package, or a `.pth` file, in any `sys.path` directory of the policy interpreter. Examples are a root `pip install` of a package that ships top-level `core`, or a writable site directory. Here `/usr/local/lib/python3.13/site-packages` is a symlink to a 0755 directory, so non-root planting is NOT reproduced.
- Reproducer: `python3 -I work/h3_signer_site_injection.py /home/claude/audit-8e30386 --root-plant`
- Observed: the supervisor status was `ok: true`. The reply `{"attestation": "FORGED-BY-SHADOW", "uid": 64999}` came from a shadow `core/attestation_signer.py` in site-packages, not from the verified tree.
- Closure: use `sys.path.insert(0, code_root)` or run with `-S` plus an explicit path. Verify the trust of every `sys.path` entry the signer imports from, or reject a policy whose interpreter path contains `core` / `.pth` outside code_root. Add a regression test with a shadow package.

### R4-H4 — P2 — The signer policy is not operator-exclusive: the sudo-capable runner can install or remove it and choose code_root, which allows downgrade to an older signer
- Location: `scripts/install_signer_host_policy.py:26-60` (any `--code-root`, any non-root non-lease uid). `tests/conftest.py:57-80` auto-installs a policy for the current checkout whenever root or passwordless sudo is available. `remove` lets the runner delete an operator policy.
- Preconditions: the runner may sudo the installer (the conftest design requires this for non-root test sessions). An older root-owned, non-writable checkout exists.
- Reproducer: `python3 -I work/h5_policy_code_root_downgrade.py /home/claude/audit-8e30386 <old-root>`
- Observed: with `code_root` set to the c82561e tree, host mode ran that tree's signer (`ok: true`).
- Closure: keep the policy installer out of the runner's sudo rules (operator only). Pin code_root and the interpreter by digest, or require code_root to equal the supervisor's own tree. Tests must not auto-install a system policy.

### R4-M1 — P2 — `f7_evidence verify` reports mutation PASS for a run that never executed any mutant
- Location: `scripts/f7_evidence.py:230-245` and `:275`. The recorded `command` is not checked against kind or runner, and `kind` is chosen by the manifest. In `scripts/f7_mutation_result.py:108-124`, mutant `tests` are not compared with the plan's per-mutant tests and may be `[]`; control `tests` are not compared with the plan targets.
- Reproducer: `python3 -I -B work/m_mutation_aggregation_adversarial.py /home/claude/audit-8e30386 work/m_evidence`
- Observed:
  - `run --kind mutation -- python3 -c "print(<forged doc>)"` then `verify` gives `BOUND`, result `PASS`, exit 0.
  - `--label mutation --kind command -- true` also gives `BOUND`/`PASS`.
  - All 15 fail-closed negatives give UNKNOWN: missing, duplicate, unknown status, survivor marked killed, inflated counts, flipped aggregate, failed control, missing tools, extra key, error counted as a kill, bool exit code, runner-exit mismatch, no block, two blocks, empty plan.
- Closure: for `kind=mutation`, require `command == [python, <runner>]` with the runner from the committed plan. Require each mutant's `tests` to equal the plan's, and control `tests` to equal the plan targets. Have verify print the command beside the result. Authenticity still needs a re-run (the tool's docstring says this).

### R4-F1 — P3 — F3 test: refusal before launch hangs ≥120 s; real-process overlap is not asserted; no mutant targets it
- Location: `tests/test_f7_02_run_isolation.py:947-963`. If `spawn_signer` returns a refusal (for example, an untrusted policy) without calling `run_sandboxed`, `first_invoked` is never set, and `:958` waits 120 s before failing. This was observed: about 4 min per run in a group-writable copy. The barrier at `:936` orders the wrapper calls, not the signer processes, so the processes may not actually overlap. `scripts/f7_runtime_mutation.py` has no mutant targeting this test.
- Reproducer: `work/f3_adversarial.sh <copy>`. mutA (the orchestrator returns a shared cached reply) gives 2 failed. mutC (hold removed) fails nondeterministically, which shows the reversed-order assertion is load-bearing.
- Closure: set `first_invoked` when `sign()` returns without a launch, and assert that `"attestation"` is in the reply before the wait. Optionally assert overlap via the supervisor status. Add mutA to the mutation plan.

### R4-N1 — P3 — Non-root behaviour: suite fails, and host-mode/supervisor coverage is skipped
- `tests/test_f7_02_run_isolation.py:254` `test_allocated_ids_are_unused_and_distinct` fails as uid 65534 (`UID leases require root`; no skip guard). 72 of 120 tests in the three Round-4 files skip, including all 17 host-mode policy tests. Reproduced (command 12), and it matches `bound-8e30386/nonroot` (result FAIL).

### R4-O1 — observation (P3) — leaked cgroups predate this audit
`/sys/fs/cgroup/{cpu,memory,pids}/aios-sandbox-b8accd5f…` (22:17) and `…ff64f47b…` (21:58) were present and empty, and are probably left over from the producer's runs. They were left untouched. One leak created during this audit (22:54) was removed.

## Verdicts

| Area | Verdict | Basis |
|------|---------|-------|
| Host mode (Round 3 #1: host-mode launcher closure) | PASS for the narrow claim; FAIL for the overall area | All 21 direct host-mode bypasses were refused before execution (H2). But the privileged supervisor can still be abused through sandbox mode (H1 root file write, H2 DAC bypass). The executed signer is not bound to the verified tree (H3). The policy is runner-controllable (H4). |
| Mutation aggregation (Round 3 #2) | PASS (parser/assessor fail-closed); FAIL (verify binding of what produced the document, M1) | |
| F3 test (Round 3 #3) | PASS | Deterministic and non-vacuous (mutA killed; mutC shows the order assertion matters). P3 caveats in F1. |
| Evidence binding/provenance | FAIL | Integrity and consistency checks work (BOUND). Command/kind are not bound (M1). Authenticity is not established by verify. |
| Non-root behaviour | FAIL | N1 |

## Authenticity statement
`f7_evidence verify` proves only internal consistency and binding to commit 8e30386; it does not authenticate the results (see M1). I independently re-ran:
- the mutation runner in a fresh git clone at 8e30386: PASS, 60/60 killed, control 206 passed (matches `bound-8e30386/mutation.log`);
- the three Round-4 test files as root (120 passed) and as 65534 (1 failed / 47 passed / 72 skipped, matching `nonroot`);
- the F3 test (3x pass).

I did not re-run `full_suite`, `f7_all`, `inventory_check` or `test_audit_gate`; those results remain unauthenticated.

## Cleanup
- The temporary policy was removed after each script. `/etc/aios/signer-host-policy.json` is absent (directory empty). A killed background run had once left a conftest policy; it was removed.
- 602 lease files created at or after 22:28:00 were deleted from `/var/lib/aios/uid-leases`. Files that existed before are untouched; the directory mtime changed.
- My leaked cgroup was removed. The site-packages plants and the `/tmp` markers were removed. The clones and copies under `work/` were deleted.
