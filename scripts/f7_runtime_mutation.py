#!/usr/bin/env python3
"""Mutation check for the F7 runtime-audit fixes: each mutant re-introduces one root cause; the
regression tests must FAIL (killed). A mutant whose tests error at collection or do not run is
NOT counted as killed. Restores every file afterwards. Usage: f7_runtime_mutation.py [out.json]"""
import json, re, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
T = "tests/test_f7_runtime_audit.py"
T01 = "tests/test_f7_rt01_self_attestation.py"
TS = "tests/test_f7_downstream_seam.py"
SEAM = "tests/downstream_seam.py"
TC = "tests/test_f7_case_inventory.py"
SCI = "core/static_case_ids.py"
TE = "tests/test_f7_evidence_integrity.py"
EVT = "scripts/f7_evidence.py"
TI = "tests/test_f7_02_run_isolation.py"
RI = "core/run_isolation.py"
SUP = "core/sandbox_supervisor.py"
LAUNCH = "scripts/ci_repair_run_trusted_tests.py"
MUTANTS = [
    # NOTE: removing only the --no-replace-objects flag is an EQUIVALENT mutant (the env var
    # GIT_NO_REPLACE_OBJECTS=1 gives the same protection); the protections are mutated together below.
    ("F7-RT-04 replace objects honoured by verifier env", "core/blackbox_contract.py",
     '"LANG": "C", "GIT_NO_REPLACE_OBJECTS": "1"}', '"LANG": "C"}', None),  # combined below
    ("F7-RT-04 replace objects honoured by tree preparation", "core/independent_oracle.py",
     '["git", "--no-replace-objects", "-c", "safe.directory=*", "-C", repo, "archive",',
     '["git", "-c", "safe.directory=*", "-C", repo, "archive",', None),
    ("F7-RT-03 dynamic definitions not scanned", "core/blackbox_contract.py",
     "    def scan_scope(body, where):\n", "    def scan_scope(body, where):\n        return\n",
     [T + "::test_static_inventory_fails_closed_on_dynamic_collection"]),
    ("F7-RT-03 collection configuration not checked", "core/blackbox_contract.py",
     "        check_collection_config(path, files[path])  # F7-RT-03\n", "        pass\n",
     [T + "::test_collection_changing_configuration_makes_inventory_unknown"]),
    ("F7-RT-03 local unittest inheritance not resolved", "core/blackbox_contract.py",
     "    changed = True\n    while changed:", "    changed = False\n    while changed:",
     [T + "::test_unittest_subclass_through_local_alias_is_inventoried"]),
    ("F7-RT-05 only real uid checked", "core/sandbox_identity.py",
     "                        ids.update(int(x) for x in line.split()[1:5])",
     "                        ids.update(int(x) for x in line.split()[1:2] if line.startswith('Uid:'))",
     [T + "::test_identity_dedication_covers_every_credential_slot"]),
    ("F7-RT-06 leaked cgroups not detected", "core/worker_sandbox.py",
     "    residue = leaked_cgroups(config[\"run_token\"])", "    residue = []",
     [T + "::test_supervisor_sigkill_leaks_cgroup_which_is_reported_and_blocks"]),
    ("F7-RT-06 external residue ignored by cleanup", "core/run_cleanup.py",
     "                           and not self.external_residue)", "                           )",
     [T + "::test_external_residue_blocks_the_next_run", T + "::test_supervisor_sigkill_leaks_cgroup_which_is_reported_and_blocks"]),
    ("F7-RT-06 supervisor stays in the run cgroup (OOM target)", "core/sandbox_supervisor.py",
     "        for path in cg.paths:\n            _write(os.path.join(os.path.dirname(path), \"cgroup.procs\"), os.getpid())\n"
     "        if os.getpid() in cg.members():",
     "        if False:", [T + "::test_worker_memory_exhaustion_cannot_oom_kill_the_supervisor"]),
    ("F7-RT-05 dead/exiting tasks counted as identity users", "core/sandbox_identity.py",
     "_in_aios_sandbox(entry) or _dead(entry):", "_in_aios_sandbox(entry):",
     [T + "::test_identity_dedication_ignores_dead_tasks_but_not_live_ones"]),
    ("SEAM intercepts every rejection (not only F7-RT-01)", SEAM,
     "        except tte.IndependentAttestationUnavailable:\n", "        except tte.TestEvidenceUnknown:\n", [TS]),
    ("SEAM active in repair/publish environment", SEAM,
     "    if prod:\n        raise SeamRefused", "    if False:\n        raise SeamRefused", [TS]),
    ("SEAM active outside pytest", SEAM,
     'if "pytest" not in sys.modules or not os.environ.get("PYTEST_CURRENT_TEST"):', "if False:", [TS]),
    ("SEAM usable outside tests/", SEAM,
     "        Path(path).resolve().relative_to(_TESTS_DIR)", "        pass", [TS]),
    ("SEAM outcomes not labelled DOWNSTREAM_TEST_ONLY", SEAM,
     '    request.node.user_properties.append(("evidence_class", DOWNSTREAM_TEST_ONLY))', "    pass", [TS]),
    ("SEAM double install allowed", SEAM,
     '    if getattr(real, "__aios_downstream_seam__", False):', "    if False:", [TS]),
    ("F7-03 inherited test methods silently omitted", "core/blackbox_contract.py",
     '                dynamic(f"class {node.name} inherits test methods from {_base_name(b)}")',
     "                pass", [TC]),
    ("F7-03 manifest cases not compared with the derivation", "core/blackbox_contract.py",
     '        if got != d["cases"]:', "        if False:", [TC]),
    ("F7-03 manifest case status trusted", "core/blackbox_contract.py",
     '        if entry["case_status"] not in CASE_STATUSES or entry["case_status"] != d["case_status"] \\\n'
     '                or entry["unknown_reason"] != d["unknown_reason"]:',
     '        if entry["case_status"] not in CASE_STATUSES:', [TC]),
    ("F7-03 verifier ignores UNKNOWN cases", "core/trusted_test_evidence.py",
     '    if contracts["inventory"].get("unknown_cases", [None]):', "    if False:", [TC]),
    ("F7-03 import-time values guessed as argname+index", SCI,
     "    if isinstance(value, _Opaque):\n        raise CaseUnknown(",
     "    if isinstance(value, _Opaque):\n        return f\"{argname}{idx}\"\n        raise CaseUnknown(", [TC]),
    ("F7-03 mutated module-level list trusted", SCI,
     '        if isinstance(value, list) and u["mutated"]:', "        if False:", [TC]),
    ("F7-03 duplicate ids guessed", SCI,
     '    if len(set(out)) != len(out):\n        raise CaseUnknown("duplicate parameter ids',
     '    if False:\n        raise CaseUnknown("duplicate parameter ids', [TC]),
    ("EVIDENCE log SHA256 not checked", EVT,
     '            or sha256_file(log) != r["log_sha256"]:', "            or False:", [TE]),
    ("EVIDENCE tree SHA not checked", EVT,
     '    if _git(repo, "rev-parse", r["commit"] + "^{tree}").strip() != r["tree"]:', "    if False:", [TE]),
    ("EVIDENCE log header not compared with the manifest", EVT,
     "        if header.get(k) != r[k]:", "        if False:", [TE]),
    ("EVIDENCE historical manifest accepted", EVT,
     '    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:',
     "    if not isinstance(manifest, dict):", [TE]),
    ("F7-02 executions share UID 65534 again", LAUNCH,
     "                inv_uid, test_uid = _lease_ids([inv_token, test_token])",
     "                inv_uid, test_uid = _lease_ids([inv_token, test_token]); inv_uid = test_uid = 65534",
     [TI + "::test_concurrent_and_later_runs_are_isolated_from_each_other"]),
    ("F7-02 host /tmp, /var/tmp, /dev/shm, /run shared again", RI,
     'SHARED_TMP = ("/tmp", "/var/tmp", "/dev/shm", "/run")', "SHARED_TMP = ()",
     [TI + "::test_concurrent_and_later_runs_are_isolated_from_each_other"]),
    ("F7-02 runner checkout visible", LAUNCH, "        hide = _runner_paths(repo_root)", "        hide = []",
     [TI + "::test_concurrent_and_later_runs_are_isolated_from_each_other"]),
    ("F7-02 runner follows a swapped junit link", "core/trusted_test_evidence.py",
     "os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK", "os.O_RDONLY | os.O_NONBLOCK",
     [TI + "::test_runner_never_follows_a_swapped_junit_link"]),
    ("F7-02 supervisor does not verify the worker seccomp filter", SUP,
     '    if st.get("Seccomp") != ["2"]:', "    if False:",
     [TI + "::test_supervisor_reports_a_worker_without_the_keyring_filter"]),
    ("F7-02 orchestrator reuses the shared worker UID", "core/independent_oracle.py",
     "        uid = leased.pop(0) if given is None else given", "        uid = WORKER_UID",
     ["tests/test_f7_f6_independent_oracle.py::test_genuine_run_is_signed_by_separate_uid_and_every_binding_verifies"]),
    ("F1 sweep reports success although cleanup is not proven", RI,
     '        return 0 if not (res["leaked"] or res["unreadable"] or res["unverified"]) else EXIT_ISOLATION_FAILED',
     "        return 0", [TI + "::test_sweep_without_a_provable_owner_blocks_new_sandboxes"]),
    ("F1 launcher ignores a dirty sweep", LAUNCH, "            if blocked:\n                raise _SandboxBlocked(blocked)",
     "            if False:\n                raise _SandboxBlocked(blocked)",
     [TI + "::test_main_does_not_start_a_sandbox_when_the_sweep_is_not_clean"]),
    ("F1 sweeper ignores the owner lock (sweeps live runs)", RI,
     "            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))", "            pass",
     [TI + "::test_sweep_never_touches_the_cgroup_of_a_concurrently_running_execution"]),
    ("F1 cgroup without owner deleted blindly", RI,
     '        return "clean" if not _cgroup_paths(token) else "unverified"', '        return "clean"',
     [TI + "::test_sweep_without_a_provable_owner_blocks_new_sandboxes"]),
    ("F2 helper does not consume the lease", RI, "    consume_lease(cfg[\"uid\"], token)\n", "",
     [TI + "::test_helper_refuses_an_execution_whose_lease_is_missing_reused_or_foreign"]),
    ("F2 lease owner not checked", RI, '    if rec.get("owner") != owner:\n        raise IsolationError(f"UID {uid} is leased',
     '    if False:\n        raise IsolationError(f"UID {uid} is leased',
     [TI + "::test_uid_lease_lifecycle_rejects_every_unsafe_use"]),
    ("F2 lease expiry not checked", RI, '    if not isinstance(rec.get("expires"), (int, float)) or time.time() > rec["expires"]:',
     "    if False:", [TI + "::test_uid_lease_lifecycle_rejects_every_unsafe_use"]),
    ("F2 sandbox_run does not check the run's lease", "core/independent_oracle.py",
     "        if p.returncode != 0:\n            raise sid.IdentityRefusal(f\"sandbox UID",
     "        if False:\n            raise sid.IdentityRefusal(f\"sandbox UID",
     [TI + "::test_supervised_sandbox_refuses_uids_not_consumed_by_this_run"]),
    ("P1 IPC namespace shared again", LAUNCH, '"--pid", "--ipc", "--uts",', '"--pid", "--uts",',
     [TI + "::test_ipc_objects_of_one_execution_are_invisible_to_a_concurrent_one"]),
    ("P1 runner death not detected", RI, "        if any(ev & (select.POLLERR | select.POLLHUP) for _, ev in watch.poll(200)):",
     "        if watch.poll(200) and False:", [TI + "::test_runner_sigkill_terminates_the_whole_candidate_tree"]),
    ("P1 seccomp not verified from outside", RI, '    if st.get("Seccomp") != ["2"]:\n        problems.append("keyring seccomp',
     '    if False:\n        problems.append("keyring seccomp', [TI + "::test_verify_child_rejects_an_unconfined_process"]),
    ("R3 cgroup hierarchy listing errors swallowed", RI,
     '        except OSError as exc:\n            out["unreadable"].append(f"{root}: {exc.strerror}")\n            continue',
     "        except OSError:\n            continue", [TI + "::test_cgroup_discovery_errors_are_unreadable_never_clean"]),
    ("R3 existence check swallows errors", RI, "    except FileNotFoundError:\n        return False\n\n\ndef _cgroup_paths",
     "    except OSError:\n        return False\n\n\ndef _cgroup_paths",
     [TI + "::test_cgroup_discovery_errors_are_unreadable_never_clean"]),
    ("R3 unreadable process credentials skipped", RI,
     '        except OSError as exc:\n            raise IsolationError(f"cannot read credentials',
     '        except OSError as exc:\n            continue\n            raise IsolationError(f"cannot read credentials',
     [TI + "::test_uid_inventory_errors_refuse_allocation"]),
    ("R3 supervisor skips the lease check", SUP,
     '        if cfg["rootfs"] == "sandbox":\n            check_lease(', '        if False:\n            check_lease(',
     [TI + "::test_supervisor_itself_enforces_the_run_lease"]),
    ("R3 supervisor accepts a lease of another run", SUP,
     '    if not isinstance(rec, dict) or rec.get("owner") != token:', "    if not isinstance(rec, dict):",
     [TI + "::test_supervisor_itself_enforces_the_run_lease"]),
    ("F7-RT-01 self-asserted attestation accepted (seen by seam tests)", "core/trusted_test_evidence.py",
     "    raise IndependentAttestationUnavailable(\"execution attestation is self-asserted by the runner key",
     "    return dict(st)\n    raise IndependentAttestationUnavailable(\"execution attestation is self-asserted by the runner key",
     [TS]),
    ("F7-RT-01 self-asserted attestation accepted", "core/trusted_test_evidence.py",
     "    raise IndependentAttestationUnavailable(\"execution attestation is self-asserted by the runner key",
     "    return dict(st)\n    raise IndependentAttestationUnavailable(\"execution attestation is self-asserted by the runner key",
     [T01]),
]
# The two env/archive mutants are only meaningful together with the flag mutant: run them combined.
COMBINED = [("F7-02 keyring seccomp neither installed nor verified (supervisor + host-rootfs helper)",
             [(SUP, "    _install_keyring_seccomp()\n", ""), (SUP, '    if st.get("Seccomp") != ["2"]:', "    if False:"),
              (RI, "        install_keyring_seccomp(lib)  # also sets no_new_privs\n", ""),
              (RI, '    if st.get("Seccomp") != ["2"]:\n        problems.append("keyring seccomp',
               '    if False:\n        problems.append("keyring seccomp')],
             [TI + "::test_supervised_workers_with_the_same_uid_have_no_keyring_channel",
              TI + "::test_concurrent_and_later_runs_are_isolated_from_each_other"]),
            ("F7-02 host mounts left writable and the self-check removed",
             [(RI, '        if point in rw_points or "ro" in opts:', "        if True:"),
              (RI, "    if writable:\n        raise IsolationError", "    if False:\n        raise IsolationError")],
             [TI + "::test_concurrent_and_later_runs_are_isolated_from_each_other"]),
            ("F7-RT-04 all replace-object protections removed (verifier+signer+trees)",
             [("core/blackbox_contract.py", '["git", "--no-replace-objects", "-c"', '["git", "-c"'),
              ("core/blackbox_contract.py", '"LANG": "C", "GIT_NO_REPLACE_OBJECTS": "1"}', '"LANG": "C"}'),
              ("core/attestation_signer.py", '["git", "--no-replace-objects", "-c"', '["git", "-c"'),
              ("core/attestation_signer.py", '"LANG": "C", "GIT_NO_REPLACE_OBJECTS": "1"}', '"LANG": "C"}')],
             [T + "::test_replace_ref_cannot_substitute_the_base_commit"]),
            ("F7-RT-04 tree preparation honours replace objects",
             [("core/independent_oracle.py", '["git", "--no-replace-objects", "-c", "safe.directory=*", "-C", repo, "archive",',
               '["git", "-c", "safe.directory=*", "-C", repo, "archive",'),
              ("core/independent_oracle.py", '"HOME": str(work),\n           "GIT_NO_REPLACE_OBJECTS": "1"}', '"HOME": str(work)}')],
             [T + "::test_replace_ref_cannot_substitute_the_base_commit"])]


def run_tests(tests):
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rs", *tests], cwd=ROOT,
                       capture_output=True, text=True, env={"PYTHONDONTWRITEBYTECODE": "1", "PATH": "/usr/bin:/bin:/usr/local/bin"})
    tail = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr[-300:]
    m = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors?|skipped)", tail)}
    return p.returncode, tail, m


class AnchorMissing(RuntimeError):
    """A mutation anchor is absent or not unique: the mutant is stale and proves nothing."""


class RollbackIncomplete(RuntimeError):
    """At least one file could not be restored to its original bytes; the tree needs manual review."""


def rollback(state):
    """Restore the original bytes of every file this run wrote. A file whose current bytes differ from
    the bytes this run last wrote was changed by someone else: it is reported, never overwritten. Every
    file is attempted even if an earlier restore fails. Returns the list of problems (empty = clean)."""
    problems = []
    for path in reversed(state["touched"]):
        f = ROOT / path
        try:
            if path in state["expected"] and f.read_bytes() != state["expected"][path]:
                problems.append(f"{path}: changed by another writer during the mutation run; left unrestored")
                continue
            f.write_bytes(state["saved"][path])
        except Exception as exc:  # keep restoring the remaining files
            problems.append(f"{path}: restore failed: {exc!r}")
    return problems


def apply(edits):
    """Apply all edits or none. Works on bytes so line endings/encoding are restored exactly."""
    state = {"saved": {}, "expected": {}, "touched": []}
    try:
        for path, old, new in edits:
            f = ROOT / path
            data = f.read_bytes()
            state["saved"].setdefault(path, data)
            if path in state["expected"] and data != state["expected"][path]:
                raise RuntimeError(f"{path} changed by another writer during mutation")
            text = data.decode("utf-8")
            if text.count(old) != 1:
                raise AnchorMissing(f"mutation anchor not unique/absent in {path}: {old[:60]!r}")
            mutated = text.replace(old, new).encode("utf-8")
            if path not in state["touched"]:
                state["touched"].append(path)
            state["expected"].pop(path, None)  # a failed/partial write below is ours: restore unconditionally
            f.write_bytes(mutated)
            state["expected"][path] = mutated
    except BaseException as exc:
        problems = rollback(state)
        if problems:
            raise RollbackIncomplete("; ".join(problems)) from exc
        raise
    return state


def main():
    out = []
    plans = [(n, [(f, o, nw)], t) for n, f, o, nw, t in MUTANTS if t] + COMBINED
    # Unmutated control: every target test must PASS first, otherwise a "kill" proves nothing.
    targets = sorted({t for _, _, ts in plans for t in ts if (ROOT / t.split("::")[0]).exists()})
    rc, tail, m = run_tests(targets)
    out.append({"mutant": "<unmutated control>", "tests": targets, "exit_code": rc, "summary": tail,
                "result": "CONTROL_PASS" if rc == 0 and not m.get("failed") else "CONTROL_FAIL"})
    if out[0]["result"] != "CONTROL_PASS":
        print(json.dumps(out, indent=1))
        return 1
    for name, edits, tests in plans:
        if not all((ROOT / t.split("::")[0]).exists() for t in tests):
            out.append({"mutant": name, "result": "NOT_RUN", "reason": "regression test file absent at this state"})
            continue
        state = None
        try:
            state = apply(edits)
            rc, tail, m = run_tests(tests)
        except AnchorMissing as exc:  # stale mutant: a FAILURE of the mutation gate, never a pass
            out.append({"mutant": name, "result": "ANCHOR_MISSING", "reason": str(exc)})
            continue
        finally:
            problems = rollback(state) if state else []
            if problems:
                print(json.dumps(out, indent=1))
                raise RollbackIncomplete("; ".join(problems))
        ran = m.get("passed", 0) + m.get("failed", 0)
        killed = rc == 1 and m.get("failed", 0) > 0 and not m.get("error") and not m.get("errors")
        out.append({"mutant": name, "tests": tests, "exit_code": rc, "summary": tail,
                    "result": "KILLED" if killed else ("SURVIVED" if ran and rc == 0 else "NOT_COUNTED")})
    for t in {t for _, _, t in plans for t in t}:
        pass
    print(json.dumps(out, indent=1))
    return 0 if all(o["result"] in ("KILLED", "NOT_RUN", "CONTROL_PASS") for o in out) else 1


if __name__ == "__main__":
    raise SystemExit(main())
