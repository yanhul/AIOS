# AIOS-CONTRACT: Round 4 mutation-aggregation finding. The mutation aggregate is never parsed from a pytest
#                summary line. scripts/f7_mutation_result.assess recomputes every mutant status and every
#                count from raw per-mutant records, checks them against the runner's own plan and its exit
#                status, and yields PASS only when all agree; anything missing/duplicated/unknown/malformed/
#                inconsistent is UNKNOWN. scripts/f7_evidence.py (schema v2, kind=mutation) records and
#                re-verifies exactly that assessment.
# AIOS-REGRESSION: Round 3: mutation output said 53/53 killed while manifest.json said counts.failed=1 (the
#                  LAST pytest summary in the log -- the last mutant's own "1 failed" -- was taken as aggregate).
# AIOS-OWNER: security/F7 Round 4 remediation (wip/f7-round4-from-c82561e)
# AIOS-BASELINE: at c82561e, f7_evidence.parse_counts(<mutation log>) returns failed=1 for an all-killed run.
# AIOS-COVERAGE-GAP: integrity/consistency only. A party able to run code can fabricate a consistent log;
#                    authenticity needs an independent re-run (NOT ESTABLISHED here).
import copy
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import f7_mutation_result as MR  # noqa: E402
import f7_evidence as EV  # noqa: E402

PLAN = ["m-alpha", "m-beta", "m-gamma"]
PC = lambda p, f, e=0: {"passed": p, "failed": f, "skipped": 0, "errors": e}  # noqa: E731


def good_doc():
    mutants = [{"id": i, "tests": ["t.py::x"], "exit_code": 1, "pytest_counts": PC(0, 1),
                "status": "KILLED", "reason": "1 failed in 0.1s"} for i in PLAN]
    control = {"tests": ["t.py::x"], "exit_code": 0, "pytest_counts": PC(3, 0), "status": "CONTROL_PASS"}
    return {"schema": MR.SCHEMA, "tools": {"python": "3.x", "pytest": "pytest 9.1.1"}, "control": control,
            "expected_mutants": list(PLAN), "mutants": mutants, "counts": MR.derive_counts(PLAN, mutants),
            "aggregate_status": "PASS"}


def _resync(d):
    d["counts"] = MR.derive_counts(PLAN, d["mutants"])
    d["aggregate_status"] = MR.derive_aggregate(d["control"], PLAN, d["mutants"])
    return d


def test_last_pytest_summary_of_a_mutation_log_is_not_the_aggregate():
    """Regression: the Round-3 parser's answer for an all-killed log is failed=1; the assessment is PASS."""
    import f7_evidence as EV
    doc = good_doc()
    log = "\n".join([MR.BEGIN, json.dumps(doc), MR.END, "...", "==== 1 failed in 0.15s ===="])
    assert EV.parse_counts(log)["failed"] == 1  # the old (wrong) source of the aggregate
    a = MR.assess_log(log, plan_ids=PLAN, runner_exit_code=0)
    assert a["status"] == "PASS" and a["counts"] == {"expected": 3, "recorded": 3, "killed": 3, "survived": 0,
                                                     "invalid": 0}, a


def test_inner_pytest_failures_with_valid_records_pass():
    a = MR.assess(good_doc(), plan_ids=PLAN, runner_exit_code=0)
    assert a["status"] == "PASS" and not a["errors"], a


def test_control_failure_fails():
    d = good_doc()
    d["control"].update(exit_code=1, pytest_counts=PC(2, 1), status="CONTROL_FAIL")
    a = MR.assess(_resync(d), plan_ids=PLAN, runner_exit_code=1)
    assert a["status"] == "FAIL", a


def test_one_survivor_fails():
    d = good_doc()
    d["mutants"][1].update(exit_code=0, pytest_counts=PC(1, 0), status="SURVIVED")
    a = MR.assess(_resync(d), plan_ids=PLAN, runner_exit_code=1)
    assert a["status"] == "FAIL" and a["counts"]["survived"] == 1, a


@pytest.mark.parametrize("case", ["missing", "duplicate", "duplicate-consistent", "extra", "unknown-status", "malformed-record",
                                  "status-vs-raw", "counts-lie", "aggregate-lie", "exit0-inconsistent",
                                  "exit0-on-fail", "exit1-on-pass", "plan-differs", "no-tools", "schema",
                                  "not-a-dict", "anchor-missing-with-run", "control-claims-pass"])
def test_absent_or_inconsistent_evidence_is_unknown(case):
    d = good_doc()
    rc = 0
    if case == "missing":
        d["mutants"].pop()
        d["counts"] = MR.derive_counts(PLAN, d["mutants"])
    elif case == "duplicate":
        d["mutants"][2] = copy.deepcopy(d["mutants"][0])
    elif case == "duplicate-consistent":  # every plan id present, one recorded twice, counts/exit consistent
        d["mutants"].append(copy.deepcopy(d["mutants"][0]))
        _resync(d)
        rc = 1
    elif case == "extra":
        d["mutants"].append({**d["mutants"][0], "id": "m-delta"})
    elif case == "unknown-status":
        d["mutants"][0]["status"] = "PROBABLY_KILLED"
    elif case == "malformed-record":
        del d["mutants"][0]["pytest_counts"]
    elif case == "status-vs-raw":
        d["mutants"][0].update(exit_code=0, pytest_counts=PC(1, 0))  # raw says survived, status says KILLED
    elif case == "counts-lie":  # ONLY the counts lie: records, aggregate_status (FAIL) and exit status (1) agree
        d["mutants"][1].update(exit_code=0, pytest_counts=PC(1, 0), status="SURVIVED")
        _resync(d)
        d["counts"] = {**d["counts"], "killed": 3, "survived": 0}
        rc = 1
    elif case == "aggregate-lie":
        d["mutants"][1].update(exit_code=0, pytest_counts=PC(1, 0), status="SURVIVED")
        d["counts"] = MR.derive_counts(PLAN, d["mutants"])  # aggregate_status still PASS
    elif case == "exit0-inconsistent":
        d["mutants"][1].update(status="SURVIVED")  # inconsistent record, runner says 0
    elif case == "exit0-on-fail":
        d["mutants"][1].update(exit_code=0, pytest_counts=PC(1, 0), status="SURVIVED")
        _resync(d)
    elif case == "exit1-on-pass":
        rc = 1
    elif case == "plan-differs":
        d["expected_mutants"] = PLAN[:2]
    elif case == "no-tools":
        d["tools"] = {"python": "3.x"}
    elif case == "schema":
        d["schema"] = "aios.f7-mutation-result/v0"
    elif case == "not-a-dict":
        d = [d]
    elif case == "anchor-missing-with-run":
        d["mutants"][0].update(status="ANCHOR_MISSING")
    elif case == "control-claims-pass":
        d["control"].update(exit_code=1, pytest_counts=PC(2, 1))
    a = MR.assess(d, plan_ids=PLAN, runner_exit_code=rc)
    assert a["status"] == "UNKNOWN" and a["errors"], (case, a)


@pytest.mark.parametrize("text", ["no markers at all\n1 passed in 0.1s",
                                  "AIOS-MUTATION-RESULT-BEGIN\n{not json\nAIOS-MUTATION-RESULT-END",
                                  "AIOS-MUTATION-RESULT-BEGIN\n{}\nAIOS-MUTATION-RESULT-END\n"
                                  "AIOS-MUTATION-RESULT-BEGIN\n{}\nAIOS-MUTATION-RESULT-END",
                                  "AIOS-MUTATION-RESULT-END\n{}\nAIOS-MUTATION-RESULT-BEGIN"])
def test_missing_or_malformed_result_block_is_unknown(text):
    assert (MR.BEGIN, MR.END) == ("AIOS-MUTATION-RESULT-BEGIN", "AIOS-MUTATION-RESULT-END")
    a = MR.assess_log(text, plan_ids=PLAN, runner_exit_code=0)
    assert a["status"] == "UNKNOWN" and a["errors"], a


def test_assessor_exceptions_are_unknown(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("parser bug")
    doc = good_doc()
    monkeypatch.setattr(MR, "derive_counts", boom)
    a = MR.assess(doc, plan_ids=PLAN, runner_exit_code=0)
    assert a["status"] == "UNKNOWN" and "RuntimeError" in " ".join(a["errors"]), a


# ------------------------------------------------------------- end to end through the evidence tool (v2)

FAKE_RUNNER = '''import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import f7_mutation_result as MR
PLAN = ["m-alpha", "m-beta", "m-gamma"]
def plans():
    return [(n, [], ["t.py::x"]) for n in PLAN]
def plan_ids():
    return list(PLAN)
if __name__ == "__main__":
    # The document under test comes from a fixed input file: a mutation run must be exactly
    # [python, runner] (R4-M1), so nothing can be passed on the command line.
    src = json.loads(open(os.path.join(os.getcwd(), "inputs", "doc.json")).read())
    print("==== 1 passed in 0.1s ====")
    print(MR.BEGIN); print(json.dumps(src["doc"])); print(MR.END)
    print("==== 1 failed in 0.15s ====")   # an inner pytest summary printed last
    raise SystemExit(int(src["rc"]))
'''


def _git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def mrepo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "scripts" / "f7_runtime_mutation.py").write_text(FAKE_RUNNER)
    shutil.copy(ROOT / "scripts" / "f7_mutation_result.py", repo / "scripts" / "f7_mutation_result.py")
    (repo / ".gitignore").write_text("evidence/\ninputs/\n")
    (repo / "t.py").write_text("def test_x():\n    pass\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "c1")
    (repo / "inputs").mkdir()
    return repo


def _ev(repo, doc, rc, label="mutation", command=None, kind="mutation"):
    tool = ROOT / "scripts" / "f7_evidence.py"
    (repo / "inputs" / "doc.json").write_text(json.dumps({"doc": doc, "rc": rc}))
    command = command or [os.path.realpath(sys.executable), "scripts/f7_runtime_mutation.py"]
    p = subprocess.run([sys.executable, str(tool), "run", "--repo", str(repo), "--out", str(repo / "evidence"),
                        "--label", label, "--kind", kind, "--", *command], capture_output=True, text=True,
                       env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    assert p.returncode == 0, p.stderr
    m = json.loads((repo / "evidence" / "manifest.json").read_text())
    entry = [r for r in m["runs"] if r["label"] == label][0]
    v = subprocess.run([sys.executable, str(tool), "verify", str(repo / "evidence" / "manifest.json"),
                        "--repo", str(repo)], capture_output=True, text=True)
    return entry, json.loads(v.stdout)


def test_evidence_records_the_structured_aggregate_not_the_last_summary(mrepo):
    entry, out = _ev(mrepo, good_doc(), 0)
    assert entry["kind"] == "mutation" and entry["counts"] is None, entry
    assert entry["mutation"]["status"] == "PASS" and entry["mutation"]["counts"]["killed"] == 3, entry
    assert entry["tools"]["pytest"] and entry["tools"]["git"], entry
    assert out["verdict"] == "BOUND" and out["runs"][0]["result"] == "PASS", out


@pytest.mark.parametrize("case", ["exit0-inconsistent", "missing", "survivor"])
def test_evidence_never_reports_pass_for_bad_mutation_records(mrepo, case):
    d, rc = good_doc(), 0
    if case == "exit0-inconsistent":
        d["mutants"][1]["status"] = "SURVIVED"
    elif case == "missing":
        d["mutants"].pop()
        d["counts"] = MR.derive_counts(PLAN, d["mutants"])
    else:
        d["mutants"][1].update(exit_code=0, pytest_counts=PC(1, 0), status="SURVIVED")
        _resync(d)
        rc = 1
    entry, out = _ev(mrepo, d, rc)
    assert entry["mutation"]["status"] == ("FAIL" if case == "survivor" else "UNKNOWN"), entry
    assert out["runs"][0]["result"] != "PASS", out


def test_tampered_mutation_status_in_the_manifest_is_rejected(mrepo):
    d = good_doc()
    d["mutants"][1]["status"] = "SURVIVED"
    _ev(mrepo, d, 0)
    mpath = mrepo / "evidence" / "manifest.json"
    m = json.loads(mpath.read_text())
    m["runs"][0]["mutation"].update(status="PASS", errors=[])
    mpath.write_text(json.dumps(m))
    v = subprocess.run([sys.executable, str(ROOT / "scripts" / "f7_evidence.py"), "verify", str(mpath),
                        "--repo", str(mrepo)], capture_output=True, text=True)
    out = json.loads(v.stdout)
    assert v.returncode == 1 and out["verdict"] == "REJECTED", out
    assert "re-assessed" in " ".join(out["runs"][0]["errors"]), out


# ------------------------------------------------------------- R4-M1: a run must be the real runner

TOOL = ROOT / "scripts" / "f7_evidence.py"
RUNNER = "scripts/f7_runtime_mutation.py"


def _fake_python(path, marker, doc):
    """An executable named like an interpreter, controlled by the candidate: prints a consistent PASS document."""
    path.write_text("#!/bin/sh\n"
                    f"touch {str(marker)!r}\n"
                    f"echo {MR.BEGIN!r}; echo {json.dumps(doc)!r}; echo {MR.END!r}\n")
    path.chmod(0o755)
    return path


def _forged_commands(mrepo, tmp, marker):
    doc = good_doc()
    in_repo = _fake_python(mrepo / "python", marker, doc)
    tmp_py = _fake_python(tmp / "python", marker, doc)
    link = tmp / "linked" / "python3"
    link.parent.mkdir()
    link.symlink_to(os.path.realpath(sys.executable))
    real = os.path.realpath(sys.executable)
    return {
        "forged-dash-c": [real, "-c", f"print({MR.BEGIN!r}); print({json.dumps(doc)!r}); print({MR.END!r})"],
        "bare-python": ["python", RUNNER],
        "dot-slash-python": ["./python", RUNNER],
        "repo-absolute-python": [str(in_repo), RUNNER],
        "tmp-python": [str(tmp_py), RUNNER],
        "symlink-to-real-python": [str(link), RUNNER],
        "non-canonical-real-python": [os.path.join(os.path.dirname(real), ".", os.path.basename(real)), RUNNER],
    }


@pytest.mark.parametrize("case", ["forged-dash-c", "bare-python", "dot-slash-python", "repo-absolute-python",
                                  "tmp-python", "symlink-to-real-python", "non-canonical-real-python"])
def test_run_refuses_a_forged_mutation_interpreter_before_executing_it(mrepo, tmp_path, case):
    """B2: the evidence runner executes only [its own canonical interpreter, runner]. A candidate-controlled
    executable named python (./python, /tmp/python, a symlink) is refused before it can run."""
    marker = tmp_path / "forged-ran"
    command = _forged_commands(mrepo, tmp_path, marker)[case]
    (mrepo / "inputs" / "doc.json").write_text(json.dumps({"doc": good_doc(), "rc": 0}))
    p = subprocess.run([sys.executable, str(TOOL), "run", "--repo", str(mrepo), "--out", str(mrepo / "evidence"),
                        "--label", "mutation", "--kind", "mutation", "--", *command],
                       capture_output=True, text=True, cwd=str(mrepo))
    assert p.returncode != 0 and "refusing mutation run" in p.stderr, (p.returncode, p.stderr)
    assert not marker.exists(), "the forged interpreter was executed"
    assert not (mrepo / "evidence" / "manifest.json").exists()


def _swap_command(mrepo, label, command):
    """A manifest edited after the fact: command in the manifest and the log header swapped consistently and
    the log re-hashed, so only the interpreter check can tell."""
    mpath = mrepo / "evidence" / "manifest.json"
    m = json.loads(mpath.read_text())
    entry = [r for r in m["runs"] if r["label"] == label][0]
    log = mrepo / "evidence" / entry["log"]
    lines = log.read_text().splitlines()
    head = json.loads(lines[0][len(EV.HEADER):])
    head["command"] = command
    lines[0] = EV.HEADER + json.dumps(head, sort_keys=True)
    log.write_text("\n".join(lines) + "\n")
    entry["command"] = command
    entry["log_sha256"] = EV.sha256_file(log)
    mpath.write_text(json.dumps(m))
    return mpath


@pytest.mark.parametrize("case", ["bare-python", "dot-slash-python", "repo-absolute-python", "tmp-python",
                                  "symlink-to-real-python", "non-canonical-real-python"])
def test_verify_rejects_a_manifest_naming_a_forged_interpreter(mrepo, tmp_path, case):
    """B2: verification does not accept an executable by its basename. The old check accepted all of these
    because their basename matches python[X[.Y]][.exe]."""
    command = _forged_commands(mrepo, tmp_path, tmp_path / "unused")[case]
    assert EV.re.fullmatch(r"python(\d+(\.\d+)?)?(\.exe)?", os.path.basename(command[0]))  # old check: accepted
    _ev(mrepo, good_doc(), 0)
    mpath = _swap_command(mrepo, "mutation", command)
    v = subprocess.run([sys.executable, str(TOOL), "verify", str(mpath), "--repo", str(mrepo)],
                       capture_output=True, text=True)
    out = json.loads(v.stdout)
    assert v.returncode == 1 and out["verdict"] == "REJECTED" and out["runs"][0]["result"] is None, out
    assert any("interpreter" in e for e in out["runs"][0]["errors"]), out


def test_verify_accepts_only_interpreters_the_runner_trusts(mrepo, tmp_path):
    """An interpreter recorded by another runner is accepted only if this verifier is told to trust that exact
    canonical path; the default trusted set is the verifier's own interpreter."""
    _ev(mrepo, good_doc(), 0)
    other = tmp_path / "opt" / "py" / "bin" / "python3.99"
    other.parent.mkdir(parents=True)
    other.write_text("")
    mpath = _swap_command(mrepo, "mutation", [str(other), RUNNER])
    base = [sys.executable, str(TOOL), "verify", str(mpath), "--repo", str(mrepo)]
    out = json.loads(subprocess.run(base, capture_output=True, text=True).stdout)
    assert out["verdict"] == "REJECTED" and "not one this runner trusts" in " ".join(out["runs"][0]["errors"])
    ok = subprocess.run(base + ["--trusted-python", str(other)], capture_output=True, text=True)
    assert json.loads(ok.stdout)["verdict"] == "BOUND", ok.stdout
    bad = subprocess.run(base + ["--trusted-python", "python3"], capture_output=True, text=True)
    assert bad.returncode != 0 and "canonical absolute path" in bad.stderr


def test_mutation_command_must_be_interpreter_and_runner_only():
    real = os.path.realpath(sys.executable)
    trusted = frozenset({real})
    assert EV.mutation_command_errors([real, RUNNER], RUNNER, repo="/nonexistent-repo", trusted=trusted) == []
    for cmd in ([real, "-c", "x"], [real, RUNNER, "--extra"], [real, "scripts/other.py"], [real]):
        assert EV.mutation_command_errors(cmd, RUNNER, repo="/nonexistent-repo", trusted=trusted), cmd


def test_command_kind_labelled_mutation_is_rejected(mrepo):
    entry, out = _ev(mrepo, good_doc(), 0, kind="command", command=["true"])
    assert out["verdict"] == "REJECTED" and out["runs"][0]["result"] is None, out


@pytest.mark.parametrize("case", ["mutant-tests-empty", "mutant-tests-changed", "control-tests-changed"])
def test_records_whose_tests_differ_from_the_plan_are_unknown(mrepo, case):
    d = good_doc()
    if case == "mutant-tests-empty":
        d["mutants"][0]["tests"] = []
    elif case == "mutant-tests-changed":
        d["mutants"][2]["tests"] = ["t.py::other"]
    else:
        d["control"]["tests"] = ["t.py::x", "t.py::extra"]
    entry, out = _ev(mrepo, d, 0)
    assert entry["mutation"]["status"] == "UNKNOWN", entry
    assert out["runs"][0]["result"] != "PASS", out
