"""Mutation-aggregation adversarial tests. Usage: python3 -I -B m_mutation_aggregation_adversarial.py <repo> <outdir>
(a) assess(): fail-closed negatives must never be PASS;
(b) assess(): a consistent document whose mutant records name NO tests (or other tests) and whose control
    names arbitrary tests is still PASS (records are not bound to the plan's per-mutant test nodes);
(c) f7_evidence run/verify: a kind=mutation run whose command never runs any mutant (it only prints a forged,
    self-consistent document) is reported BOUND with result PASS; same for kind=command labelled 'mutation'."""
import copy, json, os, shutil, subprocess, sys
repo, out = sys.argv[1], sys.argv[2]
sys.path.insert(0, f"{repo}/scripts")
import f7_mutation_result as MR, f7_runtime_mutation as RM
plan = RM.plan_ids()
pc_k = {"passed": 0, "failed": 1, "skipped": 0, "errors": 0}
def good():
    ctl = {"tests": ["tests/none.py::x"], "exit_code": 0, "pytest_counts": {"passed": 1, "failed": 0, "skipped": 0, "errors": 0}, "status": "CONTROL_PASS"}
    ms = [{"id": i, "tests": [], "exit_code": 1, "pytest_counts": dict(pc_k), "status": "KILLED", "reason": "forged"} for i in plan]
    return {"schema": MR.SCHEMA, "tools": {"python": "x", "pytest": "y"}, "control": ctl, "expected_mutants": list(plan),
            "mutants": ms, "counts": MR.derive_counts(plan, ms), "aggregate_status": MR.derive_aggregate(ctl, plan, ms)}
res = {}
neg = {
 "missing mutant": lambda d: d["mutants"].pop(),
 "duplicate mutant": lambda d: d["mutants"].__setitem__(1, copy.deepcopy(d["mutants"][0])),
 "unknown status": lambda d: d["mutants"][0].update(status="KILLEDISH"),
 "survivor claimed killed": lambda d: d["mutants"][0].update(exit_code=0, pytest_counts={"passed": 1, "failed": 0, "skipped": 0, "errors": 0}),
 "counts inflated": lambda d: d["counts"].update(killed=999),
 "aggregate flipped": lambda d: d.update(aggregate_status="FAIL"),
 "control failed but PASS": lambda d: d["control"].update(exit_code=1),
 "tools missing": lambda d: d.update(tools={}),
 "extra key": lambda d: d.update(extra=1),
 "pytest error counted as kill": lambda d: d["mutants"][0]["pytest_counts"].update(errors=1),
 "bool exit code": lambda d: d["mutants"][0].update(exit_code=True),
}
for n, f in neg.items():
    d = good(); f(d)
    res["neg:" + n] = MR.assess(d, plan_ids=plan, runner_exit_code=0)["status"]
res["neg:runner exit 1 with PASS doc"] = MR.assess(good(), plan_ids=plan, runner_exit_code=1)["status"]
res["neg:no block"] = MR.assess_log("1 failed in 0.1s", plan_ids=plan, runner_exit_code=0)["status"]
blk = MR.BEGIN + "\n" + json.dumps(good()) + "\n" + MR.END
res["neg:two blocks"] = MR.assess_log(blk + "\n" + blk, plan_ids=plan, runner_exit_code=0)["status"]
res["neg:empty plan"] = MR.assess(good(), plan_ids=[], runner_exit_code=0)["status"]
res["pos:forged doc, mutants name no tests"] = MR.assess(good(), plan_ids=plan, runner_exit_code=0)["status"]
# (c) evidence level
shutil.rmtree(out, ignore_errors=True); os.makedirs(out)
docf = os.path.join(out, "..", "forged_doc.txt")
open(docf, "w").write(blk + "\n")
ev = [sys.executable, "-I", "-B", f"{repo}/scripts/f7_evidence.py"]
r1 = subprocess.run(ev + ["run", "--repo", repo, "--out", out, "--label", "mutation", "--kind", "mutation", "--",
                          sys.executable, "-c", f"print(open({os.path.abspath(docf)!r}).read())"], capture_output=True, text=True)
r2 = subprocess.run(ev + ["run", "--repo", repo, "--out", out, "--label", "mutation-as-command", "--kind", "command", "--",
                          "true"], capture_output=True, text=True)
v = subprocess.run(ev + ["verify", os.path.join(out, "manifest.json"), "--repo", repo], capture_output=True, text=True)
res["evidence run rc"] = [r1.returncode, r2.returncode, r1.stderr[-200:]]
res["evidence verify rc"] = v.returncode
res["evidence verify"] = {x["label"]: [x["verdict"], x["result"]] for x in json.loads(v.stdout)["runs"]}
os.unlink(docf)
print(json.dumps(res, indent=1))
bad_neg = [k for k, s in res.items() if k.startswith("neg:") and s == "PASS"]
print("NEGATIVES that PASSED:", bad_neg)
forged_pass = res["pos:forged doc, mutants name no tests"] == "PASS" and res["evidence verify"].get("mutation") == ["BOUND", "PASS"]
print("FORGED-MUTATION-PASS-ACCEPTED" if forged_pass else "forged rejected")
sys.exit(2 if bad_neg else (1 if forged_pass else 0))
