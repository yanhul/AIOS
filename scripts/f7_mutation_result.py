"""Structured mutation results and their fail-closed assessment (Round 4, mutation aggregation finding).

Round 3 bug: the evidence tool took the LAST pytest summary line of the mutation log (the last mutant's
``1 failed``) as if it were the aggregate result. Now the mutation runner emits exactly one JSON document
between BEGIN/END markers with: the control run, one record per mutant, aggregate counts and status, and
tool provenance. ``assess`` recomputes every per-record status and every count from the raw fields and
compares them with what the document claims. Anything missing, duplicated, unknown, malformed or
inconsistent (including the runner's exit status) is UNKNOWN; only a fully consistent document whose
control passed and every expected mutant was KILLED is PASS. Stdlib-only.
"""
from __future__ import annotations

import json

SCHEMA = "aios.f7-mutation-result/v1"
BEGIN = "AIOS-MUTATION-RESULT-BEGIN"
END = "AIOS-MUTATION-RESULT-END"
DOC_KEYS = {"schema", "tools", "control", "expected_mutants", "mutants", "counts", "aggregate_status"}
CONTROL_KEYS = {"tests", "exit_code", "pytest_counts", "status"}
MUTANT_KEYS = {"id", "tests", "exit_code", "pytest_counts", "status", "reason"}
PYTEST_KEYS = {"passed", "failed", "skipped", "errors"}
COUNT_KEYS = {"expected", "recorded", "killed", "survived", "invalid"}
MUTANT_STATUSES = {"KILLED", "SURVIVED", "NOT_COUNTED", "ANCHOR_MISSING", "NOT_RUN"}
INVALID = {"NOT_COUNTED", "ANCHOR_MISSING", "NOT_RUN"}


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _pytest_counts_ok(c) -> bool:
    return isinstance(c, dict) and set(c) == PYTEST_KEYS and all(_int(v) and v >= 0 for v in c.values())


def control_status(exit_code, pc) -> str:
    ok = exit_code == 0 and pc["failed"] == 0 and pc["errors"] == 0 and pc["passed"] > 0
    return "CONTROL_PASS" if ok else "CONTROL_FAIL"


def mutant_status(exit_code, pc) -> str:
    """From the raw run of one mutant: KILLED only if pytest ran and reported failures, no errors."""
    if exit_code == 1 and pc["failed"] > 0 and pc["errors"] == 0:
        return "KILLED"
    if exit_code == 0 and pc["passed"] > 0 and pc["failed"] == 0 and pc["errors"] == 0:
        return "SURVIVED"
    return "NOT_COUNTED"


def derive_counts(expected, mutants) -> dict:
    st = [m["status"] for m in mutants]
    return {"expected": len(expected), "recorded": len(mutants), "killed": st.count("KILLED"),
            "survived": st.count("SURVIVED"), "invalid": sum(s in INVALID for s in st)}


def derive_aggregate(control, expected, mutants) -> str:
    c = derive_counts(expected, mutants)
    ok = control["status"] == "CONTROL_PASS" and c["expected"] > 0 and c["killed"] == c["expected"] == c["recorded"]
    return "PASS" if ok else "FAIL"


def extract(text: str):
    """(document, errors): exactly one BEGIN..END block holding one JSON object."""
    lines = text.splitlines()
    b = [i for i, ln in enumerate(lines) if ln.strip() == BEGIN]
    e = [i for i, ln in enumerate(lines) if ln.strip() == END]
    if len(b) != 1 or len(e) != 1 or not b[0] < e[0]:
        return None, [f"expected exactly one {BEGIN}/{END} block (found {len(b)}/{len(e)})"]
    try:
        doc = json.loads("\n".join(lines[b[0] + 1:e[0]]))
    except ValueError as exc:
        return None, [f"mutation result is not JSON: {exc}"]
    return doc, []


def assess(doc, *, plan_ids, runner_exit_code, plan_tests=None, control_targets=None) -> dict:
    """Fail-closed assessment. ``plan_ids``: the mutant ids the runner's plan defines (not the document's
    own claim). Returns {"status": PASS|FAIL|UNKNOWN, "errors": [...], "counts": ..., "control": ...}."""
    errs = []
    out = {"status": "UNKNOWN", "errors": errs, "counts": None, "control": None,
           "runner_exit_code": runner_exit_code, "tools": None}
    try:
        if not isinstance(doc, dict) or set(doc) != DOC_KEYS or doc["schema"] != SCHEMA:
            errs.append("mutation result schema mismatch")
            return out
        tools = doc["tools"]
        if not isinstance(tools, dict) or not all(isinstance(tools.get(k), str) and tools[k] for k in ("python", "pytest")):
            errs.append("tool provenance (python, pytest) missing")
        out["tools"] = tools
        plan = list(plan_ids)
        if not plan or len(set(plan)) != len(plan) or not all(isinstance(x, str) and x for x in plan):
            errs.append("mutation plan ids are empty, duplicated or malformed")
        if doc["expected_mutants"] != plan:
            errs.append("expected_mutants differs from the runner's plan")
        c = doc["control"]
        if not isinstance(c, dict) or set(c) != CONTROL_KEYS or not _pytest_counts_ok(c["pytest_counts"]) \
                or not (_int(c["exit_code"]) or c["exit_code"] is None) or not isinstance(c["tests"], list) or not c["tests"]:
            errs.append("control record malformed")
            return out
        out["control"] = {"status": c["status"], "exit_code": c["exit_code"], "pytest_counts": c["pytest_counts"]}
        if control_targets is not None and c["tests"] != list(control_targets):
            errs.append("control tests differ from the plan's targets")
        if c["status"] != control_status(c["exit_code"], c["pytest_counts"]):
            errs.append("control status disagrees with its raw result")
        ms = doc["mutants"]
        if not isinstance(ms, list):
            errs.append("mutant records are not a list")
            return out
        ids = []
        for i, m in enumerate(ms):
            if not isinstance(m, dict) or set(m) != MUTANT_KEYS or not isinstance(m["id"], str):
                errs.append(f"mutant record {i} malformed")
                continue
            ids.append(m["id"])
            if plan_tests is not None and m["id"] in plan_tests and m["tests"] != list(plan_tests[m["id"]]):
                errs.append(f"mutant {m['id']!r}: tests differ from the plan's")
            if m["status"] not in MUTANT_STATUSES:
                errs.append(f"mutant {m['id']!r}: unknown status {m['status']!r}")
                continue
            if m["status"] in ("ANCHOR_MISSING", "NOT_RUN"):
                if m["exit_code"] is not None or m["pytest_counts"] is not None or not m["reason"]:
                    errs.append(f"mutant {m['id']!r}: {m['status']} record carries a run or no reason")
                continue
            if not _int(m["exit_code"]) or not _pytest_counts_ok(m["pytest_counts"]):
                errs.append(f"mutant {m['id']!r}: raw result malformed")
                continue
            if m["status"] != mutant_status(m["exit_code"], m["pytest_counts"]):
                errs.append(f"mutant {m['id']!r}: status {m['status']} disagrees with its raw result")
        dup = sorted({x for x in ids if ids.count(x) > 1})
        if dup:
            errs.append(f"duplicate mutant ids: {dup}")
        missing, extra = sorted(set(plan) - set(ids)), sorted(set(ids) - set(plan))
        if missing:
            errs.append(f"mutant records missing: {missing}")
        if extra:
            errs.append(f"mutant records not in the plan: {extra}")
        if errs:
            return out
        counts = derive_counts(plan, ms)
        out["counts"] = counts
        if doc["counts"] != counts:
            errs.append(f"aggregate counts {doc['counts']} differ from the records {counts}")
        agg = derive_aggregate(c, plan, ms)
        if doc["aggregate_status"] != agg:
            errs.append(f"aggregate_status {doc['aggregate_status']!r} differs from the records ({agg})")
        if not _int(runner_exit_code) or (runner_exit_code == 0) != (agg == "PASS"):
            errs.append(f"runner exit status {runner_exit_code!r} is inconsistent with aggregate {agg}")
        if errs:
            return out
        out["status"] = agg
        return out
    except Exception as exc:  # parser exception: never a result
        errs.append(f"assessment raised {type(exc).__name__}: {exc}")
        out["status"] = "UNKNOWN"
        return out


def assess_log(text: str, *, plan_ids, runner_exit_code, plan_tests=None, control_targets=None) -> dict:
    doc, errs = extract(text)
    if errs:
        return {"status": "UNKNOWN", "errors": errs, "counts": None, "control": None,
                "runner_exit_code": runner_exit_code, "tools": None}
    return assess(doc, plan_ids=plan_ids, runner_exit_code=runner_exit_code, plan_tests=plan_tests,
                  control_targets=control_targets)
