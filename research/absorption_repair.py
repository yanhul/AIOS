"""Bounded re-verification; stale or missing current-run proof is BLOCKED."""
from __future__ import annotations
import hashlib, json, os, subprocess, sys
from core.process_env import child_process_environment
from pathlib import Path

if not __package__:  # run as a script: make the repository's core importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.process_env import child_process_environment  # noqa: E402

OUT = Path("research/artifacts/absorption-repair.json")
MAX_ATTEMPTS = int(os.environ.get("AIOS_ABSORPTION_REPAIR_MAX_ATTEMPTS", "2"))
if MAX_ATTEMPTS < 1:
    raise ValueError("AIOS_ABSORPTION_REPAIR_MAX_ATTEMPTS must be >= 1")
TESTS = ["tests/test_absorption_executor.py", "tests/test_absorption_pipeline.py",
         "tests/test_absorption_verifier.py", "tests/test_absorption_repair.py"]

def _digest(v):
    return hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()

def _tests():
    p = subprocess.run([sys.executable, "-m", "pytest", *TESTS, "-q"],
                        capture_output=True, text=True, timeout=180, env=child_process_environment(caller="research.absorption.pytest"))
    return p.returncode == 0, _digest((p.stdout or "") + (p.stderr or ""))

def _output_path():
    """Resolve at call time so pytest fixtures and child processes can isolate writes."""
    return Path(os.environ.get("AIOS_ABSORPTION_REPAIR_OUT", str(OUT)))

def run(verification: dict, *, run_id: str):
    lineage_errors = []
    if not run_id or verification.get("run_id") != run_id:
        lineage_errors.append("verification artifact run_id does not match current run")
    if verification.get("overall") != "PASS":
        lineage_errors.append("current-run independent verification is not PASS")
    if lineage_errors:
        obligations = [{"obligation_id": "lineage-" + _digest(lineage_errors)[:16],
                        "candidate_id": None, "errors": lineage_errors, "attempts": 0,
                        "status": "BLOCKED_STALE_OR_INVALID_INPUT"}]
        result = {"schema_version": 2, "kind": "AIOS_ABSORPTION_REVERIFICATION_PROOF",
                  "run_id": run_id, "input_run_id": verification.get("run_id"),
                  "max_attempts": MAX_ATTEMPTS, "obligation_count": 1, "reverified_count": 0,
                  "blocked_count": 1, "obligations": obligations, "overall": "BLOCKED",
                  "authority": "AIOS_CONTROL_PLANE", "source_mutation": False,
                  "external_code_execution": False, "digest": _digest(obligations)}
        out = _output_path()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return result

    obligations = [
        {"obligation_id": "reverify-" + _digest(f)[:16], "candidate_id": f.get("candidate_id"),
         "errors": f.get("errors", []), "attempts": 0, "status": "OPEN"}
        for f in verification.get("failures", [])
    ]
    reverified = []
    for obligation in obligations:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            obligation["attempts"] = attempt
            passed, digest = _tests()
            obligation["test_digest"] = digest
            if passed:
                obligation["status"] = "REVERIFIED"
                reverified.append(obligation)
                break
        if obligation["status"] == "OPEN":
            obligation["status"] = "BLOCKED_BUDGET_EXHAUSTED"
    result = {
        "schema_version": 2, "kind": "AIOS_ABSORPTION_REVERIFICATION_PROOF",
        "run_id": run_id, "input_run_id": verification.get("run_id"),
        "max_attempts": MAX_ATTEMPTS, "obligation_count": len(obligations),
        "reverified_count": len(reverified),
        "blocked_count": sum(x["status"].startswith("BLOCKED") for x in obligations),
        "obligations": obligations,
        "overall": "PASS" if not obligations else "BLOCKED",
        "authority": "AIOS_CONTROL_PLANE", "source_mutation": False,
        "external_code_execution": False, "digest": _digest(obligations),
    }
    out = _output_path()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result

if __name__ == "__main__":
    inp = Path(os.environ.get("AIOS_ABSORPTION_VERIFY_IN", "research/artifacts/absorption-verification.json"))
    result = run(json.loads(inp.read_text(encoding="utf-8")), run_id=os.environ.get("GITHUB_RUN_ID", ""))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["overall"] == "PASS" else 1)
