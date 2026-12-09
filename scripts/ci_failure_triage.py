#!/usr/bin/env python3
"""Group pytest failures by root cause and rerun only the failed node IDs.

DIAGNOSTIC_ONLY. Nothing this tool emits is trusted evidence:

* A grouping is a routing hint. Report ``status`` is never ``PASS``; the best
  it can say is ``MATCHED`` (every failure attributed) or
  ``NO_FAILURES_OBSERVED`` (which is not a PASS either).
* Parse mode never masks the original pytest status (see parse_mode_exit):
  without ``--pytest-exit-code`` it exits 20, with a non-zero code it exits
  with that code unchanged.
* ``--run-targeted`` NEVER exits 0. A targeted PASS exits
  ``EXIT_TARGETED_PASS_NOT_FINAL`` so no shell ``&&``, CI step or wrapper can
  mistake it for the final verdict. The complete suite remains mandatory and
  only the full suite's own exit status can mean PASS.

Failure Fingerprint key = (exception type, root frame file:line).
Root frame = deepest traceback frame in product code (core/, scripts/, ...);
else the deepest test frame; else UNKNOWN, which is never merged with any
other failure.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.targeted_test_selection import FULL_PYTEST_COMMAND, is_safe_nodeid  # noqa: E402

SCHEMA = "aios.ci-failure-triage/v3"
MAX_TARGETED = 50
TARGETED_TIMEOUT_SECONDS = 900

# --run-targeted exit codes. 0 is deliberately unused.
EXIT_TARGETED_PASS_NOT_FINAL = 10
EXIT_TARGETED_FAIL = 11
EXIT_NO_TARGETS = 12
EXIT_INVALID_REPORT = 13
EXIT_TARGETED_TIMEOUT = 14

# Parse-mode exit contract. Parsing a log is not a test verdict, so parse
# mode never turns a failing pytest run into success:
# * --pytest-exit-code N, N != 0      -> exit N (original failure propagates)
# * --pytest-exit-code 0, log shows NO_FAILURES_OBSERVED -> exit 0 (this is
#   pytest's own verdict passed through, not a triage claim)
# * --pytest-exit-code 0, log shows failures/UNKNOWN -> EXIT_LOG_CONTRADICTS_EXIT
# * no --pytest-exit-code             -> EXIT_PARSE_ONLY_NO_VERDICT (never 0)
EXIT_PARSE_ONLY_NO_VERDICT = 20
EXIT_LOG_CONTRADICTS_EXIT = 21

_RESULT_RE = re.compile(r"^(FAILED|ERROR)\s+(.+?)(?:\s+-\s+(.*))?$")
_HEADING_RE = re.compile(
    r"^_{3,}\s+(?:(ERROR) (?:at (setup|teardown) of|collecting) )?(.*?)\s+_{3,}\s*$"
)
_SECTION_END_RE = re.compile(r"^={3,}")
_PYTEST_FRAME_RE = re.compile(r"^\s*([A-Za-z0-9_./\\:-]+\.py):(\d+):(?:\s+in\s+([A-Za-z0-9_<>.]+))?")
_NATIVE_FRAME_RE = re.compile(r"""^\s*File ["']([^"']+\.py)["'], line (\d+)(?:, in ([A-Za-z0-9_<>.]+))?""")
_EXC_NAME = r"[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Exit|Interrupt|Warning|Timeout|Expired)"
_EXC_RE = re.compile(rf"^E\s+({_EXC_NAME})\b")
_SUMMARY_EXC_RE = re.compile(rf"^({_EXC_NAME})\b")
_RAISES_ACTUAL_RE = re.compile(r"^E?\s*Actual message:\s*(.*)$")
_FINAL_COUNTS_RE = re.compile(
    r"^=*\s*((?:\d+ (?:failed|passed|skipped|errors?|xfailed|xpassed|deselected|warnings?|rerun)"
    r"(?:, )?)+)(?: in [0-9.]+s.*?)?\s*=*\s*$"
)
_COUNT_RE = re.compile(r"(\d+) (failed|passed|skipped|errors?|xfailed|xpassed|deselected)")
_INTERRUPTED_RE = re.compile(r"(?i)^!+ .*Interrupted:|^Interrupted: \d+ errors? during collection")
_INTERNAL_RE = re.compile(r"^INTERNALERROR>")
_NO_TESTS_RE = re.compile(r"(?i)^=*\s*no tests ran")
_PROJECT_PREFIXES = ("core/", "scripts/", "adapters/", "capabilities/", "cli/", "models/",
                     "policies/", "projects/", "contracts/", "external/", "research/")
_TEST_PREFIXES = ("tests/", "test/")


def _repo_relative(path: str) -> str:
    path = path.replace("\\", "/")
    for anchor in (*_TEST_PREFIXES, *_PROJECT_PREFIXES):
        if path.startswith(anchor):
            return path
        idx = path.find("/" + anchor)
        if idx >= 0:
            return path[idx + 1:]
    return path


def _frames(section: list[str]) -> list[dict[str, Any]]:
    frames = []
    for line in section:
        match = _PYTEST_FRAME_RE.match(line) or _NATIVE_FRAME_RE.match(line)
        if match:
            frames.append({"file": _repo_relative(match.group(1)), "line": int(match.group(2)),
                           "function": match.group(3) or "?"})
    return frames


def _root_frame(frames: list[dict[str, Any]], nodeid: str) -> dict[str, Any]:
    project = [f for f in frames if f["file"].startswith(_PROJECT_PREFIXES)]
    if project:
        return {**project[-1], "kind": "project"}
    tests = [f for f in frames if f["file"].startswith(_TEST_PREFIXES)]
    if tests:
        return {**tests[-1], "kind": "test"}
    # No traceback: never merge across tests on missing data.
    return {"file": nodeid, "line": 0, "function": "?", "kind": "UNKNOWN"}


def _exception_type(section: list[str], summary_detail: str | None) -> str:
    for line in reversed(section):
        match = _EXC_RE.match(line.strip())
        if match:
            return match.group(1).rsplit(".", 1)[-1]
    if summary_detail:
        match = _SUMMARY_EXC_RE.match(summary_detail.strip())
        if match:
            return match.group(1).rsplit(".", 1)[-1]
    return "UNKNOWN"


def _raises_actual(section: list[str]) -> str | None:
    for line in section:
        match = _RAISES_ACTUAL_RE.match(line.strip())
        if match:
            return " ".join(match.group(1).split())[:300] or None
    return None


def _sections(lines: list[str]) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines:
        heading = _HEADING_RE.match(line)
        if heading:
            phase = heading.group(2) or ("collection" if heading.group(1) else "call")
            current = f"{phase}|{heading.group(3).strip()}"
            sections.setdefault(current, [])
            continue
        if _SECTION_END_RE.match(line):
            current = None
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _names(nodeid: str) -> list[str]:
    path, _, rest = nodeid.partition("::")
    return [n for n in (nodeid, rest, rest.replace("::", "."), rest.rsplit("::", 1)[-1], path) if n]


def _find_section(nodeid: str, phase: str, sections: dict[str, list[str]]) -> list[str] | None:
    for name in _names(nodeid):
        key = f"{phase}|{name}"
        if key in sections:
            return sections[key]
    return None


def _evidence_phases(nodeid: str, outcomes: list[str], sections: dict[str, list[str]]) -> list[str]:
    """Assign each summary outcome of one node to its own pytest phase.

    FAILED is always the call phase. An ERROR on a file-level id is a
    collection error. Otherwise ERRORs are setup/teardown: a FAILED call
    implies setup passed, so its ERROR is teardown; with no FAILED, ERRORs
    are matched to setup first then teardown. Unattributable ERRORs keep
    phase 'error' and an UNKNOWN root frame rather than borrowing another
    phase's traceback.
    """
    phases: list[str] = []
    has_failed = "FAILED" in outcomes
    remaining = (["teardown"] if has_failed else ["setup", "teardown"])
    for outcome in outcomes:
        if outcome == "FAILED":
            phases.append("call")
        elif "::" not in nodeid:
            phases.append("collection")
        else:
            chosen = next((ph for ph in remaining if _find_section(nodeid, ph, sections) is not None), None)
            if chosen is None:
                phases.append("error")
            else:
                remaining.remove(chosen)
                phases.append(chosen)
    return phases


def _final_counts(lines: list[str]) -> dict[str, int] | None:
    for line in reversed(lines):
        stripped = line.strip()
        if _FINAL_COUNTS_RE.match(stripped):
            counts: dict[str, int] = {}
            for number, label in _COUNT_RE.findall(stripped):
                label = "errors" if label.startswith("error") else label
                counts[label] = counts.get(label, 0) + int(number)
            return counts
    return None


_PHASE_KIND = {"call": "TEST_FAILURE", "collection": "COLLECTION_ERROR",
               "setup": "SETUP_ERROR", "teardown": "TEARDOWN_ERROR", "error": "ERROR_UNATTRIBUTED"}


def parse_failures(log: str) -> dict[str, Any]:
    if not isinstance(log, str):
        raise TypeError("pytest log must be text")
    lines = log.replace("\r\n", "\n").splitlines()
    # Every FAILED/ERROR summary line is its own evidence item. Exact
    # duplicate lines (same node, outcome, detail) are de-duplicated.
    summary: dict[str, list[tuple[str, str | None]]] = {}
    for raw in lines:
        match = _RESULT_RE.match(raw.strip())
        if not match:
            continue
        nodeid = match.group(2).replace("\\", "/")
        if not nodeid.startswith(_TEST_PREFIXES):
            continue
        item = (match.group(1), match.group(3))
        bucket = summary.setdefault(nodeid, [])
        if item not in bucket:
            bucket.append(item)
    sections = _sections(lines)

    anomalies: list[str] = []
    if any(_INTERRUPTED_RE.search(line.strip()) for line in lines):
        anomalies.append("SESSION_INTERRUPTED")
    if any(_INTERNAL_RE.match(line) for line in lines):
        anomalies.append("PYTEST_INTERNAL_ERROR")
    if any(_NO_TESTS_RE.match(line.strip()) for line in lines):
        anomalies.append("NO_TESTS_RAN")
    counts = _final_counts(lines)
    evidence_total = sum(len(v) for v in summary.values())
    if counts is None:
        anomalies.append("NO_FINAL_SUMMARY")
    else:
        expected = counts.get("failed", 0) + counts.get("errors", 0)
        if expected != evidence_total:
            anomalies.append(f"COUNT_MISMATCH(summary={expected},observed={evidence_total})")

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    details: dict[str, dict[str, Any]] = {}
    for nodeid in sorted(summary):
        items = summary[nodeid]
        # FAILED first so phase assignment knows the call phase happened.
        items = sorted(items, key=lambda it: (it[0] != "FAILED", it[0], it[1] or ""))
        phases = _evidence_phases(nodeid, [o for o, _ in items], sections)
        for (outcome, detail), phase in zip(items, phases):
            section = _find_section(nodeid, phase, sections) if phase != "error" else None
            section = section or []
            exception = _exception_type(section, detail)
            root = _root_frame(_frames(section), nodeid)
            kind = _PHASE_KIND[phase]
            key = {"exception": exception, "root_frame": f"{root['file']}:{root['line']}", "kind": kind}
            if root["kind"] == "UNKNOWN":
                key["nodeid"] = nodeid  # UNKNOWN is never merged
            fingerprint = "sha256:" + hashlib.sha256(
                json.dumps(key, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
            grouped[fingerprint].append({
                "nodeid": nodeid, "outcome": outcome, "phase": phase,
                "exception_type": exception, "root_frame": root,
                "raises_actual_message": _raises_actual(section),
            })
            details[fingerprint] = {"exception_type": exception, "root_frame": root, "kind": kind}

    groups = []
    for fingerprint, evidence in sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        info = details[fingerprint]
        matched = info["root_frame"]["kind"] != "UNKNOWN" and info["exception_type"] != "UNKNOWN"
        nodeids = sorted({item["nodeid"] for item in evidence})
        groups.append({
            "fingerprint": fingerprint,
            "kind": info["kind"],
            "exception_type": info["exception_type"],
            "root_frame": info["root_frame"],
            "status": "MATCHED" if matched else "UNKNOWN",
            "tests": nodeids,
            "test_files": sorted({node.split("::", 1)[0] for node in nodeids}),
            "evidence": sorted(evidence, key=lambda e: (e["nodeid"], e["phase"])),
        })

    if anomalies or any(g["status"] != "MATCHED" for g in groups):
        status = "UNKNOWN"
    elif groups:
        status = "MATCHED"
    else:
        status = "NO_FAILURES_OBSERVED"
    return {
        "schema": SCHEMA,
        "authority": "DIAGNOSTIC_ONLY",
        "final_verdict": False,
        "full_suite_required": True,
        "status": status,
        "anomalies": anomalies,
        "summary_counts": counts,
        "failed_count": len(summary),
        "evidence_count": evidence_total,
        "group_count": len(groups),
        "groups": groups,
        "log_sha256": hashlib.sha256(log.encode("utf-8")).hexdigest(),
    }


def targeted_nodeids(report: dict[str, Any], test_root: Path | str) -> list[str]:
    """Validated, contained, deduplicated node IDs; raises ValueError (fail closed)."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA or not isinstance(report.get("groups"), list):
        raise ValueError("unsupported failure triage report schema")
    if report.get("authority") != "DIAGNOSTIC_ONLY" or report.get("full_suite_required") is not True:
        raise ValueError("failure triage report does not declare DIAGNOSTIC_ONLY / full_suite_required")
    nodeids: set[str] = set()
    for group in report["groups"]:
        tests = group.get("tests") if isinstance(group, dict) else None
        if not isinstance(tests, list):
            raise ValueError("failure triage group has no test list")
        for nodeid in tests:
            if not is_safe_nodeid(nodeid, test_root):
                raise ValueError(f"refusing unsafe or uncontained pytest node id: {nodeid!r}")
            nodeids.add(nodeid)
    if len(nodeids) > MAX_TARGETED:
        raise ValueError(f"too many failed node ids for a targeted rerun ({len(nodeids)} > {MAX_TARGETED})")
    return sorted(nodeids)


def _emit_verdict(verdict: str, nodeids: list[str], returncode: int | None, exit_code: int) -> int:
    print("TRIAGE_DIAGNOSTIC " + json.dumps({
        "authority": "DIAGNOSTIC_ONLY", "final_verdict": False, "full_suite_required": True,
        "verdict": verdict, "nodeids": nodeids, "pytest_returncode": returncode,
        "exit_code": exit_code,
    }, sort_keys=True), flush=True)
    return exit_code


def run_targeted(report: dict[str, Any], *, test_root: Path | str = ROOT,
                 python: str = sys.executable, runner=subprocess.run) -> int:
    """Rerun failed node ids. Never returns 0 (see module docstring)."""
    try:
        nodeids = targeted_nodeids(report, test_root)
    except (ValueError, TypeError) as exc:
        print(f"TRIAGE_INVALID_REPORT {exc}", file=sys.stderr)
        return _emit_verdict("INVALID_REPORT", [], None, EXIT_INVALID_REPORT)
    if not nodeids:
        return _emit_verdict("NO_TARGETS_RUN_FULL_SUITE", [], None, EXIT_NO_TARGETS)
    command = [python, "-B", *FULL_PYTEST_COMMAND[1:], "-p", "no:cacheprovider", "--tb=short", *nodeids]
    try:
        proc = runner(command, check=False, cwd=str(test_root), timeout=TARGETED_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return _emit_verdict("TARGETED_TIMEOUT", nodeids, None, EXIT_TARGETED_TIMEOUT)
    returncode = getattr(proc, "returncode", None)
    if type(returncode) is int and returncode == 0:
        return _emit_verdict("TARGETED_PASS_NOT_FINAL", nodeids, 0, EXIT_TARGETED_PASS_NOT_FINAL)
    return _emit_verdict("TARGETED_FAIL", nodeids, returncode if type(returncode) is int else None,
                         EXIT_TARGETED_FAIL)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", nargs="?", help="pytest log to fingerprint")
    parser.add_argument("--output", help="write JSON report to this path")
    parser.add_argument("--input", help="existing JSON report for --run-targeted")
    parser.add_argument("--test-root", default=str(ROOT), help="repository root for node id containment")
    parser.add_argument("--run-targeted", action="store_true",
                        help="rerun only failed node IDs; never exits 0 (see docstring)")
    parser.add_argument("--summary", action="store_true", help="print one line per group instead of JSON")
    parser.add_argument("--pytest-exit-code", type=int, default=None,
                        help="exit status of the original pytest run; propagated unchanged when non-zero")
    args = parser.parse_args(argv)
    if args.run_targeted:
        if not args.input:
            parser.error("--run-targeted requires --input")
        try:
            report = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"TRIAGE_INVALID_REPORT {exc}", file=sys.stderr)
            return _emit_verdict("INVALID_REPORT", [], None, EXIT_INVALID_REPORT)
        return run_targeted(report, test_root=args.test_root)
    if not args.log:
        parser.error("a pytest log is required unless --run-targeted is used")
    report = parse_failures(Path(args.log).read_text(encoding="utf-8", errors="replace"))
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    if args.summary:
        print(f"# {report['status']} DIAGNOSTIC_ONLY failed={report['failed_count']} "
              f"groups={report['group_count']} anomalies={report['anomalies']}")
        for group in report["groups"]:
            frame = group["root_frame"]
            print(f"{group['fingerprint'][7:19]} {group['status']:7} {len(group['tests']):3} {group['kind']} "
                  f"{group['exception_type']} @ {frame['file']}:{frame['line']} ({frame['function']})")
    else:
        print(rendered, end="")
    return parse_mode_exit(report, args.pytest_exit_code)


def parse_mode_exit(report: dict[str, Any], pytest_exit_code: Any) -> int:
    """Exit status for parse mode; see the contract next to the EXIT_* codes."""
    if pytest_exit_code is None:
        return EXIT_PARSE_ONLY_NO_VERDICT
    if type(pytest_exit_code) is not int or not 0 <= pytest_exit_code <= 255:
        return EXIT_LOG_CONTRADICTS_EXIT
    if pytest_exit_code != 0:
        return pytest_exit_code
    if report.get("status") == "NO_FAILURES_OBSERVED" and not report.get("anomalies"):
        return 0
    return EXIT_LOG_CONTRADICTS_EXIT


if __name__ == "__main__":
    raise SystemExit(main())
