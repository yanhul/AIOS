#!/usr/bin/env python3
"""Group pytest failures by root cause and rerun only the failed node IDs.

DIAGNOSTIC_ONLY. Nothing this tool emits is trusted evidence:

* A grouping is a routing hint. Report ``status`` is never ``PASS``; the best
  it can say is ``MATCHED`` (every failure attributed) or
  ``NO_FAILURES_OBSERVED`` (which is not a PASS either).
* Parse mode never masks the original pytest status (see parse_mode_exit):
  without ``--pytest-exit-code`` it exits 20, with a non-zero code it exits
  with that code unchanged, and any invalid input (bad arguments or exit
  code value, unreadable log, unwritable output) exits 21.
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
# * invalid input of any kind (bad/missing --pytest-exit-code value, bad
#   arguments, unreadable log, unwritable --output) -> EXIT_INVALID_INPUT
EXIT_PARSE_ONLY_NO_VERDICT = 20
EXIT_LOG_CONTRADICTS_EXIT = 21
EXIT_INVALID_INPUT = 21  # same status: the CLI cannot vouch for its inputs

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


_E_LINE_RE = re.compile(rf"^E\s+({_EXC_NAME})(?::\s*(.*))?$")
_DETAIL_RE = re.compile(rf"^({_EXC_NAME})(?::\s*(.*))?$")


def _norm(text: str | None) -> str:
    return " ".join((text or "").split())


def _section_exception(section: list[str]) -> tuple[str, str] | None:
    """(short exception type, first message line) of the section's final E line."""
    for line in reversed(section):
        match = _E_LINE_RE.match(line.strip())
        if match:
            return match.group(1).rsplit(".", 1)[-1], _norm(match.group(2))
    return None


def _detail_match_kind(detail: str | None, section: list[str] | None) -> str | None:
    """How the summary line's exception is evidenced by the section.

    Returns 'exact' when the short exception types are equal and the messages
    are equal after whitespace normalization; 'truncated' when the summary
    ends in '...' and its non-empty kept part is a STRICT prefix of the
    section message (pytest's _format_trimmed appends '...' only after
    cutting characters, so a kept part equal to the whole message is not a
    truncation), and the section message must not itself continue with the
    summary's '...' (then the dots may be original text); None otherwise.
    Undecidable cases therefore stay unattributed. A message that genuinely ends in '...' is
    matched by the exact tier first, and _evidence_phases only falls back to
    'truncated' when no candidate phase matches exactly. Missing detail or
    missing traceback is never a match.
    """
    if not detail or not section:
        return None
    found = _section_exception(section)
    match = _DETAIL_RE.match(detail.strip())
    if found is None or match is None:
        return None
    if match.group(1).rsplit(".", 1)[-1] != found[0]:
        return None
    summary_msg = _norm(match.group(2))
    if summary_msg == found[1]:
        return "exact"
    if summary_msg.endswith("..."):
        kept = summary_msg[:-3].rstrip()
        # If the traceback message itself carries the '...' at the cut point
        # ('waiting...' vs 'waiting... for lock'), the dots may be original
        # text rather than pytest's ellipsis: not enough evidence, no match.
        if (kept and found[1] != kept and found[1].startswith(kept)
                and not found[1].startswith(summary_msg)):
            return "truncated"
    return None


def _detail_matches_section(detail: str | None, section: list[str] | None) -> bool:
    """True when the summary exception is evidenced exactly or as a pytest truncation."""
    return _detail_match_kind(detail, section) is not None


def _evidence_phases(nodeid: str, items: list[tuple[str, str | None]],
                     sections: dict[str, list[str]]) -> list[str]:
    """Assign each summary outcome of one node to a pytest phase from evidence.

    FAILED is the call phase; a file-level ERROR is collection. A node-level
    ERROR is attributed to setup or teardown ONLY when its summary exception
    is evidenced by exactly one still-unclaimed traceback section of that
    phase (see _detail_matches_section). A FAILED call means setup passed, so
    setup is not a candidate. Ambiguous (several candidates, or several
    ERRORs competing for one section) or unevidenced ERRORs get phase
    'error' and an UNKNOWN root frame. Input order and message text order
    never decide attribution.
    """
    has_failed = any(outcome == "FAILED" for outcome, _ in items)
    allowed = ("teardown",) if has_failed else ("setup", "teardown")
    phases: list[str | None] = [None] * len(items)
    options: dict[int, set[str]] = {}
    for index, (outcome, detail) in enumerate(items):
        if outcome == "FAILED":
            phases[index] = "call"
        elif "::" not in nodeid:
            phases[index] = "collection"
        else:
            kinds = {ph: _detail_match_kind(detail, _find_section(nodeid, ph, sections))
                     for ph in allowed}
            exact = {ph for ph, kind in kinds.items() if kind == "exact"}
            # An exact match always outranks a truncated-prefix match, so a
            # message that really ends in '...' cannot be paired by prefix
            # with another phase's longer message.
            options[index] = exact or {ph for ph, kind in kinds.items() if kind == "truncated"}
    claimed: set[str] = set()
    progress = True
    while progress:
        progress = False
        singles: dict[str, list[int]] = defaultdict(list)
        for index, opts in options.items():
            live = opts - claimed
            if len(live) == 1:
                singles[next(iter(live))].append(index)
        for phase, indexes in singles.items():
            if len(indexes) == 1:
                phases[indexes[0]] = phase
                claimed.add(phase)
                del options[indexes[0]]
                progress = True
    return [phase or "error" for phase in phases]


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
        phases = _evidence_phases(nodeid, items, sections)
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
                "summary_detail": _norm(detail) or None,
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


class _UsageError(Exception):
    pass


class _ArgumentParser(argparse.ArgumentParser):
    """argparse exits 2 on bad input, which collides with pytest's exit 2
    (interrupted). Raise instead so main() applies the documented codes."""

    def error(self, message: str):  # type: ignore[override]
        raise _UsageError(message)

    def exit(self, status: int = 0, message: str | None = None):  # type: ignore[override]
        # --help would otherwise exit 0; no invocation of this tool may
        # produce a success status without a verdict.
        if message:
            print(message, file=sys.stderr, end="")
        raise _HelpExit()


class _HelpExit(Exception):
    pass


def _parse_exit_code(raw: str | None) -> int | None:
    if raw is None:
        return None
    text = raw.strip()
    if not re.fullmatch(r"[0-9]{1,3}", text) or int(text) > 255:
        raise _UsageError(f"--pytest-exit-code must be an integer 0..255, got {raw!r}")
    return int(text)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    targeted = "--run-targeted" in argv
    parser = _ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", nargs="?", help="pytest log to fingerprint")
    parser.add_argument("--output", help="write JSON report to this path")
    parser.add_argument("--input", help="existing JSON report for --run-targeted")
    parser.add_argument("--test-root", default=str(ROOT), help="repository root for node id containment")
    parser.add_argument("--run-targeted", action="store_true",
                        help="rerun only failed node IDs; never exits 0 (see docstring)")
    parser.add_argument("--summary", action="store_true", help="print one line per group instead of JSON")
    parser.add_argument("--pytest-exit-code", default=None,
                        help="exit status (0..255) of the original pytest run; non-zero propagates unchanged")
    try:
        args = parser.parse_args(argv)
        if args.run_targeted:
            if not args.input:
                raise _UsageError("--run-targeted requires --input")
            if args.pytest_exit_code is not None or args.log:
                raise _UsageError("--run-targeted does not accept a log or --pytest-exit-code")
        else:
            pytest_exit_code = _parse_exit_code(args.pytest_exit_code)
            if not args.log:
                raise _UsageError("a pytest log is required unless --run-targeted is used")
    except _HelpExit:
        return EXIT_INVALID_REPORT if targeted else EXIT_PARSE_ONLY_NO_VERDICT
    except _UsageError as exc:
        print(f"TRIAGE_INVALID_INPUT {exc}", file=sys.stderr)
        if targeted:
            return _emit_verdict("INVALID_REPORT", [], None, EXIT_INVALID_REPORT)
        return EXIT_INVALID_INPUT

    if args.run_targeted:
        try:
            report = json.loads(Path(args.input).read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"TRIAGE_INVALID_REPORT {exc}", file=sys.stderr)
            return _emit_verdict("INVALID_REPORT", [], None, EXIT_INVALID_REPORT)
        return run_targeted(report, test_root=args.test_root)

    try:
        report = parse_failures(Path(args.log).read_text(encoding="utf-8", errors="replace"))
        rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
    except (OSError, ValueError, TypeError) as exc:
        print(f"TRIAGE_INVALID_INPUT {exc}", file=sys.stderr)
        return EXIT_INVALID_INPUT
    if args.summary:
        print(f"# {report['status']} DIAGNOSTIC_ONLY failed={report['failed_count']} "
              f"groups={report['group_count']} anomalies={report['anomalies']}")
        for group in report["groups"]:
            frame = group["root_frame"]
            print(f"{group['fingerprint'][7:19]} {group['status']:7} {len(group['tests']):3} {group['kind']} "
                  f"{group['exception_type']} @ {frame['file']}:{frame['line']} ({frame['function']})")
    else:
        print(rendered, end="")
    return parse_mode_exit(report, pytest_exit_code)


def parse_mode_exit(report: dict[str, Any], pytest_exit_code: Any) -> int:
    """Exit status for parse mode; see the contract next to the EXIT_* codes."""
    if pytest_exit_code is None:
        return EXIT_PARSE_ONLY_NO_VERDICT
    if type(pytest_exit_code) is not int or not 0 <= pytest_exit_code <= 255:
        return EXIT_INVALID_INPUT
    if pytest_exit_code != 0:
        return pytest_exit_code
    if report.get("status") == "NO_FAILURES_OBSERVED" and not report.get("anomalies"):
        return 0
    return EXIT_LOG_CONTRADICTS_EXIT


if __name__ == "__main__":
    raise SystemExit(main())
