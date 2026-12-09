#!/usr/bin/env python3
"""Group pytest failures by root cause and rerun only the failed node IDs.

Diagnostic tooling only. A grouping is a routing hint, and a targeted rerun
never changes the original CI verdict: targeted PASS is not repair evidence
and must always be followed by the full suite (see core.repair_reconcile).

Failure Fingerprint key = (exception type, root project frame file:line).
The root project frame is the deepest traceback frame under core/ or
scripts/ (where the exception was raised in product code). When no product
frame exists the deepest test frame is used, so unrelated assertion
failures in different tests are never merged.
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

SCHEMA = "aios.ci-failure-triage/v1"
MAX_TARGETED = 50
_RESULT_RE = re.compile(r"^(FAILED|ERROR)\s+(\S+?)(?:\s+-\s+(.*))?$")
_HEADING_RE = re.compile(r"^_{3,}\s+(?:ERROR (?:at \w+ of|collecting) )?(.*?)\s+_{3,}\s*$")
_SECTION_END_RE = re.compile(r"^={3,}")
# pytest long/short tb:  core/x.py:12: in fn     |   core/x.py:12: ValueError
_PYTEST_FRAME_RE = re.compile(r"^\s*([A-Za-z0-9_./\\-]+\.py):(\d+):(?:\s+in\s+([A-Za-z0-9_<>.]+))?")
# native tb:  File "/abs/core/x.py", line 12, in fn
_NATIVE_FRAME_RE = re.compile(r"""^\s*File ["']([^"']+\.py)["'], line (\d+)(?:, in ([A-Za-z0-9_<>.]+))?""")
_EXC_RE = re.compile(r"^E\s+([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Exit|Interrupt|Warning))\b")
_SUMMARY_EXC_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Failure|Exit|Interrupt|Warning))\b")
_PROJECT_PREFIXES = ("core/", "scripts/", "adapters/", "capabilities/", "cli/", "models/", "policies/", "projects/")


def _repo_relative(path: str) -> str:
    path = path.replace("\\", "/")
    for anchor in ("tests/", *_PROJECT_PREFIXES):
        idx = path.find("/" + anchor)
        if path.startswith(anchor):
            return path
        if idx >= 0:
            return path[idx + 1:]
    return path


def _frames(section: list[str]) -> list[dict[str, Any]]:
    frames = []
    for line in section:
        match = _PYTEST_FRAME_RE.match(line) or _NATIVE_FRAME_RE.match(line)
        if match:
            frames.append({
                "file": _repo_relative(match.group(1)),
                "line": int(match.group(2)),
                "function": match.group(3) or "?",
            })
    return frames


def _root_frame(frames: list[dict[str, Any]], nodeid: str) -> dict[str, Any]:
    project = [f for f in frames if f["file"].startswith(_PROJECT_PREFIXES)]
    if project:
        return {**project[-1], "kind": "project"}
    tests = [f for f in frames if f["file"].startswith(("tests/", "test/"))]
    if tests:
        return {**tests[-1], "kind": "test"}
    # No traceback available: never merge across tests on missing data.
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


def _sections(lines: list[str]) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines:
        heading = _HEADING_RE.match(line)
        if heading:
            current = heading.group(1).strip()
            sections.setdefault(current, [])
            continue
        if _SECTION_END_RE.match(line):
            current = None
            continue
        if current is not None:
            sections[current].append(line)
    return sections


def _section_for(nodeid: str, sections: dict[str, list[str]]) -> list[str]:
    path, _, rest = nodeid.partition("::")
    candidates = [nodeid, rest, rest.replace("::", "."), rest.rsplit("::", 1)[-1], path]
    for key in candidates:
        if key and key in sections:
            return sections[key]
    return []


def parse_failures(log: str) -> dict[str, Any]:
    if not isinstance(log, str):
        raise TypeError("pytest log must be text")
    lines = log.splitlines()
    observed: dict[str, tuple[str, str | None]] = {}
    for raw in lines:
        match = _RESULT_RE.match(raw.strip())
        if match and match.group(2).replace("\\", "/").startswith(("tests/", "test/")):
            observed.setdefault(match.group(2).replace("\\", "/"), (match.group(1), match.group(3)))
    sections = _sections(lines)

    grouped: dict[str, list[str]] = defaultdict(list)
    details: dict[str, dict[str, Any]] = {}
    for nodeid in sorted(observed):
        outcome, summary_detail = observed[nodeid]
        section = _section_for(nodeid, sections)
        exception = _exception_type(section, summary_detail)
        root = _root_frame(_frames(section), nodeid)
        key = {"exception": exception, "root_frame": f"{root['file']}:{root['line']}"}
        digest = hashlib.sha256(
            json.dumps(key, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        fingerprint = "sha256:" + digest
        grouped[fingerprint].append(nodeid)
        details[fingerprint] = {"exception_type": exception, "root_frame": root, "outcome": outcome}

    groups = []
    for fingerprint, nodeids in sorted(grouped.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        info = details[fingerprint]
        groups.append({
            "fingerprint": fingerprint,
            "exception_type": info["exception_type"],
            "root_frame": info["root_frame"],
            "status": "MATCHED" if info["root_frame"]["kind"] != "UNKNOWN"
                      and info["exception_type"] != "UNKNOWN" else "UNKNOWN",
            "tests": nodeids,
            "test_files": sorted({node.split("::", 1)[0] for node in nodeids}),
        })
    return {
        "schema": SCHEMA,
        "failed_count": len(observed),
        "group_count": len(groups),
        "groups": groups,
        "log_sha256": hashlib.sha256(log.encode("utf-8")).hexdigest(),
        "authority": "DIAGNOSTIC_ONLY",
    }


def targeted_nodeids(report: dict[str, Any]) -> list[str]:
    """Validated, deduplicated node IDs; raises ValueError (fail closed)."""
    if not isinstance(report, dict) or report.get("schema") != SCHEMA or not isinstance(report.get("groups"), list):
        raise ValueError("unsupported failure triage report schema")
    nodeids: set[str] = set()
    for group in report["groups"]:
        tests = group.get("tests") if isinstance(group, dict) else None
        if not isinstance(tests, list):
            raise ValueError("failure triage group has no test list")
        for nodeid in tests:
            if not isinstance(nodeid, str) or not is_safe_nodeid(nodeid):
                raise ValueError(f"refusing unsafe pytest node id: {nodeid!r}")
            nodeids.add(nodeid)
    if len(nodeids) > MAX_TARGETED:
        raise ValueError(f"too many failed node ids for a targeted rerun ({len(nodeids)} > {MAX_TARGETED})")
    return sorted(nodeids)


def run_targeted(report: dict[str, Any], *, python: str = sys.executable) -> int:
    nodeids = targeted_nodeids(report)
    if not nodeids:
        print("NO_TARGETED_TESTS (targeted rerun is not evidence; run the full suite)")
        return 0
    print("TARGETED_NODEIDS " + json.dumps(nodeids), flush=True)
    command = [python, *FULL_PYTEST_COMMAND[1:], "--tb=short", *nodeids]
    return subprocess.run(command, check=False).returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("log", nargs="?", help="pytest log to fingerprint")
    parser.add_argument("--output", help="write JSON report to this path")
    parser.add_argument("--input", help="existing JSON report for --run-targeted")
    parser.add_argument("--run-targeted", action="store_true",
                        help="rerun only failed node IDs; never overrides the original CI verdict")
    parser.add_argument("--summary", action="store_true", help="print one line per group instead of JSON")
    args = parser.parse_args(argv)
    if args.run_targeted:
        if not args.input:
            parser.error("--run-targeted requires --input")
        return run_targeted(json.loads(Path(args.input).read_text(encoding="utf-8")))
    if not args.log:
        parser.error("a pytest log is required unless --run-targeted is used")
    report = parse_failures(Path(args.log).read_text(encoding="utf-8", errors="replace"))
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    if args.summary:
        for group in report["groups"]:
            frame = group["root_frame"]
            print(f"{group['fingerprint'][7:19]} {group['status']:7} {len(group['tests']):3} "
                  f"{group['exception_type']} @ {frame['file']}:{frame['line']} ({frame['function']})")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
