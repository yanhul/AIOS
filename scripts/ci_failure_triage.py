#!/usr/bin/env python3
"""Fingerprint pytest failures and rerun only the failed node IDs.

This is diagnostic tooling: a targeted rerun never changes the original CI verdict.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

SCHEMA = "aios.ci-failure-fingerprints/v1"
FAILED_RE = re.compile(r"^FAILED\\s+(\\S+)")
HEADING_RE = re.compile(r"^_{3,}\\s+(.*?)\\s+_{3,}\\s*$")
FRAME_RE = re.compile(r"([A-Za-z0-9_./-]+\\.py):\\d+(?::\\d+)?")
SUMMARY_RE = re.compile(r"^=+ short test summary info =+")
ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]+")
TMP_RE = re.compile(r"/tmp/[^\\s:'\"]+")


def _normalise(value: str) -> str:
    value = ADDRESS_RE.sub("0xADDR", value)
    value = TMP_RE.sub("<TMP>", value)
    return " ".join(value.split())


def parse_failures(log: str) -> dict:
    """Group failed pytest node IDs by exception signature and project traceback frames."""
    lines = log.splitlines()
    failed = []
    for line in lines:
        match = FAILED_RE.match(line.strip())
        if match:
            failed.append(match.group(1))

    sections: dict[str, list[str]] = {}
    current = None
    for line in lines:
        if SUMMARY_RE.match(line):
            current = None
            continue
        heading = HEADING_RE.match(line)
        if heading:
            current = heading.group(1).strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

    grouped = defaultdict(list)
    unmatched = []
    for nodeid in sorted(set(failed)):
        short = nodeid.split("::", 1)[-1]
        section = sections.get(nodeid) or sections.get(short) or []
        exception = ""
        for line in reversed(section):
            stripped = line.strip()
            if stripped.startswith("E ") and re.search(r"(?:Error|Exception|Failed|assert)", stripped):
                exception = _normalise(stripped[2:])
                break
        frames = []
        for line in section:
            if " in " not in line and not line.lstrip().startswith((">", "E ")):
                match = FRAME_RE.search(line)
                if match:
                    path = match.group(1)
                    if path.startswith(("core/", "scripts/")):
                        frames.append(path)
        frames = list(dict.fromkeys(frames[-3:]))
        if not exception:
            # Fallback is intentionally coarse; the test IDs remain distinct in the group.
            exception = "pytest failure detail unavailable"
        exception_type = re.search(r"([A-Za-z_][A-Za-z0-9_]*(?:Error|Exception))", exception)
        signature = {"exception": exception_type.group(1) if exception_type else exception,
                     "frames": frames if frames else [nodeid.split("::", 1)[0]]}
        encoded = json.dumps(signature, sort_keys=True, separators=(",", ":")).encode()
        fingerprint = hashlib.sha256(encoded).hexdigest()[:16]
        grouped[fingerprint].append(nodeid)

    groups = []
    for fingerprint, nodeids in sorted(grouped.items()):
        signature_node = nodeids[0]
        section = sections.get(signature_node) or sections.get(signature_node.split("::", 1)[-1]) or []
        exception = next((_normalise(x.strip()[2:]) for x in reversed(section)
                          if x.strip().startswith("E ") and re.search(r"(?:Error|Exception|Failed|assert)", x)), 
                         "pytest failure detail unavailable")
        frames = []
        for line in section:
            match = FRAME_RE.search(line)
            if match and match.group(1).startswith(("core/", "scripts/")):
                frames.append(match.group(1))
        groups.append({
            "fingerprint": fingerprint,
            "exception": exception,
            "tests": nodeids,
            "test_files": sorted({n.split("::", 1)[0] for n in nodeids}),
            "project_frames": list(dict.fromkeys(frames[-3:])),
            "targeted_command": [sys.executable, "-B", "-m", "pytest", "-q", *nodeids],
        })
    return {"schema": SCHEMA, "failed_count": len(failed), "groups": groups,
            "unmatched": unmatched}


def run_targeted(report: dict) -> int:
    if report.get("schema") != SCHEMA or not isinstance(report.get("groups"), list):
        raise ValueError("unsupported failure report schema")
    nodeids = sorted({n for group in report["groups"] for n in group.get("tests", [])})
    if not nodeids:
        print("NO_TARGETED_TESTS")
        return 0
    for nodeid in nodeids:
        if not isinstance(nodeid, str) or not nodeid.startswith("tests/") or any(c in nodeid for c in "\\r\\n"):
            raise ValueError(f"refusing unsafe pytest node id: {nodeid!r}")
    print("TARGETED_NODEIDS " + json.dumps(nodeids))
    return subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "--tb=short", *nodeids],
                          check=False, env=os.environ.copy()).returncode


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("log", nargs="?", help="pytest log to fingerprint")
    ap.add_argument("--output", help="write JSON report to this path")
    ap.add_argument("--input", help="existing JSON report for targeted execution")
    ap.add_argument("--run-targeted", action="store_true",
                    help="rerun only node IDs in --input; this does not override the original CI result")
    args = ap.parse_args()
    if args.run_targeted:
        if not args.input:
            ap.error("--run-targeted requires --input")
        return run_targeted(json.loads(Path(args.input).read_text(encoding="utf-8")))
    if not args.log:
        ap.error("a pytest log is required unless --run-targeted is used")
    report = parse_failures(Path(args.log).read_text(encoding="utf-8", errors="replace"))
    rendered = json.dumps(report, indent=2, sort_keys=True) + "\\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
