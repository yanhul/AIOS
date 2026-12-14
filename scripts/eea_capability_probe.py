#!/usr/bin/env python3
"""Print the EEA runner capability report (read-only). Exit 0 only if every check holds."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.eea import capability  # noqa: E402

if __name__ == "__main__":
    report = capability.probe()
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if report["ready"] else 3)
