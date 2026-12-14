#!/usr/bin/env python3
"""EEA runner capability report. Static facts always; with --work-root, the executable selftest
(launcher build, id pool, namespaces, maps, pivot_root, probe, init lifecycle, cgroup delegation,
clone3(CLONE_INTO_CGROUP)). Each capability is PASS / FAIL / UNKNOWN. Exit 0 only if all PASS."""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.eea import capability, selftest  # noqa: E402

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-root")
    a = ap.parse_args()
    report = {"static": capability.probe()}
    ok = False
    if a.work_root:
        report["selftest"] = selftest.run(a.work_root, {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")})
        ok = all(v == "PASS" for v in report["selftest"]["capabilities"].values())
    print(json.dumps(report, indent=2, sort_keys=True))
    sys.exit(0 if ok else 3)
