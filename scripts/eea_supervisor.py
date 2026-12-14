#!/usr/bin/env python3
"""EEA Supervisor CLI. Must be run from a checkout of the locked base_commit, never from the candidate.

Prints the preflight result as JSON. Exit code: 0 never means PASS; 2 for ATTESTED (execution facts only), 3 for UNKNOWN, 4 for BLOCKED.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.eea import supervisor  # noqa: E402
from core.eea.execute import ExecConfig  # noqa: E402

EXIT = {"ATTESTED": 2, "UNKNOWN": 3, "BLOCKED": 4}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--git-dir", required=True)
    ap.add_argument("--request", required=True, help="JSON file with the run request")
    ap.add_argument("--key")
    ap.add_argument("--ledger")
    ap.add_argument("--candidate-root", action="append", default=[])
    ap.add_argument("--work-root", help="runner-owned 0711 directory; enables execution if every precondition holds")
    ap.add_argument("--wheel-cache")
    a = ap.parse_args(argv)
    with open(a.request, encoding="utf-8") as fh:
        req = json.load(fh)
    cfg = None
    if a.work_root:
        env = {k: v for k, v in os.environ.items() if k.startswith("AIOS_EEA_")}
        cfg = ExecConfig(work_root=a.work_root, env=env, wheel_cache=a.wheel_cache)
    res = supervisor.run(req, git_dir=a.git_dir, key_path=a.key, ledger_dir=a.ledger,
                         candidate_roots=a.candidate_root, exec_config=cfg)
    print(json.dumps(res, indent=2, sort_keys=True, default=lambda b: f"<{len(b)} bytes>"))
    return EXIT.get(res["status"], 3)


if __name__ == "__main__":
    sys.exit(main())
