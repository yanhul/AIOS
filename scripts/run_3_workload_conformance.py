#!/usr/bin/env python3
"""Read-only migration inventory; the three legacy workload executions are retired."""
import argparse
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.run_workload_adapter import build_proposal

WORKLOADS=("yanhul/try","yanhul/android-ai-assistant","yanhul/RX50")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--runner",default=str(ROOT/"scripts/run_workload_adapter.py"))
    ap.add_argument("--root",action="append",nargs=2,metavar=("WORKLOAD_ID","PATH"),required=True)
    ap.add_argument("--receipt-dir",help="Legacy argument; no receipts are written.")
    args=ap.parse_args()
    if Path(args.runner).resolve()!=ROOT/"scripts/run_workload_adapter.py":
        raise SystemExit("custom legacy runner is not executable under vNext")
    roots=dict(args.root)
    if set(roots)!=set(WORKLOADS) or len(args.root)!=len(WORKLOADS):
        raise SystemExit("exactly three registered workload roots required")
    for name in WORKLOADS:
        try:
            proposal=build_proposal(name,"conformance-"+name.replace("/","-"),roots[name],"migration inventory")
            print(json.dumps({"workload":name,"status":"BLOCKED","authority":"NONE","proposal":proposal},sort_keys=True))
        except (ValueError,OSError) as exc:
            print(json.dumps({"workload":name,"status":"BLOCKED","authority":"NONE","reason":str(exc)},sort_keys=True))
    return 2

if __name__=="__main__":
    raise SystemExit(main())
