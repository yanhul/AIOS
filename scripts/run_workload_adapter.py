#!/usr/bin/env python3
"""Retired legacy executor. Build a data-only vNext proposal, never execute.

This deliberately replaces self-issued legacy permits and self-reported
receipts. Existing receipt paths are not trusted, read, overwritten or reused.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import stat
import sys

AIOS_ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(AIOS_ROOT))
from core.vnext_migration import CATALOG_SHA256,WORKLOADS,MAX_MANIFEST,MAX_ADAPTER,sha,manifest_data,proposal_data


def _bounded_read(root,relative,limit):
    """Open only plain files below the explicit workload root; no symlink walk."""
    parts=relative.split("/")
    if any(x in ("",".","..") for x in parts):
        raise ValueError("unsafe workload path")
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=child
        f=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        try:
            info=os.fstat(f)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>limit:
                raise ValueError("unsafe or oversized workload file")
            with os.fdopen(f,"rb",closefd=False) as stream:
                data=stream.read(limit+1)
            if not 0<len(data)<=limit:
                raise ValueError("invalid workload file size")
            return data
        finally:os.close(f)
    finally:os.close(fd)


def build_proposal(workload,execution,cwd,problem,command=(),*,emit_artifacts=False):
    if workload not in WORKLOADS:
        raise ValueError("unregistered workload")
    if sha((AIOS_ROOT/"capabilities/registry.yaml").read_bytes())!=CATALOG_SHA256:
        raise ValueError("reviewed catalog digest mismatch")
    root=Path(cwd).resolve(strict=True)
    _,manifest_path,_=WORKLOADS[workload]
    raw=_bounded_read(root,manifest_path,MAX_MANIFEST)
    manifest=manifest_data(workload,raw)
    adapter=manifest["adapter"]
    if command:
        # Old CLI arguments may only *identify* the declared adapter; they no
        # longer instruct Python, shell or any provider to run a command.
        if len(command)!=2 or command[1]!=adapter:
            raise ValueError("execution command does not match manifest adapter")
        interpreter=command[0]
        same_python=Path(interpreter).is_absolute() and Path(interpreter).resolve()==Path(sys.executable).resolve()
        if (adapter.endswith(".py") and interpreter not in ("python","python3",sys.executable) and not same_python) or (
                adapter.endswith(".sh") and command[0] not in ("bash","sh","/bin/bash","/bin/sh")):
            raise ValueError("declared adapter interpreter mismatch")
    raw_adapter=_bounded_read(root,adapter,MAX_ADAPTER)
    input_digest=sha(json.dumps({"problem":problem,"workload_id":workload},sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())
    proposal=proposal_data(workload,execution,input_digest,raw,raw_adapter)
    if emit_artifacts:
        proposal.update(manifest=base64.b64encode(raw).decode(),adapter=base64.b64encode(raw_adapter).decode())
    return proposal


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--workload-id",required=True)
    p.add_argument("--execution-id",required=True)
    p.add_argument("--cwd",required=True)
    p.add_argument("--problem",required=True)
    p.add_argument("--timeout-seconds",type=int,default=300)
    p.add_argument("--policy-digest")
    p.add_argument("--receipt-path")
    p.add_argument("--emit-artifacts",action="store_true",help="Include bounded exact bytes for LOCAL owner signing; not a receipt.")
    args,cmd=p.parse_known_args()
    if cmd and cmd[0]=="--":cmd=cmd[1:]
    try:
        if not 1<=args.timeout_seconds<=3600:
            raise ValueError("timeout outside governed range")
        proposal=build_proposal(args.workload_id,args.execution_id,args.cwd,args.problem,
                                cmd,emit_artifacts=args.emit_artifacts)
        result={"status":"BLOCKED","classification":"UNMIGRATED_PROPOSAL","authority":"NONE",
                "reason":"signed vNext admission and qualified capability required", "proposal":proposal,
                "legacy_receipt_ignored":args.receipt_path is not None}
    except (OSError,ValueError,TypeError) as exc:
        result={"status":"BLOCKED","authority":"NONE","reason":str(exc)}
    print(json.dumps(result,sort_keys=True,separators=(",",":")))
    # No workload executes, no PASS or execution receipt exists on this path.
    return 2

if __name__=="__main__":
    raise SystemExit(main())
