#!/usr/bin/env python3
"""Explicit B5 isolated fixture service provisioning/operation; no deployment."""
import argparse
import json
from core.vnext_service import kernel_init,witness_init,serve_kernel,serve_witness,load_config

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=["kernel-init","witness-init","witness-serve","kernel-serve"])
    p.add_argument("path")
    a=p.parse_args()
    if a.command=="kernel-init":print(json.dumps(kernel_init(a.path)))
    else:
        cfg=load_config(a.path)
        {"witness-init":witness_init,"witness-serve":serve_witness,"kernel-serve":serve_kernel}[a.command](cfg)
