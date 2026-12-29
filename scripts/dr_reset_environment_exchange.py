#!/usr/bin/env python3
"""B25 controller SSH exchange: observe only; no task/permit/command dispatch."""
import argparse
import sys
from core.vnext_authority import Denied,canonical
from core.vnext_environment import evaluate
from core.vnext_environment_transport import exchange_ssh,validate_target
from scripts.dr_reset_environment import bounded_file,decode,key_file

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("challenge-file","target-file","key-file"):p.add_argument("--"+name,required=True)
    a=p.parse_args(argv)
    try:
        c=decode(bounded_file(a.challenge_file,private=True))
        config=validate_target(decode(bounded_file(a.target_file,private=True)),c)
        registered=key_file(a.key_file,private=True)  # fixed before contacting target
        secret=bounded_file(config["identity_file"],private=True)
        raw=exchange_ssh(c,config,secret)
        result=evaluate(c,decode(raw),registered_key=registered)
        print(canonical(result))
        return 3 if result["status"]=="HOLD" else 0
    except (Denied,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError):
        print(canonical({"status":"DENIED","authority":"NONE","production":"HOLD"}))
        return 2
if __name__=="__main__":sys.exit(main())
