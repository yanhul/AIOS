#!/usr/bin/env python3
"""Operational entry point of the B32 AIOS receiver for the Timon B31 bridge (`timon.cf-bridge.v1`).

Production is HOLD: there is no release-vouched AIOS authority key in Timon
(CLOUDFLARE_BRIDGE_VOUCHED_AUTHORITIES is EMPTY), no independently qualified v2 route in the Kernel
registry (CF_QUALIFIED_ROUTES is EMPTY) and no authoritative FREE hard-cap evidence source. This
entry point therefore refuses BEFORE reading keys, binding a socket or contacting the Kernel. The
receiver itself (core.vnext_cf_bridge) is exercised only by the offline fixtures under tests/.
"""
import argparse
import json
import sys


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve")
    serve.add_argument("--config", required=True)
    p.parse_args(argv)
    print(json.dumps({"status": "HOLD", "authority": "NONE", "retry": False, "bound": False,
                      "reason": "CF bridge receiver production HOLD: no vouched authority key, no qualified v2 route, "
                                "no authoritative free evidence source; nothing started"}, sort_keys=True))
    return 2


if __name__ == "__main__":
    sys.exit(main())
