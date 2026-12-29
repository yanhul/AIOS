#!/usr/bin/env python3
"""Explicit owner-only one-task reference control provision/serve (never auto deploy)."""
import argparse
from pathlib import Path
from core.vnext_task_control import from_files


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("provision", "serve"))
    p.add_argument("--config", required=True, type=Path)
    p.add_argument("--binding", required=True, type=Path)
    p.add_argument("--state-root", required=True, type=Path)
    p.add_argument("--socket", type=Path)
    a = p.parse_args(argv)
    c = from_files(a.config, a.binding, a.state_root)
    if a.command == "provision":
        if a.socket is not None:
            p.error("provision has no listener")
        c.provision()
    else:
        if a.socket is None:
            p.error("serve requires separate provisioned socket")
        c.serve(a.socket)


if __name__ == "__main__":
    main()
