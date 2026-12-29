"""AIOS executable entry point: governed vNext routes by default.

Historical read-only inspect remains explicitly available from source;
legacy snapshot/effect writing is retired. See `python aios.py routes`.
"""
import sys
from cli.vnext import main as vnext_main

def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if args and args[0]=="inspect":
        # Compatibility only. No legacy module is imported by normal vNext
        # mission, review, experiment, memory or authority commands.
        from cli.aios import main as historical_inspect
        return historical_inspect(args)
    return vnext_main(args)

if __name__=="__main__":raise SystemExit(main())
