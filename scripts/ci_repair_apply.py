#!/usr/bin/env python3
"""Disabled legacy single-shot CI repair caller.

This implementation created a worker-owned temporary authority store and
issued permits directly from the caller process. It is not compatible with
the independent authority service boundary and must not be used.
"""


def main() -> int:
    raise SystemExit(
        "legacy ci_repair_apply.py is disabled; use the governed multi-attempt "
        "caller only after independent authority service deployment is complete"
    )


if __name__ == "__main__":
    raise SystemExit(main())
