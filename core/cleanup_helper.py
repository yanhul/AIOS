"""Delegated privileged cleanup of ONE pinned AIOS run root (F7-AUDIT-06). stdlib-only.

Usage: ``python -I cleanup_helper.py <run-root> <dev> <ino>`` (as root, via ``sudo -n``).
Refuses unless the path is an AIOS run root (basename prefix), a real directory
(not a symlink) whose (dev, ino) matches the identity the orchestrator pinned at
creation. Removal is fd-based, never follows symlinks and never crosses a mount.
"""
import json
import os
import sys

sys.path.append(os.path.dirname(os.path.abspath(__file__)))  # after stdlib: no shadowing
from run_cleanup import RUN_PREFIX, remove_tree  # noqa: E402  (same trusted directory)


def main(argv) -> int:
    root, dev, ino = argv[1], int(argv[2]), int(argv[3])
    if not os.path.isabs(root) or not os.path.basename(root).startswith(RUN_PREFIX) or os.path.islink(root):
        print(json.dumps({"refused": "not an AIOS run root"}))
        return 2
    report = remove_tree(root, dev=dev, ino=ino, uid=None)
    try:
        st = os.lstat(root)
        if (st.st_dev, st.st_ino) == (dev, ino):
            os.rmdir(root)
    except FileNotFoundError:
        pass
    except OSError as exc:
        report["errors"].append(f"rmdir run root: {exc}")
    report["residual"] = os.path.lexists(root)
    print(json.dumps(report, sort_keys=True))
    return 0 if not report["residual"] and not report["errors"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
