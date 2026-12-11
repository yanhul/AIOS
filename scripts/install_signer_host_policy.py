#!/usr/bin/env python3
"""Install (or remove) the root-owned signer host policy read by core/sandbox_supervisor.py.

The supervisor's host mode runs ONLY the attestation signer described by this file. Every value must be
given explicitly by the operator; nothing is guessed. The file is written atomically, root:root 0644,
into a root-owned 0755 directory. The supervisor re-validates everything (ownership, writability, the
interpreter and the whole ``<code_root>/core`` tree) on every host-mode launch.

  sudo python3 -I scripts/install_signer_host_policy.py install --signer-uid N --signer-gid N \\
       --python /abs/real/python --code-root /abs/real/checkout
  sudo python3 -I scripts/install_signer_host_policy.py remove [--if-content FILE]
"""
import argparse
import json
import os
import sys

POLICY_PATH = "/etc/aios/signer-host-policy.json"
SCHEMA = "aios.signer-host-policy/v1"


def policy_doc(uid: int, gid: int, python: str, code_root: str) -> dict:
    return {"schema": SCHEMA, "signer_uid": uid, "signer_gid": gid, "python": python, "code_root": code_root}


def install(path: str, doc: dict) -> None:
    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o755, exist_ok=True)
    os.chown(d, 0, 0)
    os.chmod(d, 0o755)
    tmp = f"{path}.tmp.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.write(fd, (json.dumps(doc, sort_keys=True) + "\n").encode("utf-8"))
        os.fchown(fd, 0, 0)
        os.fchmod(fd, 0o644)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("install")
    i.add_argument("--signer-uid", type=int, required=True)
    i.add_argument("--signer-gid", type=int, required=True)
    i.add_argument("--python", required=True)
    i.add_argument("--code-root", required=True)
    i.add_argument("--path", default=POLICY_PATH)
    r = sub.add_parser("remove")
    r.add_argument("--path", default=POLICY_PATH)
    r.add_argument("--if-content", help="remove only if the installed file equals this file byte for byte")
    a = ap.parse_args(argv)
    if a.cmd == "install":
        own = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        if os.path.realpath(a.code_root) != own or a.code_root != own:
            raise SystemExit(f"--code-root must be this installer's own tree ({own}); the supervisor refuses any other")
        install(a.path, policy_doc(a.signer_uid, a.signer_gid, a.python, a.code_root))
        print(a.path)
        return 0
    if os.geteuid() != 0:
        raise SystemExit("must run as root")
    try:
        cur = open(a.path, "rb").read()
    except FileNotFoundError:
        return 0
    if a.if_content is not None and cur != open(a.if_content, "rb").read():
        print("installed policy differs; left in place", file=sys.stderr)
        return 3
    os.unlink(a.path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
