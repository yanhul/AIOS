"""Independent trust pin (P0). The pin says which ``eea/trust_anchors.json`` digest at the locked base
commit is trusted, for which repository, until when.

Sources, outside the repository and outside every candidate root:
  * ``AIOS_EEA_TRUST_PIN_FILE``: a regular file (no symlink) owned by root or the runner UID, not
    group/world writable, in a directory that is not group/world writable.
  * ``AIOS_EEA_TRUST_PIN``: inline JSON from a protected deployment-environment variable.
Exactly one source. Missing, malformed, ambiguous, stale or legacy (bare digest) pins: UNKNOWN.
A pin bound to another repository, or a pin file inside a candidate root: BLOCKED.

Schema ``aios.eea.trust_pin/v1``::

    {"schema": ..., "repository_id": <int>, "environment": "<name>", "anchors_sha256": "<64 hex>",
     "issued_at": <unix s>, "expires_at": <unix s>}

This module cannot prove that an environment variable was set by a protected environment; that
provenance is external evidence (see docs/F7_EEA_IMPLEMENTATION_STATUS.md). The pin's ``source`` is
recorded so a production verifier can require a specific one.
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass

from . import BLOCKED, UNKNOWN
from .canonical import digest

SCHEMA = "aios.eea.trust_pin/v1"
FILE_ENV = "AIOS_EEA_TRUST_PIN_FILE"
INLINE_ENV = "AIOS_EEA_TRUST_PIN"
LEGACY_ENV = "AIOS_EEA_TRUST_ANCHORS_SHA256"
MAX_VALIDITY_S = 400 * 86400
CLOCK_SKEW_S = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ENV_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
FIELDS = ("schema", "repository_id", "environment", "anchors_sha256", "issued_at", "expires_at")


@dataclass(frozen=True)
class TrustPin:
    repository_id: int
    environment: str
    anchors_sha256: str
    issued_at: int
    expires_at: int
    source: str
    digest: str


@dataclass(frozen=True)
class PinResult:
    status: str | None
    reasons: tuple
    pin: TrustPin | None = None


def parse(raw: bytes | str, source: str) -> TrustPin:
    doc = json.loads(raw)
    if not isinstance(doc, dict) or set(doc) != set(FIELDS) or doc["schema"] != SCHEMA:
        raise ValueError("pin fields/schema")
    rid, env, a, i, e = (doc[k] for k in FIELDS[1:])
    if type(rid) is not int or rid <= 0 or not isinstance(env, str) or not _ENV_NAME.match(env) \
            or not isinstance(a, str) or not _HEX64.match(a) or type(i) is not int or type(e) is not int \
            or not 0 < e - i <= MAX_VALIDITY_S:
        raise ValueError("pin values")
    return TrustPin(rid, env, a, i, e, source, digest(doc))


def _inside(path, roots):
    real = os.path.realpath(path)
    return any(real == os.path.realpath(r) or real.startswith(os.path.realpath(r).rstrip("/") + "/") for r in roots)


# File systems on which another party (FUSE daemon, remote server) controls the content.
_UNTRUSTED_FS = ("fuse", "nfs", "nfs4", "cifs", "smb3", "9p", "sshfs", "overlay-user")


def _trusted_owner(st):
    return st.st_uid in (0, os.geteuid())


def _dir_ok(st):
    if not stat.S_ISDIR(st.st_mode) or not _trusted_owner(st):
        return False
    if st.st_mode & 0o022:
        # group/world-writable only as a root-owned sticky directory such as /tmp: other users can
        # create names there but cannot rename or replace an entry owned by root/runner
        return st.st_uid == 0 and bool(st.st_mode & stat.S_ISVTX)
    return True


def _mount_fstype(fd):
    """File system type of the mount holding ``fd`` (from /proc/self/fdinfo mnt_id + mountinfo)."""
    mnt = None
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as fh:
        for line in fh:
            if line.startswith("mnt_id:"):
                mnt = line.split()[1]
    if mnt is None:
        return None
    with open("/proc/self/mountinfo", encoding="utf-8") as fh:
        for line in fh:
            left, _, right = line.partition(" - ")
            if left.split(" ", 1)[0] == mnt:
                return right.split(" ", 1)[0]
    return None


def _read_file(path, candidate_roots):
    """Descriptor-based: walk from / with O_PATH|O_NOFOLLOW (no symlink anywhere), check every
    directory on the opened descriptor, open the final component relative to its verified parent and
    read from that descriptor. A rename or symlink swap after a check cannot redirect the read."""
    if not os.path.isabs(path):
        raise PermissionError("pin file path must be absolute")
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise PermissionError("pin file path must be normalized")
    flags_dir = os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    fd = os.open("/", flags_dir)
    try:
        if not _dir_ok(os.fstat(fd)):
            raise PermissionError("/ is not root-owned and write-protected")
        for name in parts[:-1]:
            try:
                nfd = os.open(name, flags_dir, dir_fd=fd)
            except OSError as exc:
                raise PermissionError(f"pin path component {name!r} is not a plain directory: {exc.strerror}") \
                    from None
            os.close(fd)
            fd = nfd
            if not _dir_ok(os.fstat(fd)):
                raise PermissionError(f"pin directory {name!r} is writable by someone other than root/runner")
        try:
            ffd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        except OSError as exc:
            raise PermissionError(f"pin file not openable without following links: {exc.strerror}") from None
    finally:
        os.close(fd)
    try:
        real = os.readlink(f"/proc/self/fd/{ffd}")
        if _inside(real, candidate_roots):
            raise PermissionError("BLOCKED:pin file inside a candidate root")
        st = os.fstat(ffd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("pin file is not a regular file")
        if not _trusted_owner(st) or st.st_mode & 0o022:
            raise PermissionError("pin file writable by someone other than root/runner")
        if st.st_nlink != 1:
            raise PermissionError("pin file has additional hard links")
        fstype = _mount_fstype(ffd)
        if fstype is None or fstype.split(".", 1)[0] in _UNTRUSTED_FS or fstype in _UNTRUSTED_FS:
            raise PermissionError(f"pin file is on an untrusted or unknown file system ({fstype})")
        data = os.read(ffd, 65537)
        if len(data) > 65536:
            raise PermissionError("pin file too large")
        return data
    finally:
        os.close(ffd)


def load(env, *, repository_id, candidate_roots=(), now: int | None = None) -> PinResult:
    now = int(time.time()) if now is None else now
    has_file, has_inline = bool(env.get(FILE_ENV)), bool(env.get(INLINE_ENV))
    if env.get(LEGACY_ENV) and not (has_file or has_inline):
        return PinResult(UNKNOWN, ("bare anchors digest is not accepted: no repository binding or expiry",))
    if not (has_file or has_inline):
        return PinResult(UNKNOWN, ("trust-anchor pin missing (independent configuration not provided)",))
    if has_file and has_inline:
        return PinResult(UNKNOWN, ("ambiguous trust pin: both file and inline sources set",))
    try:
        if has_file:
            raw, source = _read_file(env[FILE_ENV], candidate_roots), "file"
        else:
            raw, source = env[INLINE_ENV], "env"
        pin = parse(raw, source)
    except PermissionError as exc:
        msg = str(exc)
        if msg.startswith("BLOCKED:"):
            return PinResult(BLOCKED, (msg[8:],))
        return PinResult(UNKNOWN, (msg,))
    except (OSError, ValueError, TypeError, KeyError):
        return PinResult(UNKNOWN, ("trust pin malformed",))
    if pin.repository_id != repository_id:
        return PinResult(BLOCKED, (f"trust pin bound to repository {pin.repository_id}, not {repository_id}",))
    if now >= pin.expires_at:
        return PinResult(UNKNOWN, ("trust pin expired (stale)",))
    if pin.issued_at > now + CLOCK_SKEW_S:
        return PinResult(UNKNOWN, ("trust pin issued in the future",))
    return PinResult(None, (), pin)
