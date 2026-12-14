"""Independent trust pin (P0). The pin says which ``eea/trust_anchors.json`` digest at the locked base
commit is trusted, for which repository, until when.

Sources, outside the repository and outside every candidate root:
  * ``AIOS_EEA_TRUST_PIN_FILE``: a regular file (no symlink) owned by root or the runner UID, not
    group/world writable, in a directory that is not group/world writable.
  * ``AIOS_EEA_TRUST_PIN``: inline JSON from a protected deployment-environment variable.
Exactly one source. Missing, malformed, ambiguous, stale or legacy (bare digest) pins: UNKNOWN.
A pin bound to another repository, or a pin file inside a candidate root: BLOCKED.

Schemas:
  * ``aios.eea.trust_pin/v1`` (unsigned; cannot prove independence from repo admin):
      {"schema", "repository_id", "environment", "anchors_sha256", "issued_at", "expires_at"}
  * ``aios.eea.trust_pin/v2`` (signed by an independent pin-authority key, with monotonic
    ``sequence`` and ``revoked_anchors`` anti-rollback):
      {"schema", "repository_id", "environment", "anchors_sha256", "sequence",
       "revoked_anchors", "issued_at", "expires_at", "authority_key_id", "signature"}
"""
from __future__ import annotations

import json
import os
import re
import stat
import time
from dataclasses import dataclass

from . import BLOCKED, UNKNOWN
from .canonical import CanonicalError, canonical_bytes, digest
from .signer import verify_signature

SCHEMA = "aios.eea.trust_pin/v1"
SCHEMA_V2 = "aios.eea.trust_pin/v2"
PIN_DOMAIN_V2 = b"aios.eea.trust_pin/v2\x00"
FILE_ENV = "AIOS_EEA_TRUST_PIN_FILE"
INLINE_ENV = "AIOS_EEA_TRUST_PIN"
LEGACY_ENV = "AIOS_EEA_TRUST_ANCHORS_SHA256"
MAX_VALIDITY_S = 400 * 86400
CLOCK_SKEW_S = 300
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ENV_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
FIELDS = ("schema", "repository_id", "environment", "anchors_sha256", "issued_at", "expires_at")
FIELDS_V2_BODY = ("schema", "repository_id", "environment", "anchors_sha256", "sequence",
                  "revoked_anchors", "issued_at", "expires_at", "authority_key_id")
FIELDS_V2 = FIELDS_V2_BODY + ("signature",)


@dataclass(frozen=True)
class TrustPin:
    repository_id: int
    environment: str
    anchors_sha256: str
    issued_at: int
    expires_at: int
    source: str
    digest: str
    sequence: int | None = None
    revoked_anchors: tuple[str, ...] = ()
    authority_key_id: str | None = None
    schema: str = SCHEMA
    # True only when parse_v2 checked the sequence against a high-water mark that declares itself
    # independent of the verifier host (R1). Code cannot prove independence: it is deployment evidence.
    hwm_independent: bool = False


@dataclass(frozen=True)
class PinResult:
    status: str | None
    reasons: tuple
    pin: TrustPin | None = None


class HwmError(RuntimeError):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status


class FileHighWaterMark:
    """Monotonic sequence store. Note: local disk HWM still requires external anti-rollback in production.
    It lives on the verifier host and is restored together with it, so it is never ``independent``."""
    independent = False

    def __init__(self, path: str):
        self.path = path

    def check_and_advance(self, sequence: int, pin_digest: str) -> None:
        try:
            if os.path.exists(self.path):
                with open(self.path, "r", encoding="utf-8") as fh:
                    cur = json.load(fh)
                prev_seq = cur["sequence"]
                prev_dig = cur["pin_digest"]
                if type(prev_seq) is not int or prev_seq < 1 or not isinstance(prev_dig, str):
                    raise HwmError(UNKNOWN, "trust pin HWM state malformed")
                if sequence < prev_seq:
                    raise HwmError(BLOCKED, f"trust pin rollback detected (sequence {sequence} < {prev_seq})")
                if sequence == prev_seq and pin_digest != prev_dig:
                    raise HwmError(BLOCKED, f"trust pin equivocation at sequence {sequence}")
                if sequence == prev_seq:
                    return
            parent = os.path.dirname(self.path) or "."
            os.makedirs(parent, mode=0o700, exist_ok=True)
            tmp = f"{self.path}.tmp-{os.getpid()}"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, canonical_bytes({"sequence": sequence, "pin_digest": pin_digest}))
                os.fsync(fd)
            finally:
                os.close(fd)
            os.replace(tmp, self.path)
        except HwmError:
            raise
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise HwmError(UNKNOWN, f"trust pin HWM unavailable: {exc}") from None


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


def parse_v2(raw: bytes | str, source: str, *, authority_keys: dict, hwm=None,
             now: int | None = None, repository_id: int | None = None) -> PinResult:
    """Verify a signed ``aios.eea.trust_pin/v2`` pin against an independent authority keyring + HWM."""
    if not isinstance(authority_keys, dict) or not authority_keys:
        return PinResult(UNKNOWN, ("independent pin authority keys not configured",))
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return PinResult(UNKNOWN, ("trust pin v2 malformed",))
    if not isinstance(doc, dict) or set(doc) != set(FIELDS_V2) or doc.get("schema") != SCHEMA_V2:
        return PinResult(UNKNOWN, ("trust pin v2 fields/schema invalid",))
    rid, env, a, seq, rev, i, e, kid = (doc[k] for k in FIELDS_V2_BODY[1:])
    sig = doc["signature"]
    if type(rid) is not int or rid <= 0 or not isinstance(env, str) or not _ENV_NAME.match(env) \
            or not isinstance(a, str) or not _HEX64.match(a) or type(seq) is not int or seq < 1 \
            or not isinstance(rev, list) or not all(isinstance(x, str) and _HEX64.match(x) for x in rev) \
            or type(i) is not int or type(e) is not int or not 0 < e - i <= MAX_VALIDITY_S \
            or not isinstance(kid, str) or not isinstance(sig, str):
        return PinResult(UNKNOWN, ("trust pin v2 values malformed",))
    pub = authority_keys.get(kid)
    if pub is None:
        return PinResult(UNKNOWN, (f"trust pin authority key {kid} is not trusted",))
    body = {k: doc[k] for k in FIELDS_V2_BODY}
    try:
        if not verify_signature(pub, body, sig, domain=PIN_DOMAIN_V2):
            return PinResult(BLOCKED, ("trust pin v2 signature invalid",))
    except CanonicalError:
        return PinResult(BLOCKED, ("trust pin v2 canonicalization error",))
    if repository_id is not None and rid != repository_id:
        return PinResult(BLOCKED, (f"trust pin bound to repository {rid}, not {repository_id}",))
    if a in rev:
        return PinResult(BLOCKED, ("trust pin anchors_sha256 is in revoked_anchors",))
    now_s = int(time.time()) if now is None else now
    if now_s >= e:
        return PinResult(UNKNOWN, ("trust pin expired (stale)",))
    if i > now_s + CLOCK_SKEW_S:
        return PinResult(UNKNOWN, ("trust pin issued in the future",))
    pin_dig = digest(doc)
    if hwm is not None:
        try:
            hwm.check_and_advance(seq, pin_dig)
        except HwmError as exc:
            return PinResult(exc.status, (str(exc),))
    return PinResult(None, (), TrustPin(rid, env, a, i, e, source, pin_dig, seq, tuple(rev), kid, SCHEMA_V2,
                                        hwm is not None and getattr(hwm, "independent", False) is True))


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


def load(env, *, repository_id, candidate_roots=(), now: int | None = None,
         require_v2: bool = False, authority_keys: dict | None = None, hwm=None) -> PinResult:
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
        if require_v2:
            return parse_v2(raw, source, authority_keys=authority_keys or {}, hwm=hwm,
                            now=now, repository_id=repository_id)
        try:
            doc = json.loads(raw)
        except (ValueError, TypeError):
            return PinResult(UNKNOWN, ("trust pin malformed",))
        if isinstance(doc, dict) and doc.get("schema") == SCHEMA_V2:
            return parse_v2(raw, source, authority_keys=authority_keys or {}, hwm=hwm,
                            now=now, repository_id=repository_id)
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
