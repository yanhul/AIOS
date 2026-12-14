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

import fcntl
import json
import os
import re
import secrets
import stat
import time
import weakref
from dataclasses import dataclass

from . import BLOCKED, UNKNOWN
from .canonical import CanonicalError, canonical_bytes, digest, sha256_hex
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
# Signature input (pin and revocation list alike): DOMAIN || canonical_bytes(body), where body is the
# document without "signature" and canonical_bytes is core.eea.canonical (sorted keys, no whitespace,
# UTF-8, integers only). The pin digest is digest(document including "signature").
FIELDS_V2_BODY = ("schema", "repository_id", "environment", "anchors_sha256", "sequence",
                  "previous_pin_digest", "revoked_anchors", "issued_at", "expires_at", "authority_key_id")
FIELDS_V2 = FIELDS_V2_BODY + ("signature",)
REVOCATIONS_SCHEMA = "aios.eea.trust_pin_revocations/v1"
REVOCATIONS_DOMAIN = b"aios.eea.trust_pin_revocations/v1\x00"
REVOCATIONS_BODY = ("schema", "repository_id", "environment", "revoked_pin_digests", "min_sequence",
                    "issued_at", "expires_at", "authority_key_id")
MAX_REVOCATIONS_TTL_S = 86400
# Pins produced by parse_v2 in this process. The production verifier accepts only these objects, so a
# TrustPin constructed or copied by a caller (dataclasses.replace) cannot claim v2 verification.
# Keyed by object identity: TrustPin is a frozen dataclass whose equality is by value, so a value-based
# set would also accept an equal copy that never went through parse_v2.
_VERIFIED_V2: weakref.WeakValueDictionary = weakref.WeakValueDictionary()


def production_pin_ok(pin) -> bool:
    """Production requirement (verifier and Supervisor): verified by parse_v2 in this process, schema v2,
    independent high-water mark, fresh signed revocation list."""
    return is_verified_v2(pin) and getattr(pin, "schema", None) == SCHEMA_V2 \
        and getattr(pin, "hwm_independent", False) is True and getattr(pin, "revocation_checked", False) is True \
        and getattr(pin, "revocation_min_sequence", None) == getattr(pin, "sequence", 0)


def is_verified_v2(pin) -> bool:
    return pin is not None and _VERIFIED_V2.get(id(pin)) is pin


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
    previous_pin_digest: str | None = None
    revocation_checked: bool = False  # a fresh, authority-signed revocation list was checked
    # G2: min_sequence of that list. Production requires it to equal ``sequence``: the authority's fresh
    # signed statement names the current pin, so an older pin is refused even if the mark was restored.
    revocation_min_sequence: int | None = None


@dataclass(frozen=True)
class PinResult:
    status: str | None
    reasons: tuple
    pin: TrustPin | None = None


class HwmError(RuntimeError):
    def __init__(self, status: str, reason: str):
        super().__init__(reason)
        self.status = status


def _next_revocations(seen, revocations):
    """F1: lists are accepted only in non-decreasing issued_at order; same issued_at must be the same list."""
    if revocations is None:
        return seen
    r_at, r_dig = revocations
    if seen is not None and r_at < seen["issued_at"]:
        raise HwmError(BLOCKED, "revocation list rollback: older than the newest list already seen")
    if seen is not None and r_at == seen["issued_at"] and r_dig != seen["digest"]:
        raise HwmError(BLOCKED, "revocation list equivocation at the same issued_at")
    return {"issued_at": r_at, "digest": r_dig}


class FileHighWaterMark:
    """Monotonic sequence store on the verifier host. Restored together with that host, so it is never
    ``independent`` and production refuses it; it still enforces the genesis and rotation rules.

    G1: a missing mark is UNKNOWN, never first use. The mark is created or re-created only by
    ``initialize`` from a threshold-signed ceremony (``trust_mark``). Updates are serialized with an
    exclusive lock, written to a unique temp file, fsynced, renamed and the directory fsynced; any write
    whose durability is uncertain raises UNKNOWN so the presented pin is not accepted."""
    independent = False

    def __init__(self, path: str):
        self.path = path

    def _read(self):
        """(raw bytes or None if absent, parsed state or None if unusable)."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return None, None
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
                raise HwmError(UNKNOWN, "trust pin HWM file not a private runner-owned regular file")
            raw = os.read(fd, 65537)
        finally:
            os.close(fd)
        try:
            cur = json.loads(raw)
            rv = cur.get("revocations", 0) if isinstance(cur, dict) else 0
            ok = isinstance(cur, dict) and set(cur) == {"sequence", "pin_digest", "ceremony_digest", "revocations"} \
                and (rv is None or (isinstance(rv, dict) and set(rv) == {"issued_at", "digest"}
                                    and type(rv["issued_at"]) is int and isinstance(rv["digest"], str)
                                    and bool(_HEX64.match(rv["digest"])))) \
                and type(cur["sequence"]) is int and cur["sequence"] >= 1 \
                and isinstance(cur["pin_digest"], str) and _HEX64.match(cur["pin_digest"]) \
                and isinstance(cur["ceremony_digest"], str) and _HEX64.match(cur["ceremony_digest"]) \
                and raw == canonical_bytes(cur)
        except (ValueError, TypeError, CanonicalError):
            ok = False
        return raw, (cur if ok else None)

    def _lock(self):
        parent = os.path.dirname(self.path) or "."
        lfd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(lfd, fcntl.LOCK_EX)
        except OSError:
            os.close(lfd)
            raise
        return lfd, parent

    def _write(self, parent, state):
        tmp = f"{self.path}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            data = canonical_bytes(state)
            if os.write(fd, data) != len(data):
                raise OSError("short write")
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)

    def initialize(self, ceremony_raw, *, ceremony_keys: dict, pin_authority_keys: dict, repository_id: int,
                   environment: str, now: int | None = None) -> dict:
        """Create (genesis) or re-seed (recovery) the mark from a verified ceremony. The ceremony record is
        appended to ``<path>.audit`` before the mark is written. Raises HwmError."""
        from .trust_mark import CeremonyError, verify_ceremony
        now = int(time.time()) if now is None else now
        lfd = None
        try:
            lfd, parent = self._lock()
            raw, _ = self._read()
            try:
                c = verify_ceremony(ceremony_raw, ceremony_keys, pin_authority_keys=pin_authority_keys,
                                    repository_id=repository_id, environment=environment, now=now,
                                    mark_present=raw is not None,
                                    current_mark_digest=None if raw is None else sha256_hex(raw))
            except CeremonyError as exc:
                raise HwmError(exc.status, str(exc)) from None
            if self._ceremony_used(c["ceremony_id"], c["ceremony_digest"]):
                raise HwmError(BLOCKED, f"ceremony {c['ceremony_id']} already applied (replay)")
            afd = os.open(self.path + ".audit", os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW
                          | os.O_CLOEXEC, 0o600)
            try:
                line = canonical_bytes({"ceremony_id": c["ceremony_id"], "ceremony_digest": c["ceremony_digest"],
                                        "action": c["action"], "sequence": c["sequence"],
                                        "pin_digest": c["pin_digest"], "prior_mark_digest": c["prior_mark_digest"],
                                        "applied_at": now}) + b"\n"
                os.write(afd, line)
                os.fsync(afd)
            finally:
                os.close(afd)
            self._write(parent, {"sequence": c["sequence"], "pin_digest": c["pin_digest"],
                                 "ceremony_digest": c["ceremony_digest"], "revocations": None})
            return c
        except HwmError:
            raise
        except (OSError, ValueError, TypeError, CanonicalError) as exc:
            raise HwmError(UNKNOWN, f"trust pin HWM initialization outcome uncertain: {exc}") from None
        finally:
            if lfd is not None:
                os.close(lfd)

    def _ceremony_used(self, cid, cdig) -> bool:
        try:
            with open(self.path + ".audit", "rb") as fh:
                for line in fh:
                    rec = json.loads(line)
                    if rec.get("ceremony_id") == cid or rec.get("ceremony_digest") == cdig:
                        return True
        except FileNotFoundError:
            return False
        return False

    def advance_revocations(self, revocations: tuple) -> None:
        """Record an authentic list that refused the presented pin, so the refusal cannot be undone by
        replaying an older list later. Requires an existing mark."""
        lfd = None
        try:
            lfd, parent = self._lock()
            _raw, cur = self._read()
            if cur is None:
                raise HwmError(UNKNOWN, "trust pin HWM missing or malformed")
            new_rev = _next_revocations(cur["revocations"], revocations)
            if new_rev != cur["revocations"]:
                self._write(parent, dict(cur, revocations=new_rev))
        except HwmError:
            raise
        except (OSError, ValueError, KeyError, TypeError, CanonicalError) as exc:
            raise HwmError(UNKNOWN, f"trust pin HWM unavailable or write outcome uncertain: {exc}") from None
        finally:
            if lfd is not None:
                os.close(lfd)

    def check_and_advance(self, sequence: int, pin_digest: str, previous_pin_digest: str | None = None,
                          revocations: tuple | None = None) -> None:
        """Pin rules, then (F1) revocation-list monotonicity; one write covers both."""
        lfd = None
        try:
            lfd, parent = self._lock()
            raw, cur = self._read()
            if raw is None:
                raise HwmError(UNKNOWN, "trust pin HWM missing: an absent mark is not first use; a genesis or "
                                        "recovery ceremony is required")
            if cur is None:
                raise HwmError(UNKNOWN, "trust pin HWM state malformed")
            prev_seq, prev_dig = cur["sequence"], cur["pin_digest"]
            if sequence < prev_seq:
                raise HwmError(BLOCKED, f"trust pin rollback detected (sequence {sequence} < {prev_seq})")
            if sequence == prev_seq and pin_digest != prev_dig:
                raise HwmError(BLOCKED, f"trust pin equivocation at sequence {sequence}")
            if sequence > prev_seq + 1:
                raise HwmError(UNKNOWN, f"trust pin rotation gap ({prev_seq} -> {sequence}): chain unverifiable")
            if sequence > prev_seq and previous_pin_digest != prev_dig:
                raise HwmError(BLOCKED, "trust pin rotation does not chain to the recorded pin")
            new_rev = _next_revocations(cur["revocations"], revocations)
            if sequence == prev_seq and new_rev == cur["revocations"]:
                return
            self._write(parent, {"sequence": sequence, "pin_digest": pin_digest,
                                 "ceremony_digest": cur["ceremony_digest"], "revocations": new_rev})
        except HwmError:
            raise
        except (OSError, ValueError, KeyError, TypeError, CanonicalError) as exc:
            raise HwmError(UNKNOWN, f"trust pin HWM unavailable or write outcome uncertain: {exc}") from None
        finally:
            if lfd is not None:
                os.close(lfd)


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


def _check_revocations(raw, authority_keys, *, repository_id, environment, now_s, pin_digest, sequence):
    """Separately signed revocation list. Returns None (ok) or a PinResult."""
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return PinResult(UNKNOWN, ("trust pin revocation list malformed",))
    if not isinstance(doc, dict) or set(doc) != set(REVOCATIONS_BODY) | {"signature"} \
            or doc.get("schema") != REVOCATIONS_SCHEMA:
        return PinResult(UNKNOWN, ("trust pin revocation list fields/schema invalid",))
    body = {k: doc[k] for k in REVOCATIONS_BODY}
    revd, mins, i, e, kid = (body[k] for k in REVOCATIONS_BODY[3:])
    if not isinstance(revd, list) or not all(isinstance(x, str) and _HEX64.match(x) for x in revd) \
            or type(mins) is not int or mins < 0 or type(i) is not int or type(e) is not int \
            or not 0 < e - i <= MAX_REVOCATIONS_TTL_S or not isinstance(kid, str) \
            or not isinstance(doc["signature"], str):
        return PinResult(UNKNOWN, ("trust pin revocation list values malformed",))
    pub = authority_keys.get(kid)
    if pub is None:
        return PinResult(UNKNOWN, (f"revocation list authority key {kid} is not trusted",))
    try:
        if not verify_signature(pub, body, doc["signature"], domain=REVOCATIONS_DOMAIN):
            return PinResult(BLOCKED, ("trust pin revocation list signature invalid",))
    except CanonicalError:
        return PinResult(BLOCKED, ("trust pin revocation list canonicalization error",))
    if body["repository_id"] != repository_id or (environment is not None and body["environment"] != environment):
        return PinResult(BLOCKED, ("trust pin revocation list is for another repository/environment",))
    if not i - CLOCK_SKEW_S <= now_s < e:
        return PinResult(UNKNOWN, ("trust pin revocation list stale or not yet valid",))
    state = (i, digest(doc))
    if pin_digest in revd:
        return PinResult(BLOCKED, ("trust pin revoked by the revocation list",)), state
    if sequence < mins:
        return PinResult(BLOCKED, (f"trust pin sequence {sequence} below revocation minimum {mins}",)), state
    return mins, i, state[1]


def parse_v2(raw: bytes | str, source: str, *, authority_keys: dict, hwm=None,
             now: int | None = None, repository_id: int | None = None, environment: str | None = None,
             revocations_raw=None) -> PinResult:
    """Verify a signed ``aios.eea.trust_pin/v2`` pin against an independent authority keyring + HWM."""
    if not isinstance(authority_keys, dict) or not authority_keys:
        return PinResult(UNKNOWN, ("independent pin authority keys not configured",))
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return PinResult(UNKNOWN, ("trust pin v2 malformed",))
    if not isinstance(doc, dict) or set(doc) != set(FIELDS_V2) or doc.get("schema") != SCHEMA_V2:
        return PinResult(UNKNOWN, ("trust pin v2 fields/schema invalid",))
    rid, env, a, seq, prev, rev, i, e, kid = (doc[k] for k in FIELDS_V2_BODY[1:])
    sig = doc["signature"]
    if type(rid) is not int or rid <= 0 or not isinstance(env, str) or not _ENV_NAME.match(env) \
            or not isinstance(a, str) or not _HEX64.match(a) or type(seq) is not int or seq < 1 \
            or not isinstance(rev, list) or not all(isinstance(x, str) and _HEX64.match(x) for x in rev) \
            or type(i) is not int or type(e) is not int or not 0 < e - i <= MAX_VALIDITY_S \
            or not isinstance(kid, str) or not isinstance(sig, str) \
            or (seq == 1) != (prev is None) or not (prev is None or (isinstance(prev, str) and _HEX64.match(prev))):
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
    if environment is not None and env != environment:
        return PinResult(BLOCKED, (f"trust pin bound to environment {env!r}, not {environment!r}",))
    if a in rev:
        return PinResult(BLOCKED, ("trust pin anchors_sha256 is in revoked_anchors",))
    now_s = int(time.time()) if now is None else now
    if now_s >= e:
        return PinResult(UNKNOWN, ("trust pin expired (stale)",))
    if i > now_s + CLOCK_SKEW_S:
        return PinResult(UNKNOWN, ("trust pin issued in the future",))
    pin_dig = digest(doc)
    min_seq = rev_state = None
    if revocations_raw is not None:
        checked = _check_revocations(revocations_raw, authority_keys, repository_id=rid, environment=env,
                                     now_s=now_s, pin_digest=pin_dig, sequence=seq)
        if isinstance(checked, PinResult):
            return checked
        if isinstance(checked[0], PinResult):  # authentic, fresh list that refuses this pin: record it (F1)
            refused = checked[0]
            if hwm is None:
                return refused
            # D1: the verdict stays BLOCKED, but a refusal that could not be recorded is reported as such:
            # until it is recorded, an older still-valid list can be accepted again (same class as a
            # withheld list) and the operator must know.
            why = None
            if not callable(getattr(hwm, "advance_revocations", None)):
                why = "mark backend cannot record revocation lists"
            else:
                try:
                    hwm.advance_revocations(checked[1])
                except HwmError as exc:
                    if exc.status != BLOCKED:  # BLOCKED here = an even newer list is already recorded
                        why = str(exc)
                except Exception as exc:  # noqa: BLE001 - reported, verdict unchanged
                    why = f"mark backend error: {type(exc).__name__}"
            if why is None:
                return refused
            return PinResult(BLOCKED, refused.reasons + (f"revocation not recorded at the mark: {why}",))
        min_seq, rev_state = checked[0], checked[1:]
    if hwm is not None:  # after every other check: a refused pin never advances the mark
        try:
            # F1: the mark also records the newest revocation list seen (issued_at, digest), in the same
            # update, so an older still-valid list cannot be replayed after a newer one was accepted.
            if rev_state is None:
                hwm.check_and_advance(seq, pin_dig, prev)
            else:
                hwm.check_and_advance(seq, pin_dig, prev, revocations=rev_state)
        except HwmError as exc:
            return PinResult(exc.status, (str(exc),))
        except Exception as exc:  # noqa: BLE001 - any backend fault is an unverified mark, never acceptance
            return PinResult(UNKNOWN, (f"trust pin HWM backend error: {type(exc).__name__}",))
    pin = TrustPin(rid, env, a, i, e, source, pin_dig, seq, tuple(rev), kid, SCHEMA_V2,
                   hwm is not None and getattr(hwm, "independent", False) is True, prev, revocations_raw is not None,
                   min_seq)
    _VERIFIED_V2[id(pin)] = pin
    return PinResult(None, (), pin)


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
