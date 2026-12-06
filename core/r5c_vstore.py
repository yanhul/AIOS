"""R5c v9 — V store: HWM record + durable ledger segments (P1, WIP, fail-closed).

Spec: yanhul/temp tests/R5c_L6_VERIFIER_ISOLATION_SPEC_v9.md
      (sha256 82e6f9ccf98b368c40b3e638ee06f29ad9415951c9ef4ff2547691a98474f99b), SR-5.2 items 1, 2, 4a, 5, 11, 12.

Implemented: Tier-L only. Tier-A (anchor, SV-4, S4, SR-5.2(6)) is refused at startup because no
anchor mechanism exists (Q12 BLOCKER).

Every value marked PROVISIONAL fills a gap the spec leaves open (see GAPS). They are isolated here so a
spec revision can replace them; conformance of those items is BLOCKED, not claimed.

Nothing in this module swallows an fsync / rename / open error: every such error propagates and turns
into fail-closed CLOCK_STATE_UNAVAILABLE (startup) or fail-stop (commit).
"""
from __future__ import annotations

import ctypes
import errno
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import threading
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

GAPS = {
    "G1": "canonical(): exact canonicalisation not defined by SR-2.2; PROVISIONAL sorted-keys, no whitespace, UTF-8, ints only",
    "G2": "K_V seal algorithm not defined; PROVISIONAL HMAC-SHA256",
    "G3": "K_A epoch record format/digest not defined (Q9); PROVISIONAL Ed25519 over canonical {type, epoch}",
    "G4": "digest encoding in JSON not defined; PROVISIONAL lowercase hex; '||' taken as raw 32-byte concatenation",
    "G5": "seq-0 (genesis) record fields not defined; PROVISIONAL txid='', segment_digest='', prev_digest='', head=H_0",
    "G6": "file-name grammar (decimal, no leading zeros, 32-hex txid) and store layout (root/ledger, root/hwm) not defined; PROVISIONAL",
    "G7": "committed/ files of another epoch: not covered by LR table; fail-closed LEDGER_EPOCH_FOREIGN (PROVISIONAL)",
    "G8": "effective_now/clock (SR-5.7) out of P1: caller supplies decision_time_ms",
    "G9": "IPC transport/peer attestation (SR-2.1) out of P1: VServer is in-process",
}

TAG_HWM = b"aios.hwm.record.v1"
TAG_SEAL = b"aios.hwm.seal.v1"
TAG_HEAD = b"aios.ledger.head.v1"
TAG_GENESIS = b"aios.ledger.genesis.v1"
SEG_TYPE = "aios.ledger.segment.v1"
EPOCH_TYPE = "aios.epoch.record.v1"          # PROVISIONAL (G3)
HWM_KEYS = {"epoch", "seq", "hwm", "ledger_head_digest", "prev_digest", "txid", "segment_digest"}
SEG_KEYS = {"v", "type", "epoch", "seq", "txid", "prev_ledger_head", "records"}

_NUM = r"(0|[1-9][0-9]*)"
RE_PENDING = re.compile(rf"^seg\.{_NUM}\.{_NUM}\.([0-9a-f]{{32}})$")
RE_COMMITTED = re.compile(rf"^seg\.{_NUM}\.{_NUM}$")
RE_TMP = re.compile(rf"^tmp\.{_NUM}\.{_NUM}$")

RENAME_NOREPLACE = 1
AT_FDCWD = -100


# --------------------------------------------------------------------------- errors
class ClockStateUnavailable(Exception):
    """Fail-closed state. `code` is an internal diagnostic; callers only ever see CLOCK_STATE_UNAVAILABLE."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class StoreLocked(Exception):
    """SV-1: another V process holds the store (V_STORE_LOCKED)."""


class Refusal(Exception):
    """Clean refusal inside L (before S0a): nothing written."""

    def __init__(self, reason_code: str):
        super().__init__(reason_code)
        self.reason_code = reason_code


# --------------------------------------------------------------------------- canonical JSON (G1)
def _check_value(v: Any) -> None:
    if isinstance(v, bool) or v is None or isinstance(v, str):
        return
    if isinstance(v, int):
        return
    if isinstance(v, float):
        raise ValueError("floats not allowed")
    if isinstance(v, list):
        for x in v:
            _check_value(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise ValueError("non-string key")
            _check_value(x)
        return
    raise ValueError(f"unsupported type {type(v).__name__}")


def canonical(obj: Any) -> bytes:
    _check_value(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def parse_canonical(data: bytes) -> Any:
    def no_dup(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("duplicate key")
            d[k] = v
        return d

    def no_const(c):
        raise ValueError(f"constant {c} not allowed")

    def no_float(s):
        raise ValueError("floats not allowed")

    obj = json.loads(data.decode("utf-8"), object_pairs_hook=no_dup, parse_constant=no_const, parse_float=no_float)
    if canonical(obj) != data:
        raise ValueError("not canonical")
    return obj


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hwm_digest(payload: dict) -> bytes:
    """SR-5.2(1): d = SHA-256(tag || canonical(payload)); payload never contains d or the seal."""
    return sha256(TAG_HWM, canonical(payload))


def head_next(prev_head: bytes, segment_digest: bytes) -> bytes:
    return sha256(TAG_HEAD, prev_head, segment_digest)


def genesis_head(epoch_record_digest: bytes) -> bytes:
    return sha256(TAG_GENESIS, epoch_record_digest)


def seal(key: bytes, payload: dict) -> str:   # G2
    return hmac.new(key, TAG_SEAL + canonical(payload), hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------- filesystem ops (no swallowed errors)
class FsOps:
    """Thin syscall layer. Records an ordered event trace for order assertions.

    The trace proves call order only; it proves nothing about durability on the device.
    Tests may subclass to inject failures; nothing here mocks success."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []
        self._lock = threading.Lock()
        self._libc = ctypes.CDLL(None, use_errno=True)

    def ev(self, op: str, path: str) -> None:
        with self._lock:
            self.events.append((op, path))

    def open_dir(self, path: str) -> int:
        self.ev("open_dir", path)
        return os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)

    def fsync_dir(self, path: str) -> None:
        fd = self.open_dir(path)
        try:
            self.ev("fsync_dir", path)
            os.fsync(fd)
        finally:
            os.close(fd)

    def fsync_fd(self, fd: int, path: str) -> None:
        self.ev("fsync_file", path)
        os.fsync(fd)

    def create_excl_write(self, path: str, data: bytes) -> None:
        """Create-exclusive, no-follow, 0600; full write; fsync file; close. Any error propagates."""
        self.ev("create_excl", path)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                view = view[n:]
            self.fsync_fd(fd, path)
        finally:
            os.close(fd)

    def rename_noreplace(self, src: str, dst: str) -> None:
        """Atomic no-replace rename (renameat2 RENAME_NOREPLACE). No fallback (Q16)."""
        self.ev("rename_noreplace", f"{src} -> {dst}")
        r = self._libc.renameat2(AT_FDCWD, os.fsencode(src), AT_FDCWD, os.fsencode(dst), RENAME_NOREPLACE)
        if r != 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e), dst)

    def rename_onto(self, src: str, dst: str) -> None:
        """S5 only: rename the temp onto `current` (replacing it is the specified behaviour)."""
        self.ev("rename_onto", f"{src} -> {dst}")
        os.rename(src, dst)

    def read_file(self, path: str) -> bytes:
        self.ev("read", path)
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            chunks = []
            while True:
                b = os.read(fd, 1 << 16)
                if not b:
                    break
                chunks.append(b)
            return b"".join(chunks)
        finally:
            os.close(fd)

    def listdir(self, path: str) -> list[str]:
        self.ev("listdir", path)
        return sorted(os.listdir(path))


# --------------------------------------------------------------------------- layout
@dataclass(frozen=True)
class Layout:
    root: str

    @property
    def ledger(self) -> str: return os.path.join(self.root, "ledger")
    @property
    def pending(self) -> str: return os.path.join(self.ledger, "pending")
    @property
    def committed(self) -> str: return os.path.join(self.ledger, "committed")
    @property
    def quarantine(self) -> str: return os.path.join(self.ledger, "quarantine")
    @property
    def hwm(self) -> str: return os.path.join(self.root, "hwm")
    @property
    def lock(self) -> str: return os.path.join(self.ledger, "LOCK")
    @property
    def current(self) -> str: return os.path.join(self.hwm, "current")

    def dirs(self) -> list[str]:
        return [self.ledger, self.pending, self.committed, self.quarantine, self.hwm]

    def pending_name(self, e: int, s: int, txid: str) -> str:
        return os.path.join(self.pending, f"seg.{e}.{s}.{txid}")

    def committed_name(self, e: int, s: int) -> str:
        return os.path.join(self.committed, f"seg.{e}.{s}")

    def tmp_name(self, e: int, s: int) -> str:
        return os.path.join(self.hwm, f"tmp.{e}.{s}")


# --------------------------------------------------------------------------- epoch record (G3, Q9)
def verify_epoch_record(record: bytes, signature: bytes, ka_public_key) -> tuple[int, bytes]:
    """Return (epoch, record_digest). ka_public_key: cryptography Ed25519PublicKey."""
    from cryptography.exceptions import InvalidSignature
    try:
        ka_public_key.verify(signature, record)
    except InvalidSignature as exc:
        raise ClockStateUnavailable("EPOCH_RECORD_INVALID", "signature") from exc
    try:
        obj = parse_canonical(record)
    except (ValueError, UnicodeDecodeError) as exc:
        raise ClockStateUnavailable("EPOCH_RECORD_INVALID", "encoding") from exc
    if not isinstance(obj, dict) or set(obj) != {"type", "epoch"} or obj["type"] != EPOCH_TYPE \
            or not isinstance(obj["epoch"], int) or isinstance(obj["epoch"], bool) or obj["epoch"] < 0:
        raise ClockStateUnavailable("EPOCH_RECORD_INVALID", "fields")
    return obj["epoch"], sha256(record)


# --------------------------------------------------------------------------- record helpers
def _is_hex(s: Any, n: int) -> bool:
    return isinstance(s, str) and len(s) == n and all(c in "0123456789abcdef" for c in s)


def _is_uint(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def build_segment(e: int, s: int, txid: str, prev_head: bytes, records: list) -> bytes:
    return canonical({"v": 1, "type": SEG_TYPE, "epoch": e, "seq": s, "txid": txid,
                      "prev_ledger_head": prev_head.hex(), "records": records})


def parse_segment(data: bytes) -> dict:
    obj = parse_canonical(data)
    if not isinstance(obj, dict) or set(obj) != SEG_KEYS or obj["v"] != 1 or obj["type"] != SEG_TYPE \
            or not _is_uint(obj["epoch"]) or not _is_uint(obj["seq"]) or not _is_hex(obj["txid"], 32) \
            or not _is_hex(obj["prev_ledger_head"], 64) or not isinstance(obj["records"], list):
        raise ValueError("segment header")
    return obj


def build_hwm_file(key: bytes, payload: dict) -> bytes:
    return canonical({"payload": payload, "seal": seal(key, payload)})


def parse_hwm_file(key: bytes, data: bytes) -> dict:
    obj = parse_canonical(data)
    if not isinstance(obj, dict) or set(obj) != {"payload", "seal"} or not isinstance(obj["payload"], dict):
        raise ValueError("hwm shape")
    p = obj["payload"]
    if set(p) != HWM_KEYS or not _is_uint(p["epoch"]) or not _is_uint(p["seq"]) or not _is_uint(p["hwm"]) \
            or not _is_hex(p["ledger_head_digest"], 64):
        raise ValueError("hwm fields")
    if p["seq"] == 0:
        if p["prev_digest"] != "" or p["txid"] != "" or p["segment_digest"] != "":
            raise ValueError("genesis fields")
    elif not (_is_hex(p["prev_digest"], 64) and _is_hex(p["txid"], 32) and _is_hex(p["segment_digest"], 64)):
        raise ValueError("hwm fields")
    if not isinstance(obj["seal"], str) or not hmac.compare_digest(obj["seal"], seal(key, p)):
        raise ValueError("seal")
    return p


# --------------------------------------------------------------------------- provisioning (H1; K_A admin tool, never called by V startup)
def provision_store(root: str, *, seal_key: bytes, epoch_record: bytes, epoch_signature: bytes,
                    ka_public_key, hwm_ms: int, fs: FsOps | None = None) -> None:
    fs = fs or FsOps()
    lay = Layout(root)
    e, rec_digest = verify_epoch_record(epoch_record, epoch_signature, ka_public_key)
    os.makedirs(root, mode=0o700, exist_ok=True)
    for d in [lay.ledger, lay.hwm, lay.pending, lay.committed, lay.quarantine]:
        os.mkdir(d, 0o700)
        os.chmod(d, 0o700)
        fs.fsync_dir(os.path.dirname(d))
    fs.create_excl_write(lay.lock, b"")
    fs.fsync_dir(lay.ledger)
    payload = {"epoch": e, "seq": 0, "hwm": hwm_ms, "ledger_head_digest": genesis_head(rec_digest).hex(),
               "prev_digest": "", "txid": "", "segment_digest": ""}
    fs.create_excl_write(lay.current, build_hwm_file(seal_key, payload))
    fs.fsync_dir(lay.hwm)


# --------------------------------------------------------------------------- store
@dataclass
class Base:
    epoch: int
    seq: int
    d: bytes            # digest of current HWM record
    head: bytes         # H_s
    hwm: int


@dataclass
class CommitResult:
    seq: int
    hwm_digest: str
    ledger_head: str
    txid: str


@dataclass
class VStore:
    layout: Layout
    fs: FsOps
    seal_key: bytes
    base: Base
    lock_fd: int
    uid: int
    log: list = field(default_factory=list)
    _mutex: threading.Lock = field(default_factory=threading.Lock)
    fail_stopped: str | None = None
    # test hooks: called with step name after each step completes (observation only)
    step_hook: Callable[[str], None] | None = None

    def _step(self, name: str) -> None:
        self.fs.ev("step", name)
        if self.step_hook:
            self.step_hook(name)

    def close(self) -> None:
        try:
            os.close(self.lock_fd)
        except OSError:
            pass

    def commit(self, records: list, decision_time_ms: int,
               precheck: Callable[[Base], None] | None = None) -> CommitResult:
        """SR-5.2(2) Tier-L: L → S0a…S0d → S1 → S2 → S3 → S5 → S6 → S6a → S6b. S7 is the caller's release."""
        if not _is_uint(decision_time_ms):
            raise Refusal("INVALID_DECISION_TIME")
        with self._mutex:                                   # L (item 12, in-process)
            if self.fail_stopped:
                raise ClockStateUnavailable("FAIL_STOPPED", self.fail_stopped)
            b = self.base
            if precheck:
                precheck(b)                                 # Refusal here = clean abort, no file
            if not isinstance(records, list):
                raise Refusal("INVALID_RECORDS")
            try:
                canonical(records)                          # validate before S0a (clean refusal)
            except (TypeError, ValueError, UnicodeError) as exc:
                raise Refusal("INVALID_RECORDS") from exc
            e, s1 = b.epoch, b.seq + 1
            txid = secrets.token_hex(16)
            lay, fs = self.layout, self.fs
            try:
                seg = build_segment(e, s1, txid, b.head, records)
                pseg = lay.pending_name(e, s1, txid)
                fs.create_excl_write(pseg, seg)             # S0a + S0b + S0c
                self._step("S0c")
                fs.fsync_dir(lay.pending)                   # S0d
                self._step("S0d")
                seg_d = sha256(seg)
                new_head = head_next(b.head, seg_d)
                payload = {"epoch": e, "seq": s1, "hwm": max(b.hwm, decision_time_ms),
                           "ledger_head_digest": new_head.hex(), "prev_digest": b.d.hex(),
                           "txid": txid, "segment_digest": seg_d.hex()}
                tmp = lay.tmp_name(e, s1)
                fs.create_excl_write(tmp, build_hwm_file(self.seal_key, payload))   # S1 + S2
                self._step("S2")
                fs.fsync_dir(lay.hwm)                       # S3
                self._step("S3")
                fs.rename_onto(tmp, lay.current)            # S5
                self._step("S5")
                fs.fsync_dir(lay.hwm)                       # S6  (commit point, Tier-L)
                self._step("S6")
                fs.rename_noreplace(pseg, lay.committed_name(e, s1))   # S6a
                self._step("S6a")
                fs.fsync_dir(lay.committed)                 # S6b
                fs.fsync_dir(lay.pending)
                self._step("S6b")
            except BaseException as exc:                    # fail-stop (item 2)
                self.fail_stopped = f"{type(exc).__name__}: {exc}"
                self.log.append(("FAIL_STOP", self.fail_stopped))
                raise ClockStateUnavailable("FAIL_STOPPED", self.fail_stopped) from exc
            self.base = Base(e, s1, hwm_digest(payload), new_head, payload["hwm"])
            return CommitResult(s1, self.base.d.hex(), new_head.hex(), txid)


def _check_dir(path: str, uid: int) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ClockStateUnavailable("LEDGER_STORE_LAYOUT_INVALID", path) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o700:
        raise ClockStateUnavailable("LEDGER_STORE_LAYOUT_INVALID", path)


def _check_file(path: str, uid: int, code: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise ClockStateUnavailable(code, path) from exc
    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or stat.S_IMODE(st.st_mode) != 0o600:
        raise ClockStateUnavailable("LEDGER_STORE_TAMPERED", path)


def _read_segment(fs: FsOps, path: str, uid: int, e: int, k: int, prev: bytes,
                  missing: str = "LEDGER_SEGMENT_MISSING") -> tuple[dict, bytes]:
    if not os.path.lexists(path):
        raise ClockStateUnavailable(missing, path)
    _check_file(path, uid, missing)
    try:
        data = fs.read_file(path)
        seg = parse_segment(data)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise ClockStateUnavailable("LEDGER_SEGMENT_CORRUPT", path) from exc
    if seg["epoch"] != e or seg["seq"] != k or seg["prev_ledger_head"] != prev.hex():
        raise ClockStateUnavailable("LEDGER_SEGMENT_CORRUPT", f"{path}: header/chain")
    return seg, sha256(data)


def startup_recover(root: str, *, seal_key: bytes, epoch_record: bytes, epoch_signature: bytes,
                    ka_public_key, tier: str = "L", fs: FsOps | None = None,
                    uid: int | None = None) -> VStore:
    """SR-5.2(4a) SV-1…SV-9, single-threaded, before serving. Raises ClockStateUnavailable or StoreLocked."""
    fs = fs or FsOps()
    uid = os.geteuid() if uid is None else uid
    lay = Layout(root)
    log: list = []

    # SV-1 store lock (item 12, cross-process)
    fs.ev("step", "SV-1")
    try:
        lock_fd = os.open(lay.lock, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        raise ClockStateUnavailable("LEDGER_STORE_LAYOUT_INVALID", lay.lock) from exc
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as exc:
        os.close(lock_fd)
        raise StoreLocked("V_STORE_LOCKED") from exc
    except OSError as exc:
        os.close(lock_fd)
        raise ClockStateUnavailable("STORE_LOCK_FAILED", str(exc)) from exc
    try:
        # SV-2 layout (LR-14)
        fs.ev("step", "SV-2")
        for d in lay.dirs():
            _check_dir(d, uid)
        if tier != "L":
            raise ClockStateUnavailable("TIER_A_NOT_IMPLEMENTED", "Q12: no anchor mechanism")
        e, rec_digest = verify_epoch_record(epoch_record, epoch_signature, ka_public_key)

        # SV-3 current
        fs.ev("step", "SV-3")
        _check_file(lay.current, uid, "HWM_CURRENT_INVALID")
        try:
            cur = parse_hwm_file(seal_key, fs.read_file(lay.current))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            raise ClockStateUnavailable("HWM_CURRENT_INVALID", str(exc)) from exc
        if cur["epoch"] != e:
            raise ClockStateUnavailable("HWM_CURRENT_INVALID", "epoch")
        s = cur["seq"]
        cur_head = bytes.fromhex(cur["ledger_head_digest"])
        h0 = genesis_head(rec_digest)

        # SV-4: Tier-A only (refused above)

        # SV-5 chain 1…s-1, plus LR-7 / foreign epoch
        fs.ev("step", "SV-5")
        for name in fs.listdir(lay.committed):
            m = RE_COMMITTED.match(name)
            if not m:
                continue                                    # grammar checked in SV-8 (LR-13)
            ce, ck = int(m.group(1)), int(m.group(2))
            if ce != e:
                raise ClockStateUnavailable("LEDGER_EPOCH_FOREIGN", name)          # G7
            if ck == 0:
                raise ClockStateUnavailable("LEDGER_STORE_TAMPERED", name)
            if ck > s:
                raise ClockStateUnavailable("LEDGER_AHEAD_OF_HWM", name)            # LR-7
        h = h0
        for k in range(1, s):
            _, dk = _read_segment(fs, lay.committed_name(e, k), uid, e, k, h)
            h = head_next(h, dk)
        h_prev = h

        # SV-6 locate segment s
        fs.ev("step", "SV-6")
        if s == 0:
            if cur_head != h0:
                raise ClockStateUnavailable("HWM_CURRENT_INVALID", "genesis head")
        else:
            txid_s, segd_s = cur["txid"], bytes.fromhex(cur["segment_digest"])
            cpath, ppath = lay.committed_name(e, s), lay.pending_name(e, s, txid_s)
            in_c, in_p = os.path.lexists(cpath), os.path.lexists(ppath)
            if in_c and in_p:
                raise ClockStateUnavailable("LEDGER_SEGMENT_DUPLICATE", cpath)       # LR-6
            if not in_c and not in_p:
                raise ClockStateUnavailable("LEDGER_SEGMENT_MISSING", f"seq {s}")    # LR-11
            path = cpath if in_c else ppath
            seg, d = _read_segment(fs, path, uid, e, s, h_prev)                       # LR-1 / LR-5
            if seg["txid"] != txid_s or d != segd_s or head_next(h_prev, d) != cur_head:
                raise ClockStateUnavailable("LEDGER_SEGMENT_CORRUPT", f"{path}: binding")
            if in_p:                                                                  # LR-4
                try:
                    fs.rename_noreplace(ppath, cpath)                                 # S6a
                except OSError as exc:
                    raise ClockStateUnavailable("LR4_FINALISE_FAILED", str(exc)) from exc
                log.append(("LR-4", cpath))

        # SV-6b: every branch, every startup
        fs.ev("step", "SV-6b")
        try:
            fs.fsync_dir(lay.committed)
        except OSError as exc:
            raise ClockStateUnavailable("SV6B_FSYNC_COMMITTED_FAILED", str(exc)) from exc
        try:
            fs.fsync_dir(lay.pending)
        except OSError as exc:
            raise ClockStateUnavailable("SV6B_FSYNC_PENDING_FAILED", str(exc)) from exc

        # SV-7 full chain 1…s
        fs.ev("step", "SV-7")
        h = h0
        for k in range(1, s + 1):
            _, dk = _read_segment(fs, lay.committed_name(e, k), uid, e, k, h)
            h = head_next(h, dk)
        if h != cur_head:
            raise ClockStateUnavailable("LEDGER_SEGMENT_CORRUPT", "full chain")

        # SV-8 checks first (LR-10, LR-13), then quarantine (LR-9, LR-12)
        fs.ev("step", "SV-8")
        to_quarantine: list[tuple[str, str]] = []
        for name in fs.listdir(lay.pending):
            p = os.path.join(lay.pending, name)
            m = RE_PENDING.match(name)
            if not m:
                raise ClockStateUnavailable("LEDGER_STORE_TAMPERED", p)
            _check_file(p, uid, "LEDGER_STORE_TAMPERED")
            pe, pk = int(m.group(1)), int(m.group(2))
            if pe != e:
                raise ClockStateUnavailable("LEDGER_EPOCH_FOREIGN", p)              # G7
            if pk > s + 1:
                raise ClockStateUnavailable("LEDGER_PENDING_AHEAD", p)              # LR-10
            to_quarantine.append((p, "pending." + name))                            # LR-9
        for name in fs.listdir(lay.committed):
            p = os.path.join(lay.committed, name)
            if not RE_COMMITTED.match(name):
                raise ClockStateUnavailable("LEDGER_STORE_TAMPERED", p)
            _check_file(p, uid, "LEDGER_STORE_TAMPERED")
        for name in fs.listdir(lay.hwm):
            if name != "current" and RE_TMP.match(name):
                to_quarantine.append((os.path.join(lay.hwm, name), "hwm." + name))    # LR-12
        for src, qname in to_quarantine:
            try:
                fs.rename_noreplace(src, os.path.join(lay.quarantine, qname))
                fs.fsync_dir(os.path.dirname(src))
                fs.fsync_dir(lay.quarantine)
                log.append(("QUARANTINED", src))
            except OSError as exc:
                # A failed quarantine is not a successful recovery: the source may
                # remain live and collide with a later transaction. Never serve.
                raise ClockStateUnavailable("QUARANTINE_FAILED", f"{src}: {exc}") from exc

        # SV-9 initialise base
        fs.ev("step", "SV-9")
        base = Base(e, s, hwm_digest(cur), cur_head, cur["hwm"])
        return VStore(lay, fs, seal_key, base, lock_fd, uid, log)
    except Exception as exc:
        os.close(lock_fd)
        if isinstance(exc, (ClockStateUnavailable, StoreLocked)):
            raise
        raise ClockStateUnavailable("STARTUP_RECOVERY_FAILED",
                                     f"{type(exc).__name__}: {exc}") from exc
    except BaseException:
        os.close(lock_fd)
        raise


# --------------------------------------------------------------------------- minimal in-process request loop (G9)
UNAVAILABLE = {"status": "UNAVAILABLE", "reason_code": "CLOCK_STATE_UNAVAILABLE"}


class VServer:
    """Serves nothing until startup_recover() returned. Records the moment of the first served request."""

    def __init__(self, recover: Callable[[], VStore]):
        self._recover = recover
        self.store: VStore | None = None
        self.state = "RECOVERING"
        self.served = 0
        self.diagnostic: str | None = None
        self._lock = threading.Lock()

    def start(self) -> str:
        try:
            self.store = self._recover()
            self.state = "SERVING"
        except StoreLocked:
            self.state, self.diagnostic = "UNAVAILABLE", "V_STORE_LOCKED"
        except ClockStateUnavailable as exc:
            self.state, self.diagnostic = "UNAVAILABLE", exc.code
        except Exception as exc:
            # Startup failures are always represented as unavailable, never leaked
            # as raw exceptions and never interpreted as a successful start.
            self.store = None
            self.state = "UNAVAILABLE"
            self.diagnostic = f"STARTUP_RECOVERY_FAILED:{type(exc).__name__}"
        return self.state

    def handle(self, request: dict) -> dict:
        with self._lock:
            if self.state != "SERVING" or self.store is None:
                return dict(UNAVAILABLE)
        if not isinstance(request, dict) or set(request) - {"records", "decision_time_ms"}:
            return {"status": "REJECTED", "reason_code": "INVALID_REQUEST"}
        if "records" not in request or "decision_time_ms" not in request:
            return {"status": "REJECTED", "reason_code": "INVALID_REQUEST"}
        if not isinstance(request["records"], list):
            return {"status": "REJECTED", "reason_code": "INVALID_RECORDS"}
        try:
            res = self.store.commit(request["records"], request["decision_time_ms"])
        except Refusal as r:
            return {"status": "REJECTED", "reason_code": r.reason_code}
        except ClockStateUnavailable as exc:
            with self._lock:
                self.state, self.diagnostic = "UNAVAILABLE", exc.code
            return dict(UNAVAILABLE)
        with self._lock:                                   # S7: release after S6b
            self.served += 1
            self.store.fs.ev("serve", str(self.served))
        return {"status": "OK", "seq": res.seq}
