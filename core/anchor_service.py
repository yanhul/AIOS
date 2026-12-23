"""Reference anchor service (D8b-C). NOT provisioned by this repository.

Deployment contract (what makes it an independent principal)
------------------------------------------------------------
* Run it as its own UID (e.g. ``aios-anchor``), never as the runtime UID;
  ``--runtime-uid`` makes it refuse to start as that UID and refuse clients
  that are not that UID (SO_PEERCRED).
* ``--state`` is a directory owned by the service UID, mode 0700, not a
  symlink. ``anchor.key`` and ``anchor-state.json`` in it are regular files
  owned by the service UID, mode 0600. The runtime cannot read the key or
  read/write the state.
* The socket lives in a directory owned by the service UID that nobody else
  can write (mode 2750, setgid, group ``aios-anchor-clients``; or 0700). The
  socket is mode 0660 with that group (``--socket-group``), so the runtime may
  connect but cannot replace, rename or delete it.
* Startup fails closed on any other ownership, mode, symlink or file type, on
  a corrupt state file, or if another service already owns the state.
* Enrollment (``enroll``) and adoption (``adopt``) are operator commands run
  on the service host as the service UID. They are never offered over the
  socket in production.

Test-only switches (``--auto-enroll``, ``--allow-socket-adopt``) are refused
unless ``AIOS_ANCHOR_SERVICE_TEST_ONLY=1`` is set and ``--runtime-uid`` is not
given. They let a client defeat the anchor and must never be deployed.

    python -m core.anchor_service init   --state DIR
    python -m core.anchor_service enroll --state DIR --namespace NS --store-id AS-...
    python -m core.anchor_service adopt  --state DIR --namespace NS --store-id AS-... \
        --execution-id EX-... --committed-json '{...}'
    python -m core.anchor_service serve  --state DIR --socket PATH \
        [--runtime-uid UID --socket-group GID]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import socketserver
import stat
import struct
import sys
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .anchor import (ANCHOR_DOMAIN, RESPONSE_TYPE, ZERO_DIGEST, _NAMESPACE, _strict_json, canonical,
                     digest, validate_point, validate_record)
from .durable_wal import _V2_FIELDS as _WAL_RECORD_FIELDS, WAL_GENERATION, WAL_GENESIS, DurableTransitionLog

TEST_ONLY_ENV = "AIOS_ANCHOR_SERVICE_TEST_ONLY"
_KEY_FILE = "anchor.key"
_STATE_FILE = "anchor-state.json"
_STATE_LOCK = "state.lock"
_SERVICE_LOCK = "service.lock"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_STORE_ID = re.compile(r"AS-[0-9a-f]{32}")
_EXECUTION = re.compile(r"EX-[0-9a-f]{64}")
_NONCE = re.compile(r"[0-9a-f]{32}")
_MAX_REQUEST = 1 << 20  # v4.2: prepare carries the exact WAL record
DEFAULT_PENDING_TTL_SECONDS = 900  # non-terminal pending lifetime (terminal pending never expires)
_STATE_TRANSITION = "STATE_COMMITTED"
_BASE = {"op", "namespace", "nonce", "store_id", "execution_id"}
_OP_FIELDS = {
    "read": _BASE, "begin": _BASE,
    "prepare": _BASE | {"expected_counter", "pending", "wal_record"},
    "confirm": _BASE | {"expected_counter", "version", "wal_id", "generation", "wal_head", "wal_sequence"},
    "abort": _BASE | {"expected_counter", "version"},
    "adopt": _BASE | {"committed"},
}


class UnsafeServiceState(RuntimeError):
    """Startup refuses insecure ownership, modes, symlinks or file types."""


# --- filesystem checks (descriptor based, no-follow) --------------------------

def _check_dir(path: str, *, label: str, allow_group_read: bool = False) -> int:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _NOFOLLOW)
    info = os.fstat(fd)
    bad = 0o022 if allow_group_read else 0o077
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & bad:
        os.close(fd)
        raise UnsafeServiceState(f"{label} must be a directory owned by the service UID with mode "
                                 f"{'0750' if allow_group_read else '0700'} or stricter: {path}")
    return fd


def _open_private_file(dir_fd: int, name: str, flags: int, *, create: bool = False) -> int:
    fd = os.open(name, flags | _NOFOLLOW | (os.O_CREAT if create else 0), 0o600, dir_fd=dir_fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        os.close(fd)
        raise UnsafeServiceState(f"{name} must be a regular file owned by the service UID with mode 0600")
    return fd


def _write_private(dir_fd: int, name: str, data: bytes) -> None:
    tmp = f".{name}.{os.getpid()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600, dir_fd=dir_fd)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dir_fd)
        except FileNotFoundError:
            pass
        raise
    os.fsync(dir_fd)


def _read_private(dir_fd: int, name: str) -> bytes:
    fd = _open_private_file(dir_fd, name, os.O_RDONLY)
    with os.fdopen(fd, "rb") as fh:
        return fh.read()


def init(state_dir: str) -> str:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    dir_fd = _check_dir(state_dir, label="anchor state directory")
    try:
        try:
            _read_private(dir_fd, _KEY_FILE)
        except FileNotFoundError:
            _write_private(dir_fd, _KEY_FILE, Ed25519PrivateKey.generate().private_bytes_raw())
        try:
            _read_private(dir_fd, _STATE_FILE)
        except FileNotFoundError:
            _write_private(dir_fd, _STATE_FILE, canonical({"namespaces": {}}))
        key = Ed25519PrivateKey.from_private_bytes(_read_private(dir_fd, _KEY_FILE))
    finally:
        os.close(dir_fd)
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def _validate_state(data) -> dict:
    if not isinstance(data, dict) or set(data) != {"namespaces"} or not isinstance(data["namespaces"], dict):
        raise UnsafeServiceState("anchor state file is malformed")
    for name, ns in data["namespaces"].items():
        if (not isinstance(name, str) or not _NAMESPACE.fullmatch(name) or not isinstance(ns, dict)
                or set(ns) != {"store_id", "executions"} or not isinstance(ns["store_id"], str)
                or not _STORE_ID.fullmatch(ns["store_id"]) or not isinstance(ns["executions"], dict)):
            raise UnsafeServiceState("anchor state file namespace is malformed")
        for execution_id, record in ns["executions"].items():
            if not isinstance(execution_id, str) or not _EXECUTION.fullmatch(execution_id):
                raise UnsafeServiceState("anchor state file execution id is malformed")
            try:
                validate_record(record)
            except ValueError as exc:
                raise UnsafeServiceState(f"anchor state file record is malformed: {exc}") from exc
    return data


class AnchorState:
    """All mutations run under an exclusive cross-process flock on state.lock
    (load -> apply -> fsync'd atomic replace), so a second process (another
    service instance or an operator command) cannot interleave."""

    def __init__(self, state_dir: str, *, auto_enroll: bool = False, socket_adopt: bool = False,
                 pending_ttl: int = DEFAULT_PENDING_TTL_SECONDS, clock=time.time):
        self.dir_fd = _check_dir(state_dir, label="anchor state directory")
        if type(pending_ttl) is not int or pending_ttl < 1:
            raise UnsafeServiceState("pending ttl must be a positive integer")
        self.pending_ttl = pending_ttl
        self.clock = clock
        self.auto_enroll = auto_enroll
        self.socket_adopt = socket_adopt
        self.key = Ed25519PrivateKey.from_private_bytes(_read_private(self.dir_fd, _KEY_FILE))
        pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.key_id = "ed25519:" + hashlib.sha256(pub).hexdigest()[:32]
        self.lock = threading.Lock()
        self._load()  # fail closed at startup on a corrupt state file

    def _locked(self):
        import fcntl
        state = self

        class _Guard:
            def __enter__(self_inner):
                state.lock.acquire()
                try:
                    self_inner.fd = _open_private_file(state.dir_fd, _STATE_LOCK, os.O_RDWR, create=True)
                    fcntl.flock(self_inner.fd, fcntl.LOCK_EX)
                except BaseException:
                    state.lock.release()
                    raise
                return self_inner

            def __exit__(self_inner, *exc):
                try:
                    fcntl.flock(self_inner.fd, fcntl.LOCK_UN)
                    os.close(self_inner.fd)
                finally:
                    state.lock.release()
                return False

        return _Guard()

    def _load(self) -> dict:
        return _validate_state(_strict_json(_read_private(self.dir_fd, _STATE_FILE)))

    def _save(self, data: dict) -> None:
        _write_private(self.dir_fd, _STATE_FILE, canonical(_validate_state(data)))

    def enroll(self, namespace: str, store_id: str) -> None:
        if not _NAMESPACE.fullmatch(namespace or "") or not _STORE_ID.fullmatch(store_id or ""):
            raise ValueError("bad namespace or store id")
        with self._locked():
            data = self._load()
            ns = data["namespaces"].get(namespace)
            if ns is not None and ns["store_id"] != store_id:
                raise ValueError("namespace is already enrolled with another store")
            data["namespaces"].setdefault(namespace, {"store_id": store_id, "executions": {}})
            self._save(data)

    def adopt(self, namespace: str, store_id: str, execution_id: str, committed: dict) -> dict:
        """Operator adoption of existing local state (explicit, on the service host)."""
        request = {"op": "adopt", "namespace": namespace, "nonce": "0" * 32, "store_id": store_id,
                   "execution_id": execution_id, "committed": committed}
        with self._locked():
            data = self._load()
            body = self._blank(request)
            self._apply(data, request, body, operator=True)
            self._save(data)
            return body["record"]

    @staticmethod
    def _blank(request: dict) -> dict:
        return {"type": RESPONSE_TYPE, "v": 1, "op": request.get("op"), "namespace": request.get("namespace"),
                "execution_id": request.get("execution_id"), "nonce": request.get("nonce"),
                "ok": False, "error": None, "enrolled_store_id": None, "record": None, "response_time": 0}

    def handle(self, request: dict) -> dict:
        body = self._blank(request)
        try:
            with self._locked():
                data = self._load()
                try:
                    changed = self._apply(data, request, body)
                    if changed:
                        self._save(data)  # durable before the answer leaves the service
                    body["ok"] = True
                except ValueError as exc:
                    body["error"] = str(exc)
                    ns = data["namespaces"].get(request.get("namespace")) if isinstance(
                        request.get("namespace"), str) else None
                    body["record"] = None if ns is None else ns["executions"].get(request.get("execution_id"))
        except (UnsafeServiceState, OSError) as exc:
            body.update(ok=False, record=None, error=f"anchor service state unavailable: {exc}")
        if not isinstance(body["op"], str) or not isinstance(body["namespace"], str) or \
                not isinstance(body["nonce"], str) or not isinstance(body["execution_id"], (str, type(None))):
            body.update(op=None, namespace=None, nonce=None, execution_id=None)
        body["response_time"] = int(self.clock())
        return {"body": body, "key_id": self.key_id,
                "signature": self.key.sign(ANCHOR_DOMAIN + canonical(body)).hex()}

    def _apply(self, data: dict, req: dict, body: dict, *, operator: bool = False) -> bool:
        op = req.get("op")
        if op not in _OP_FIELDS or set(req) != _OP_FIELDS[op]:
            raise ValueError("unknown operation or unexpected request fields")
        namespace, store_id, execution_id, nonce = (req[k] for k in ("namespace", "store_id", "execution_id", "nonce"))
        if not isinstance(namespace, str) or not _NAMESPACE.fullmatch(namespace):
            raise ValueError("bad namespace")
        if not isinstance(store_id, str) or not _STORE_ID.fullmatch(store_id):
            raise ValueError("bad store id")
        if not isinstance(execution_id, str) or not _EXECUTION.fullmatch(execution_id):
            raise ValueError("bad execution id")
        if not isinstance(nonce, str) or not _NONCE.fullmatch(nonce):
            raise ValueError("bad nonce")
        changed = False
        ns = data["namespaces"].get(namespace)
        if ns is None and self.auto_enroll:
            ns = data["namespaces"][namespace] = {"store_id": store_id, "executions": {}}
            changed = True
        body["enrolled_store_id"] = None if ns is None else ns["store_id"]
        if op == "read":
            body["record"] = None if ns is None else ns["executions"].get(execution_id)
            return changed
        if ns is None:
            raise ValueError("namespace is not enrolled")
        if ns["store_id"] != store_id:
            raise ValueError("namespace is bound to another store")
        rec = ns["executions"].get(execution_id)
        if op == "adopt":
            # Re-baselining can accept a rollback, so it is an operator action.
            if not (operator or self.socket_adopt):
                raise ValueError("adoption is an operator action, not available over the socket")
            committed = validate_point(req["committed"], pending=False)
            if committed["terminal_status"] is not None:
                # D8b v4.2 (B-9): a terminal point is only ever created by a validated
                # prepare/confirm; adoption cannot install one.
                raise ValueError("adoption cannot install a terminal point")
            if rec is not None and rec["pending"] is not None and rec["pending"]["terminal_status"] is not None:
                raise ValueError("adoption cannot replace a terminal pending point")
            if rec is not None and rec["committed"]["terminal_status"] is not None:
                raise ValueError("adoption cannot replace a terminal execution")
            rec = ns["executions"][execution_id] = {
                "counter": 0 if rec is None else rec["counter"] + 1, "pending": None, "committed": dict(committed)}
            body["record"] = rec
            return True
        if op == "begin":
            if rec is not None:
                raise ValueError("execution already recorded")
            rec = ns["executions"][execution_id] = {
                "counter": 0, "pending": None,
                "committed": {"version": 0, "digest": ZERO_DIGEST, "wal_id": None, "generation": None,
                              "wal_head": None, "wal_sequence": 0,
                              "terminal_status": None, "terminal_decision_digest": None,
                              "prepared_at": None}}
            body["record"] = rec
            return True
        if rec is None:
            raise ValueError("execution is not recorded")
        expected = req["expected_counter"]
        if type(expected) is not int or expected < 0 or expected != rec["counter"]:
            raise ValueError("counter mismatch (concurrent writer or stale recovery)")
        committed = rec["committed"]
        if op == "prepare":
            if rec["pending"] is not None:
                raise ValueError("a write is already pending")
            if committed["terminal_status"] is not None:
                raise ValueError("execution is terminal; no further writes")
            pending = validate_point(req["pending"], pending=True, request=True)
            if pending["version"] != committed["version"] + 1:
                raise ValueError("pending point must be the committed successor")
            if (pending["prev_wal_head"], pending["prev_wal_sequence"]) != (committed["wal_head"],
                                                                            committed["wal_sequence"]):
                raise ValueError("pending point does not extend the committed WAL head")
            _check_wal_record(req["wal_record"], committed, pending)
            rec["pending"] = {**pending, "prepared_at": int(self.clock())}
        elif op == "confirm":
            pending = rec["pending"]
            version = req["version"]
            if pending is None or type(version) is not int or version != pending["version"]:
                raise ValueError("nothing pending at that version")
            if (req["wal_id"], req["generation"], req["wal_head"], req["wal_sequence"]) != (
                    pending["target_wal_id"], pending["target_generation"],
                    pending["target_wal_head"], pending["target_wal_sequence"]):
                raise ValueError("confirm names a WAL record other than the one anchored at prepare")
            if pending["terminal_status"] is None and int(self.clock()) - pending["prepared_at"] > self.pending_ttl:
                # Non-terminal only: it can be aborted and redone. A terminal
                # pending point never expires (crash recovery must stay possible).
                raise ValueError("non-terminal pending point exceeded its lifetime; abort and retry")
            point = {"version": pending["version"], "digest": pending["digest"],
                     "terminal_status": pending["terminal_status"],
                     "terminal_decision_digest": pending["terminal_decision_digest"],
                     "wal_id": req["wal_id"], "generation": req["generation"],
                     "wal_head": req["wal_head"], "wal_sequence": req["wal_sequence"],
                     "prepared_at": pending["prepared_at"]}
            validate_point(point, pending=False)
            if committed["wal_id"] is not None and (point["wal_id"], point["generation"]) != (
                    committed["wal_id"], committed["generation"]):
                raise ValueError("confirm names another WAL identity or generation")
            if point["wal_head"] is not None:
                if point["wal_sequence"] != pending["prev_wal_sequence"] + 1 or \
                        point["wal_head"] == pending["prev_wal_head"]:
                    raise ValueError("confirm WAL head is not the successor of the pending head")
            elif pending["prev_wal_head"] is not None:
                raise ValueError("confirm drops the WAL head")
            rec["committed"] = point
            rec["pending"] = None
        elif op == "abort":
            version = req["version"]
            if rec["pending"] is None or type(version) is not int or version != rec["pending"]["version"]:
                raise ValueError("nothing pending at that version")
            if rec["pending"]["terminal_status"] is not None:
                # D8b v4.2 (N1): aborting a terminal pending point would let the
                # runtime erase a veto (abort, delete L6, re-run).
                raise ValueError("a terminal pending point cannot be aborted")
            rec["pending"] = None
        rec["counter"] += 1
        validate_record(rec)
        body["record"] = rec
        return True


def _check_wal_record(record, committed: dict, pending: dict) -> None:
    """D8b v4.2 (P0-B): the service recomputes the head of the exact WAL record
    the runtime will append and checks it extends the committed head and
    carries the pending state. Structural only: no policy is evaluated."""
    if record is None:
        if committed["wal_head"] is not None or committed["wal_id"] is not None \
                or pending["target_wal_head"] is not None:
            raise ValueError("a WAL-backed execution must anchor the exact WAL record")
        return
    if not isinstance(record, dict) or set(record) != _WAL_RECORD_FIELDS:
        raise ValueError("WAL record fields are invalid")
    # F-02 (v4.2): only the exact supported record format and generation.
    if type(record["version"]) is not int or record["version"] != 2:
        raise ValueError("WAL record version is not the supported version 2")
    if type(record["generation"]) is not int or record["generation"] != WAL_GENERATION:
        raise ValueError("WAL record generation is not the supported generation")
    if type(pending["target_generation"]) is not int or pending["target_generation"] != WAL_GENERATION:
        raise ValueError("pending WAL target generation is not the supported generation")
    try:
        checksum = DurableTransitionLog.record_checksum(record)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"WAL record cannot be canonicalized: {exc}") from None
    if record["checksum"] != checksum or checksum != pending["target_wal_head"]:
        raise ValueError("WAL record checksum differs from the pending WAL target")
    if type(record["sequence"]) is not int or record["sequence"] != committed["wal_sequence"] + 1 \
            or record["sequence"] != pending["target_wal_sequence"]:
        raise ValueError("WAL record sequence is not the committed successor")
    if record["prev"] != (committed["wal_head"] if committed["wal_head"] is not None else WAL_GENESIS):
        raise ValueError("WAL record does not chain to the committed WAL head")
    if (record["wal_id"], record["generation"]) != (pending["target_wal_id"], pending["target_generation"]):
        raise ValueError("WAL record identity differs from the pending WAL target")
    if committed["wal_id"] is not None and (record["wal_id"], record["generation"]) != (
            committed["wal_id"], committed["generation"]):
        raise ValueError("WAL record names another WAL identity or generation")
    payload = record["payload"]
    if record["transition"] != _STATE_TRANSITION or not isinstance(payload, dict) \
            or set(payload) != {"namespace", "state"} or payload["namespace"] != "state":
        raise ValueError("WAL record is not a governed state record")
    if digest(payload["state"]) != pending["digest"]:
        raise ValueError("WAL record state differs from the pending state digest")


def _peer_uid(sock) -> int | None:
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def _prepare_socket(path: str, group: int | None) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.close(_check_dir(parent, label="anchor socket directory", allow_group_read=group is not None))
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
        raise UnsafeServiceState(f"refusing to replace a non-socket or foreign file at {path}")
    os.unlink(path)  # our own stale socket


def serve(state_dir: str, socket_path: str, *, auto_enroll: bool = False, socket_adopt: bool = False,
          runtime_uid: int | None = None, socket_group: int | None = None,
          pending_ttl: int = DEFAULT_PENDING_TTL_SECONDS) -> None:
    if (auto_enroll or socket_adopt) and (os.environ.get(TEST_ONLY_ENV) != "1" or runtime_uid is not None):
        raise UnsafeServiceState("test-only switches need AIOS_ANCHOR_SERVICE_TEST_ONLY=1 and no --runtime-uid")
    if runtime_uid is not None and os.geteuid() == runtime_uid:
        raise UnsafeServiceState("the anchor service must not run as the runtime UID")
    state = AnchorState(state_dir, auto_enroll=auto_enroll, socket_adopt=socket_adopt, pending_ttl=pending_ttl)
    import fcntl
    owner_fd = _open_private_file(state.dir_fd, _SERVICE_LOCK, os.O_RDWR, create=True)
    try:
        fcntl.flock(owner_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise UnsafeServiceState("another anchor service already owns this state directory")

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            if runtime_uid is not None and _peer_uid(self.connection) != runtime_uid:
                return  # minimum permissions: only the runtime UID gets answers
            line = self.rfile.readline(_MAX_REQUEST + 1)
            try:
                if len(line) > _MAX_REQUEST:
                    raise ValueError("request too large")
                request = _strict_json(line)
                if not isinstance(request, dict):
                    raise ValueError("request must be an object")
            except ValueError:
                request = {}
            self.wfile.write(canonical(state.handle(request)) + b"\n")

    _prepare_socket(socket_path, socket_group)
    old = os.umask(0o177 if socket_group is None else 0o117)
    try:
        server = socketserver.ThreadingUnixStreamServer(socket_path, Handler)
    finally:
        os.umask(old)
    if socket_group is not None:
        # The socket directory should be setgid to the client group (mode
        # 2750) so the socket inherits it; otherwise the service UID must be
        # a member of that group to chgrp it.
        if os.lstat(socket_path).st_gid != socket_group:
            os.chown(socket_path, -1, socket_group)
        os.chmod(socket_path, 0o660)
    print("ready", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        try:
            info = os.lstat(socket_path)
            if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid():
                os.unlink(socket_path)
        except FileNotFoundError:
            pass


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.anchor_service")
    parser.add_argument("command", choices=["init", "enroll", "adopt", "serve"])
    parser.add_argument("--state", required=True)
    parser.add_argument("--socket")
    parser.add_argument("--namespace")
    parser.add_argument("--store-id")
    parser.add_argument("--execution-id")
    parser.add_argument("--committed-json")
    parser.add_argument("--runtime-uid", type=int)
    parser.add_argument("--socket-group", type=int)
    parser.add_argument("--auto-enroll", action="store_true")
    parser.add_argument("--allow-socket-adopt", action="store_true")
    parser.add_argument("--pending-ttl", type=int, default=DEFAULT_PENDING_TTL_SECONDS)
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            print(init(args.state))
        elif args.command == "enroll":
            AnchorState(args.state).enroll(args.namespace, args.store_id)
        elif args.command == "adopt":
            AnchorState(args.state).adopt(args.namespace, args.store_id, args.execution_id,
                                          _strict_json(args.committed_json.encode()))
        else:
            serve(args.state, args.socket, auto_enroll=args.auto_enroll, socket_adopt=args.allow_socket_adopt,
                  runtime_uid=args.runtime_uid, socket_group=args.socket_group, pending_ttl=args.pending_ttl)
    except (UnsafeServiceState, ValueError, OSError) as exc:
        print(f"anchor service refused: {exc}", file=sys.stderr, flush=True)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
