"""Independent Unix-socket authority service for R5b.

This module is a service-side foundation. It deliberately exposes domain
operations only; callers cannot submit arbitrary bytes to be signed.
"""
from __future__ import annotations

import json
import os
import socket
import socketserver
import stat
import struct
import hashlib
import re
from pathlib import Path
from typing import Any

from . import authority as authority_records
from .contract import verify_permit
from .mutation import canonical_json, TransitionError
from .authority_store import commit_authority_batch, recover_authority_store

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey,
    )
except ImportError:  # fail closed
    serialization = Ed25519PrivateKey = Ed25519PublicKey = None

PROTOCOL = "aios.authority.ipc/v1"
ATTESTATION_TYPE = "AIOS_EXECUTION_PERMIT_ATTESTATION"
ALGORITHM = "Ed25519"
MAX_FRAME = 65536
_PERMIT_ID = re.compile(r"^PT-[0-9a-f]{64}$")
_FIELDS = {"protocol", "request_id", "operation", "permit_id"}


class AuthorityServiceError(RuntimeError):
    pass


def _no_duplicate_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _read_private_key(path: str, owner_uid: int):
    if serialization is None:
        raise AuthorityServiceError("cryptography Ed25519 support unavailable")
    if not os.path.isabs(path) or os.path.realpath(path) != path:
        raise AuthorityServiceError("private-key path must be absolute, canonical and symlink-free")
    parts = Path(path).parts
    if not parts or any(p in ("", ".", "..") for p in parts[1:]):
        raise AuthorityServiceError("invalid private-key path")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    dflags = flags | getattr(os, "O_DIRECTORY", 0)
    if not getattr(os, "O_NOFOLLOW", 0) or not getattr(os, "O_DIRECTORY", 0):
        raise AuthorityServiceError("platform lacks safe no-follow directory opens")
    dfd = os.open("/", dflags)
    fd = None
    try:
        for part in parts[1:-1]:
            nfd = os.open(part, dflags, dir_fd=dfd)
            st = os.fstat(nfd)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, owner_uid)
                    or st.st_mode & 0o022):
                os.close(nfd)
                raise AuthorityServiceError("private-key parent is not root/authority-owned and protected")
            os.close(dfd)
            dfd = nfd
        fd = os.open(parts[-1], flags, dir_fd=dfd)
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid
                or stat.S_IMODE(st.st_mode) not in (0o400, 0o600)
                or st.st_nlink != 1 or st.st_size <= 0 or st.st_size > 16384):
            raise AuthorityServiceError("private-key inode ownership, mode, link count or size rejected")
        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = None
            raw = stream.read(16385)
        if len(raw) > 16384:
            raise AuthorityServiceError("private-key file too large")
        key = serialization.load_pem_private_key(raw, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise AuthorityServiceError("authority key must be Ed25519")
        return key
    finally:
        if fd is not None:
            os.close(fd)
        os.close(dfd)


def _key_id(private_key) -> str:
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]


def verify_permit_attestation(contract: dict, permit: dict, attestation: dict,
                              public_key_hex: str) -> bool:
    """Public-key-only verifier. No private key or shared secret is accepted."""
    if Ed25519PublicKey is None:
        raise AuthorityServiceError("cryptography Ed25519 support unavailable")
    required = {"type", "algorithm", "key_id", "contract_id", "permit_id",
                "issuer", "signature"}
    if not isinstance(attestation, dict) or set(attestation) != required:
        raise ValueError("attestation schema mismatch")
    verify_permit(contract, permit)
    if (attestation["type"] != ATTESTATION_TYPE or attestation["algorithm"] != ALGORITHM
            or attestation["contract_id"] != permit["contract_id"]
            or attestation["permit_id"] != permit["permit_id"]
            or attestation["issuer"] != permit["issuer"]):
        raise ValueError("attestation binding mismatch")
    if not isinstance(public_key_hex, str) or len(public_key_hex) != 64:
        raise ValueError("public key must be 32-byte hex")
    raw = bytes.fromhex(public_key_hex)
    expected_id = "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]
    if attestation["key_id"] != expected_id:
        raise ValueError("attestation key id mismatch")
    payload = canonical_json({
        "type": ATTESTATION_TYPE, "algorithm": ALGORITHM, "key_id": expected_id,
        "contract_id": permit["contract_id"], "permit_id": permit["permit_id"],
        "issuer": permit["issuer"],
    }).encode("utf-8")
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(
            bytes.fromhex(attestation["signature"]), payload)
    except Exception as exc:
        raise ValueError("attestation signature invalid") from exc
    return True


class AuthorityService:
    """Domain-specific issuer; state and policy are loaded by the service itself."""

    def __init__(self, aios_dir: str, private_key, authority_uid: int,
                 allowed_worker_uids: set[int]):
        if not os.path.isabs(aios_dir):
            raise ValueError("authority state directory must be absolute")
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("private key must be Ed25519")
        if authority_uid in allowed_worker_uids:
            raise ValueError("worker UID must differ from authority UID")
        self.aios_dir = os.path.realpath(aios_dir)
        self.private_key = private_key
        self.authority_uid = authority_uid
        self.allowed_worker_uids = frozenset(allowed_worker_uids)
        self.key_id = _key_id(private_key)

    def handle(self, peer_uid: int, request: Any) -> dict:
        if peer_uid not in self.allowed_worker_uids:
            raise AuthorityServiceError("peer UID is not authorized")
        if not isinstance(request, dict) or set(request) != _FIELDS:
            raise AuthorityServiceError("request schema mismatch")
        if request["protocol"] != PROTOCOL or request["operation"] != "ATTEST_EXECUTION_PERMIT":
            raise AuthorityServiceError("unsupported protocol or operation")
        request_id = request["request_id"]
        permit_id = request["permit_id"]
        if (not isinstance(request_id, str) or not request_id or len(request_id) > 128
                or not isinstance(permit_id, str) or not _PERMIT_ID.fullmatch(permit_id)):
            raise AuthorityServiceError("invalid request or permit identity")

        recover_authority_store(self.aios_dir)
        contract = authority_records.load_contract(
            self.aios_dir, self._contract_id_for_permit(permit_id))
        permit = authority_records.load_permit(self.aios_dir, permit_id)
        verify_permit(contract, permit)
        authority_records._resolve_capabilities(self.aios_dir, contract)
        authority_records._resolve_policy(self.aios_dir, contract)

        payload_obj = {
            "type": ATTESTATION_TYPE, "algorithm": ALGORITHM, "key_id": self.key_id,
            "contract_id": permit["contract_id"], "permit_id": permit["permit_id"],
            "issuer": permit["issuer"],
        }
        payload = canonical_json(payload_obj).encode("utf-8")
        signature = self.private_key.sign(payload).hex()
        attestation = {**payload_obj, "signature": signature}
        relpath = os.path.join("authority", "attestations_ed25519", permit_id + ".json")
        target = os.path.join(self.aios_dir, relpath)
        if os.path.exists(target):
            with open(target, "r", encoding="utf-8") as stream:
                existing = json.load(stream)
            if canonical_json(existing) != canonical_json(attestation):
                raise TransitionError("existing Ed25519 attestation conflicts")
            attestation = existing
        else:
            commit_authority_batch(self.aios_dir, [(relpath, attestation)])
        return {"protocol": PROTOCOL, "request_id": request_id,
                "status": "ATTESTED", "attestation": attestation}

    def _contract_id_for_permit(self, permit_id: str) -> str:
        permit = authority_records.load_permit(self.aios_dir, permit_id)
        cid = permit.get("contract_id") if isinstance(permit, dict) else None
        if not isinstance(cid, str) or not cid:
            raise AuthorityServiceError("stored permit has no contract binding")
        return cid


class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        if not hasattr(socket, "SO_PEERCRED"):
            return
        raw = self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        try:
            header = self.rfile.read(4)
            if len(header) != 4:
                return
            size = struct.unpack("!I", header)[0]
            if size <= 0 or size > MAX_FRAME:
                raise AuthorityServiceError("frame length rejected")
            body = self.rfile.read(size)
            if len(body) != size:
                raise AuthorityServiceError("truncated frame")
            request = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicate_pairs)
            response = server.authority.handle(uid, request)
        except Exception as exc:
            response = {"protocol": PROTOCOL, "status": "REJECTED",
                        "error": type(exc).__name__}
        encoded = canonical_json(response).encode("utf-8")
        self.wfile.write(struct.pack("!I", len(encoded)) + encoded)


class AuthorityUnixServer(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, socket_path: str, authority: AuthorityService):
        if not hasattr(socket, "SO_PEERCRED"):
            raise AuthorityServiceError("SO_PEERCRED is required on this platform")
        if not os.path.isabs(socket_path) or os.path.lexists(socket_path):
            raise AuthorityServiceError("socket path must be absolute and absent")
        parent_path = os.path.dirname(socket_path)
        parent = os.path.realpath(parent_path)
        if parent != parent_path:
            raise AuthorityServiceError("socket parent must be canonical")
        parent_stat = os.stat(parent, follow_symlinks=False)
        if (not stat.S_ISDIR(parent_stat.st_mode)
                or parent_stat.st_uid not in (0, authority.authority_uid)
                or parent_stat.st_mode & 0o022):
            raise AuthorityServiceError("socket parent must be root/authority-owned and protected")
        self.authority = authority
        super().__init__(socket_path, _Handler)
        os.chmod(socket_path, 0o660)


def run_server(*, aios_dir: str, socket_path: str, private_key_path: str,
               authority_uid: int, allowed_worker_uids: set[int]) -> None:
    """Run the daemon under its dedicated UID; intended for a system service unit."""
    if os.getuid() != authority_uid:
        raise AuthorityServiceError("daemon must run as the configured authority UID")
    if authority_uid in allowed_worker_uids:
        raise AuthorityServiceError("authority UID cannot also be a worker UID")
    state = os.stat(aios_dir, follow_symlinks=False)
    if not stat.S_ISDIR(state.st_mode) or state.st_uid != authority_uid or state.st_mode & 0o022:
        raise AuthorityServiceError("authority state directory must be authority-owned and not group/world writable")
    key = _read_private_key(private_key_path, authority_uid)
    service = AuthorityService(aios_dir, key, authority_uid, allowed_worker_uids)
    server = AuthorityUnixServer(socket_path, service)
    os.chown(socket_path, authority_uid, -1)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        try:
            os.unlink(socket_path)
        except FileNotFoundError:
            pass


def request_permit_attestation(socket_path: str, permit_id: str,
                               request_id: str, timeout: float = 5.0) -> dict:
    """Worker-side IPC client. It sends an identifier, never a payload or secret."""
    if not os.path.isabs(socket_path) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("invalid authority socket path or timeout")
    request = {"protocol": PROTOCOL, "request_id": request_id,
               "operation": "ATTEST_EXECUTION_PERMIT", "permit_id": permit_id}
    encoded = canonical_json(request).encode("utf-8")
    if not encoded or len(encoded) > MAX_FRAME:
        raise ValueError("authority request exceeds frame limit")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(timeout)
        client.connect(socket_path)
        client.sendall(struct.pack("!I", len(encoded)) + encoded)
        header = _recv_exact(client, 4)
        size = struct.unpack("!I", header)[0]
        if size <= 0 or size > MAX_FRAME:
            raise AuthorityServiceError("authority response frame length rejected")
        response = json.loads(_recv_exact(client, size).decode("utf-8"),
                              object_pairs_hook=_no_duplicate_pairs)
    if (not isinstance(response, dict) or response.get("protocol") != PROTOCOL
            or response.get("request_id") != request_id or response.get("status") != "ATTESTED"):
        raise AuthorityServiceError("authority did not attest the permit")
    return response["attestation"]


def _recv_exact(sock, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise AuthorityServiceError("truncated authority response")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def main(argv=None) -> int:
    """CLI entrypoint; deployment must supply distinct service/worker UIDs."""
    import argparse

    parser = argparse.ArgumentParser(description="AIOS independent authority service")
    parser.add_argument("--aios-dir", required=True)
    parser.add_argument("--socket", required=True)
    parser.add_argument("--private-key", required=True)
    parser.add_argument("--authority-uid", required=True, type=int)
    parser.add_argument("--worker-uid", required=True, type=int, action="append")
    args = parser.parse_args(argv)
    run_server(
        aios_dir=args.aios_dir,
        socket_path=args.socket,
        private_key_path=args.private_key,
        authority_uid=args.authority_uid,
        allowed_worker_uids=set(args.worker_uid),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
