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
import threading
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

PROTOCOL = "aios.authority.ipc/v2"
ATTESTATION_TYPE = "AIOS_EXECUTION_PERMIT_ATTESTATION"
ALGORITHM = "Ed25519"
MAX_FRAME = 65536
_PERMIT_ID = re.compile(r"^PT-[0-9a-f]{64}$")
_FIELDS = {"protocol", "request_id", "operation", "contract"}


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
    """Authority-owned issuer. The worker submits a contract request, never a permit ID."""

    def __init__(self, aios_dir: str, private_key, authority_uid: int,
                 allowed_worker_uids: set[int],
                 issuer_policy: dict[int, dict] | None = None):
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
        self.issuer_policy = dict(issuer_policy or {})
        self.key_id = _key_id(private_key)
        # ThreadingUnixStreamServer is multi-threaded. Serialize issuance so
        # duplicate request IDs cannot race within the single daemon process.
        self._issuance_lock = threading.RLock()

    @staticmethod
    def _request_paths(request_id: str) -> tuple[str, str]:
        token = hashlib.sha256(request_id.encode("utf-8")).hexdigest()
        return (
            os.path.join("authority", "issuance_requests", token + ".json"),
            os.path.join("authority", "issuance_audit", token + ".json"),
        )

    def _response_from_ledger(self, ledger: dict, request_id: str) -> dict:
        contract = authority_records.load_contract(self.aios_dir, ledger["contract_id"])
        permit = authority_records.load_permit(self.aios_dir, ledger["permit_id"])
        verify_permit(contract, permit)
        attestation_path = os.path.join(
            self.aios_dir, "authority", "attestations_ed25519", permit["permit_id"] + ".json")
        with open(attestation_path, "r", encoding="utf-8") as stream:
            attestation = json.load(stream)
        verify_permit_attestation(contract, permit, attestation,
                                  self.private_key.public_key().public_bytes(
                                      serialization.Encoding.Raw,
                                      serialization.PublicFormat.Raw).hex())
        return {"protocol": PROTOCOL, "request_id": request_id, "status": "ISSUED",
                "contract": contract, "permit": permit, "attestation": attestation,
                "replayed": True}

    def _authorize_contract(self, peer_uid: int, contract: dict) -> None:
        """Apply service-owned per-UID issuance limits; missing rules deny issuance."""
        rule = self.issuer_policy.get(peer_uid)
        if not isinstance(rule, dict):
            raise AuthorityServiceError("worker UID has no service-owned issuance policy")
        required = {"actors", "scopes", "policy_digests", "capabilities",
                    "allowed_effects", "evidence_required", "terminal_states",
                    "max_attempts"}
        if set(rule) != required:
            raise AuthorityServiceError("service-owned issuance policy schema mismatch")
        for field in required - {"max_attempts"}:
            values = rule[field]
            if (not isinstance(values, list) or not values
                    or any(not isinstance(value, str) or not value.strip() for value in values)):
                raise AuthorityServiceError("service-owned issuance policy contains invalid allowlist")
        maximum = rule["max_attempts"]
        if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 1:
            raise AuthorityServiceError("service-owned issuance policy max_attempts is invalid")
        if (contract["actor"] not in rule["actors"]
                or contract["scope"] not in rule["scopes"]
                or contract["policy_digest"] not in rule["policy_digests"]
                or not set(contract["capabilities"]).issubset(rule["capabilities"])
                or not set(contract["allowed_effects"]).issubset(rule["allowed_effects"])
                or not set(contract["evidence_required"]).issubset(rule["evidence_required"])
                or not set(contract["terminal_states"]).issubset(rule["terminal_states"])
                or contract["max_attempts"] > maximum):
            raise AuthorityServiceError("contract exceeds service-owned worker issuance policy")

    def handle(self, peer_uid: int, request: Any) -> dict:
        if peer_uid not in self.allowed_worker_uids:
            raise AuthorityServiceError("peer UID is not authorized")
        if not isinstance(request, dict) or set(request) != _FIELDS:
            raise AuthorityServiceError("request schema mismatch")
        if request["protocol"] != PROTOCOL or request["operation"] != "ISSUE_EXECUTION_PERMIT":
            raise AuthorityServiceError("unsupported protocol or operation")
        request_id = request["request_id"]
        if (not isinstance(request_id, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id)):
            raise AuthorityServiceError("invalid request identity")
        try:
            canonical = authority_records._canonical_contract(request["contract"])
        except (TypeError, ValueError, TransitionError) as exc:
            raise AuthorityServiceError("contract request rejected") from exc

        # Caller identity is derived from kernel SO_PEERCRED, not a caller-supplied issuer.
        issuer = f"aios-authority:worker-uid:{peer_uid}"
        request_digest = hashlib.sha256(canonical_json({
            "operation": "ISSUE_EXECUTION_PERMIT", "peer_uid": peer_uid,
            "contract": canonical,
        }).encode("utf-8")).hexdigest()
        ledger_rel, audit_rel = self._request_paths(request_id)

        with self._issuance_lock:
            recover_authority_store(self.aios_dir)
            ledger_path = os.path.join(self.aios_dir, ledger_rel)
            if os.path.exists(ledger_path):
                with open(ledger_path, "r", encoding="utf-8") as stream:
                    ledger = json.load(stream)
                if ledger.get("request_digest") != request_digest:
                    raise AuthorityServiceError("request ID replay with different content")
                return self._response_from_ledger(ledger, request_id)

            # Caller authority is constrained by a per-UID policy owned by the service.
            self._authorize_contract(peer_uid, canonical)
            # Policy and capability roots are read only from the service-owned tree.
            authority_records._resolve_capabilities(self.aios_dir, canonical)
            authority_records._resolve_policy(self.aios_dir, canonical)
            contract_id = authority_records.contract_identity(canonical)
            contract_record = dict(canonical)
            contract_record.update({"record_type": "EXECUTION_CONTRACT",
                                    "contract_id": contract_id})
            permit = authority_records.issue_permit(canonical, issuer)
            verify_permit(canonical, permit)

            payload_obj = {
                "type": ATTESTATION_TYPE, "algorithm": ALGORITHM, "key_id": self.key_id,
                "contract_id": contract_id, "permit_id": permit["permit_id"],
                "issuer": issuer,
            }
            signature = self.private_key.sign(
                canonical_json(payload_obj).encode("utf-8")).hex()
            attestation = {**payload_obj, "signature": signature}
            ledger = {
                "record_type": "AUTHORITY_ISSUANCE_REQUEST",
                "request_id": request_id, "request_digest": request_digest,
                "contract_id": contract_id, "permit_id": permit["permit_id"],
                "status": "COMMITTED",
            }
            audit = {
                "record_type": "AUTHORITY_ISSUANCE_AUDIT",
                "request_id": request_id, "request_digest": request_digest,
                "peer_uid": peer_uid, "issuer": issuer,
                "contract_id": contract_id, "permit_id": permit["permit_id"],
                "key_id": self.key_id, "status": "ISSUED",
            }
            payloads = [
                (os.path.join("authority", "contracts", contract_id + ".json"), contract_record),
                (os.path.join("authority", "permits", permit["permit_id"] + ".json"), permit),
                (os.path.join("authority", "attestations_ed25519", permit["permit_id"] + ".json"), attestation),
                (ledger_rel, ledger),
                (audit_rel, audit),
            ]
            commit_authority_batch(self.aios_dir, payloads)
            return {"protocol": PROTOCOL, "request_id": request_id, "status": "ISSUED",
                    "contract": canonical, "permit": permit, "attestation": attestation,
                    "replayed": False}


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


def _read_issuer_policy(path: str, owner_uid: int) -> dict[int, dict]:
    """Read a protected service-owned UID-to-contract allowlist."""
    if not os.path.isabs(path) or os.path.realpath(path) != path:
        raise AuthorityServiceError("issuer-policy path must be absolute, canonical and symlink-free")
    parent = os.path.dirname(path)
    if os.path.realpath(parent) != parent:
        raise AuthorityServiceError("issuer-policy parent must be canonical")
    parent_stat = os.stat(parent, follow_symlinks=False)
    if (not stat.S_ISDIR(parent_stat.st_mode)
            or parent_stat.st_uid not in (0, owner_uid)
            or parent_stat.st_mode & 0o022):
        raise AuthorityServiceError("issuer-policy parent must be root/authority-owned and protected")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    if not getattr(os, "O_NOFOLLOW", 0):
        raise AuthorityServiceError("platform lacks safe no-follow file opens")
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid
                or stat.S_IMODE(st.st_mode) not in (0o400, 0o600)
                or st.st_nlink != 1 or st.st_size <= 0 or st.st_size > 65536):
            raise AuthorityServiceError("issuer-policy ownership, mode, link count or size rejected")
        with os.fdopen(fd, "r", encoding="utf-8", closefd=True) as stream:
            fd = -1
            raw = stream.read(65537)
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        document = json.loads(raw, object_pairs_hook=_no_duplicate_pairs)
    except (ValueError, UnicodeDecodeError) as exc:
        raise AuthorityServiceError("issuer-policy JSON rejected") from exc
    if (not isinstance(document, dict) or set(document) != {"schema", "workers"}
            or document.get("schema") != "aios.authority-issuer-policy/v1"
            or not isinstance(document.get("workers"), dict)):
        raise AuthorityServiceError("issuer-policy document schema mismatch")
    parsed = {}
    for raw_uid, rule in document["workers"].items():
        if not isinstance(raw_uid, str) or not raw_uid.isdigit():
            raise AuthorityServiceError("issuer-policy worker UID key is invalid")
        uid = int(raw_uid)
        if uid in parsed or not isinstance(rule, dict):
            raise AuthorityServiceError("issuer-policy worker entry is invalid")
        parsed[uid] = rule
    return parsed


def run_server(*, aios_dir: str, socket_path: str, private_key_path: str,
               issuer_policy_path: str, authority_uid: int,
               allowed_worker_uids: set[int]) -> None:
    """Run the daemon under its dedicated UID; intended for a system service unit."""
    if os.getuid() != authority_uid:
        raise AuthorityServiceError("daemon must run as the configured authority UID")
    if authority_uid in allowed_worker_uids:
        raise AuthorityServiceError("authority UID cannot also be a worker UID")
    state = os.stat(aios_dir, follow_symlinks=False)
    if not stat.S_ISDIR(state.st_mode) or state.st_uid != authority_uid or state.st_mode & 0o022:
        raise AuthorityServiceError("authority state directory must be authority-owned and not group/world writable")
    key = _read_private_key(private_key_path, authority_uid)
    issuer_policy = _read_issuer_policy(issuer_policy_path, authority_uid)
    if set(issuer_policy) != set(allowed_worker_uids):
        raise AuthorityServiceError("issuer-policy worker UID set must exactly match configured worker UIDs")
    service = AuthorityService(aios_dir, key, authority_uid, allowed_worker_uids, issuer_policy)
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


def request_execution_permit(socket_path: str, contract: dict,
                             request_id: str, timeout: float = 5.0) -> dict:
    """Ask the independent service to validate and atomically issue a full bundle."""
    if not os.path.isabs(socket_path) or not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("invalid authority socket path or timeout")
    request = {"protocol": PROTOCOL, "request_id": request_id,
               "operation": "ISSUE_EXECUTION_PERMIT", "contract": contract}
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
            or response.get("request_id") != request_id or response.get("status") != "ISSUED"
            or not isinstance(response.get("contract"), dict)
            or not isinstance(response.get("permit"), dict)
            or not isinstance(response.get("attestation"), dict)):
        raise AuthorityServiceError("authority did not issue a complete bundle")
    return response


def request_permit_attestation(socket_path: str, permit_id: str,
                               request_id: str, timeout: float = 5.0) -> dict:
    """Removed v1 API: callers cannot ask the daemon to sign worker-created permits."""
    raise AuthorityServiceError("v1 ATTEST_EXECUTION_PERMIT is disabled; use ISSUE_EXECUTION_PERMIT")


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
    parser.add_argument("--issuer-policy", required=True)
    parser.add_argument("--authority-uid", required=True, type=int)
    parser.add_argument("--worker-uid", required=True, type=int, action="append")
    args = parser.parse_args(argv)
    run_server(
        aios_dir=args.aios_dir,
        socket_path=args.socket,
        private_key_path=args.private_key,
        issuer_policy_path=args.issuer_policy,
        authority_uid=args.authority_uid,
        allowed_worker_uids=set(args.worker_uid),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
