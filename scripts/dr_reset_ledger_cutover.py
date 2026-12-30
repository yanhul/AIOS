#!/usr/bin/env python3
"""Offline v2->v3 ledger cutover through the real W reservation protocol.

OFFLINE DISPOSABLE REFERENCE ONLY. Production is refused (fail closed) because
neither an independent exclusive-stop proof verifier nor a production W
failure domain / custody exists in this release. Nothing here self-asserts a
stop proof: the only accepted kind is a labelled LOCAL observation.

Protocol (each step durable before the next):
 1. Verify the owner approval: release identity, store, exact predecessor and
    new head, candidate + manifest byte hashes, cutoff, target, mode, stop
    proof, owner-chosen expiry.
 2. Hold the target's exclusive ledger fence for the whole run and observe no
    other open handle on the ledger files (reference stop observation).
 3. Verify the live target is byte-exact to the prepared predecessor snapshot
    and its v2 commitment is the approved predecessor. Stage the candidate and
    run the SHARED preflight predicate on the staged bytes: reconstruct the
    expected v3 state/cutoff from an independent read-only v2 snapshot and
    compare it with the candidate bytes, manifest and approval.
 4. Signed W status must be exactly (predecessor, no pending). This is only a
    precondition check, never a lease.
 5. W compare-and-reserve predecessor -> new head atomically, persisting the
    exact approval digest and cutover identity in the same transaction.
    Re-run step 3's predicate on the exact staged bytes before publishing.
 6. Publish once: archive old main + sidecars, rename candidate into place,
    fsync directories; recompute the published commitment.
 7. W finish exactly that commitment.
Recovery rolls forward only the exact reserved approval (W refuses any other). It never clears W,
rebootstraps, restores the predecessor, backfills, or calls any provider.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_anchor import AnchorDenied
from core.vnext_authority import VERSION, canonical, digest, exact, hex_digest
from core.vnext_fence import transaction_lock
from core.vnext_ipc import MAX_FRAME, IPCError, _object, _nonfinite, connect, recv_frame, send_frame
from core.vnext_ledger import Ledger
from core.vnext_witness_ipc import (CUTOVER_FINISHED, CUTOVER_RESERVATION, CUTOVER_RESERVED, LEDGER_STATUS_REQUEST,
                                   verify_cutover_approval, verify_envelope, verify_ledger_status)
from scripts.dr_reset_ledger_migration_prepare import _check_db, _snapshot, _v2_state, _json, _sha
from scripts.dr_reset_ledger_cutover_preflight import _manifest, verify_reconstruction

ROOT = Path(__file__).resolve().parent.parent
RELEASE_FILES = ("core/vnext_anchor.py", "core/vnext_fence.py", "core/vnext_ledger.py",
                 "core/vnext_witness_ipc.py", "scripts/dr_reset_ledger_migration_prepare.py",
                 "scripts/dr_reset_ledger_cutover_preflight.py", "scripts/dr_reset_ledger_cutover.py")
SUFFIXES = ("", "-wal", "-shm")
_CANDIDATE_LIMIT = 128 * 1024 * 1024


class Hold(ValueError):
    """Fail closed. W and files are left exactly as found."""


def release_identity(root=ROOT):
    files = [(rel, _sha((Path(root) / rel).read_bytes())) for rel in RELEASE_FILES]
    return _sha(_json({"version": VERSION, "files": files}).encode())


def target_identity(target):
    return _sha(_json({"target": str(Path(target).absolute())}).encode())


def _paths(target):
    target = Path(target).absolute()
    return {
        "target": target,
        "stage": target.parent / f".{target.name}.cutover.tmp",
        "archive": target.parent / f"{target.name}.v2-retained",
    }


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077
                or info.st_nlink != 1 or not 0 < info.st_size <= limit):
            raise Hold("unsafe file " + path.name)
        chunks, remaining = [], info.st_size
        while remaining:
            data = os.read(fd, remaining)
            if not data:
                raise Hold("file changed during read")
            chunks.append(data)
            remaining -= len(data)
        if os.read(fd, 1):
            raise Hold("file changed during read")
        return b"".join(chunks)
    finally:
        os.close(fd)


# --- W client: owner-signed requests, W-signed receipts, pinned server UID ----

class WitnessClient:
    def __init__(self, socket_path, witness_uid, principals, witness, owner, owner_key):
        self.path, self.uid, self.principals, self.witness = socket_path, witness_uid, principals, witness
        self.owner, self.key = owner, owner_key

    def _call(self, op, *args):
        try:
            with connect(self.path, self.uid) as s:
                send_frame(s, {"op": op, "args": list(args)})
                reply = recv_frame(s)
        except (OSError, IPCError) as exc:
            raise IPCError("W reply uncertain") from exc
        if type(reply) is not dict or reply.get("ok") is not True:
            raise AnchorDenied("W denied")
        return reply.get("value")

    def _sign(self, kind, body):
        payload = {"version": VERSION, "kind": kind, "signer": self.owner, "body": body}
        return {"kind": kind, "signer": self.owner, "body": body,
                "signature": self.key.sign(canonical(payload).encode()).hex()}

    def status(self, store):
        challenge = secrets.token_hex(32)
        request = self._sign(LEDGER_STATUS_REQUEST, {"store": store, "challenge": challenge})
        reply = self._call("ledger-status", request)
        b = verify_ledger_status(self.principals, request, reply, self.witness)
        if (b["store"], b["challenge"]) != (store, challenge):
            raise AnchorDenied("W status binding")
        return b

    def _receipt(self, reply, kind, approval, **expected):
        if reply.get("signer") != self.witness:
            raise AnchorDenied("W receipt signer")
        b = verify_envelope(self.principals, reply, {"witness"}, kind)
        if b.get("approval") != digest(approval) or any(b.get(k) != v for k, v in expected.items()):
            raise AnchorDenied("W receipt binding")
        return b

    def reserve(self, approval):
        a = approval["body"]
        return self._receipt(self._call("ledger-cutover-reserve", approval), CUTOVER_RESERVED, approval,
                             store=a["store"], predecessor=a["predecessor"], new_head=a["new_head"])

    def reservation(self, approval):
        """W-signed persisted binding; must be exactly this approval."""
        a = approval["body"]
        return self._receipt(self._call("ledger-cutover-reservation", approval), CUTOVER_RESERVATION,
                             approval, store=a["store"], identity=digest(canonical(a)),
                             predecessor=a["predecessor"], new_head=a["new_head"])

    def finish(self, approval, head):
        return self._receipt(self._call("ledger-cutover-finish", approval, head), CUTOVER_FINISHED,
                             approval, store=approval["body"]["store"], head=head)


# --- exclusive offline stop (reference observation, never independent) ------

def _open_handles(target):
    """Other processes holding any ledger file. Unreadable processes are counted."""
    ids = set()
    for suffix in SUFFIXES:
        try:
            st = os.stat(str(target) + suffix)
            ids.add((st.st_dev, st.st_ino))
        except FileNotFoundError:
            pass
    holders, unreadable, me = [], 0, os.getpid()
    for entry in os.scandir("/proc"):
        if not entry.name.isdigit() or int(entry.name) == me:
            continue
        try:
            fds = os.listdir(f"/proc/{entry.name}/fd")
        except (PermissionError, FileNotFoundError, ProcessLookupError):
            unreadable += 1
            continue
        for fd in fds:
            try:
                st = os.stat(f"/proc/{entry.name}/fd/{fd}")
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in ids:
                holders.append(int(entry.name))
    return sorted(set(holders)), unreadable


@contextmanager
def exclusive_offline(target):
    try:
        lock = transaction_lock(target, timeout=0)
        lock.__enter__()
    except (TimeoutError, OSError) as exc:
        raise Hold("ledger fence busy: old principal may be running") from exc
    try:
        holders, unreadable = _open_handles(target)
        if holders:
            raise Hold("ledger files open in other processes; exclusive stop not observed")
        observation = {"kind": "offline-reference-local-scan", "independent": False,
                       "unreadable_processes": unreadable}
        yield observation
        if _open_handles(target)[0]:
            raise Hold("ledger opened by another process during cutover")
    finally:
        lock.__exit__(None, None, None)


# --- exact predecessor / candidate verification -------------------------------

def _locations(paths):
    """Predecessor files: each suffix at the target, or already in the archive."""
    found = {}
    for suffix in SUFFIXES:
        live = Path(str(paths["target"]) + suffix)
        kept = paths["archive"] / (paths["target"].name + suffix)
        if live.exists() and kept.exists():
            raise Hold("predecessor file present twice")
        if kept.exists():
            found[suffix] = kept
        elif live.exists():
            found[suffix] = live
    return found


def _predecessor_ok(paths, approval, manifest):
    """True iff the predecessor files (wherever they are) are byte-exact."""
    found = _locations(paths)
    if "" not in found:
        return False
    hashes = manifest["source_sha256"]
    names = {"": "main", "-wal": "wal", "-shm": "shm"}
    if {names[s] for s in found} != set(hashes):
        return False
    for suffix, path in found.items():
        if _sha(_read_private(path, _CANDIDATE_LIMIT)) != hashes[names[suffix]]:
            return False
    with tempfile.TemporaryDirectory(prefix="cutover-pre-") as work:
        copy = Path(work) / "v2.sqlite"
        for suffix, path in found.items():
            if suffix != "-shm":
                Path(str(copy) + suffix).write_bytes(_read_private(path, _CANDIDATE_LIMIT))
                os.chmod(str(copy) + suffix, 0o600)
        with closing(sqlite3.connect(copy)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            _check_db(db)
            head = _sha(_json(_v2_state(db)).encode())
            store = db.execute("SELECT value FROM metadata WHERE name='store_id'").fetchone()
    if (head, store) != (approval["predecessor"], (approval["store"],)):
        raise Hold("predecessor bytes match but commitment differs")
    return True


def _candidate(candidate_dir, approval):
    candidate_dir = Path(candidate_dir).absolute()
    if {p.name for p in candidate_dir.iterdir()} != {"ledger.sqlite", "MANIFEST.json"}:
        raise Hold("candidate directory is not the exact two-file preparation")
    manifest, manifest_sha, _ = _manifest(candidate_dir / "MANIFEST.json")
    data = _read_private(candidate_dir / "ledger.sqlite", _CANDIDATE_LIMIT)
    a = approval
    if (manifest_sha, _sha(data), manifest["candidate_sha256"]) != (
            a["manifest_sha256"], a["candidate_sha256"], a["candidate_sha256"]):
        raise Hold("candidate or manifest bytes differ from approval")
    if (manifest["store"], manifest["predecessor"], manifest["candidate_head"], manifest["launch_mode_cutoff"]) != (
            a["store"], a["predecessor"], a["new_head"], a["launch_mode_cutoff"]):
        raise Hold("manifest does not bind the approved transition")
    if _head_of_bytes(data) != (a["new_head"], a["launch_mode_cutoff"]):
        raise Hold("candidate logical commitment differs from approval")
    return manifest, data


def _head_of_bytes(data):
    with tempfile.TemporaryDirectory(prefix="cutover-v3-") as work:
        copy = Path(work) / "v3.sqlite"
        copy.write_bytes(data)
        with closing(sqlite3.connect(copy)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            _check_db(db)
            cutoff = Ledger.require_current(db)
            return Ledger.state_digest(db), cutoff


def _target_is_candidate(paths, approval):
    target = paths["target"]
    if not target.exists() or any(Path(str(target) + s).exists() for s in ("-wal", "-shm")):
        return False
    data = _read_private(target, _CANDIDATE_LIMIT)
    if _sha(data) != approval["candidate_sha256"]:
        return False
    if _head_of_bytes(data)[0] != approval["new_head"]:
        raise Hold("published bytes hash matches but commitment differs")
    return True


def _verify_exact(paths, a, manifest):
    """Shared preflight predicate on the EXACT bytes that will be published.

    The predecessor files (wherever they are) are copied into a private,
    independent read-only v2 snapshot; the expected v3 state and cutoff are
    reconstructed from it and compared with the staged candidate bytes, the
    manifest and the owner approval. Run before reserve and before publish.
    """
    if not _predecessor_ok(paths, a, manifest):
        raise Hold("live target is not byte-exact to the approved predecessor")
    staged = _read_private(paths["stage"], _CANDIDATE_LIMIT)
    if _sha(staged) != a["candidate_sha256"]:
        raise Hold("staged bytes differ from approved candidate")
    with tempfile.TemporaryDirectory(prefix="cutover-v2-source-") as work:
        source = Path(work) / "v2.sqlite"
        for suffix, path in _locations(paths).items():
            data = _read_private(path, _CANDIDATE_LIMIT)
            fd = os.open(str(source) + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                view = memoryview(data)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise OSError("short snapshot write")
                    view = view[n:]
            finally:
                os.close(fd)
        try:
            evidence = verify_reconstruction(source, manifest, staged,
                                             store=a["store"], predecessor=a["predecessor"])
        except (ValueError, sqlite3.Error) as exc:
            raise Hold("candidate differs from independent v2->v3 reconstruction") from exc
    if (evidence["candidate_head"], evidence["launch_mode_cutoff"]) != (a["new_head"], a["launch_mode_cutoff"]):
        raise Hold("approval differs from independent v2->v3 reconstruction")


# --- staging and single publication ---------------------------------------------

def _stage(paths, data):
    fd = os.open(paths["stage"], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short stage write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    _fsync_dir(paths["target"].parent)


def _stage_ok(paths, approval):
    try:
        return _sha(_read_private(paths["stage"], _CANDIDATE_LIMIT)) == approval["candidate_sha256"]
    except FileNotFoundError:
        return False


def _move(src, dst):
    os.rename(src, dst)


def _publish(paths):
    """Sidecars first, then main; only then the candidate. Each crash point is
    recoverable from the union of target and archive locations."""
    target, archive = paths["target"], paths["archive"]
    if not archive.exists():
        os.mkdir(archive, 0o700)
        _fsync_dir(target.parent)
    for suffix in ("-wal", "-shm", ""):
        live = Path(str(target) + suffix)
        if live.exists():
            _move(live, archive / (target.name + suffix))
    _fsync_dir(archive)
    _fsync_dir(target.parent)
    if any(Path(str(target) + s).exists() for s in SUFFIXES):
        raise Hold("target still occupied after archiving predecessor")
    _move(paths["stage"], target)
    _fsync_dir(target.parent)


def _common(target, candidate_dir, approval, principals, store, *, require_unexpired, now=None, release_root=ROOT):
    a = verify_cutover_approval(principals, approval, store=store, now=now, require_unexpired=require_unexpired)
    if a["release"] != release_identity(release_root):
        raise Hold("approval is for another release")
    if a["target"] != target_identity(target):
        raise Hold("approval is for another target")
    manifest, data = _candidate(candidate_dir, a)
    return a, manifest, data, _paths(target)


def cutover(target, candidate_dir, approval, *, witness_client, principals, store, now=None, release_root=ROOT):
    a, manifest, data, paths = _common(target, candidate_dir, approval, principals, store,
                                       require_unexpired=True, now=now, release_root=release_root)
    with exclusive_offline(paths["target"]) as stop:
        if paths["stage"].exists() or paths["archive"].exists():
            raise Hold("prior cutover artifacts present; reconcile with recover")
        if not _predecessor_ok(paths, a, manifest):
            raise Hold("live target is not byte-exact to the approved predecessor")
        w = witness_client.status(store)
        if (w["head"], w["pending"]) != (a["predecessor"], None):
            raise Hold("W is not at the exact predecessor without pending")
        _stage(paths, data)
        try:
            _verify_exact(paths, a, manifest)
        except BaseException:
            os.unlink(paths["stage"]); _fsync_dir(paths["target"].parent)
            raise
        try:
            witness_client.reserve(approval)
        except AnchorDenied:
            # Explicit W refusal: reserve is atomic, nothing was reserved.
            os.unlink(paths["stage"]); _fsync_dir(paths["target"].parent)
            raise Hold("W refused compare-and-reserve (competing or moved head)")
        except IPCError:
            return {"status": "HOLD_RECONCILE", "step": "reserve-ack-uncertain", "authority": "NONE"}
        _verify_exact(paths, a, manifest)   # exact immutable bytes, right before publication
        _publish(paths)
        if not _target_is_candidate(paths, a):
            raise Hold("published target is not the exact candidate")
        try:
            witness_client.finish(approval, a["new_head"])
        except (AnchorDenied, IPCError):
            return {"status": "HOLD_RECONCILE", "step": "finish-ack-uncertain", "authority": "NONE"}
    return _result("CUTOVER_COMMITTED", a, stop)


def recover(target, candidate_dir, approval, *, witness_client, principals, store, release_root=ROOT):
    """Roll the exact previously reserved tuple forward; never reserve, never clear.

    The approval must be the very envelope W persisted at reserve time. Before
    an incomplete publication is finished, the shared reconstruction predicate
    is re-run on the exact staged bytes; once published, the v2 source is not
    needed (the W-bound new head is compared with the published commitment).
    """
    a, manifest, data, paths = _common(target, candidate_dir, approval, principals, store,
                                       require_unexpired=False, release_root=release_root)
    with exclusive_offline(paths["target"]) as stop:
        try:
            r = witness_client.reservation(approval)
        except AnchorDenied as exc:
            raise Hold("approval is not the cutover W reserved (or none reserved)") from exc
        state = (r["head"], r["pending"])
        if state == (a["new_head"], None):
            if not _target_is_candidate(paths, a):
                raise Hold("W committed the new head but target is not the exact candidate; rollback rejected")
            return _result("ALREADY_COMMITTED", a, stop)
        if state != (a["predecessor"], a["new_head"]):
            raise Hold("W state is not the exact reserved cutover")
        if not _target_is_candidate(paths, a):
            if not _stage_ok(paths, a):
                if paths["stage"].exists():
                    raise Hold("staged file differs from approved candidate")
                _stage(paths, data)
            _verify_exact(paths, a, manifest)
            _publish(paths)
            if not _target_is_candidate(paths, a):
                raise Hold("published target is not the exact candidate")
        witness_client.finish(approval, a["new_head"])
    return _result("RECONCILED_COMMITTED", a, stop)


def _result(status, a, stop):
    return {"status": status, "authority": "NONE", "production": "HOLD", "mode": a["mode"],
            "store": a["store"], "predecessor": a["predecessor"], "head": a["new_head"],
            "candidate_sha256": a["candidate_sha256"], "stop_observation": stop,
            "witness_failure_domain": "NOT_VERIFIED", "independent_stop_proof": "NOT_AVAILABLE"}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action", choices=("cutover", "recover"))
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--target", type=Path, required=True)
    ap.add_argument("--candidate", type=Path, required=True)
    ap.add_argument("--owner-key", type=Path, required=True)
    ap.add_argument("--mode", required=True, choices=("offline-reference",))
    args = ap.parse_args(argv)
    try:
        from core.vnext_service import load_config, registry
        raw = sys.stdin.buffer.read(MAX_FRAME + 1)
        if not 0 < len(raw) <= MAX_FRAME:
            raise Hold("bounded approval packet required")
        packet = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)
        exact(packet, "approval")
        approval = packet["approval"]
        if approval.get("body", {}).get("mode") != args.mode:
            raise Hold("CLI mode differs from signed approval")
        config = load_config(args.config.absolute())
        principals, uids = registry(config)
        owner = approval.get("signer")
        if uids.get(owner) != os.getuid():
            raise Hold("owner UID required")
        key = Ed25519PrivateKey.from_private_bytes(_read_private(args.owner_key.absolute(), 32))
        client = WitnessClient(config["witness_socket"], uids[config["witness"]], principals,
                               config["witness"], owner, key)
        fn = cutover if args.action == "cutover" else recover
        result = fn(args.target, args.candidate, approval, witness_client=client,
                    principals=principals, store=config["store"])
        print(json.dumps(result, sort_keys=True))
        return 0 if result["status"] in ("CUTOVER_COMMITTED", "ALREADY_COMMITTED", "RECONCILED_COMMITTED") else 3
    except (Hold, AnchorDenied, IPCError, OSError, ValueError, TypeError, KeyError, sqlite3.Error) as exc:
        print(json.dumps({"status": "HOLD", "authority": "NONE", "production": "HOLD",
                          "reason": str(exc)[:200]}, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
