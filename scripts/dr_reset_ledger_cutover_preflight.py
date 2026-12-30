#!/usr/bin/env python3
"""Reference-only read-only migration evidence check. No cutover or W update.

Verify a fresh owner/W signed observation, reconstruct the expected candidate
from the offline snapshot, and compare the supplied candidate bytes and semantic
head. The result binds evidence for a later operator review; it is not a lock,
reservation, permission, or proof of production-independent custody.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile

from core.vnext_authority import digest, exact, hex_digest
from core.vnext_ipc import MAX_FRAME, _object, _nonfinite
from core.vnext_ledger import Ledger
from core.vnext_service import load_config, registry
from core.vnext_witness_ipc import verify_ledger_status
from scripts.dr_reset_ledger_migration_prepare import (
    _assert_unchanged, _check_db, _fingerprint, _snapshot, prepare,
)

_FIELDS = ("status production witness offline_exclusivity store predecessor "
           "candidate_head launch_mode_cutoff source_sha256 candidate_sha256")
_MANIFEST_LIMIT = 16 * 1024


def _manifest(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1
                or not 0 < info.st_size <= _MANIFEST_LIMIT):
            raise ValueError("unsafe candidate manifest")
        chunks = []
        remaining = info.st_size
        while remaining:
            data = os.read(fd, remaining)
            if not data:
                raise ValueError("manifest changed during read")
            chunks.append(data)
            remaining -= len(data)
        if os.read(fd, 1) or _fingerprint(os.fstat(fd)) != _fingerprint(info):
            raise ValueError("manifest changed during read")
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_object,
                       parse_constant=_nonfinite)
    exact(value, _FIELDS)
    if (value["status"], value["production"], value["witness"],
            value["offline_exclusivity"]) != (
                "CANDIDATE_ONLY", "HOLD", "NOT_CONTACTED_OR_AUTHENTICATED", "NOT_VERIFIED"):
        raise ValueError("not an unqualified preparation manifest")
    for key in ("store", "predecessor", "candidate_head", "candidate_sha256"):
        hex_digest(value[key])
    if type(value["launch_mode_cutoff"]) is not int or value["launch_mode_cutoff"] < 0:
        raise ValueError("invalid cutoff")
    hashes = value["source_sha256"]
    if type(hashes) is not dict or "main" not in hashes or not set(hashes) <= {"main", "wal", "shm"}:
        raise ValueError("invalid source file set")
    for sha in hashes.values():
        hex_digest(sha)
    return value, hashlib.sha256(raw).hexdigest(), _fingerprint(info)


def verify_reconstruction(source, manifest, candidate_bytes, *, store, predecessor):
    """Shared predicate: candidate evidence vs an INDEPENDENT reconstruction.

    ``source`` is a read-only v2 snapshot (main + sidecars); ``prepare``
    snapshots it again before any SQLite open, so the source is never written.
    The expected v3 state and cutoff come from that snapshot only; the
    candidate's own manifest, byte hash and logical head certify nothing.
    Raises ValueError on any difference.
    """
    hex_digest(store); hex_digest(predecessor)
    with tempfile.TemporaryDirectory(prefix="ledger-reconstruct-") as work:
        work = Path(work)
        copy = work / "candidate.sqlite"
        fd = os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(candidate_bytes)
            while view:
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError("short candidate copy")
                view = view[n:]
        finally:
            os.close(fd)
        if hashlib.sha256(candidate_bytes).hexdigest() != manifest["candidate_sha256"]:
            raise ValueError("candidate bytes differ from manifest")
        with closing(sqlite3.connect(copy)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            _check_db(db)
            cutoff = Ledger.require_current(db)
            head = Ledger.state_digest(db)
            if db.execute("SELECT value FROM metadata WHERE name='store_id'").fetchone() != (store,):
                raise ValueError("wrong candidate store")
        if (head, cutoff) != (manifest["candidate_head"], manifest["launch_mode_cutoff"]):
            raise ValueError("candidate logical state does not match manifest")
        # Recompute expected v3 from the exact v2 predecessor, preserving all
        # historical facts. A forged manifest alone cannot certify a new head.
        expected = prepare(Path(source), work / "reconstructed",
                           expected_store=store, expected_head=predecessor)
        for key in ("store", "predecessor", "candidate_head", "launch_mode_cutoff", "source_sha256"):
            if manifest[key] != expected[key]:
                raise ValueError("candidate differs from independent reconstruction: " + key)
        if (head, cutoff) != (expected["candidate_head"], expected["launch_mode_cutoff"]):
            raise ValueError("candidate differs from independent reconstruction")
    return {"candidate_head": head, "launch_mode_cutoff": cutoff,
            "source_sha256": expected["source_sha256"]}


def preflight(source, candidate_dir, *, store, principals, witness,
              request, receipt, expected_challenge):
    """Check an offline copy and signed evidence; never mutate source/candidate/W."""
    if not sys.platform.startswith("linux"):
        raise ValueError("Linux reference only")
    hex_digest(store); hex_digest(expected_challenge)
    observation = verify_ledger_status(principals, request, receipt, witness)
    if (observation["store"], observation["challenge"], observation["pending"]) != (
            store, expected_challenge, None):
        raise ValueError("wrong observation or unresolved pending witness state")
    candidate_dir = Path(candidate_dir).absolute()
    if candidate_dir.resolve() != candidate_dir:
        raise ValueError("candidate directory must not resolve through symlinks")
    info = candidate_dir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("candidate directory must be private")
    directory_identity = _fingerprint(info)
    if {p.name for p in candidate_dir.iterdir()} != {"ledger.sqlite", "MANIFEST.json"}:
        raise ValueError("candidate is not a complete standalone two-file preparation")
    manifest_path = candidate_dir / "MANIFEST.json"
    manifest, manifest_sha, manifest_identity = _manifest(manifest_path)
    if (manifest["store"], manifest["predecessor"]) != (store, observation["head"]):
        raise ValueError("candidate predecessor not the signed witness head")
    original = candidate_dir / "ledger.sqlite"
    with tempfile.TemporaryDirectory(prefix="ledger-preflight-") as work:
        work = Path(work)
        copy = work / "candidate.sqlite"
        observed = _snapshot(original, copy)
        if set(observed) != {""} or observed[""][1] != manifest["candidate_sha256"]:
            raise ValueError("prepared candidate bytes differ or have sidecars")
        evidence = verify_reconstruction(source, manifest, copy.read_bytes(),
                                         store=store, predecessor=observation["head"])
        head, cutoff = evidence["candidate_head"], evidence["launch_mode_cutoff"]
        _assert_unchanged(original, observed)
        if (_fingerprint(manifest_path.lstat()) != manifest_identity
                or _fingerprint(candidate_dir.lstat()) != directory_identity):
            raise ValueError("candidate changed during verification")
    # Do not extend the lifetime of an observation by spending time on I/O.
    verify_ledger_status(principals, request, receipt, witness)
    return {
        "status": "PREFLIGHT_EVIDENCE_ONLY",
        "authority": "NONE",
        "production": "HOLD",
        "offline_exclusivity": "NOT_VERIFIED",
        "witness_failure_domain": "NOT_VERIFIED",
        "witness_observation": "SIGNATURE_AND_CHALLENGE_VERIFIED_NOT_FENCED",
        "store": store,
        "predecessor": observation["head"],
        "candidate_head": head,
        "candidate_sha256": manifest["candidate_sha256"],
        "manifest_sha256": manifest_sha,
        "launch_mode_cutoff": cutoff,
        "observation_sha256": digest(receipt),
        "observed_at": observation["observed_at"],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", type=Path, required=True)
    ap.add_argument("--offline-snapshot", type=Path, required=True)
    ap.add_argument("--candidate", type=Path, required=True)
    ap.add_argument("--expected-challenge", required=True)
    args = ap.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_FRAME + 1)
        if not 0 < len(raw) <= MAX_FRAME:
            raise ValueError("bounded observation packet required")
        packet = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)
        exact(packet, "request receipt")
        config = load_config(args.config.absolute())
        principals, uids = registry(config)
        owner = packet["request"]["signer"]
        if uids.get(owner) != os.getuid():
            raise ValueError("owner UID required")
        result = preflight(args.offline_snapshot, args.candidate,
                           store=config["store"], principals=principals, witness=config["witness"],
                           request=packet["request"], receipt=packet["receipt"],
                           expected_challenge=args.expected_challenge)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, sqlite3.Error):
        print(json.dumps({"status": "HOLD", "authority": "NONE", "production": "HOLD",
                          "reason": "preflight evidence missing or inconsistent"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
