#!/usr/bin/env python3
"""Prepare a disposable v3 candidate from an offline v2 snapshot, never cut over.

The caller supplies a separately obtained witness predecessor commitment.
This utility does NOT authenticate that commitment, fence running services,
contact W, update W, activate a candidate, or authorize execution.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile

from core.vnext_ledger import Ledger, SCHEMA, SCHEMA_VERSION

_V2_TABLES = ("metadata", "proofs", "contracts", "permits", "revoked",
              "effects", "fixture_sends", "events", "sqlite_sequence")
_V2_SCHEMA, _GUARD_SCHEMA = SCHEMA.split("CREATE TABLE IF NOT EXISTS schema_guard", 1)
_GUARD_SCHEMA = "CREATE TABLE IF NOT EXISTS schema_guard" + _GUARD_SCHEMA
_MAX_SNAPSHOT_BYTES = 128 * 1024 * 1024
_SUFFIXES = ("", "-wal", "-shm", "-journal")


def _json(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _snapshot(source: Path, dst: Path):
    """Copy raw bytes before ANY SQLite open; never write source or sidecars."""
    files = {}
    size = 0
    for suffix in _SUFFIXES:
        path = Path(str(source) + suffix)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            if suffix == "":
                raise ValueError("source snapshot missing")
            continue
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise ValueError("snapshot files must be private owner-controlled regular files")
            if suffix == "-journal":
                raise ValueError("rollback journal present; supply a qualified offline snapshot")
            size += info.st_size
            if size > _MAX_SNAPSHOT_BYTES:
                raise ValueError("snapshot exceeds bounded preparation size")
            hasher = hashlib.sha256()
            # SHM is an index, not authoritative SQLite data. Preserve its exact
            # original fingerprint/hash but allow SQLite to rebuild the COPY.
            out = None if suffix == "-shm" else os.open(
                str(dst) + suffix, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                remaining = info.st_size
                while remaining:
                    chunk = os.read(fd, min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("snapshot changed during copy")
                    remaining -= len(chunk)
                    hasher.update(chunk)
                    if out is not None:
                        with memoryview(chunk) as view:
                            while view:
                                written = os.write(out, view)
                                if written <= 0:
                                    raise OSError("short candidate write")
                                view = view[written:]
                if os.read(fd, 1) or _fingerprint(os.fstat(fd)) != _fingerprint(info):
                    raise ValueError("snapshot changed during copy")
                if out is not None:
                    os.fsync(out)
            finally:
                if out is not None:
                    os.close(out)
            files[suffix] = (_fingerprint(info), hasher.hexdigest())
        finally:
            os.close(fd)
    return files


def _assert_unchanged(source, observed):
    for suffix in _SUFFIXES:
        path = Path(str(source) + suffix)
        try:
            info = path.lstat()
        except FileNotFoundError:
            if suffix in observed:
                raise ValueError("snapshot changed")
            continue
        if suffix not in observed or _fingerprint(info) != observed[suffix][0]:
            raise ValueError("snapshot changed")


def _schema(db):
    return [tuple(row) for row in db.execute(
        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")]


def _rows(db, tables):
    result = {}
    for name in tables:
        cols = len(db.execute(f"PRAGMA table_info({name})").fetchall())
        order = ",".join(str(i) for i in range(1, cols + 1))
        result[name] = [tuple(row) for row in db.execute(f"SELECT * FROM {name} ORDER BY {order}")]
    return result


def _v2_state(db):
    """Exact predecessor digest algorithm from v2, including SQLite sequence."""
    with closing(sqlite3.connect(":memory:")) as reference:
        reference.executescript(_V2_SCHEMA)
        if _schema(db) != _schema(reference):
            raise ValueError("unexpected v2 schema")
    if db.execute("PRAGMA user_version").fetchone()[0] != 2:
        raise ValueError("snapshot is not v2")
    return {"version": 2, "schema": _schema(db), "rows": _rows(db, _V2_TABLES)}


def _check_db(db):
    if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
        raise ValueError("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
        raise ValueError("SQLite foreign key violation")


def prepare(source: Path, output: Path, *, expected_store: str, expected_head: str):
    """Output new, private candidate directory. No W or live-service access."""
    if not sys.platform.startswith("linux"):
        raise ValueError("offline preparation is qualified for Linux only")
    if any(not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
           for value in (expected_store, expected_head)):
        raise ValueError("expected store and predecessor must be exact digests")
    source = Path(source).absolute()
    output = Path(output).absolute()
    if os.path.lexists(output):
        raise ValueError("output directory must not exist")
    if source.parent.resolve() == output.parent.resolve() and source.name == output.name:
        raise ValueError("output must be separate from source")
    with tempfile.TemporaryDirectory(prefix="ledger-prepare-", dir=output.parent) as staging:
        candidate = Path(staging) / "ledger.sqlite"
        observed = _snapshot(source, candidate)
        _assert_unchanged(source, observed)
        # Opening the copy may rebuild SHM/checkpoint WAL. Original never opened.
        db = sqlite3.connect(candidate, isolation_level=None, timeout=5)
        try:
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            _check_db(db)
            before = _v2_state(db)
            pre = _sha(_json(before).encode())
            store = db.execute("SELECT value FROM metadata WHERE name='store_id'").fetchone()
            if store != (expected_store,) or pre != expected_head:
                raise ValueError("snapshot does not match supplied witness predecessor")
            db.execute("BEGIN IMMEDIATE")
            cutoff = db.execute("SELECT coalesce(max(seq),0) FROM events").fetchone()[0]
            db.execute(_GUARD_SCHEMA.strip().rstrip(";"))
            db.execute("INSERT INTO schema_guard VALUES(?,?)", (SCHEMA_VERSION, cutoff))
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            if _rows(db, _V2_TABLES) != before["rows"]:
                raise ValueError("migration would change historical facts")
            Ledger.require_current(db)
            after = Ledger.state_digest(db)
            if after == pre:
                raise ValueError("migration digest did not advance")
            db.commit()
            _check_db(db)
            # Complete the candidate as a standalone file before hashing.
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            if db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] != "delete":
                raise ValueError("candidate not checkpointed")
            if Ledger.state_digest(db) != after:
                raise ValueError("candidate commitment changed")
        finally:
            db.close()
        _assert_unchanged(source, observed)
        with candidate.open("rb") as fh:
            os.fsync(fh.fileno())
            candidate_bytes = fh.read()
        manifest = {
            "status": "CANDIDATE_ONLY",
            "production": "HOLD",
            "witness": "NOT_CONTACTED_OR_AUTHENTICATED",
            "offline_exclusivity": "NOT_VERIFIED",
            "store": expected_store,
            "predecessor": pre,
            "candidate_head": after,
            "launch_mode_cutoff": cutoff,
            "source_sha256": {("main" if key == "" else key[1:]): val[1]
                              for key, val in observed.items()},
            "candidate_sha256": _sha(candidate_bytes),
        }
        # Never overwrite an existing directory. Make the manifest last; an
        # interrupted publication without it is not a complete candidate.
        output.mkdir(mode=0o700)
        os.link(candidate, output / "ledger.sqlite")
        fd = os.open(output / "MANIFEST.json",
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_json(manifest) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        dirfd = os.open(output, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        parentfd = os.open(output.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parentfd)
        finally:
            os.close(parentfd)
        return manifest


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--offline-snapshot", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--expected-store", required=True)
    ap.add_argument("--expected-head", required=True)
    args = ap.parse_args()
    result = prepare(args.offline_snapshot, args.output,
                     expected_store=args.expected_store, expected_head=args.expected_head)
    print(_json(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
