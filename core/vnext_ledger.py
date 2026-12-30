"""L5: transactional facts only. Trusted service owns the file; not an ACL."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import os
import stat
import hashlib
import json
import secrets
from core.vnext_fence import transaction_lock

SCHEMA = """
CREATE TABLE IF NOT EXISTS metadata(
    name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS proofs(
    digest TEXT PRIMARY KEY, subject TEXT NOT NULL, kind TEXT NOT NULL,
    envelope TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS contracts(
    digest TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS permits(
    id TEXT PRIMARY KEY, digest TEXT UNIQUE NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS revoked(
    domain TEXT NOT NULL CHECK(domain IN ('permit','issuer')),
    subject TEXT NOT NULL, PRIMARY KEY(domain,subject));
CREATE TABLE IF NOT EXISTS effects(
    id TEXT PRIMARY KEY, contract TEXT NOT NULL REFERENCES contracts(digest),
    permit TEXT NOT NULL REFERENCES permits(id), worker TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('CLAIMED','CANCELLED_BEFORE_SEND','SUBMITTING','UNKNOWN_AFTER_SEND','OBSERVED','TERMINAL')),
    receipt TEXT, decision TEXT, submission TEXT);
CREATE TABLE IF NOT EXISTS fixture_sends(
    effect TEXT PRIMARY KEY REFERENCES effects(id), request TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
    subject TEXT NOT NULL, payload TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS schema_guard(
    version INTEGER PRIMARY KEY CHECK(version=3),
    launch_mode_cutoff INTEGER NOT NULL CHECK(launch_mode_cutoff>=0));
"""

# v3: explicit launch-mode binding. The extra table is also a tripwire: a
# pre-v3 kernel computes state_digest over a fixed table set and fails closed
# on any anchored transaction against a v3 ledger. Never auto-upgraded live.
SCHEMA_VERSION = 3


def _header_user_version(fd):
    """Read the already verified file descriptor, without opening SQLite.

    A nonempty version-zero main file can hide a committed old schema in
    an uncheckpointed WAL. Refuse it rather than let SQLite checkpoint it
    while rejecting the old version. Only a truly empty file is new.
    """
    raw = os.pread(fd,100,0)
    if not raw:
        return None
    if len(raw) < 100 or raw[:16] != b"SQLite format 3\x00":
        raise ValueError("refuse to open a non-vNext ledger")
    return int.from_bytes(raw[60:64], "big")

class Ledger:
    def __init__(self, filename: Path):
        self.filename = Path(filename)
        # The service must own the parent directory (B5). This is defense in
        # depth for a trusted path, not protection against a same-UID attacker.
        fd = os.open(self.filename, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise ValueError("ledger must be a private owner-controlled regular file")
            header=_header_user_version(fd)
            if header!=SCHEMA_VERSION and (
                    header is not None or any(os.path.lexists(str(self.filename)+suffix) for suffix in ("-wal","-shm","-journal"))):
                raise ValueError("unsupported ledger schema; refuse to open a non-vNext or uncheckpointed ledger; explicit offline migration required")
        finally:
            os.close(fd)
        # No SQLite handle was opened on an old or unversioned file.
        with self.transaction(check=False) as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, SCHEMA_VERSION):
                raise ValueError("unsupported ledger schema; explicit offline migration required")
            if version == 0 and db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone():
                raise ValueError("refuse to open a non-vNext ledger")
            if version == 0:
                for statement in SCHEMA.strip().split(";"):
                    if statement.strip():
                        db.execute(statement)
                db.execute("INSERT INTO metadata VALUES('store_id',?)", (secrets.token_hex(32),))
                # Fresh v3 ledger: no pre-binding era, every operation needs a mode.
                db.execute("INSERT INTO schema_guard VALUES(?,0)", (SCHEMA_VERSION,))
                db.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            self.require_current(db)
            store = db.execute("SELECT value FROM metadata WHERE name='store_id'").fetchone()
            if store is None or len(store[0]) != 64:
                raise ValueError("missing store identity")
            self.store_id = store[0]

    @staticmethod
    def require_current(db):
        """Exact schema boundary, checked inside EVERY transaction."""
        if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
            raise ValueError("ledger schema boundary violated")
        try:
            rows = db.execute("SELECT version,launch_mode_cutoff FROM schema_guard").fetchall()
        except sqlite3.Error as exc:
            raise ValueError("ledger schema boundary violated") from exc
        if len(rows) != 1 or rows[0][0] != SCHEMA_VERSION or type(rows[0][1]) is not int or rows[0][1]<0:
            raise ValueError("ledger schema boundary violated")
        return rows[0][1]

    @staticmethod
    def launch_mode_cutoff(db):
        """Highest event seq of the pre-binding era (0 for a fresh v3 ledger)."""
        return Ledger.require_current(db)

    @contextmanager
    def transaction(self,*,transferable=False,check=True):
        with transaction_lock(self.filename) as fence_fd:
            db = sqlite3.connect(self.filename, timeout=15, isolation_level=None)
            db.row_factory = sqlite3.Row
            try:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("BEGIN IMMEDIATE")
                if check:
                    self.require_current(db)
                yield (db,fence_fd) if transferable else db
                db.commit()
            except BaseException:
                db.rollback()
                raise
            finally:
                db.close()

    @staticmethod
    def append(db, kind, subject, payload):
        db.execute("INSERT INTO events(kind,subject,payload) VALUES(?,?,?)",
                   (kind, subject, payload))

    @staticmethod
    def commit_fixture(db, effect, request_json, receipt_json):
        """The fixture's sole actual effect is a unique transactional insert."""
        db.execute("INSERT INTO fixture_sends VALUES(?,?)", (effect, request_json))
        changed = db.execute("UPDATE effects SET state='OBSERVED',receipt=? WHERE id=? AND state='CLAIMED'",
                             (receipt_json, effect)).rowcount
        if changed != 1:
            raise RuntimeError("fixture state conflict")
        Ledger.append(db, "OBSERVED", effect, receipt_json)

    @staticmethod
    def record_proof(db, subject, kind, envelope):
        data = json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                          allow_nan=False)
        proof = hashlib.sha256(data.encode()).hexdigest()
        previous = db.execute("SELECT subject,kind,envelope FROM proofs WHERE digest=?",(proof,)).fetchone()
        if previous is not None:
            if tuple(previous) != (subject,kind,data):
                raise ValueError("proof identity collision")
        else:
            db.execute("INSERT INTO proofs VALUES(?,?,?,?)",(proof,subject,kind,data))
        return proof

    @staticmethod
    def state_digest(db):
        """Reference snapshot of the whole committed/candidate state, not event labels alone.

        O(n) scan is deliberate in this small model-free implementation. Schema,
        row values and SQLite sequence are included in canonical order.
        """
        tables = ("metadata","proofs","contracts","permits","revoked","effects",
                  "fixture_sends","events","schema_guard","sqlite_sequence")
        objects = [tuple(row) for row in db.execute(
            "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name")]
        actual = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if actual != set(tables):
            raise ValueError("unexpected ledger schema")
        rows = {}
        for name in tables:
            cols = len(db.execute(f"PRAGMA table_info({name})").fetchall())
            order = ",".join(str(i) for i in range(1,cols+1))
            rows[name] = [tuple(row) for row in db.execute(f"SELECT * FROM {name} ORDER BY {order}")]
        value = {"version":db.execute("PRAGMA user_version").fetchone()[0],
                 "schema":objects,"rows":rows}
        return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),
                                         ensure_ascii=True).encode()).hexdigest()
