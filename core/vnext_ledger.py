"""L5: transactional facts only. Trusted service owns the file; not an ACL."""
from contextlib import contextmanager
from pathlib import Path
import sqlite3
import os
import stat

SCHEMA = """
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
    state TEXT NOT NULL CHECK(state IN ('CLAIMED','CANCELLED_BEFORE_SEND','OBSERVED','TERMINAL')),
    receipt TEXT, decision TEXT);
CREATE TABLE IF NOT EXISTS fixture_sends(
    effect TEXT PRIMARY KEY REFERENCES effects(id), request TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(
    seq INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
    subject TEXT NOT NULL, payload TEXT NOT NULL);
"""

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
        finally:
            os.close(fd)
        with self.transaction() as db:
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1):
                raise ValueError("unsupported ledger schema")
            if version == 0 and db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchone():
                raise ValueError("refuse to open a non-vNext ledger")
            for statement in SCHEMA.strip().split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.filename, timeout=15, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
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
