"""Model-free offline migration candidate proof, never advance W or live DB."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import scripts.dr_reset_ledger_migration_prepare as migration

from core.vnext_ledger import Ledger, SCHEMA
from scripts.dr_reset_ledger_migration_prepare import prepare

OLD_SCHEMA = SCHEMA.split("CREATE TABLE IF NOT EXISTS schema_guard")[0]
TABLES = ("metadata", "proofs", "contracts", "permits", "revoked", "effects",
          "fixture_sends", "events", "sqlite_sequence")
STORE = "a" * 64


def old_commitment(db):
    # Independently reproduce v2 canonical snapshot, not candidate helper.
    dictionaries = {}
    for table in TABLES:
        rows = db.execute("SELECT * FROM " + table).fetchall()
        dictionaries[table] = sorted(rows)
    identity = {"version": 2,
                "schema": db.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall(),
                "rows": dictionaries}
    return hashlib.sha256(json.dumps(identity, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def make_old(path, *, wal=False, modified=False):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    db = sqlite3.connect(path)
    if wal:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA wal_autocheckpoint=0")
    db.executescript(OLD_SCHEMA)
    db.execute("PRAGMA user_version=2")
    db.execute("INSERT INTO metadata VALUES('store_id',?)", (STORE,))
    db.execute("INSERT INTO events(kind,subject,payload) VALUES('CLAIMED','effect','{}')")
    db.execute("INSERT INTO events(kind,subject,payload) VALUES('SUBMITTING','effect','{}')")
    if modified:
        db.execute("CREATE TABLE extra(x)")
    db.commit()
    head = old_commitment(db)
    if not wal:
        db.close()
    return head, db


def byteset(path):
    return {s: Path(str(path) + s).read_bytes() for s in ("", "-wal", "-shm", "-journal")
            if Path(str(path) + s).exists()}


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux snapshot preparation")
class MigrationCandidate(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "v2.sqlite"
        self.output = self.root / "candidate"

    def prep(self, head):
        return prepare(self.source, self.output, expected_store=STORE, expected_head=head)

    def verify_candidate(self, head, result, before):
        self.assertEqual(byteset(self.source), before)
        self.assertEqual(result["status"], "CANDIDATE_ONLY")
        self.assertEqual(result["witness"], "NOT_CONTACTED_OR_AUTHENTICATED")
        self.assertEqual(result["offline_exclusivity"], "NOT_VERIFIED")
        self.assertEqual(result["predecessor"], head)
        self.assertEqual(result["launch_mode_cutoff"], 2)
        self.assertEqual(json.loads((self.output / "MANIFEST.json").read_text()), result)
        path = self.output / "ledger.sqlite"
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), result["candidate_sha256"])
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 3)
            self.assertEqual(db.execute("SELECT * FROM schema_guard").fetchall(), [(3, 2)])
            self.assertEqual(db.execute("SELECT kind FROM events ORDER BY seq").fetchall(),
                             [("CLAIMED",), ("SUBMITTING",)])
            self.assertEqual(Ledger.state_digest(db), result["candidate_head"])

    def test_checkpointed_source_preserved(self):
        head, _ = make_old(self.source)
        before = byteset(self.source)
        self.verify_candidate(head, self.prep(head), before)

    def test_committed_wal_crash_source_preserved(self):
        # Child commits then exits without closing SQLite. Parent never opens old DB.
        head_file = self.root / "head"
        pid = os.fork()
        if pid == 0:
            os.umask(0o077)
            head, conn = make_old(self.source, wal=True)
            head_file.write_text(head)
            os._exit(0)
        self.assertEqual(os.waitpid(pid, 0)[1], 0)
        head = head_file.read_text()
        before = byteset(self.source)
        self.assertIn("-wal", before)
        self.assertIn("-shm", before)
        self.assertEqual(int.from_bytes(before[""][60:64], "big"), 0)
        self.verify_candidate(head, self.prep(head), before)

    def test_all_historical_facts_preserved(self):
        _, _ = make_old(self.source)
        with sqlite3.connect(self.source) as db:
            db.execute("INSERT INTO proofs VALUES('p','subject','signed','{}')")
            db.execute("INSERT INTO contracts VALUES('c','{}')")
            db.execute("INSERT INTO permits VALUES('permit','digest','{}')")
            db.execute("INSERT INTO revoked VALUES('permit','permit')")
            db.execute("INSERT INTO effects VALUES('effect','c','permit','worker','OBSERVED','signed receipt',NULL,'submission')")
            db.execute("INSERT INTO fixture_sends VALUES('effect','request')")
            db.commit()
            head = old_commitment(db)
            original = {name: db.execute("SELECT * FROM " + name).fetchall() for name in TABLES}
        before = byteset(self.source)
        result = self.prep(head)
        self.verify_candidate(head, result, before)
        with sqlite3.connect(f"file:{self.output / 'ledger.sqlite'}?mode=ro", uri=True) as db:
            self.assertEqual({name: db.execute("SELECT * FROM " + name).fetchall()
                              for name in TABLES}, original)

    def test_cli_entrypoint_does_not_contact_witness(self):
        head, _ = make_old(self.source)
        before = byteset(self.source)
        env = {"PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1"}
        p = subprocess.run([sys.executable, "-m", "scripts.dr_reset_ledger_migration_prepare",
                            "--offline-snapshot", str(self.source), "--output", str(self.output),
                            "--expected-store", STORE, "--expected-head", head],
                           env=env, capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.verify_candidate(head, json.loads(p.stdout), before)

    def test_wrong_predecessor_no_output(self):
        make_old(self.source)
        before = byteset(self.source)
        with self.assertRaisesRegex(ValueError, "predecessor"):
            self.prep("0" * 64)
        self.assertEqual(byteset(self.source), before)
        self.assertFalse(self.output.exists())

    def test_extra_schema_rejected_even_if_predecessor_matches(self):
        head, _ = make_old(self.source, modified=True)
        before = byteset(self.source)
        with self.assertRaisesRegex(ValueError, "unexpected v2 schema"):
            self.prep(head)
        self.assertEqual(byteset(self.source), before)
        self.assertFalse(self.output.exists())

    def test_existing_output_not_overwritten(self):
        head, _ = make_old(self.source)
        self.output.mkdir()
        sentinel = self.output / "MANIFEST.json"
        sentinel.write_text("existing")
        with self.assertRaisesRegex(ValueError, "must not exist"):
            self.prep(head)
        self.assertEqual(sentinel.read_text(), "existing")

    def test_hardlink_input_rejected(self):
        head, _ = make_old(self.source)
        os.link(self.source, self.root / "alias")
        before = byteset(self.source)
        with self.assertRaisesRegex(ValueError, "private owner-controlled"):
            self.prep(head)
        self.assertEqual(byteset(self.source), before)
        self.assertFalse(self.output.exists())

    def test_source_symlink_rejected(self):
        head, _ = make_old(self.source)
        actual = self.source.with_suffix(".actual")
        self.source.rename(actual)
        self.source.symlink_to(actual)
        before = actual.read_bytes()
        with self.assertRaises(OSError):
            self.prep(head)
        self.assertEqual(actual.read_bytes(), before)
        self.assertTrue(self.source.is_symlink())
        self.assertFalse(self.output.exists())

    def test_snapshot_change_after_first_copy_blocks(self):
        head, _ = make_old(self.source)
        real = migration._snapshot
        def change_source(source, target):
            observed = real(source, target)
            with source.open("ab") as fh:
                fh.write(b"changed")
            return observed
        with patch.object(migration, "_snapshot", change_source):
            with self.assertRaisesRegex(ValueError, "snapshot changed"):
                self.prep(head)
        self.assertFalse(self.output.exists())

    def test_rollback_journal_rejected(self):
        head, _ = make_old(self.source)
        journal = Path(str(self.source) + "-journal")
        journal.write_bytes(b"journal")
        journal.chmod(0o600)
        before = byteset(self.source)
        with self.assertRaisesRegex(ValueError, "rollback journal"):
            self.prep(head)
        self.assertEqual(byteset(self.source), before)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
