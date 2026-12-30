"""Reference-only W recovery for an actual prepared v2→v3 candidate.

Distinct disposable files, not an operator cutover command or production W.
No external calls, no live ledger. The old snapshot is never overwritten.
"""
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

from core.vnext_anchor import AnchorDenied, FixtureAnchor
from core.vnext_ledger import Ledger
from scripts.dr_reset_ledger_migration_prepare import prepare
from tests.dr_reset.test_ledger_migration_prepare import STORE, byteset, make_old


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux reference fixture")
class MigrationRecovery(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "v2.sqlite"
        self.pre, _ = make_old(self.source)
        self.original = byteset(self.source)
        self.output = self.root / "candidate"
        self.witness_file = self.root / "witness.sqlite"
        self.witness = FixtureAnchor(self.witness_file)
        self.witness.bootstrap(STORE, self.pre)
        self.manifest = prepare(self.source, self.output, expected_store=STORE,
                                expected_head=self.pre)
        self.post = self.manifest["candidate_head"]

    def anchor_state(self):
        with sqlite3.connect(f"file:{self.witness_file}?mode=ro", uri=True) as db:
            return db.execute("SELECT head,pending FROM stores WHERE store=?", (STORE,)).fetchone()

    def current_candidate(self):
        ledger = Ledger(self.output / "ledger.sqlite")
        self.assertEqual(ledger.store_id, STORE)
        with ledger.transaction() as db:
            self.assertEqual(Ledger.launch_mode_cutoff(db), 2)
            return Ledger.state_digest(db)

    def test_prepared_candidate_cannot_authorize_without_witness_transition(self):
        self.assertEqual(self.current_candidate(), self.post)
        with self.assertRaises(AnchorDenied):
            self.witness.verify(STORE, self.post)
        self.assertEqual(self.anchor_state(), (self.pre, None))
        self.witness.verify(STORE, self.pre)
        self.assertEqual(byteset(self.source), self.original)

    def test_crash_after_reserve_old_snapshot_cannot_resume(self):
        self.witness.reserve(STORE, self.pre, self.post)
        self.assertEqual(self.anchor_state(), (self.pre, self.post))
        # Reopen the real W DB: process restart, not a mocked return.
        w = FixtureAnchor(self.witness_file)
        with self.assertRaises(AnchorDenied):
            w.verify(STORE, self.pre)
        with self.assertRaises(AnchorDenied):
            w.reserve(STORE, self.pre, self.post)
        self.assertEqual(self.anchor_state(), (self.pre, self.post))
        self.assertEqual(byteset(self.source), self.original)

    def test_exact_candidate_recovers_pending_and_old_rollback_is_denied(self):
        self.witness.reserve(STORE, self.pre, self.post)
        resumed = FixtureAnchor(self.witness_file)
        resumed.verify(STORE, self.current_candidate())
        self.assertEqual(self.anchor_state(), (self.post, None))
        resumed.verify(STORE, self.current_candidate())
        with self.assertRaises(AnchorDenied):
            resumed.verify(STORE, self.pre)
        with self.assertRaises(AnchorDenied):
            resumed.reserve(STORE, self.post, self.pre)
        self.assertEqual(self.anchor_state(), (self.post, None))
        self.assertEqual(byteset(self.source), self.original)

    def test_wrong_candidate_cannot_consume_reservation(self):
        self.witness.reserve(STORE, self.pre, self.post)
        other = self.root / "wrong.sqlite"
        other.write_bytes((self.output / "ledger.sqlite").read_bytes())
        os.chmod(other, 0o600)
        local = Ledger(other)
        with local.transaction() as db:
            db.execute("UPDATE schema_guard SET launch_mode_cutoff=0")
            wrong = Ledger.state_digest(db)
        self.assertNotEqual(wrong, self.post)
        with self.assertRaises(AnchorDenied):
            FixtureAnchor(self.witness_file).verify(STORE, wrong)
        self.assertEqual(self.anchor_state(), (self.pre, self.post))
        self.witness.verify(STORE, self.current_candidate())
        self.assertEqual(self.anchor_state(), (self.post, None))

    def test_durable_negative_fact_survives_head_advance(self):
        # A pre-migration negative is independent of the ledger replacement.
        self.witness.record_negative(STORE, "permit", "permit-fixture", {"fixture": "negative"})
        self.witness.reserve(STORE, self.pre, self.post)
        self.witness.verify(STORE, self.current_candidate())
        self.assertTrue(FixtureAnchor(self.witness_file).is_negative(STORE, "permit", "permit-fixture"))
        self.assertEqual(byteset(self.source), self.original)


if __name__ == "__main__":
    unittest.main()
