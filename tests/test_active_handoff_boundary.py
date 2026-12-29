"""Regression: an unchanged catalog count is never a safe rollback proof."""
import os
from dataclasses import asdict
from pathlib import Path
import tempfile
import unittest
from ragbridge.owner_event_lifecycle import Event, EventJournal
from ragbridge.active_handoff_boundary import snapshot, recovery_classification


class HandoffRegression(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.event = Event('a'*32, 'fixture.md', 'b'*32, 'c'*64, 'd'*64)
        self.journal = EventJournal(self.root, self.event)
        self.catalog = 'e'*64
        self.journal.record('event_identity', asdict(self.event))
        self.before = snapshot(self.root)

    def check(self, catalog=None):
        return recovery_classification(self.before, self.root, self.catalog, catalog)

    def test_exact_preappend_is_only_candidate_not_authority(self):
        self.assertEqual(self.check(self.catalog), 'candidate_preappend_unchanged')
        self.assertEqual(self.check(None), 'hold_unverified')

    def test_intent_even_without_stock_change_never_preappend(self):
        self.journal.record('upload_intent', {'synthetic': True})
        self.assertEqual(self.check(self.catalog), 'preserve_and_reconcile')

    def test_native_change_without_journal_never_preappend(self):
        self.assertEqual(self.check('f'*64), 'preserve_and_reconcile')

    def test_old_record_replaced_or_missing_never_rollback(self):
        path = self.root / (self.event.key + '-event_identity.json')
        alternate = self.root / 'temporary'
        alternate.write_bytes(path.read_bytes()); alternate.chmod(0o600)
        os.replace(alternate, path)
        self.assertEqual(self.check(self.catalog), 'hold_unverified')
        path.unlink()
        self.assertEqual(self.check(self.catalog), 'hold_unverified')

    def test_foreign_record_never_rollback(self):
        (self.root / 'foreign').write_text('synthetic')
        self.assertEqual(self.check(self.catalog), 'hold_unverified')

    def test_symlink_root_never_rollback(self):
        self.assertEqual(recovery_classification(self.before, self.root / 'missing', self.catalog, self.catalog), 'hold_unverified')

if __name__ == '__main__':
    unittest.main()
