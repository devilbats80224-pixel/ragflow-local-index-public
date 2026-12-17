"""Synthetic in-process stock-API shape, real durable local journal, no user data."""
import hashlib
import tempfile
import unittest
from pathlib import Path

from ragbridge import writer


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class NativeFixture:
    dataset_id = 'd' * 32

    def __init__(self):
        self.docs = {}
        self.calls = []
        self.upload_loss = None
        self.start_loss = False
        self.citation = True

    def find_exact(self, name):
        return [record['id'] for record in self.docs.values() if record['name'] == name]

    def upload(self, name, raw):
        self.calls.append('upload')
        if self.upload_loss != 'before':
            self.docs['a' * 32] = {'id': 'a' * 32, 'name': name, 'raw': raw, 'state': 'UNSTART'}
        if self.upload_loss:
            raise TimeoutError('synthetic uncertainty')

    def original(self, doc):
        return self.docs[doc]['raw']

    def status(self, doc):
        return self.docs[doc]['state']

    def start_parse(self, doc):
        self.calls.append('parse')
        self.docs[doc]['state'] = 'SCHEDULED'
        if self.start_loss:
            raise TimeoutError('synthetic uncertainty')

    def cited(self, doc, expected):
        return self.citation and digest(self.original(doc)) == expected


class WriterTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.dir = Path(t.name).resolve()
        self.bound = {'A.md': digest(b'old A')}
        self.source = b'fresh B'
        self.live = self.bound | {'B.md': digest(self.source)}
        self.api = NativeFixture()

    def advance(self):
        return writer.advance(self.dir, self.bound, self.live, lambda path: self.source, self.api, dataset='d' * 32)

    def test_append_once_and_verify_on_subsequent_poll(self):
        self.assertEqual(self.advance()['staged'][0]['status'], 'await_parse')
        self.assertEqual(self.advance()['staged'][0]['status'], 'await_parse')
        self.assertEqual(self.api.calls, ['upload', 'parse'])
        self.api.docs['a' * 32]['state'] = 'COMPLETED'
        self.assertEqual(self.advance()['staged'][0]['status'], 'verified_stage')
        self.assertEqual(self.advance()['staged'][0]['status'], 'verified_stage')
        self.assertEqual(self.api.calls, ['upload', 'parse'])
        self.assertEqual(self.bound, {'A.md': digest(b'old A')})

    def test_lost_upload_response_recovers_only_by_native_original_and_identity(self):
        self.api.upload_loss = 'after'
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_upload_uncertain')
        self.assertEqual(self.advance()['staged'][0]['status'], 'await_parse')
        self.assertEqual(self.api.calls, ['upload', 'parse'])

    def test_lost_upload_with_no_remote_record_is_not_replayed(self):
        self.api.upload_loss = 'before'
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_upload_uncertain')
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_upload_uncertain')
        self.assertEqual(self.api.calls, ['upload'])

    def test_lost_parse_ack_is_not_replayed(self):
        self.api.start_loss = True
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_parse_uncertain')
        self.assertEqual(self.advance()['staged'][0]['status'], 'await_parse')
        self.assertEqual(self.api.calls, ['upload', 'parse'])

    def test_wrong_original_never_parses(self):
        self.api.upload_loss = 'after'
        self.advance()
        self.api.docs['a' * 32]['raw'] = b'incorrect'
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_original_mismatch')
        self.assertEqual(self.api.calls, ['upload'])

    def test_wrong_citation_never_claims_verified(self):
        self.advance()
        self.api.docs['a' * 32]['state'] = 'COMPLETED'
        self.api.citation = False
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_citation')
        self.assertEqual(self.api.calls, ['upload', 'parse'])

    def test_invalid_local_source_avoids_every_native_action(self):
        self.source = b'changed underfoot'
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_source_changed')
        self.assertEqual(self.api.calls, [])

    def test_missing_source_does_not_create_or_remove_remote_documents(self):
        self.live = {'B.md': digest(self.source)}
        self.assertEqual(self.advance()['status'], 'hold_missing')
        self.assertEqual(self.api.calls, [])
        self.assertEqual(self.api.docs, {})

    def test_exclusive_process_gate_returns_busy_without_any_remote_action(self):
        with writer.gate(self.dir):
            self.assertEqual(self.advance()['status'], 'hold_busy')
        self.assertEqual(self.api.calls, [])

    def test_wrong_dataset_is_rejected_before_any_remote_operation(self):
        self.api.dataset_id = 'e' * 32
        self.assertEqual(self.advance()['status'], 'hold_dataset_mismatch')
        self.assertEqual(self.api.calls, [])

    def test_remote_exact_name_without_matching_local_intent_is_not_adopted(self):
        original=self.api.find_exact
        def unrelated(_):
            original(_)
            return ['b' * 32]
        self.api.find_exact = unrelated
        self.assertEqual(self.advance()['staged'][0]['status'], 'hold_preexisting')
        self.assertEqual(self.api.calls, [])
