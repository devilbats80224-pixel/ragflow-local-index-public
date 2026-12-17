"""Synthetic install and rollback plans. No installed service, config or credentials."""
import hashlib
import json
import plistlib
import tempfile
import unittest
from pathlib import Path

from ragbridge import supervisor


SHA = 'a' * 64
DATASET = 'd' * 32
CANDIDATE = {'schema': 1, 'release_sha256': SHA, 'dataset': DATASET,
             'reader_sha256': 'b' * 64, 'writer_sha256': 'c' * 64,
             'source_sha256': 'd' * 64, 'transport': 'owner_unix',
             'writer_can_delete': False}
READ = {'target_dataset': DATASET, 'evidence': 'real_private_source',
        'release_sha256': SHA, 'source_sha256': CANDIDATE['source_sha256'],
        'exact_citations': 2, 'reader_sha256': CANDIDATE['reader_sha256']}
WRITE = {'target_dataset': DATASET, 'evidence': 'real_private_source',
         'release_sha256': SHA, 'source_sha256': CANDIDATE['source_sha256'],
         'writer_sha256': CANDIDATE['writer_sha256'],
         'prior_unchanged': True, 'writer_can_delete': False,
         'legacy_writer_isolated': True, 'first_uploads': 1, 'repeat_uploads': 0,
         'exact_citation': True}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.release = self.home / 'release.json'
        raw = json.dumps(CANDIDATE).encode()
        self.release.write_bytes(raw)
        self.release.chmod(0o600)
        self.release_pin = sha(raw)
        self.binding = supervisor.load_candidate(self.release, self.release_pin)

    def test_owner_manifest_is_exact_bytes_pinned(self):
        self.assertEqual(self.binding['dataset'], DATASET)
        self.release.write_bytes(b'{}')
        with self.assertRaises(supervisor.Stop):
            supervisor.load_candidate(self.release, self.release_pin)

    def test_candidate_refuses_symlink_or_acceptance_with_canary_receipt(self):
        link = self.home / 'pointer'
        link.symlink_to(self.release)
        with self.assertRaises(supervisor.Stop):
            supervisor.load_candidate(link, self.release_pin)
        with self.assertRaises(supervisor.Stop):
            supervisor._verify(self.binding, READ, WRITE | {'evidence': 'synthetic_canary'})

    def test_wrong_sha_source_reader_and_legacy_not_isolated_fail_closed(self):
        for read, write in [
            (READ | {'source_sha256': 'e' * 64}, WRITE),
            (READ | {'reader_sha256': '0' * 64}, WRITE),
            (READ, WRITE | {'target_dataset': 'e' * 32}),
            (READ, WRITE | {'legacy_writer_isolated': False}),
            (READ, WRITE | {'writer_can_delete': True}),
            (READ, WRITE | {'repeat_uploads': False}),
        ]:
            with self.subTest(), self.assertRaises(supervisor.Stop):
                supervisor._verify(self.binding, read, write)

    def test_receipts_need_independent_local_byte_pins(self):
        reader=self.home/'read.json'
        writer=self.home/'write.json'
        for path,value in ((reader,READ),(writer,WRITE)):
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        trusted=sha(reader.read_bytes()),sha(writer.read_bytes())
        self.assertIsNotNone(supervisor.load_proofs(self.binding,reader,trusted[0],writer,trusted[1]))
        writer.write_text(json.dumps(WRITE | {'repeat_uploads': 1}))
        with self.assertRaises(supervisor.Stop):
            supervisor.load_proofs(self.binding,reader,trusted[0],writer,trusted[1])

    def test_stale_pointer_refusal_and_byte_exact_failed_switch_rollback(self):
        pointer = self.home / 'active.json'
        old = b'{"mode":"held"}\n'
        pointer.write_bytes(old)
        pointer.chmod(0o600)
        grant = supervisor._verify(self.binding, READ, WRITE)
        with self.assertRaises(supervisor.Stop):
            supervisor.switch(self.home, 'f' * 64, grant, lambda: True)
        self.assertEqual(pointer.read_bytes(), old)
        self.assertFalse(supervisor.switch(self.home, sha(old), grant, lambda: False))
        self.assertEqual(pointer.read_bytes(), old)
        self.assertTrue(supervisor.switch(self.home, sha(old), grant, lambda: True))
        self.assertEqual(json.loads(pointer.read_bytes())['mode'], 'approved-new')

    def test_unexpected_probe_failure_also_rolls_back(self):
        pointer=self.home/'active.json'
        old=b'{"mode":"held"}\n'
        pointer.write_bytes(old)
        pointer.chmod(0o600)
        owner_proof=supervisor._verify(self.binding,READ,WRITE)
        def broken_probe():
            raise TypeError('synthetic reader contract break')
        self.assertFalse(supervisor.switch(self.home,sha(old),owner_proof,broken_probe))
        self.assertEqual(pointer.read_bytes(),old)

    def test_configuration_only_plan_never_enables_launch_or_secret_arguments(self):
        binary = self.home / 'reviewed_reader'
        binary.write_bytes(b'synthetic executable')
        binary.chmod(0o700)
        p = plistlib.loads(supervisor.launch_preview(self.home, binary, sha(binary.read_bytes())))
        self.assertEqual(p['ProgramArguments'], [str(binary)])
        self.assertEqual(p['WorkingDirectory'], str(self.home))
        self.assertFalse(p['RunAtLoad'])
        self.assertFalse(p['KeepAlive'])
        self.assertNotIn('EnvironmentVariables', p)
        self.assertFalse((self.home / 'active.json').exists())
        binary.write_bytes(b'bad')
        with self.assertRaises(supervisor.Stop):
            supervisor.launch_preview(self.home, binary, sha(b'synthetic executable'))
