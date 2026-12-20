import hashlib
import json
import unittest

from ragbridge.frozen_reader import bind
from ragbridge.generation import Hold


def h(b):
    return hashlib.sha256(b).hexdigest()


def uid(i):
    return f'{i:032x}'


class FrozenReader(unittest.TestCase):
    def setUp(self):
        self.old, self.originals = {}, {}
        for i in range(22):
            n, doc, b = f'{i}.md', uid(i), f'original {i}'.encode()
            self.originals[doc] = b
            self.old[n] = {'document': doc, 'digest': h(b)}
        self.new = dict(self.old)
        for i, doc in ((6, uid(101)), (19, uid(102))):
            b = f'new {i}'.encode()
            self.originals[doc] = b
            self.new[f'{i}.md'] = {'document': doc, 'digest': h(b)}
        self.catalog = {k: h(v) for k, v in self.originals.items()}
        self.dataset = uid(256)

    def binding(self, active=None, previous=..., seal=None, pin=None, sources=None, dataset=None):
        active = self.new if active is None else active
        previous = self.old if previous is ... else previous
        if seal is None:
            seal = json.dumps({'dataset': self.dataset, 'active': active, 'previous': previous,
                'sources': {p: v['digest'] for p, v in active.items()} if sources is None else sources}).encode()
        return bind(seal, h(seal) if pin is None else pin, target_dataset=dataset or self.dataset,
                    read_catalog=lambda _: dict(self.catalog), read_original=lambda _, d: self.originals[d])

    def test_exact_24_and_22_active(self):
        snapshot = self.binding()
        ids = snapshot()[2]
        self.assertEqual(len(self.catalog), 24)
        self.assertEqual(set(ids), {x['document'] for x in self.new.values()})
        for doc in (uid(6), uid(19)):
            self.assertNotIn(doc, ids)
        ids.clear()
        self.assertEqual(len(snapshot()[2]), 22)

    def test_previous_immutable_rollback(self):
        previous_dataset = self.old
        self.catalog = {v['document']: v['digest'] for v in previous_dataset.values()}
        frozen_rollback = self.binding(active=previous_dataset, previous=None)
        self.assertEqual(len(frozen_rollback()[2]), 22)
        self.assertIn(uid(6), frozen_rollback()[2])
        self.assertNotIn(uid(101), frozen_rollback()[2])

    def test_catalog_extra_missing_or_runtime_drift(self):
        snapshot = self.binding()
        self.catalog[uid(999)] = h(b'not in seal')
        with self.assertRaisesRegex(Hold, 'native exact catalog'):
            self.binding()
        with self.assertRaisesRegex(Hold, 'frozen cohort drift'):
            snapshot()
        del self.catalog[uid(999)]
        del self.catalog[uid(6)]
        with self.assertRaisesRegex(Hold, 'native exact catalog'):
            self.binding()

    def test_bad_original_and_seal(self):
        self.originals[uid(6)] = b'changed old bytes'
        with self.assertRaisesRegex(Hold, 'native original digest'):
            self.binding()
        with self.assertRaisesRegex(Hold, 'frozen seal digest'):
            self.binding(pin=h(b'the trusted other seal'))

    def test_wrong_lineage_dataset_and_duplicate_fields(self):
        with self.assertRaisesRegex(Hold, 'frozen source lineage'):
            self.binding(sources={})
        with self.assertRaisesRegex(Hold, 'frozen dataset binding'):
            self.binding(dataset=uid(300))
        with self.assertRaisesRegex(Hold, 'invalid frozen seal'):
            self.binding(seal=b'{"dataset":1,"dataset":2}')

    def test_retargeting_unchanged_source_rejected(self):
        new = dict(self.new)
        original = new['2.md']
        new['2.md'] = original | {'document': uid(987)}
        self.catalog[uid(987)] = original['digest']
        with self.assertRaisesRegex(Hold, 'unchanged source replaced'):
            self.binding(active=new)
