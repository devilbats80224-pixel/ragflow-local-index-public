from contextlib import contextmanager
from hashlib import sha256
import unittest

from ragbridge.native_before import verify


class ImmutableCitationTests(unittest.TestCase):
    def setUp(self):
        self.dataset, self.target, self.other = 'a'*32,'b'*32,'c'*32
        self.raw = b'Synthetic accepted note'
        self.sha = sha256(self.raw).hexdigest()
        self.generation = 'd'*64
        self.calls = []
        self.catalog = (self.target, self.other)
        self.readback = self.raw
        self.result = [{"dataset":self.dataset,"document":self.target,"chunk":"a-1"}]

    def run_verify(self):
        @contextmanager
        def scoped(dataset, text):
            self.calls.append(('acquire',dataset,text))
            try:
                def read(route, payload):
                    self.calls.append(('retrieve',route,payload))
                    return self.result
                yield read
            finally:
                self.calls.append(('release',))
        return verify(self.dataset,self.generation,self.target,self.sha,'Approved search',
                      load_catalog=lambda _d,_g:self.catalog,
                      recheck_seal=lambda _d,_g,s:s==(self.target,self.other),
                      original=lambda *_:self.readback,open_question=scoped)

    def test_exact_immutable_old_citation_and_full_catalog_search(self):
        self.assertTrue(self.run_verify())
        self.assertEqual(self.calls[1][2]['document_ids'],[self.target,self.other])
        self.assertEqual(self.calls[0],('acquire',self.dataset,'Approved search'))
        self.assertEqual(self.calls[-1],('release',))

    def test_unsealed_or_changed_original_stops_before_model(self):
        self.catalog = (self.target,)
        self.assertFalse(self.run_verify())
        self.catalog = (self.target,self.other)
        self.readback = b'mutated'
        self.assertFalse(self.run_verify())
        self.assertEqual(self.calls,[])

    def test_foreign_duplicate_and_no_old_citation_rejected(self):
        for bad in ([{'dataset':'e'*32,'document':self.target,'chunk':'x'}],
                    self.result*2,[{'dataset':self.dataset,'document':self.other,'chunk':'x'}],
                    None):
            self.result = bad
            self.assertFalse(self.run_verify())
        self.assertEqual(sum(c==('release',) for c in self.calls),4)

    def test_catalog_drift_after_retrieval_is_not_accepted(self):
        events=[]
        @contextmanager
        def scoped(_dataset,_question):
            try:
                def read(_route,_payload):
                    self.catalog = (self.target,)
                    return self.result
                yield read
            finally:
                events.append('release')
        self.assertFalse(verify(self.dataset,self.generation,self.target,self.sha,'Approved search',
                                load_catalog=lambda *_:self.catalog,
                                recheck_seal=lambda _d,_g,s:s==(self.target,self.other),
                                original=lambda *_:self.raw,open_question=scoped))
        self.assertEqual(events,['release'])
