import unittest
from ragbridge.sequence import digest, select

class SourceSequenceTests(unittest.TestCase):
    def test_requires_authentic_order_and_prior_receipt(self):
        old={'a.md':'a'*64,'b.md':'b'*64}
        live={'a.md':'c'*64,'b.md':'d'*64}
        events=[('b.md',old['b.md'],live['b.md']),('a.md',old['a.md'],live['a.md'])]
        generation=lambda sha:sha==digest(live)
        ordered=lambda before,after:events if (before,after)==(digest(old),digest(live)) else None
        self.assertEqual(select(old,live,lambda *_:None,generation,lambda *_:False)['state'],'hold_unverified_order')
        self.assertEqual(select(old,live,lambda *_:[events[0]]*2,generation,lambda *_:False)['state'],'hold_unverified_order')
        first=select(old,live,ordered,generation,lambda *_:False)
        self.assertEqual((first['path'],first['remaining_after_selected']),('b.md',1))
        self.assertEqual(select(old,live,ordered,generation,lambda *_:None)['state'],'hold_ambiguous_completion')
        next_=select(old,live,ordered,generation,lambda before,after,path,old,new:path=='b.md')
        self.assertEqual((next_['path'],next_['remaining_after_selected']),('a.md',0))
        self.assertEqual(select(old,live,ordered,generation,lambda *_:True)['state'],'all_independently_verified')
        observations=iter([True,False])
        self.assertEqual(select(old,live,ordered,lambda *_:next(observations),lambda *_:False)['state'],'hold_generation_changed')
