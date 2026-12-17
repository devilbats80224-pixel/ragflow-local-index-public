import unittest
from ragbridge.next_owner_event import bind
from ragbridge.sequence import digest

class NextOwnerEvent(unittest.TestCase):
    def setUp(self):
        b={"a.md":"a"*64,"b.md":"b"*64}; a=b|{"a.md":"c"*64}
        self.kw=dict(bound=b,current=a,graph={"a.md":"d"*32,"b.md":"e"*32},
          target="f"*32, legacy="1"*32, reader="2"*64, relay="3"*64,
          selected={"state":"eligible_single_append","path":"a.md","predecessor":"a"*64,
                    "target":"c"*64,"canonical_generation":digest(a),"remaining_after_selected":0},
          attest=lambda *_:True)
    def test_exact(self):
        self.assertEqual(bind(**self.kw)["old_id"],"d"*32)
    def test_split_required(self):
        for override in ({"relay":"2"*64},{"target":"1"*32},{"attest":lambda *_:None}):
            self.assertIsNone(bind(**(self.kw|override)))
    def test_multiple_unsealed_or_ambiguous_no_action(self):
        for override in ({"current":{"a.md":"c"*64,"b.md":"d"*64}},
                         {"graph":{"a.md":"d"*32,"b.md":"d"*32}},
                         {"selected":self.kw["selected"]|{"remaining_after_selected":1}}):
            self.assertIsNone(bind(**(self.kw|override)))
