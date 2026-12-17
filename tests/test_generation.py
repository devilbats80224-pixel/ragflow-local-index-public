import unittest
from ragbridge.generation import verify, Hold
def mark(c,n):return c*n
class TestGeneration(unittest.TestCase):
 def setUp(self):
  key='source.md'
  self.old={key:{'document':mark('a',32),'digest':mark('b',64)}}
  self.target={key:{'document':mark('c',32),'digest':mark('d',64)}}
  self.source={key:mark('d',64)}
  self.observed={mark('a',32):mark('b',64),mark('c',32):mark('d',64)}
 def test_changed_source_uses_new_id_and_preserves_old(self):
  self.assertEqual(len(verify(self.old,self.target,self.source,self.observed)),64)
 def test_no_delta_no_activation(self):
  with self.assertRaises(Hold):verify(self.old,self.old,{'source.md':mark('b',64)},self.observed)
 def test_missing_or_overwritten_old_is_refused(self):
  for ids in ({mark('c',32):mark('d',64)},self.observed|{mark('a',32):mark('d',64)}):
   with self.assertRaises(Hold):verify(self.old,self.target,self.source,ids)
 def test_staged_source_and_exact_native_bytes_must_match(self):
  with self.assertRaises(Hold):verify(self.old,self.target,{'source.md':mark('e',64)},self.observed)
 def test_no_pruning_or_wildcard_membership(self):
  with self.assertRaises(Hold):verify(self.old,{}, {},self.observed)
  with self.assertRaises(Hold):verify(self.old,self.target,self.source,self.observed|{mark('e',32):mark('f',64)})
