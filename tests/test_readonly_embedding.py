import unittest
from ragbridge.readonly_embedding import QueryScope,MODEL
class Embedding(unittest.TestCase):
 def test_never_embeds_without_exact_current_single_query(self):
  g=QueryScope();body={'model':MODEL,'input':['one query'],'dimensions':1024}
  self.assertFalse(g.allowed(body))
  with g.request('one query'):
   self.assertTrue(g.allowed(body))
   self.assertFalse(g.allowed(body|{'input':['one query','second']}))
   self.assertFalse(g.allowed(body|{'model':'other'}))
   self.assertFalse(g.allowed(body|{'dimensions':768}))
  self.assertFalse(g.allowed(body))
