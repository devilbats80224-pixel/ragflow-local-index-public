import unittest
from ragbridge.daily_lineage import compare

class DailyLineage(unittest.TestCase):
 def setup_data(self):
  p=dict(owner=501,command_sha='a'*64,dataset='b'*32,
         graph={'a.md':{'id':'c'*32,'sha256':'d'*64},'b.md':{'id':'e'*32,'sha256':'f'*64}})
  return p,dict(p),{'a.md':'d'*64,'b.md':'f'*64}
 def test_active_not_legacy(self):
  p,o,c=self.setup_data()
  self.assertEqual(compare(p,o,c),{'state':'no_change','pending':0})
  self.assertEqual(compare(p,o,c|{'a.md':'1'*64}),{'state':'real_delta','pending':1})
  self.assertEqual(compare(p,o,{'a.md':'d'*64}),{'state':'hold_source_membership'})
 def test_stale_formal_and_wrong_graph_not_counted(self):
  p,o,c=self.setup_data()
  for k,value in [('owner',0),('command_sha','0'*64),('dataset','0'*32),('graph',{'a.md':p['graph']['a.md']})]:
   self.assertEqual(compare(p,o|{k:value},c),{'state':'hold_stale_baseline'})
