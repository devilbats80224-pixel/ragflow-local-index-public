import unittest
from ragbridge.transaction_step import project

class TransactionStep(unittest.TestCase):
 def test_three_replacements_preserve_complete_revision(self):
  a,b,c,d,e,f=[x*64 for x in 'abcdef']
  old={'a.md':a,'b.md':b,'c.md':c}; final={'a.md':d,'b.md':e,'c.md':f}
  order=[('c.md',c,f),('a.md',a,d),('b.md',b,e)]
  active=old|{'c.md':f}
  p=project(old,final,active,attest=lambda *_:order,verify_completion=lambda _o,_n,p,*_:p=='c.md')
  self.assertEqual(p['target'],active|{'a.md':d})
  self.assertEqual((p['pending_after_step'],p['switch']), (1,False))
  self.assertEqual(final,{'a.md':d,'b.md':e,'c.md':f})
  self.assertIsNone(project(old,final,old,attest=lambda *_:order,verify_completion=lambda *_:True))
  self.assertIsNone(project(old,final,active,attest=lambda *_:None,verify_completion=lambda *_:False))
