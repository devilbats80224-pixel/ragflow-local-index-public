import json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from ragbridge.registered_peer_rebind import NAMES,pin,read,digest,apply,rollback

class Rebind(unittest.TestCase):
 def fixture(self,root):
  w=b'identity=(1, 2)\nexpected_peer_pid=3\n';b=json.dumps({'attested_launcher_sha':digest(w)}).encode();d=('baseline_sha='+repr(digest(b))).encode()
  expected={}
  for k,raw in zip(NAMES,(w,b,d)):
   p=root/NAMES[k];p.write_bytes(raw);p.chmod(0o500 if k=='wrapper' else 0o600);expected[k]={'sha':digest(raw),'pin':pin(p)}
  return expected
 def test_normal_and_exact_inode_rollback(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();exp=self.fixture(root);tx=root/'tx'
   result=apply(root,tx,exp,(1,2,3),(4,5,6),lambda:True)
   self.assertIn(b'identity=(4, 5)\nexpected_peer_pid=6',read(root/NAMES['wrapper']))
   self.assertTrue(rollback(root,tx,exp))
   for k,n in NAMES.items():self.assertEqual({'sha':digest(read(root/n)),'pin':pin(root/n)},exp[k])
 def test_wrong_prior_does_not_touch_any_file(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();exp=self.fixture(root);tx=root/'tx';bad=exp|{'daily':{'sha':'0'*64,'pin':exp['daily']['pin']}}
   with self.assertRaises(ValueError):apply(root,tx,bad,(1,2,3),(4,5,6),lambda:True)
   self.assertFalse(tx.exists())
   for k,n in NAMES.items():self.assertEqual(pin(root/n),exp[k]['pin'])
 def test_interrupted_between_exact_renames_recovers_originals(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();exp=self.fixture(root);tx=root/'tx';real=os.replace
   def stop(source,dest):
    if '.candidate-' in str(source) and Path(dest).name==NAMES['wrapper']:raise RuntimeError('fixture interruption')
    return real(source,dest)
   with patch('ragbridge.registered_peer_rebind.os.replace',stop):
    with self.assertRaises(RuntimeError):apply(root,tx,exp,(1,2,3),(4,5,6),lambda:True)
   self.assertFalse((root/NAMES['wrapper']).exists());self.assertTrue(rollback(root,tx,exp))
   for k,n in NAMES.items():self.assertEqual(pin(root/n),exp[k]['pin'])
