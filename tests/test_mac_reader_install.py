import hashlib, importlib.util, os, plistlib, tempfile, unittest
from pathlib import Path
p=Path(__file__).resolve().parents[1]/'macos/install_same_reader.py'
spec=importlib.util.spec_from_file_location('same_install',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class MacInstall(unittest.TestCase):
 def test_exact_descriptor_cas_and_rollback_inode(self):
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();desc=root/'current.plist';stage=root/'candidate';backup=root/'original';plan=root/'plan.json'
   before=plistlib.dumps({'Label':m.LABEL,'ProgramArguments':['/old'], 'RunAtLoad':False,'KeepAlive':False,'Other':'preserved'})
   m.write_new(desc,before);oldpin=m.pin(desc)
   candidate=m.candidate_descriptor(before,root/'owner-approval',plan,'a'*64)
   self.assertEqual(plistlib.loads(candidate)['Other'],'preserved');self.assertEqual(plistlib.loads(candidate)['Label'],m.LABEL)
   os.link(desc,backup);m.write_new(stage,candidate);newpin=m.pin(stage);os.replace(stage,desc)
   self.assertTrue(m.same(desc,m.sha(candidate),newpin));self.assertFalse(m.same(desc,m.sha(before),oldpin))
   os.replace(backup,desc);self.assertTrue(m.same(desc,m.sha(before),oldpin))
   with self.assertRaises(ValueError):m.candidate_descriptor(plistlib.dumps({'Label':'foreign','RunAtLoad':False,'KeepAlive':False}),root/'owner-approval',plan,'a'*64)
