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
 def test_consecutive_registered_recovery_preserves_previous_backup_and_exact_rollback(self):
  from ragbridge.registered_peer_rebind import NAMES,pin,read,digest,apply,rollback
  import json
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();base=root/'existing';base.mkdir(mode=0o700)
   first=root/'first';first.mkdir(mode=0o700);second=root/'second';second.mkdir(mode=0o700);third=root/'third';third.mkdir(mode=0o700)
   wrapper=b'identity=(1, 2)\nexpected_peer_pid=3\n';baseline=json.dumps({'attested_launcher_sha':digest(wrapper)}).encode();daily=('baseline_sha='+repr(digest(baseline))).encode()
   for k,data in zip(NAMES,(wrapper,baseline,daily)):
    p=base/NAMES[k];p.write_bytes(data);p.chmod(0o500 if k=='wrapper' else 0o600)
   def observed():return {k:{'sha':digest(read(base/n)),'pin':pin(base/n)} for k,n in NAMES.items()}
   original=observed();apply(base,first/'registered-rebind',original,(1,2,3),(4,5,6),lambda:True)
   old_backups={n:pin(base/('.'+n+'.prior-registered-rebind')) for n in NAMES.values()}
   after_first=observed();tx=m.registered_rebind_transaction(second,'b'*64)
   self.assertEqual(tx.parent,second);self.assertNotEqual(tx.name,'registered-rebind')
   apply(base,tx,after_first,(4,5,6),(7,8,9),lambda:True)
   after_second=observed();self.assertNotEqual(after_second,after_first)
   self.assertEqual(old_backups,{n:pin(base/('.'+n+'.prior-registered-rebind')) for n in NAMES.values()})
   last=m.registered_rebind_transaction(third,'c'*64);self.assertNotEqual(last.name,tx.name)
   apply(base,last,after_second,(7,8,9),(10,11,12),lambda:True)
   self.assertTrue(rollback(base,last,after_second));self.assertEqual(observed(),after_second)
   self.assertTrue(rollback(base,tx,after_first));self.assertEqual(observed(),after_first)
   self.assertEqual(old_backups,{n:pin(base/('.'+n+'.prior-registered-rebind')) for n in NAMES.values()})
   with self.assertRaises(ValueError):m.registered_rebind_transaction(third,'../foreign')
