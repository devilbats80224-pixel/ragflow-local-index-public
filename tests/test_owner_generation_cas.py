import json,tempfile,unittest,os
from unittest.mock import patch
from pathlib import Path
from ragbridge import owner_generation_cas as m
class Test(unittest.TestCase):
 def fixture(self,count,foreign=False,interrupted=False,race=False,tamper=False,durability_fail=False):
  with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
   root=Path(temp);paths={k:root/k for k in ('wrapper','baseline','daily')};archive=root/'archive';archive.mkdir(mode=0o700)
   old={k:('old '+k).encode() for k in paths};new={k:('new '+k).encode() for k in paths}
   def put(p,b):p.write_bytes(b);p.chmod(0o600)
   for k,p in paths.items():put(p,old[k])
   inodes={k:[p.lstat().st_dev,p.lstat().st_ino] for k,p in paths.items()}
   put(archive/'intent.json',m.stable({'old_inodes':inodes,'before':{k:m.h(v) for k,v in old.items()},'after':{k:m.h(v) for k,v in new.items()}}))
   for k in tuple(paths)[:count]:
    stage=root/(k+'.stage');put(stage,new[k]);s=stage.lstat()
    put(archive/(k+'.replace-intent.json'),m.stable({'old_inode':inodes[k],'new_inode':[s.st_dev,s.st_ino],'before':m.h(old[k]),'after':m.h(new[k])}));os.replace(stage,paths[k])
   if foreign:
    stage=root/'foreign';put(stage,new['wrapper']);os.replace(stage,paths['wrapper']) # same bytes, different inode
   if interrupted:
    k='baseline';step=json.loads((archive/(k+'.replace-intent.json')).read_bytes())
    stage=paths[k].with_name('.'+k+'.rollback-fixture');put(stage,old[k]);ns=stage.lstat()
    put(archive/(k+'.rollback-intent.json'),m.stable({'before':m.h(new[k]),'after':m.h(old[k]),'from_inode':step['new_inode'],'restored_inode':[ns.st_dev,ns.st_ino]}));os.replace(stage,paths[k])
   before={k:p.read_bytes() for k,p in paths.items()};records=[];calls=[0]
   def authorize():
    calls[0]+=1
    if race and calls[0]==2:
     stage=root/'raced';put(stage,new['baseline']);os.replace(stage,paths['baseline'])
    return True
   def record(n,b):
    records.append(n)
    if durability_fail:
     with patch.object(m,'sync_dir',side_effect=OSError('fixture fsync failed')):
      m.put_receipt(archive/n,b)
    else:m.put_receipt(archive/n,b)
    if tamper and n.endswith('.rollback-intent.json'):
     k=n.split('.')[0];stage=paths[k].with_name('.'+k+'.rollback-fixture');stage.write_bytes(b'wrong staged bytes')
   recover=lambda:m.recover_interrupted(paths,old,new,archive,'fixture',authorize,record)
   if tamper or durability_fail:
    with self.assertRaises(OSError if durability_fail else ValueError):recover()
    self.assertEqual({k:p.read_bytes() for k,p in paths.items()},before)
    self.assertEqual(len(records),1)
   elif foreign or race:
    with self.assertRaises(ValueError):recover()
    self.assertEqual({k:p.read_bytes() for k,p in paths.items()},before)
    self.assertFalse(records)
   else:
    self.assertTrue(recover());self.assertEqual({k:p.read_bytes() for k,p in paths.items()},old);self.assertEqual(len(records),(count-int(interrupted))*2)
 def test_one_of_three(self):self.fixture(1)
 def test_two_of_three(self):self.fixture(2)
 def test_foreign_same_bytes_different_inode(self):self.fixture(2,True)
 def test_interrupted_rollback_own_restored_inode(self):self.fixture(2,interrupted=True)
 def test_race_after_preflight_same_bytes(self):self.fixture(2,race=True)
 def test_staged_bytes_change_after_intent(self):self.fixture(2,tamper=True)
 def test_receipt_directory_failure_prevents_replace(self):self.fixture(2,durability_fail=True)
 def test_receipt_real_file_and_directory_fsync(self):
  with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temp:
   p=Path(temp)/'receipt';calls=[];original=os.fsync
   def track(fd):calls.append(os.fstat(fd).st_mode);original(fd)
   with patch.object(os,'fsync',side_effect=track):m.put_receipt(p,b'exact')
   import stat
   self.assertEqual([stat.S_ISDIR(x) for x in calls],[False,True])
   self.assertEqual(p.read_bytes(),b'exact')
if __name__=='__main__':unittest.main()
