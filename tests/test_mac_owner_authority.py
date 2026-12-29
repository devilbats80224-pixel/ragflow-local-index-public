import unittest
from ragbridge.mac_owner_authority import registered_pid
class MacOwnerAuthority(unittest.TestCase):
 def test_exact_live_registered_parent(self):
  text='service = {\n path = /a.plist\n state = running\n pid = 123\n}'
  self.assertTrue(registered_pid(text,'/a.plist',123))
  self.assertFalse(registered_pid(text,'/wrong.plist',123))
  self.assertFalse(registered_pid(text,'/a.plist',456))
  self.assertFalse(registered_pid(text+'\n pid = 456','/a.plist',123))
 def test_journal_pin_refuses_inventory_change(self):
  import tempfile,os,json,hashlib
  from pathlib import Path
  from ragbridge.mac_owner_authority import JournalPin
  with tempfile.TemporaryDirectory() as td:
   r=Path(td).resolve();st=r.lstat();payload=json.dumps({'inode':[st.st_dev,st.st_ino],'records':{}},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
   p=JournalPin(r,hashlib.sha256(payload).hexdigest());self.assertTrue(p.current())
   f=r/'fixture';f.write_bytes(b'new');f.chmod(0o600);self.assertFalse(p.current())
