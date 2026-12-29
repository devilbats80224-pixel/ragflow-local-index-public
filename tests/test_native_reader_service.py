import hashlib, os, tempfile, unittest
from pathlib import Path
from ragbridge.native_reader_service import source_bytes, OwnerHold

class NativeServiceSource(unittest.TestCase):
 def test_source_guard_refuses_change_and_symlink(self):
  with tempfile.TemporaryDirectory() as td:
   r=Path(td).resolve(); p=r/'note.md';p.write_bytes(b'fixture');h=hashlib.sha256(b'fixture').hexdigest()
   self.assertEqual(source_bytes(r,'note.md',h),b'fixture')
   q=r/'link.md';q.symlink_to(p)
   with self.assertRaises(OwnerHold):source_bytes(r,'link.md',h)
   p.write_bytes(b'changed')
   with self.assertRaises(OwnerHold):source_bytes(r,'note.md',h)
