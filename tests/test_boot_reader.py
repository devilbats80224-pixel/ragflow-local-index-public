import unittest
from ragbridge import boot_reader
import test_route_preflight as fixtures


class Boot(unittest.TestCase):
 def test_rebind_needs_new_exact_receipt_and_current_socket(self):
  f=fixtures.RoutePreflight();f.setUp();self.addCleanup(f.doCleanups)
  frozen={**f.candidate,'schema':1}
  pin=f.put('boot-binding',frozen)
  proof={**f.proof(frozen),'boot_nonce_sha256':'f'*64}
  with self.assertRaises(ValueError):
   boot_reader.rebind(pin,f.put('receipt',proof),'e'*64)
  self.assertEqual(boot_reader.rebind(pin,f.put('receipt',proof),'f'*64),tuple(proof['socket_identity']))
  proof['socket_identity']=f.proof(f.binding)['socket_identity']
  with self.assertRaises(ValueError):
   boot_reader.rebind(pin,f.put('receipt',proof),'f'*64)
  proof['socket_identity']=f.proof(frozen)['socket_identity'];proof['wrong_scope_refused']=False
  with self.assertRaises(ValueError):
   boot_reader.rebind(pin,f.put('receipt',proof),'f'*64)

 def test_generation_plist_is_opt_in_and_does_not_use_incumbent_label(self):
  import os
  import plistlib
  f=fixtures.RoutePreflight();f.setUp();self.addCleanup(f.doCleanups)
  path=f.root/'verified-launcher'
  raw=b'#!/bin/sh\nexit 0\n'
  path.write_bytes(raw);os.chmod(path,0o700)
  args=(f.root,path,fixtures.sha(raw),'a'*16)
  preview=plistlib.loads(boot_reader.launch_profile(*args))
  self.assertFalse(preview['RunAtLoad']);self.assertFalse(preview['KeepAlive'])
  self.assertNotEqual(preview['Label'],'local.index.owner-reader')
  with self.assertRaises(ValueError):
   boot_reader.launch_profile(*args,boot_enabled=True,approve=lambda _:False)
  activated=plistlib.loads(boot_reader.launch_profile(*args,boot_enabled=True,approve=lambda _:True))
  self.assertTrue(activated['RunAtLoad']);self.assertFalse(activated['KeepAlive'])
  self.assertEqual(activated['ProgramArguments'],[str(path)])
