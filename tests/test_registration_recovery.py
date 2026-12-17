import hashlib
import tempfile
import unittest
from pathlib import Path
from ragbridge import registration_recovery as r

OLD=b'[mcp_servers.ragflow-owner-local]\ncommand="/old"\n[mcp_servers.other]\ncommand="/preserved"\n'
NEW=OLD.replace(b'"/old"',b'"/new"')
def h(x):return hashlib.sha256(x).hexdigest()

class Registration(unittest.TestCase):
 def setUp(self):
  tmp=tempfile.TemporaryDirectory(dir='/tmp');self.addCleanup(tmp.cleanup)
  self.path=Path(tmp.name).resolve()/'config.toml';self.path.write_bytes(OLD);self.path.chmod(0o600)
 def test_cas_rollback_and_success(self):
  args=(self.path,h(OLD),NEW,'/old','/new')
  self.assertFalse(r.switch(*args,preflight=lambda:('REGISTRY_RECOVERY_KNOWN_DEGRADED','a'*64,'b'*64,'c'*64),post_probe=lambda:False))
  self.assertEqual(self.path.read_bytes(),OLD)
  self.assertTrue(r.switch(*args,preflight=lambda:('REGISTRY_RECOVERY_KNOWN_DEGRADED','a'*64,'b'*64,'c'*64),post_probe=lambda:True))
  self.assertEqual(self.path.read_bytes(),NEW)
 def test_other_config_mutation_denied(self):
  with self.assertRaises(ValueError):
   r.switch(self.path,h(OLD),NEW.replace(b'preserved',b'different'),'/old','/new',
            preflight=lambda:('REGISTRY_RECOVERY_KNOWN_DEGRADED','a'*64,'b'*64,'c'*64),post_probe=lambda:self.fail())
  self.assertEqual(self.path.read_bytes(),OLD)
 def test_external_replacement_not_overwritten(self):
  def changed():
   self.path.write_bytes(b'external')
   return False
  with self.assertRaises(ValueError):
   r.switch(self.path,h(OLD),NEW,'/old','/new',preflight=lambda:('REGISTRY_RECOVERY_KNOWN_DEGRADED','a'*64,'b'*64,'c'*64),post_probe=changed)
  self.assertEqual(self.path.read_bytes(),b'external')

 def test_archived_historical_no_inode_and_current_refusal_are_distinct(self):
  import time
  import test_route_preflight as fixtures
  f=fixtures.RoutePreflight();f.setUp();self.addCleanup(f.doCleanups)
  prior={'evidence':'historical_citations_no_socket_continuity','binding':f.binding,
         'citation_sha256':['c'*64,'d'*64],'source_archive_sha256':'e'*64}
  old={'evidence':'current_owner_local_native_refusal','reason':'source_drift','binding':f.binding,
       'socket_identity':f.proof(f.binding)['socket_identity'],'observed_unix':int(time.time())}
  new=f.proof(f.candidate)
  def prove():
   return r.verified_evidence(f.put('archive',prior),f.put('refusal',old),f.put('new-current',new),
                              old_binding=f.binding,new_binding=f.candidate)
  self.assertEqual(prove()[0],'REGISTRY_RECOVERY_KNOWN_DEGRADED')
  old['reason']='transport_error'
  with self.assertRaises(ValueError):prove()
  old['reason']='source_drift';prior['socket_identity']=old['socket_identity']
  with self.assertRaises(ValueError):prove()
