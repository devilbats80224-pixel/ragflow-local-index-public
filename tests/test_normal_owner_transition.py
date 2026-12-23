import tempfile,unittest,json
from pathlib import Path
from types import SimpleNamespace as NS
from ragbridge import normal_owner_transition as m
r=m
class Test(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=Path(__file__).parent);self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  self.pins={role:{"id":f"{i+1:064x}","image":"a"*64,"mount":"b"*64,"network":"c"*64,"config":"d"*64} for i,role in enumerate(r.ROLES)}
  self.stopped={k:v|{"state":"stopped","instance":None} for k,v in self.pins.items()}
  self.known={k:v|{"state":"running","instance":f"{i+100:064x}"} for i,(k,v) in enumerate(self.pins.items())}
  self.rows={k:dict(v) for k,v in self.known.items()};self.calls=[]
  def stop(cid):
   role=next(k for k,v in self.rows.items() if v["id"]==cid);self.calls.append(role);self.rows[role]=self.stopped[role].copy();return b"fixture"
  self.cohort=NS(observe=lambda:{k:dict(v) for k,v in self.rows.items()},stop=stop)
 def put(self,p,v):p.write_bytes(r.stable(v));p.chmod(0o600)
 def test_exact_reverse_stop_only_known_roles(self):
  self.assertTrue(m.stop_owned_subset(self.cohort.observe,self.cohort.stop,self.root,self.pins,self.known,lambda:True))
  self.assertEqual(self.calls,list(reversed(r.ROLES)));self.assertEqual(self.rows,self.stopped)
 def test_unknown_running_role_no_stop(self):
  known=dict(self.known);known.pop("app")
  with self.assertRaises(ValueError):m.stop_owned_subset(self.cohort.observe,self.cohort.stop,self.root,self.pins,known,lambda:True)
  self.assertEqual(self.calls,[])
 def test_interrupted_stopped_role_durable_intent_no_duplicate(self):
  role="app";self.rows[role]=self.stopped[role].copy()
  self.put(self.root/("stop-intent-"+role+".json"),{"role":role,"observed":self.known[role],"expected":self.known[role],"target":self.stopped[role]})
  self.assertTrue(m.stop_owned_subset(self.cohort.observe,self.cohort.stop,self.root,self.pins,self.known,lambda:True));self.assertNotIn(role,self.calls);self.assertTrue((self.root/("stop-readback-"+role+".json")).exists())
 def start_receipt(self,nonce,phase,data):self.put(self.root/("boot-"+r.h((nonce+":"+phase).encode())+".json"),data)
 def test_only_durable_known_start_subset(self):
  nonce="f"*64;actual={k:v.copy() for k,v in self.stopped.items()}
  self.start_receipt(nonce,"intent",{"initial":self.stopped})
  first=r.ROLES[0];second=r.ROLES[1];actual[first]=self.known[first]
  self.start_receipt(nonce,"intent-"+first,{"started":{},"role":first})
  self.start_receipt(nonce,"readback-"+first,{"started":{first:self.known[first]["instance"]},"observation":self.known[first]})
  self.start_receipt(nonce,"intent-"+second,{"started":{first:self.known[first]["instance"]},"role":second})
  self.start_receipt(nonce,"hold",{"started":{first:self.known[first]["instance"]},"ambiguous_role":second,"write_enabled":False})
  self.assertEqual(m.started_receipts(self.root,nonce,self.pins,actual),{first:self.known[first]})
  actual[second]=self.known[second]
  with self.assertRaises(ValueError):m.started_receipts(self.root,nonce,self.pins,actual)
 def test_no_start_receipt_all_stopped_only(self):
  self.assertEqual(m.started_receipts(self.root,"f"*64,self.pins,self.stopped),{})
  with self.assertRaises(ValueError):m.started_receipts(self.root,"f"*64,self.pins,self.known)
 def test_same_cid_fresh_instance_after_intent_never_stopped(self):
  role="app"
  def observe():
   if (self.root/("stop-intent-"+role+".json")).exists():self.rows[role]=self.known[role]|{"instance":"f"*64}
   return {k:dict(v) for k,v in self.rows.items()}
  self.cohort.observe=observe
  with self.assertRaises(ValueError):m.stop_owned_subset(self.cohort.observe,self.cohort.stop,self.root,self.pins,self.known,lambda:True)
  self.assertEqual(self.calls,[])
 def test_descriptor_exact_before_after_and_same_byte_foreign(self):
  import os
  path=self.root/"descriptor";stage=self.root/"staged"
  path.write_bytes(b"old");path.chmod(0o600);stage.write_bytes(b"new");stage.chmod(0o600)
  intent={"old_sha":r.h(b"old"),"old_pin":list(r.pin(path.lstat())),"new_sha":r.h(b"new"),"new_pin":list(r.pin(stage.lstat()))}
  self.assertEqual(m.descriptor_phase(path,stage,intent),"before_replace")
  os.replace(stage,path);self.assertEqual(m.descriptor_phase(path,stage,intent),"after_replace")
  foreign=self.root/"foreign";foreign.write_bytes(b"new");foreign.chmod(0o600);os.replace(foreign,path)
  with self.assertRaises(ValueError):m.descriptor_phase(path,stage,intent)
 def test_prior_descriptor_foreign_same_bytes(self):
  sha="a"*64; old=[1,2,3,4,5,6]; rec={"prior_descriptor_sha":sha,"prior_descriptor_pin":old}
  self.assertEqual(m.prior_descriptor(rec,rec,sha,old),tuple(old))
  with self.assertRaises(ValueError):m.prior_descriptor(rec,rec,sha,[1,9,3,4,5,6])
 def test_missing_role_and_duplicate_identity_denied(self):
  observed=dict(self.rows);observed.pop("app")
  self.cohort.observe=lambda:observed
  with self.assertRaises(ValueError):m.stop_owned_subset(self.cohort.observe,self.cohort.stop,self.root,self.pins,self.known,lambda:True)
  self.assertEqual(self.calls,[])
  bad={k:dict(v) for k,v in self.pins.items()}
  bad["app"]["id"]=bad["relay"]["id"]
  with self.assertRaises(ValueError):m.started_receipts(self.root,"f"*64,bad,self.stopped)
 def test_source_review_never_actual_recovery(self):
  prior="a"*64
  v=m.rollback_source_evidence(prior,source_reviewed=True,cold_fixtures=(22,23,30))
  self.assertTrue(m.verify_rollback_source_evidence(v,prior))
  for k in ("actual_fallback_boot_tested","actual_partial_native_recovery"):
   with self.assertRaises(ValueError):m.verify_rollback_source_evidence(v|{k:True},prior)
if __name__=="__main__":unittest.main()
