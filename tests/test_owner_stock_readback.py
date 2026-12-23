import unittest,json,io,tarfile
from pathlib import Path
from ragbridge.owner_stock_readback import StockOwnerAccess,h
class Test(unittest.TestCase):
 def setUp(self):
  self.app="a"*64;self.instance="b"*64;self.dataset="c"*32;self.old="d"*32;self.account="e"*32;self.tenant="f"*32;self.task="1"*32;self.doc="2"*32
  self.token="ragflow-fixture_no_secret";self.called=[];self.binary=b"\x7fELFfixture";self.live=True;self.diff=b"";self.foreign=False
  self.ob={"id":self.app,"instance":self.instance,"state":"running","owner_user":"root","portless":True,"isolated":True}
  stream=io.BytesIO()
  with tarfile.open(fileobj=stream,mode="w") as tar:
   i=tarfile.TarInfo("curl");i.size=len(self.binary);i.mode=0o755;tar.addfile(i,io.BytesIO(self.binary))
  self.tar=stream.getvalue()
  self.prefix=["/opt/fixture/docker","--host","unix:///fixture/docker.sock"]
  self.owner=StockOwnerAccess(prefix=self.prefix,app=self.app,instance=self.instance,dataset=self.dataset,owner_live=lambda:self.live,observe_app=lambda:dict(self.ob),prior={"dataset_id":self.old,"dataset_name":"fixture"},verify_host=lambda x:x==tuple(self.prefix),launch=self.launch)
 def launch(self,argv,stdin,limit,timeout):
  self.assertEqual(argv[:3],self.prefix);self.assertNotIn(self.token," ".join(argv));self.called.append(argv[3])
  if argv[3]=="cp":self.assertEqual(argv[4:], [self.app+":/usr/bin/curl","-"]);return self.tar
  if argv[3]=="diff":self.assertEqual(argv[4:], [self.app]);return self.diff
  self.assertEqual(argv[3:7],["exec","-i",self.app,"/usr/bin/curl"])
  self.assertIn(("Authorization: Bearer "+self.token).encode(),stdin);cfg=stdin.decode()
  if "/users/me" in cfg:out={"id":self.account,"is_active":"1","is_superuser":False}
  elif "/tenants" in cfg:out=[{"tenant_id":self.tenant,"role":"owner","status":"1"}]
  elif "/ingestion/tasks" in cfg:
   self.assertIn('request = "GET"',cfg)
   out=[{"id":self.task,"dataset_id":self.dataset,"user_id":"0"*32 if self.foreign else self.account,"document_id":self.doc,"status":"RUNNING"}]
  elif self.dataset in cfg:out={"id":self.dataset,"created_by":self.account,"permission":"me","operator_permission":8,"tenant_id":self.tenant}
  elif self.old in cfg:out={"id":self.old,"name":"fixture","permission":"me","tenant_id":self.tenant}
  else:raise AssertionError("unexpected route")
  return json.dumps({"code":0,"data":out}).encode()
 def test_existing_owner_and_exact_task_get(self):
  p=self.owner.authenticate(self.token,h(self.binary));self.assertTrue(p["owner"]);self.assertEqual(self.owner.task_metadata(self.token,[self.task])[0]["document_id"],self.doc)
  self.assertEqual(self.called,["cp","diff","exec","exec","exec","exec","exec"])
 def test_sensitive_upper_diff_refused_before_token(self):
  self.diff=b"C /usr/bin/curl"
  with self.assertRaises(ValueError):self.owner.authenticate(self.token,h(self.binary))
  self.assertEqual(self.called,["cp","diff"])
 def test_wrong_stock_refused(self):
  with self.assertRaises(ValueError):self.owner.authenticate(self.token,"0"*64)
  self.assertEqual(self.called,["cp","diff"])
 def test_foreign_task_owner_refused(self):
  self.owner.authenticate(self.token,h(self.binary));self.foreign=True
  with self.assertRaises(ValueError):self.owner.task_metadata(self.token,[self.task])
 def test_revoked_owner_and_foreign_route(self):
  self.owner.authenticate(self.token,h(self.binary))
  with self.assertRaises(ValueError):self.owner._get("/api/v1/admin",self.token)
  self.live=False
  with self.assertRaises(ValueError):self.owner.task_metadata(self.token,[self.task])
if __name__=="__main__":unittest.main()
