import unittest
from ragbridge import owner_generation_guard as m
APPROVED=("fixture-maintenance","fixture-existing-credential","6"*64)
class Test(unittest.TestCase):
 def setUp(self):
  self.g={f"note{i}.md":{"id":f"{i+1:032x}","sha256":f"{i+1:064x}"} for i in range(22)}
  self.c={p:(f"{i+100:064x}" if i<8 else row["sha256"]) for i,(p,row) in enumerate(self.g.items())}
  self.events=[{"path":p,"path_sha256":m.h(p.encode()),"old_native_id":self.g[p]["id"],"old_sha256":self.g[p]["sha256"],"new_reviewed_sha256":s} for p,s in sorted(self.c.items()) if s!=self.g[p]["sha256"]]
  self.kw={"dataset":"a"*32,"expected_graph":m.h(m.raw(self.g)),"expected_current":m.h(m.raw(self.c)),"expected_events":m.h(m.raw(self.events))}
  self.scope=m.derive(self.g,self.c,**self.kw)
  self.ob={"boot":"1"*64,"pid":55,"socket":[1,2],"registered_proof":"2"*64,"native_instance":"3"*64,"account":"b"*32,"tenant":"c"*32,"rollback":"4"*64,"owner":True,"permission":"me","dataset":"a"*32,"original22":True,"writer":False,"pending":0,"existing_credential":True,"rollback_verified":True}
  self.receipt={k:self.ob[k] for k in ("boot","pid","socket","registered_proof","native_instance","account","tenant","rollback")}
  self.receipt|={k:self.scope[k] for k in ("dataset","original_graph","current_digest","events_sha")}
  self.receipt|={"schema":1,"scope_sha":APPROVED[2],"approvals":[APPROVED[0],APPROVED[1]],"expires":1000,"nonce":"5"*64}
 def test_exact_eight(self):self.assertEqual(self.scope["events"],self.events)
 def test_foreign_revision(self):
  self.c["note21.md"]="f"*64
  with self.assertRaises(ValueError):m.derive(self.g,self.c,**self.kw)
 def test_approved_owner_exact_receipt(self):self.assertEqual(m.validate_owner_receipt(self.receipt,self.scope,self.ob,approved=APPROVED,approval=lambda *v:True,now=200),m.h(m.raw(self.receipt)))
 def test_owner_approval_missing(self):
  with self.assertRaises(ValueError):m.validate_owner_receipt(self.receipt,self.scope,self.ob,approved=APPROVED,approval=lambda *v:False,now=200)
 def test_wrong_account(self):
  self.ob["account"]="d"*32
  with self.assertRaises(ValueError):m.validate_owner_receipt(self.receipt,self.scope,self.ob,approved=APPROVED,approval=lambda *v:True,now=200)
 def test_ambiguous_queue(self):
  self.ob["pending"]=1
  with self.assertRaises(ValueError):m.validate_owner_receipt(self.receipt,self.scope,self.ob,approved=APPROVED,approval=lambda *v:True,now=200)
 def test_expired(self):
  with self.assertRaises(ValueError):m.validate_owner_receipt(self.receipt,self.scope,self.ob,approved=APPROVED,approval=lambda *v:True,now=1000)


import unittest,base64
from types import SimpleNamespace as NS
from ragbridge.owner_generation_guard import NativeWriteBoundary,h
class NativeWriteGuardTest(unittest.TestCase):
 def setUp(self):
  self.data=b"exact new source";self.sha=h(self.data);self.dataset="a"*32;self.old="b"*32;self.doc="c"*32
  e={"path":"fixture.md","old_native_id":self.old,"old_sha256":"d"*64,"new_reviewed_sha256":self.sha}
  scope={"dataset":self.dataset,"events":[e]+[e|{"path":str(i)+".md"} for i in range(7)]}
  self.b={"path":e["path"],"dataset":self.dataset,"old_id":self.old,"old_source":e["old_sha256"],"source":self.sha}
  self.t=NS(dataset=self.dataset,binding=self.b,job=({"kind":"upload","source":self.sha},None),source=self.data,complete={})
  self.p=NS(dataset=self.dataset,transport=self.t,verify_source_lease=lambda x:x==self.b)
  self.live=True;self.bound=NativeWriteBoundary(scope,lambda:self.live,NS(writer_permitted=lambda x:x() is True));self.bound.attach(self.p)
  self.prefix="/api/v1/datasets/"+self.dataset;self.permit=lambda:True;self.boundary="A"*30
  self.name="sealed-increment-"+h(b"fixture.md\0"+self.sha.encode())+".md"
  payload=(f'--{self.boundary}\r\nContent-Disposition: form-data; name="file"; filename="{self.name}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+self.data+f'\r\n--{self.boundary}--\r\n'.encode())
  self.body=base64.b64encode(payload).decode()
 def upload(self,body=None,permit=None,path=None):return self.bound.check("upload",path or self.prefix+"/documents","POST",body or self.body,"multipart/form-data; boundary="+self.boundary,(),permit or self.permit)
 def test_exact_upload(self):self.assertTrue(self.upload())
 def test_payload_tamper_foreign_route_no_permit(self):
  self.assertFalse(self.upload(body=base64.b64encode(b"bad").decode()));self.assertFalse(self.upload(permit=lambda:False));self.assertFalse(self.upload(path="/api/v1/datasets/foreign/documents"))
 def test_owner_revoked(self):
  self.live=False;self.assertFalse(self.upload())
 def test_parse_requires_prior_upload_and_exact_new_doc(self):
  self.t.job=({"kind":"parse","source":self.sha},self.doc)
  def q(doc):return self.bound.check("parse",self.prefix+"/chunks","POST",{"document_ids":[doc]},"application/json",(doc,),self.permit)
  self.assertFalse(q(self.doc));self.t.complete[(self.sha,"upload")]=(self.doc,"proof");self.assertTrue(q(self.doc));self.assertFalse(q(self.old))
 def test_detach_blocks(self):
  self.bound.detach();self.assertFalse(self.upload())


class ProjectionTest(unittest.TestCase):
 def test_real_projection_cold_22_23_30(self):
  old={};contents={};rows=[];events=[]
  for i in range(22):
   path=f"{i}.md";doc=f"{i:032x}";body=f"old {i}".encode();contents[doc]=body;old[doc]=(path,m.h(body),body);rows.append({"id":doc,"ingestion_status":"COMPLETED","chunk_count":1})
   if i<8:events.append({"path":path,"old_native_id":doc,"old_sha256":m.h(body),"new_reviewed_sha256":m.h(f"new {i}".encode())})
  scope={"events":events};base={"claimed":False,"attempted_sources":set(),"completed":{},"latest":None}
  self.assertTrue(m.restore_projection(old,scope,base,rows,contents.__getitem__)["writer_allowed"])
  active=dict(old);complete={}
  for i,e in enumerate(events):
   doc=f"{100+i:032x}";body=f"new {i}".encode();contents[doc]=body;rows.append({"id":doc,"name":"sealed-increment-"+m.h(e["path"].encode()+b"\0"+e["new_reviewed_sha256"].encode())+".md","ingestion_status":"COMPLETED","chunk_count":1})
   if i==0:
    with self.assertRaises(ValueError):m.restore_projection(old,scope,base,rows,contents.__getitem__)
    state=base|{"claimed":True,"attempted_sources":{e["new_reviewed_sha256"]}}
    projection=m.restore_projection(old,scope,state,rows,contents.__getitem__)
    self.assertTrue(projection["unknown_hold"]);self.assertFalse(projection["writer_allowed"]);self.assertEqual(projection["physical_count"],23)
   state["attempted_sources"].add(e["new_reviewed_sha256"]);complete[e["path"]]={"new_id":doc,"old_id":e["old_native_id"],"old_sha":e["old_sha256"],"new_sha":e["new_reviewed_sha256"],"parsed":True,"verified":True,"ambiguous":False}
   active.pop(e["old_native_id"]);active[doc]=(e["path"],e["new_reviewed_sha256"],body)
  state["completed"]=complete;state["latest"]={"published":True,"new_citations":8,"unchanged_citations":14,"active_graph":{p:{"id":d,"sha256":s} for d,(p,s,_) in active.items()}}
  projection=m.restore_projection(old,scope,state,rows,contents.__getitem__)
  self.assertEqual(projection["physical_count"],30);self.assertEqual(projection["latest_candidate"],active);self.assertFalse(projection["writer_allowed"])
  state["latest"]["active_graph"]={}
  with self.assertRaises(ValueError):m.restore_projection(old,scope,state,rows,contents.__getitem__)

class GenerationIdentityTest(unittest.TestCase):
 def test_same_byte_replacement_after_query_refused(self):
  import tempfile,os
  from pathlib import Path
  with tempfile.TemporaryDirectory() as tmp:
   p=Path(tmp)/"fixture";p.write_bytes(b"same");pins={"fixture":[p.lstat().st_dev,p.lstat().st_ino]}
   self.assertTrue(m.verify_exact_files({"fixture":p},{"fixture":b"same"},pins,Path.read_bytes))
   foreign=Path(tmp)/"foreign";foreign.write_bytes(b"same");os.replace(foreign,p)
   # Re-capturing after a query wrongly makes the same-byte foreign inode look valid.
   self.assertTrue(m.verify_exact_files({"fixture":p},{"fixture":b"same"},{"fixture":[p.lstat().st_dev,p.lstat().st_ino]},Path.read_bytes))
   with self.assertRaises(ValueError):m.verify_exact_files({"fixture":p},{"fixture":b"same"},pins,Path.read_bytes)
 def test_native_attested_witnesses_current_graph(self):
  import json
  graph={str(i):{"sha256":f"{i+1:064x}"} for i in range(22)}
  witnesses=[{"query":"frozen phrase one","sha256":graph["0"]["sha256"]},{"query":"frozen phrase two","sha256":graph["1"]["sha256"]}]
  def call(req):
   args=req["params"]["arguments"]
   if "source_root" in args:return {"id":req["id"],"error":{"code":-1}}
   sha=next(x["sha256"] for x in witnesses if x["query"]==args["query"])
   return {"id":req["id"],"result":{"content":[{"text":json.dumps({"indexed_current_notes":22,"results":[{"sha256":sha}]})}]}}
  self.assertTrue(m.native_attested_citations(graph,witnesses,call))
  with self.assertRaises(ValueError):m.native_attested_citations(graph,[witnesses[0],witnesses[0]],call)
  def foreign(req):return {"id":req["id"],"result":{"content":[{"text":json.dumps({"indexed_current_notes":22,"results":[{"sha256":"f"*64}]})}]}}
  with self.assertRaises(ValueError):m.native_attested_citations(graph,witnesses,foreign)
