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

class NativeServiceHistoricalGate(unittest.TestCase):
 def test_historical_witnesses_stay_private_when_canonical_changes(self):
  import threading
  from types import SimpleNamespace
  from ragbridge.native_owner_supervisor import ReadOnlyOwnerSession
  from ragbridge.native_reader_service import NativeReaderService
  from ragbridge.readonly_embedding import QueryScope
  from ragbridge.local_socket import call
  with tempfile.TemporaryDirectory() as td:
   root=Path(td).resolve();active={};docs={}
   for i in range(22):
    p=f'n{i}.md';raw=f'fixture old {i}'.encode();doc=f'{i:032x}';(root/p).write_bytes(raw)
    active[p]={'document':doc,'digest':hashlib.sha256(raw).hexdigest()};docs[doc]=raw
   session=ReadOnlyOwnerSession(SimpleNamespace(),lambda:'fixture',lambda:True,{'dataset':'a'*32},active,active)
   session._original=lambda doc:docs[doc];session.originals_verified=lambda:{'active_originals':22};session.ready_projection=lambda:tuple(sorted(docs))
   def mcp(req,retrieve,snapshot):
    if 'dataset_id' in req.get('params',{}).get('arguments',{}):return {'id':req['id'],'error':{'message':'scope'}}
    _,_,source=snapshot();return {'id':req['id'],'result':source['0'*32][2].decode()}
   def independent(source,changed,call):
    for reqid in ('first','second'):
     ans=call({'jsonrpc':'2.0','id':reqid,'method':'tools/call','params':{}})
     if ans.get('result')!='fixture old 0':return False
    return True
   reader=NativeReaderService(session=session,active=active,source_root=root,original_mcp=mcp,original_independent=independent,changed={active['n0.md']['digest']},query_scope=QueryScope(),cohort_guard=lambda:True)
   (root/'n0.md').write_bytes(b'updated');reader.prepublish()
   cancel=threading.Event();ready=threading.Event();path=root/'r.sock'
   t=threading.Thread(target=reader.serve,args=(path,cancel,ready.set));t.start()
   try:
    self.assertTrue(ready.wait(2));external={'jsonrpc':'2.0','id':'outside','method':'tools/call','params':{}}
    self.assertIn('error',call(path,external))
    self.assertFalse(reader.finish_socket_witnesses(lambda req:call(path,req)))
    self.assertIsNone(reader.historical_docs)
    self.assertIn('error',call(path,external))
   finally:cancel.set();t.join(2)
