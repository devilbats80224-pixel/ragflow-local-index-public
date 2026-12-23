"""Synthetic eight-event owner composition using actual public gate, no native services."""
import sys,json,hashlib,base64,re,tempfile,time,os
from pathlib import Path
from contextlib import contextmanager,nullcontext
from types import SimpleNamespace
from ragbridge.owner_generation_guard import NativeWriteBoundary
from ragbridge.formal_owner import EmbeddingGate
from ragbridge.sequence import digest
from ragbridge.owner_eight_provider import ConcreteEightProvider
from ragbridge.owner_eight_review import perform
from ragbridge.owner_maintenance_sequence import run_once

def fixture(initial_status='UNSTART',foreign_task=False,note_prefix=''):
 h=lambda b:hashlib.sha256(b).hexdigest();D='d'*32;old_graph={f'{note_prefix}{i}.md':f'{i+1:032x}' for i in range(22)};before={p:f'heading {p} old data'.encode() for p in old_graph};after=before|{f'{note_prefix}{i}.md':f'heading {note_prefix}{i}.md new data'.encode() for i in range(8)};bound={p:h(v) for p,v in before.items()};final={p:h(v) for p,v in after.items()};order=tuple((f'{note_prefix}{i}.md',bound[f'{note_prefix}{i}.md'],final[f'{note_prefix}{i}.md']) for i in range(8));wits={p:'heading '+p for p in old_graph};runtime='f'*64;reader='a'*64;relay='b'*64
 manifest={'dataset':D,'runtime':runtime,'relay':relay,'sources':[{'path':p,'old_id':old_graph[p],'old_sha':o,'new_sha':n} for p,o,n in order],'expiry':int(time.time())+600,'nonce':'c'*64,'reader':reader,'before':digest(bound),'final':digest(final),'graph':digest(old_graph)};mraw=json.dumps(manifest,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode();rows={doc:{'id':doc,'name':p,'ingestion_status':'COMPLETED','chunk_count':1} for p,doc in old_graph.items()};contents={doc:before[p] for p,doc in old_graph.items()};actions=[];latches=[]
 def response(x):return SimpleNamespace(returncode=0,stdout=json.dumps({'code':0,'data':x}).encode())
 def run(which,path,method='GET',payload=None,ctype=None,docs=(),writer=False,permit=None):
  if which=='list':return response({'docs':list(rows.values()),'total':len(rows)})
  if which=='original':return SimpleNamespace(returncode=0,stdout=contents[path.rsplit('/',1)[-1]])
  if which=='retrieval':
   q=payload['question'];allowed=payload['document_ids'];hits=[{'document_id':d,'id':d+'-chunk'} for d in allowed if q.encode() in contents[d]];return response({'chunks':hits})
  if which=='upload':
   assert boundary.check(which,path,method,payload,ctype,docs,permit)
   assert writer and permit() and latches[-1]=='intent';b=base64.b64decode(payload);name=re.search(br'filename="([^"]+)"',b)[1].decode();body=b.split(b'\r\n\r\n',1)[1].rsplit(b'\r\n--',1)[0];doc=f'{101+len([x for x in actions if x=="upload"]):032x}';rows[doc]={'id':doc,'name':name,'ingestion_status':initial_status,'chunk_count':0};contents[doc]=body;actions.append(which);return response({'docs':[rows[doc]]})
  if which=='parse':
   assert boundary.check(which,path,method,payload,ctype,docs,permit)
   assert writer and permit() and latches[-1]=='intent';doc=payload['document_ids'][0];rows[doc]|={'ingestion_status':'COMPLETED','chunk_count':1};actions.append(which);return response({})
  raise AssertionError(which)
 class Permit:
  def __call__(self):return True
  def native_attempt(self):latches.append('intent');return h(str(len(latches)).encode())
  def native_verified(self,a,r):latches.append('resolved')
 @contextmanager
 def take_owned(claim):yield Permit()
 def queue():return {'messages':1,'consumers':1,'tasks':[{'document':'9'*32,'dataset':D,'task':'e'*32}],'read_only':True} if foreign_task else {'messages':0,'consumers':1,'tasks':[],'read_only':True}
 with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
  root=Path(tmp);provider=ConcreteEightProvider(dataset=D,run=run,queue_snapshot=queue,owner_live=lambda:True,source_read=after.__getitem__,old_graph=old_graph,old_hashes=bound,reader=reader,relay=relay,runtime=runtime,policy={'make_scope':lambda *a:lambda _:True},root=root,owner_manifest=lambda r:r==mraw,observe_binding=lambda r:r==mraw,witnesses=wits,observe_state=lambda:None,query_context=lambda q:nullcontext())
  scope={'dataset':D,'events':[{'path':p,'old_native_id':old_graph[p],'old_sha256':o,'new_reviewed_sha256':n} for p,o,n in order]}
  boundary=NativeWriteBoundary(scope,lambda:True,SimpleNamespace(writer_permitted=lambda permit:permit() is True));boundary.attach(provider)
  args=provider.exact_install_args({'dataset':D},bound,final,order,{'dataset':D,'runtime':runtime},lambda:True,take_owned)
  result=perform(mraw,uid=os.getuid(),dataset=D,runtime=runtime,embedding_gate=EmbeddingGate(),run_once=run_once,**args)
  boundary.detach();assert not boundary.check('upload','foreign','POST',None,None,(),lambda:True)
  return {'result':result,'uploads':actions.count('upload'),'parses':actions.count('parse'),'physical':len(rows),'completed':len(provider.completed),'latches':len(latches)}
import unittest
class OwnerEightPipelineTest(unittest.TestCase):
 def test_eight_exact_append_guard(self):
  good=fixture();self.assertEqual(good['result'].get('completed'),8);self.assertEqual((good['uploads'],good['parses'],good['physical'],good['completed'],good['latches']),(8,8,30,8,32))
 def test_unicode_eight_exact_append_guard(self):
  good=fixture(note_prefix="測試筆記-");self.assertIsInstance(good['result'],dict,good['result']);self.assertEqual(good['result'].get('completed'),8);self.assertEqual((good['uploads'],good['parses'],good['physical'],good['completed'],good['latches']),(8,8,30,8,32))
 def test_noncanonical_duplicate_or_unknown_manifest_rejected(self):
  from ragbridge.owner_maintenance_install import maintain,canonical
  manifest={"dataset":"a"*32,"runtime":"b"*64,"relay":"c"*64,"reader":"d"*64,"nonce":"e"*64,"before":"f"*64,"final":"1"*64,"graph":"2"*64,"expiry":int(time.time())+60,"sources":[{"path":f"測試-{i}.md","old_id":f"{i+1:032x}","old_sha":"3"*64,"new_sha":"4"*64} for i in range(8)]}
  opts=dict(authenticate=lambda _:(_ for _ in ()).throw(AssertionError("noncanonical reached auth")),live=lambda _:None,directory=None,gate=None,handle=None,observe=None)
  good=canonical(manifest)
  for bad in (json.dumps(manifest,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode(),good.replace(b'{"before":',b'{"before":"duplicate","before":',1),canonical(manifest|{"extra":True}),b" "+good):
   self.assertEqual(maintain(bad,**opts),"hold_manifest" if bad!=good.replace(b'{"before":',b'{"before":"duplicate","before":',1) else "hold_owner_or_scope")
 def test_unknown_native_held(self):
  unknown=fixture('CREATED');self.assertEqual((unknown['uploads'],unknown['parses'],unknown['completed']),(1,0,0))
 def test_foreign_queue_held(self):
  foreign=fixture(foreign_task=True);self.assertEqual((foreign['uploads'],foreign['parses']),(0,0))
