"""Socket-free synthetic stock-HTTP transport plus real private intent journal."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from ragbridge import writer
from ragbridge.owner_transport import LocalStock, Refused

D='a'*32
DOC='b'*32
BODY=b'sealed synthetic delta'
DIGEST=hashlib.sha256(BODY).hexdigest()
NAME='sealed-increment-'+hashlib.sha256(b'new.md'+bytes(1)+DIGEST.encode()).hexdigest()+'.md'

class Reply:
 def __init__(self,status,body): self.status,self.body=status,body
 def read(self,limit): return self.body[:limit]

class Stock:
 def __init__(self):
  self.name=None; self.state='UNSTART'; self.calls=[]; self.redirect=False
 def connect(self,host,port,timeout):
  assert (host,port,timeout)==('127.0.0.1', 18080, 10)
  return self
 def close(self):pass
 def request(self,method,path,body=None,headers=None):
  self.calls.append((method,path))
  prefix='/api/v1/datasets/'+D
  if self.redirect:
   self.reply=Reply(302,b'not followed');return
  if (method,path)==('POST',prefix+'/documents'):
   self.name=body.split(b'filename="',1)[1].split(b'"',1)[0].decode()
   raise TimeoutError('the synthetic native server saved upload, but reply was lost')
  if method=='GET' and path==prefix+'/documents/'+DOC:
   self.reply=Reply(200,BODY); return
  if method=='GET' and path==prefix+'/documents?page=1&page_size=100':
   data=[] if self.name is None else [{'name':self.name,'id':DOC,'ingestion_status':self.state,'chunk_count':int(self.state=='COMPLETED')}]
  elif (method,path)==('POST',prefix+'/chunks'):
   assert json.loads(body)=={'document_ids':[DOC]}
   self.state='RUNNING';data=[]
  else: raise RuntimeError('bad fixture path')
  if method=='GET': data={'total':len(data),'docs':data,'has_active_tasks':False}
  self.reply=Reply(200,json.dumps({'code':0,'data':data}).encode())
 def getresponse(self):return self.reply

class GateTests(unittest.TestCase):
 def test_real_journal_recovers_lost_ack_with_http_read_and_no_replay(self):
  stock=Stock()
  def fresh_client():
   return LocalStock(D,18080,NAME,DIGEST,lambda: {},stock.connect,lambda d,h: d==DOC and h==DIGEST)
  native=fresh_client()
  before={'old.md': 'a'*64}; after=before|{'new.md':hashlib.sha256(BODY).hexdigest()}
  with tempfile.TemporaryDirectory() as t:
   root=Path(t).resolve()
   go=lambda:writer.advance(root,before,after,lambda _:BODY,native,dataset=D)['staged'][0]['status']
   self.assertEqual(go(),'hold_upload_uncertain')
   # Drop all in-memory adapter state. The fake stock server and actual on-disk intent remain.
   native=fresh_client()
   self.assertEqual(go(),'await_parse')
   stock.state='COMPLETED'
   self.assertEqual(go(),'verified_stage')
   self.assertEqual(go(),'verified_stage')
  self.assertEqual([verb for verb,_ in stock.calls if verb!='GET'],['POST','POST'])
 def test_redirect_foreign_documents_and_response_limit(self):
  stock=Stock(); native=LocalStock(D,18080,NAME,DIGEST,lambda: {},stock.connect, lambda *_:False)
  stock.redirect=True
  with self.assertRaises(Refused):native.original(DOC)
  self.assertEqual(len(stock.calls),1)  # Exact name verification, no redirect or download followed.
  with self.assertRaises(Refused):native._read('/api/v1/datasets/'+'f'*32+'/documents?page_size=100')
  self.assertEqual(len(stock.calls),1)
  stock.redirect=False
  stock.getresponse=lambda:Reply(200,b'x'*(1048576+1))
  with self.assertRaises(Refused):native.status(DOC)
  self.assertEqual(len(stock.calls),2)

 def test_reject_proxy_headers_before_any_request(self):
  stock=Stock()
  native=LocalStock(D,18080,NAME,DIGEST,lambda:{'Proxy-Authorization':'synthetic'},stock.connect,lambda *_:False)
  with self.assertRaises(Refused):native.status(DOC)
  self.assertEqual(stock.calls,[])

 def test_later_page_exact_match_not_mistaken_for_absence(self):
  class Paged(Stock):
   def request(self,method,path,body=None,headers=None):
    self.calls.append((method,path))
    assert method=='GET'
    if 'page=1&' in path:
     rows=[{'id':f'{i:032x}','name':f'synthetic-{i}'} for i in range(100)]
    elif 'page=2&' in path: rows=[{'id':DOC,'name':NAME}]
    else: raise AssertionError()
    self.reply=Reply(200,json.dumps({'code':0,'data':{'total':101,'docs':rows}}).encode())
  stock=Paged();native=LocalStock(D,18080,NAME,DIGEST,lambda:{},stock.connect,lambda *_:False)
  self.assertEqual(native.find_exact(NAME),[DOC])
  self.assertEqual([method for method,_ in stock.calls],['GET','GET'])
 def test_incomplete_unknown_total_and_bound_refuse_before_writes(self):
  for response in ({'docs':[]},{'docs':[],'total':401},{'docs':[],'total':1},{'docs':[],'total':False},[]):
   class Bounded(Stock):
    def request(self,method,path,body=None,headers=None):
     self.calls.append((method,path));self.reply=Reply(200,json.dumps({'code':0,'data':response}).encode())
   stock=Bounded();native=LocalStock(D,18080,NAME,DIGEST,lambda:{},stock.connect,lambda *_:False)
   with tempfile.TemporaryDirectory() as t:
    before={'old.md':'a'*64};after=before|{'new.md':DIGEST}
    r=writer.advance(Path(t).resolve(),before,after,lambda _:BODY,native,dataset=D)
    self.assertEqual(r['staged'][0]['status'],'hold_native_or_journal')
   self.assertEqual([method for method,_ in stock.calls],['GET'])
 def test_existing_22_current_documents_are_compatible(self):
  class Existing(Stock):
   def request(self,method,path,body=None,headers=None):
    self.calls.append((method,path))
    rows=[{'id':f'{i:032x}','name':f'synthetic-{i}'} for i in range(22)]
    self.reply=Reply(200,json.dumps({'code':0,'data':{'total':22,'docs':rows}}).encode())
  stock=Existing();native=LocalStock(D,18080,NAME,DIGEST,lambda:{},stock.connect,lambda *_:False)
  self.assertEqual(native.find_exact(NAME),[])
  self.assertEqual([method for method,_ in stock.calls],['GET','GET'])
