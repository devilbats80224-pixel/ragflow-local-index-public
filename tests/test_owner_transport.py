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

 def test_real_loopback_http_lost_ack_and_durable_resume(self):
  import http.client
  import http.server
  import socket
  import threading
  class Native(http.server.BaseHTTPRequestHandler):
   def log_message(self,*unused):pass
   def answer(self, body):
    self.send_response(200)
    self.send_header('Content-Length',str(len(body)))
    self.end_headers()
    self.wfile.write(body)
   def j(self, data):self.answer(json.dumps({'code':0,'data':data}).encode())
   def do_GET(self):
    self.server.gets+=1
    base='/api/v1/datasets/'+D+'/documents'
    if self.path==base+'?page=1&page_size=100':
     rows=[{'id':DOC,'name':NAME,'ingestion_status':self.server.state,'chunk_count':int(self.server.state=='COMPLETED')}] if self.server.body else []
     self.j({'docs':rows,'total':len(rows)})
    elif self.path==base+'/'+DOC and self.server.body:self.answer(BODY)
    else:self.send_error(404)
   def do_POST(self):
    public='/api/v1/datasets/'+D
    payload=self.rfile.read(int(self.headers['Content-Length']))
    if self.path==public+'/documents':
     if self.server.body or NAME.encode() not in payload or BODY not in payload:
      self.send_error(409);return
     self.server.uploads+=1
     self.server.body=True
     self.close_connection=True
     self.connection.shutdown(socket.SHUT_RDWR) # Write accepted; no HTTP reply.
    elif self.path==public+'/chunks' and json.loads(payload)=={'document_ids':[DOC]}:
     self.server.parses+=1; self.server.state='RUNNING';self.j([])
    else:self.send_error(404)
  with http.server.HTTPServer(('127.0.0.1',0),Native) as api, tempfile.TemporaryDirectory() as journal:
   api.uploads=api.gets=api.parses=0;api.body=False;api.state='UNSTART'
   t=threading.Thread(target=api.serve_forever,daemon=True);t.start()
   try:
    def fresh():return LocalStock(D,api.server_port,NAME,DIGEST,lambda:{},http.client.HTTPConnection,lambda doc,digest:doc==DOC and digest==DIGEST)
    native=fresh()
    old={'old.md':'a'*64};current=old|{'new.md':DIGEST}
    go=lambda:writer.advance(Path(journal).resolve(),old,current,lambda _:BODY,native,dataset=D)['staged'][0]['status']
    self.assertEqual(native.find_exact(NAME),[])
    self.assertEqual(api.gets,2) # stable absence over two complete real HTTP GETs
    self.assertEqual(go(),'hold_upload_uncertain')
    native=fresh()
    self.assertEqual(go(),'await_parse')
    api.state='COMPLETED'
    self.assertEqual(go(),'verified_stage')
    self.assertEqual(go(),'verified_stage')
    self.assertEqual((api.uploads,api.parses),(1,1))
    with self.assertRaises(Refused):native._read('/api/v1/datasets/'+'e'*32+'/documents?page=1&page_size=100')
   finally:api.shutdown();t.join(2)

 def test_completed_requires_strict_positive_chunk_count_before_citation(self):
  class Complete(Stock):
   def getresponse(self):
    r=super().getresponse()
    if self.state=='COMPLETED' and self.calls[-1][1].endswith('page_size=100'):
     decoded=json.loads(r.body)
     decoded['data']['docs'][0]['chunk_count']=self.bad_count
     return Reply(200,json.dumps(decoded).encode())
    return r
  for bad in (True,'1',-1,0,2.5,None):
   with self.subTest(count=bad), tempfile.TemporaryDirectory() as folder:
    calls=[]
    stock=Complete(); stock.bad_count=bad
    native=LocalStock(D,18080,NAME,DIGEST,lambda:{},stock.connect,lambda *_:calls.append('citation') or True)
    root=Path(folder).resolve()
    old={'old.md':'a'*64};new=old|{'new.md':DIGEST}
    go=lambda:writer.advance(root,old,new,lambda _:BODY,native,dataset=D)['staged'][0]['status']
    self.assertEqual(go(),'hold_upload_uncertain')
    self.assertEqual(go(),'await_parse')
    stock.state='COMPLETED'
    self.assertEqual(go(),'hold_native_or_journal')
    self.assertEqual(calls,[])
    self.assertEqual([verb for verb,_ in stock.calls if verb!='GET'],['POST','POST'])

 def test_native_stock_port_80_requires_explicit_same_container_mode(self):
  calls=[]
  def connect(host,port,timeout):
   calls.append((host,port,timeout))
   raise OSError('no live socket in this synthetic test')
  with self.assertRaises(Refused):
   LocalStock(D,80,NAME,DIGEST,lambda:{},connect,lambda *_:False)
  with self.assertRaises(Refused):
   LocalStock(D,81,NAME,DIGEST,lambda:{},connect,lambda *_:False,same_container=True)
  app=LocalStock(D,80,NAME,DIGEST,lambda:{},connect,lambda *_:False,same_container=True)
  with self.assertRaises(OSError):app.find_exact(NAME)
  self.assertEqual(calls,[('127.0.0.1',80,10)])
