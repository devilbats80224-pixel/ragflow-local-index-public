"""Read-only exact JetStream stream/message lookup, never pull/ack/publish task subjects.
Only the existing pinned private-network stock helper may execute PROBE_SOURCE.
"""
import re

PROBE_SOURCE=r'''import socket,os,json,base64,re
# Existing isolated formal NATS service only. No client consumer, no ACK.
S='RAGFLOW_TASKS';sock=socket.create_connection(('nats',4222),timeout=3);f=sock.makefile('rb')
def line():
 b=f.readline(4097)
 if len(b)>4096 or not b.endswith(b'\r\n'):raise ValueError('nats framing')
 return b[:-2]
def request(subject,payload):
 if subject not in ('$JS.API.STREAM.INFO.'+S,'$JS.API.STREAM.MSG.GET.'+S):raise ValueError('read only stream metadata')
 inbox='_INBOX.'+os.urandom(16).hex();raw=json.dumps(payload,separators=(',',':')).encode();ident='1'
 sock.sendall(f'SUB {inbox} {ident}\r\nUNSUB {ident} 1\r\nPUB {subject} {inbox} {len(raw)}\r\n'.encode()+raw+b'\r\n')
 for _ in range(8):
  row=line()
  if row==b'PING':sock.sendall(b'PONG\r\n');continue
  if row.startswith(b'+OK'):continue
  if not row.startswith(b'MSG '):raise ValueError('nats response refused')
  n=int(row.split()[-1]);assert 0<=n<=262144
  body=f.read(n+2);assert len(body)==n+2 and body[-2:]==b'\r\n';v=json.loads(body[:-2]);assert 'error' not in v
  return v
 raise ValueError('no bounded response')
try:
 assert line().startswith(b'INFO ');sock.sendall(b'CONNECT {"verbose":false,"pedantic":true,"lang":"python","version":"1"}\r\n')
 initial=request('$JS.API.STREAM.INFO.'+S,{})['state'];n=initial['messages'];first=initial['first_seq'];last=initial['last_seq'];consumers=initial['consumer_count'];assert type(n) is int and 0<=n<=32 and consumers==1
 tasks=[]
 if n:
  assert type(first) is int and type(last) is int and 0<=last-first<32 and last-first+1==n
  for seq in range(first,last+1):
   msg=request('$JS.API.STREAM.MSG.GET.'+S,{'seq':seq})['message'];assert msg['seq']==seq
   body=json.loads(base64.b64decode(msg['data'],validate=True));assert type(body) is dict
   # Exact upstream v1.0.0 TaskMessage is wake-up identity only.
   assert set(body)=={'task_id','task_type'} and body['task_type']=='ingestion_task' and re.fullmatch('[a-f0-9]{32}',body['task_id'])
   tasks.append({'task':body['task_id'],'type':body['task_type']})
 after=request('$JS.API.STREAM.INFO.'+S,{})['state'];assert (after['messages'],after['first_seq'],after['last_seq'],after['consumer_count'])==(n,first,last,consumers)
 print(json.dumps({'messages':n,'consumers':consumers,'tasks':tasks,'read_only':True}))
finally:sock.close()
'''

def bind_task_messages(snapshot,metadata,*,dataset,account):
    """Queue task ID has no document identity; join same bearer dataset task metadata."""
    need=lambda ok:None if ok else (_ for _ in ()).throw(ValueError('native task identity held'))
    need(type(snapshot) is dict and set(snapshot)=={'messages','consumers','tasks','read_only'} and snapshot['read_only'] is True and snapshot['messages']==len(snapshot['tasks']) and snapshot['consumers']==1)
    need(type(metadata) is list and len(metadata)<=64)
    ids={};out=[]
    for row in metadata:
        need(type(row) is dict and row.get('dataset_id')==dataset and row.get('user_id')==account and re.fullmatch('[a-f0-9]{32}',row.get('id','')) and re.fullmatch('[a-f0-9]{32}',row.get('document_id','')) and row['id'] not in ids)
        ids[row['id']]=row
    for task in snapshot['tasks']:
        need(set(task)=={'task','type'} and task['type']=='ingestion_task' and task['task'] in ids)
        row=ids[task['task']];need(row['status'] in ('CREATED','SCHEDULED','RUNNING','COMPLETED'))
        out.append({'task':task['task'],'document':row['document_id'],'dataset':dataset})
    need(len({r['task'] for r in out})==len(out))
    return snapshot|{'tasks':out}

def verify_queue_claim(snapshot,*,phase,dataset,document,native_rows):
    """Actual native queue evidence AND exact stock document state; no fabricated job counters."""
    if type(snapshot) is not dict or set(snapshot)!={'messages','consumers','tasks','read_only'} or snapshot['read_only'] is not True or snapshot['consumers']!=1:return False
    tasks=snapshot['tasks']
    if type(tasks) is not list or snapshot['messages']!=len(tasks) or len(tasks)>32:return False
    if phase in ('quiescent','before_upload'):return not tasks and all(x.get('ingestion_status')=='COMPLETED' for x in native_rows)
    if phase=='after_upload':
        return not tasks and type(document) is str and len([x for x in native_rows if x.get('id')==document and x.get('ingestion_status') =='UNSTART'])==1 and all(x.get('ingestion_status')=='COMPLETED' for x in native_rows if x.get('id')!=document)
    if phase=='before_parse':return not tasks and type(document) is str and len([x for x in native_rows if x.get('id')==document and x.get('ingestion_status') =='UNSTART'])==1 and all(x.get('ingestion_status')=='COMPLETED' for x in native_rows if x.get('id')!=document)
    if phase=='after_parse':return not tasks and type(document) is str and len([x for x in native_rows if x.get('id')==document and x.get('ingestion_status')=='COMPLETED' and x.get('chunk_count',0)>0])==1 and all(x.get('ingestion_status')=='COMPLETED' for x in native_rows)
    if phase!='parse' or not re.fullmatch('[a-f0-9]{32}',document or ''):return False
    matching=[x for x in native_rows if x.get('id')==document]
    if len(matching)!=1 or any(x.get('ingestion_status')!='COMPLETED' for x in native_rows if x.get('id')!=document):return False
    if not tasks:return matching[0].get('ingestion_status') in ('CREATED','UNSTART','SCHEDULED','RUNNING','COMPLETED') and matching[0].get('ingestion_status')!='RUNNING'
    seen=set()
    for task in tasks:
        if type(task) is not dict or set(task)!={'document','dataset','task'} or task['document']!=document or task['dataset']!=dataset or task['task'] in seen:return False
        seen.add(task['task'])
    return matching[0].get('ingestion_status') in ('SCHEDULED','RUNNING','COMPLETED')
