"""Concrete adapter for the recovered owner's existing scoped native run closure.
No credential exposure or new service. All writes require the mounted #41 gate's
exact durable owned-operation lease and independent native queue/source proof.
"""
import base64,hashlib,json,re,time
from contextlib import contextmanager

ID=re.compile(r'[a-f0-9]{32}\Z')
SHA=re.compile(r'[a-f0-9]{64}\Z')
def h(raw):return hashlib.sha256(raw).hexdigest()
def need(ok):
    if not ok:raise ValueError('existing scoped stock operation held')

class Reply:
    def __init__(self,raw):self.status=200;self.raw=raw
    def read(self,n):return self.raw[:n]
class Connection:
    def __init__(self,stock):self.stock=stock;self.reply=None
    def request(self,method,path,body,headers):
        need(self.reply is None and set(headers)<= {'Content-Type'})
        self.reply=Reply(self.stock.request(method,path,body,headers.get('Content-Type')))
    def getresponse(self):need(self.reply is not None);return self.reply
    def close(self):self.reply=None

class ExistingStockTransport:
    def __init__(self,*,dataset,run,owner_live,queue_claim,hold_receipt,source_lease,known_catalog,query_context):
        need(ID.fullmatch(dataset) and all(callable(x) for x in (run,owner_live,queue_claim,hold_receipt,source_lease,known_catalog,query_context)))
        self.dataset=dataset;self.run=run;self.live=owner_live;self.queue_claim=queue_claim;self.hold_receipt=hold_receipt;self.source_lease=source_lease;self.known_catalog=known_catalog;self.query_context=query_context
        self.prefix='/api/v1/datasets/'+dataset;self.binding=None;self.source=None;self.take_owned=None;self.complete={};self.job=None
    def connect(self,host,port,timeout):
        need(host=='127.0.0.1' and port==80 and timeout==10 and self.live() is True);return Connection(self)
    def authorization(self):
        # Existing owner closure adds only its already authenticated local credential.
        need(self.live() is True);return {}
    def scoped(self,which,path,method='GET',payload=None,ctype=None,docs=(),writer=False,permit=None):
        need(self.live() is True)
        if writer:need(self.binding is not None and self.job is not None and permit is not None and permit() is True)
        answer=self.run(which,path,method,payload,ctype,docs,writer,permit)
        need(self.live() is True and answer.returncode==0 and type(answer.stdout) is bytes and len(answer.stdout)<=4*1048576)
        return answer.stdout
    def listing(self):
        rows=[]
        for page in range(1,5):
            path=f'{self.prefix}/documents?page={page}&page_size=100';obj=json.loads(self.scoped('list',path));data=obj['data'];items=data['docs'];total=data['total']
            need(type(total) is int and 0<=total<=400 and len(items)==min(100,total-len(rows)))
            rows.extend(items)
            if len(rows)==total:break
        need(len(rows)==total and len({r['id'] for r in rows})==len(rows) and all(ID.fullmatch(r['id']) for r in rows))
        known=set(self.known_catalog());seen={r['id'] for r in rows};need(known<=seen)
        extras=[r for r in rows if r['id'] not in known]
        need(not extras or self.binding is not None and len(extras)==1 and extras[0]['name']==self._name())
        return rows
    def original(self,dataset,doc):
        need(dataset==self.dataset and ID.fullmatch(doc) and any(r['id']==doc for r in self.listing()))
        return self.scoped('original',self.prefix+'/documents/'+doc,docs=(doc,))
    def retrieve(self,dataset,ids,question):
        need(dataset==self.dataset and 1<=len(ids)<=22 and len(set(ids))==len(ids) and all(ID.fullmatch(x) for x in ids) and type(question) is str and 2<=len(question)<=240)
        with self.query_context(question):
         obj=json.loads(self.scoped('retrieval','/api/v1/retrieval','POST',{'question':question,'dataset_ids':[dataset],'document_ids':list(ids),'page_size':16,'use_kg':False,'include_knowledge_compilation':False},'application/json',ids))
        hits=obj['data']['chunks'];need(all(x['document_id'] in ids for x in hits))
        return [{'dataset':dataset,'document':x['document_id'],'chunk':x.get('id') or x.get('chunk_id')} for x in hits]
    def _name(self):
        need(self.binding is not None);return 'sealed-increment-'+h(self.binding['path'].encode()+b'\0'+self.binding['source'].encode())+'.md'
    def _exact_doc(self):
        hits=[r for r in self.listing() if r['name']==self._name()];need(len(hits)==1 and h(self.original(self.dataset,hits[0]['id']))==self.binding['source']);return hits[0]
    @contextmanager
    def bind(self,binding,source,take_owned):
        need(self.binding is None and self.live() is True and self.source_lease(binding) is True and h(source)==binding['source'] and callable(take_owned))
        self.binding=dict(binding);self.source=source;self.take_owned=take_owned
        try:yield self
        finally:self.binding=None;self.source=None;self.take_owned=None;self.job=None
    def _upload_body(self,body,ctype):
        need(type(body) is bytes and isinstance(ctype,str));m=re.fullmatch(r'multipart/form-data; boundary=([A-Za-z0-9]{20,70})',ctype);need(m is not None)
        b=m[1];expected=(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{self._name()}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+self.source+f'\r\n--{b}--\r\n'.encode())
        need(body==expected);return base64.b64encode(body).decode()
    def request(self,method,path,body,ctype):
        need(self.live() is True and self.binding is not None and self.source_lease(self.binding) is True)
        if method=='GET' and body is None:
            if re.fullmatch(re.escape(self.prefix)+r'/documents\?page=[1-4]&page_size=100',path):return self.scoped('list',path)
            p=re.fullmatch(re.escape(self.prefix)+r'/documents/([a-f0-9]{32})',path)
            if p:return self.original(self.dataset,p[1])
        if method=='POST' and path==self.prefix+'/documents':
            payload=self._upload_body(body,ctype);need(not [r for r in self.listing() if r['name']==self._name()])
            kind='upload';doc=None;docs=()
        elif method=='POST' and path==self.prefix+'/chunks':
            obj=json.loads(body);need(set(obj)=={'document_ids'} and len(obj['document_ids'])==1 and obj['document_ids'][0]==self._exact_doc()['id'] and ctype=='application/json')
            kind='parse';doc=obj['document_ids'][0];docs=(doc,);payload=obj
        else:raise ValueError('stock route outside exact eight append')
        lease=h(json.dumps(self.binding,sort_keys=True,separators=(',',':')).encode());claim={'kind':kind,'source':self.binding['source'],'lease':lease}
        need(self.queue_claim('before_'+kind,doc,claim,self.listing()) is True)
        with self.take_owned(claim) as owned:
            attempt=owned.native_attempt();self.job=(claim,doc)
            try:
                result=self.scoped(kind,path,'POST',payload,ctype,docs,True,owned)
                current=self._exact_doc();doc=current['id'];self.job=(claim,doc)
                if kind=='parse':
                    deadline=time.monotonic()+90
                    while current['ingestion_status']!='COMPLETED':
                        need(time.monotonic()<deadline and current['ingestion_status'] not in ('FAILED','STOPPED','STOPPING') and self.queue_claim('parse',doc,claim,self.listing()) is True and owned() is True)
                        time.sleep(.25);current=self._exact_doc()
                    need(type(current['chunk_count']) is int and current['chunk_count']>0)
                need(self.queue_claim('after_'+kind,doc,claim,self.listing()) is True and h(self.original(self.dataset,doc))==self.binding['source'])
                proof=self.hold_receipt(attempt,claim,doc,current['ingestion_status'],h(self.source));need(SHA.fullmatch(proof))
                owned.native_verified(attempt,proof);self.complete[(self.binding['source'],kind)]=(doc,proof)
                return result
            finally:self.job=None
