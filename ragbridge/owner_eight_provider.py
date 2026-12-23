"""Concrete same-owner native source lease/provider for exact approved eight events.
All operations are through the existing owner-held scoped stock closure and
read-only queue metadata; no separate process, listener, auth account or token.
"""
import hashlib,json,os,re,stat,time
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from .owner_stock_transport import ExistingStockTransport
from .owner_queue_claim import verify_queue_claim

H=re.compile(r'[a-f0-9]{64}\Z')
def h(raw):return hashlib.sha256(raw).hexdigest()
def raw(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def need(ok):
    if not ok:raise ValueError('same owner source lease held')

class ConcreteEightProvider:
    def __init__(self,*,dataset,run,queue_snapshot,owner_live,source_read,old_graph,old_hashes,
                 reader,relay,runtime,policy,root,owner_manifest,observe_binding,witnesses,observe_state,query_context):
        need(all(callable(x) for x in (run,queue_snapshot,owner_live,source_read,owner_manifest,observe_binding,observe_state)))
        self.dataset=dataset;self.run=run;self.queue=queue_snapshot;self.live=owner_live;self.read_source=source_read
        self.old_graph=dict(old_graph);self.old_hashes=dict(old_hashes);self.active_graph=dict(old_graph);self.active_hashes=dict(old_hashes)
        self.reader=reader;self.relay=relay;self.runtime=runtime;self.policy=policy;self.root=root;self.owner_manifest=owner_manifest;self.observe_binding=observe_binding;self.witnesses=witnesses;self.observe_state=observe_state
        need(root.is_absolute() and root.resolve()==root and root.is_dir() and root.stat().st_uid==os.getuid() and stat.S_IMODE(root.stat().st_mode)==0o700)
        self.journal=root/'writer-journal';self.claim=root/'claim';self.receipts=root/'source-receipts';self.native_dir=root/'native-readback';self.hold_dir=root/'native-hold'
        for p in (self.journal,self.claim,self.receipts,self.native_dir,self.hold_dir):
            p.mkdir(mode=0o700,exist_ok=True);need(p.resolve()==p and p.stat().st_uid==os.getuid() and stat.S_IMODE(p.stat().st_mode)==0o700)
        self.binding=None;self.active=None;self.take_owned=None;self.completed={};self._final=None;self._order=None
        self.transport=ExistingStockTransport(dataset=dataset,run=run,owner_live=self.live,queue_claim=self.queue_claim,hold_receipt=self.record_native,source_lease=self.verify_source_lease,known_catalog=self.known_catalog,query_context=query_context)
    def _live(self):return self.live() is True and (self.active is None or self.active() is True)
    def known_catalog(self):return set(self.old_graph.values())|{x['new_id'] for x in self.completed.values()}|{v[0] for v in self.transport.complete.values()}
    def verify_source_lease(self,b):return self._live() and self.binding==b and h(self.read_source(b['path']))==b['source']
    def queue_claim(self,phase,doc,claim,rows):
        if self.live() is not True or self.binding is None or claim['source']!=self.binding['source'] or claim['lease']!=h(raw(self.binding)):return False
        return verify_queue_claim(self.queue(),phase=phase,dataset=self.dataset,document=doc,native_rows=rows)
    def verify_claim(self,claim):
        if self.binding is None or self.live() is not True or h(self.read_source(self.binding['path']))!=self.binding['source'] or claim!= {'kind':claim.get('kind'),'source':self.binding['source'],'lease':h(raw(self.binding))}:return False
        try:
            rows=self.transport.listing();job=self.transport.job
            if job is None:
                doc=None if claim['kind']=='upload' else self.transport._exact_doc()['id']
                phase='before_'+claim['kind']
            else:
                if job[0]!=claim:return False
                doc=job[1]
                if claim['kind']=='upload':phase='before_upload' if doc is None else 'after_upload'
                else:phase='after_parse' if any(r['id']==doc and r['ingestion_status']=='COMPLETED' for r in rows) else 'parse'
            return self.queue_claim(phase,doc,claim,rows) is True
        except (ValueError,KeyError,OSError,TypeError):return False
    def _put(self,dir,name,obj):
        data=raw(obj);fd=os.open(dir/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        d=os.open(dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
        return h(data)
    def _get(self,dir,name):
        fd=os.open(dir/name,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,'rb') as f:
            a=os.fstat(f.fileno());data=f.read(65537);b=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_uid==os.getuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_nlink==1 and len(data)<=65536 and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns));return data
    def observe_for_transition(self,base,reader_drained,model_pending):
        """Actual stock rows + read-only exact source tasks; no manufactured queue evidence."""
        need(self.live() is True and reader_drained() is True and model_pending() in (0,1))
        rows=self.transport.listing();snap=self.queue();job=self.transport.job
        need(type(base) is dict and set(base)=={'observed','rollback'})
        if job is None:
            # Between upload/parse only the exact lease's newly created doc may be unparsed.
            if self.binding is not None:
                extras=[r for r in rows if r['ingestion_status']!='COMPLETED']
                if extras:
                    need(len(extras)==1 and extras[0]['name']==self.transport._name() and verify_queue_claim(snap,phase='before_parse',dataset=self.dataset,document=extras[0]['id'],native_rows=rows))
                else:need(verify_queue_claim(snap,phase='quiescent',dataset=self.dataset,document=None,native_rows=rows))
            else:need(verify_queue_claim(snap,phase='quiescent',dataset=self.dataset,document=None,native_rows=rows))
            return base|{'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':model_pending(),'reader_drained':True},'owned_job':None}
        claim,doc=job;need(self.verify_claim(claim) is True)
        return base|{'quiesced':{'active_uploads':int(claim['kind']=='upload'),'active_parses':int(claim['kind']=='parse'),'pending_model_requests':model_pending(),'reader_drained':True},'owned_job':claim.copy()}

    def record_native(self,attempt,claim,doc,status,sha):
        need(self.verify_source_lease(self.binding) and claim['source']==sha and h(self.transport.original(self.dataset,doc))==sha)
        obj={'attempt':attempt,'claim':claim,'document':doc,'status':status,'source':sha}
        return self._put(self.native_dir,attempt+'.json',obj)
    def verify_native_receipt(self,item,attempt,digest):
        try:
            data=self._get(self.native_dir,attempt+'.json');obj=json.loads(data)
            need(h(data)==digest and obj['attempt']==attempt and obj['claim']==item['job'] and obj['source']==item['job']['source'])
            doc=obj['document'];rows=self.transport.listing();r=next(x for x in rows if x['id']==doc)
            return h(self.transport.original(self.dataset,doc))==obj['source'] and (item['job']['kind']!='parse' or r['ingestion_status']=='COMPLETED' and r['chunk_count']>0)
        except (OSError,ValueError,KeyError,TypeError,StopIteration):return False
    @contextmanager
    def issue_source_lease(self,binding):
        need(self._live() and self.binding is None and binding['dataset']==self.dataset and binding['instance']==self.runtime and binding['reader']==self.reader and binding['relay']==self.relay and binding['account_uid']==os.getuid())
        path=binding['path'];need(path in self.old_graph and self.active_graph[path]==binding['old_id'] and self.active_hashes[path]==binding['old_source'] and self._final[path]==binding['source'])
        source=self.read_source(path);need(h(source)==binding['source']);self.binding=dict(binding)
        try:
            with self.transport.bind(binding,source,self.take_owned):
                def arm_source(b,sha,name,question):need(b==source and sha==binding['source']);return self.policy['make_scope'](b,sha,name,question)
                native=SimpleNamespace(authorization=self.transport.authorization,connect=self.transport.connect,indexed_citation=self.indexed_citation,catalog=self.catalog,retrieve=self.transport.retrieve,original=self.transport.original)
                yield SimpleNamespace(binding=dict(binding),valid=self.verify_source_lease,load_source=lambda requested:source if requested==path else b'',arm_source=arm_source,native=native)
        finally:self.binding=None
    def catalog(self):
        need(self.verify_source_lease(self.binding));doc=self.transport._exact_doc()['id'];before=sorted(self.active_graph.values());after=sorted((set(before)-{self.binding['old_id']})|{doc});need(len(before)==len(after)==22)
        return {'dataset':self.dataset,'before':before,'after':after}
    def indexed_citation(self,doc,sha):
        need(self.verify_source_lease(self.binding) and sha==self.binding['source'] and h(self.transport.original(self.dataset,doc))==sha)
        hits=self.transport.retrieve(self.dataset,(doc,),self.witnesses[self.binding['path']]);return bool(hits) and all(x['document']==doc for x in hits)
    def completion(self,tx,index,event):
        path,old,new=event;need(self._live() and self._order[index]==event)
        if path in self.completed:return True
        # No prior receipt means no retry of native unknown writes. A completed
        # event must have both actual upload and parse durable readbacks from this run.
        upload=self.transport.complete.get((new,'upload'));parsed=self.transport.complete.get((new,'parse'))
        if upload is None and parsed is None:return False
        need(upload is not None and parsed is not None and upload[0]==parsed[0]);doc=parsed[0]
        # Recheck native source and parser positive completion independently.
        current=next(r for r in self.transport.listing() if r['id']==doc)
        need(current['ingestion_status']=='COMPLETED' and current['chunk_count']>0 and h(self.transport.original(self.dataset,doc))==new and h(self.transport.original(self.dataset,self.old_graph[path]))==old)
        event_receipt={'path':path,'old_id':self.old_graph[path],'old_sha':old,'new_id':doc,'new_sha':new,'parsed':True,'verified':True,'ambiguous':False}
        self._put(self.receipts,h(path.encode())+'.json',event_receipt);self.completed[path]=event_receipt;self.active_graph[path]=doc;self.active_hashes[path]=new;return True
    def exact_install_args(self,scope,bound,final,order,principal,live,take_owned):
        need(self._live() and len(order)==8 and bound==self.old_hashes and principal['dataset']==self.dataset and principal['runtime']==self.runtime)
        self.active=live;self.take_owned=take_owned;self._final=dict(final);self._order=tuple(order)
        def source_scope(raw_manifest):return dict(bound),dict(final),dict(self.old_graph),tuple(order),self.completion,lambda tx,i,event:{'graph':dict(self.active_graph),'active':dict(self.active_hashes),'question':self.witnesses[event[0]]}
        def verify_final(digest):
            from .sequence import digest as graph_digest
            return self._live() and digest==graph_digest(self._final) and all(h(self.read_source(p))==s for p,s in self._final.items() if p in self.witnesses)
        def successor(tx,i,event):
            x=self.completed[event[0]];return {k:x[k] for k in ('old_id','old_sha','new_id','new_sha')}
        return dict(relay=self.relay,reader=self.reader,claim_dir=self.claim,journal=self.journal,owner_manifest=self.owner_manifest,
                    observe_binding=self.observe_binding,read_only_receipt=lambda _: {'status':'hold_existing_or_ambiguous_intent','no_retry':True},scope=source_scope,
                    issue_source_lease=self.issue_source_lease,verify_final=verify_final,successor_catalog=successor)
    def record_hold(self,proof):return self._put(self.native_dir,'held-'+h(raw(proof))+'.json',proof)
