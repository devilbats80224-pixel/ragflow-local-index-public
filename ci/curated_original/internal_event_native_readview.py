"""Private source-only existing stock read closure, exact owned native catalog and task join.
No credential lookup, no writer route, no native invocation unless injected by existing owner."""
import json,re
from ragbridge.owner_event_lifecycle import Event,Observation
from ragbridge.owner_cold_queue import PROBE_SOURCE as NAMED,validate,validate_active
from ragbridge.owner_queue_claim import PROBE_SOURCE as TASKS,bind_task_messages,verify_queue_claim
from internal_event_native_boundary import h,pack,need
ID=re.compile('[0-9a-f]{32}\\Z')
class ExistingNativeReadView:
    def __init__(self,*,dataset,principal,identity,stock_run,probe_exec,task_metadata,owner_live,source_read,archive):
        need(ID.fullmatch(dataset) and principal['dataset']==dataset and principal['existing_only'] is True and principal['owner'] is True and principal['permission']=='me' and all(callable(x) for x in (stock_run,probe_exec,task_metadata,owner_live,source_read,archive)))
        self.dataset=dataset;self.account=principal['account'];self.identity=identity;self.run=stock_run;self.probe=probe_exec;self.tasks=task_metadata;self.live=owner_live;self.source=source_read;self.archive=archive;self.terminal_quarantine=None
    def get(self,which,path,docs=()):
        prefix='/api/v1/datasets/'+self.dataset
        need(self.live() is True and ((which=='list' and re.fullmatch(re.escape(prefix)+r'/documents\?page=[1-4]&page_size=100',path) and not docs) or (which=='original' and len(docs)==1 and ID.fullmatch(docs[0]) and path==prefix+'/documents/'+docs[0])))
        result=self.run(which,path,'GET',None,None,docs,False,None)
        need(result.returncode==0 and type(result.stdout) is bytes and len(result.stdout)<=4*1048576 and self.live() is True)
        return result.stdout
    def listing(self):
        rows=[]
        for page in range(1,5):
            x=json.loads(self.get('list',f'/api/v1/datasets/{self.dataset}/documents?page={page}&page_size=100'));need(x['code']==0)
            data=x['data'];n=data['total'];batch=data['docs'];need(type(n) is int and 0<=n<=400 and len(batch)==min(100,n-len(rows)));rows.extend(batch)
            if len(rows)==n:break
        need(len(rows)==n and len({x['id'] for x in rows})==n and all(ID.fullmatch(x['id']) for x in rows));return rows
    def original(self,doc):return self.get('original','/api/v1/datasets/'+self.dataset+'/documents/'+doc,(doc,))
    def owned_rows(self,event,rows):
        need(type(event) is Event and event.dataset==self.dataset)
        archive=self.archive();ids={x['id'] for x in rows};need(set(archive)<=ids)
        excluded=set()
        if self.terminal_quarantine is not None:
            witness,receipt=self.terminal_quarantine;need(event.path!=witness.event.path and event.key!=witness.event.key)
            excluded.add(witness.retained_row(rows,receipt));need(not excluded&set(archive))
        extra=[x for x in rows if x['id'] not in archive and x['id'] not in excluded]
        need(len(extra)<=1 and all(x.get('name')==event.native_name for x in extra))
        return extra
    def queue_rows(self,event,rows,joined):
        # Retain full physical role proof first; then only the exact immutable
        # terminal row is projected out of strict stock queue eligibility.
        self.owned_rows(event,rows)
        if self.terminal_quarantine is None:return rows
        from ragbridge.owner_failed_parse_retry import terminal_queue_projection
        witness,receipt=self.terminal_quarantine
        return terminal_queue_projection(dataset=self.dataset,graph=witness.graph(),archive=self.archive(),journal=witness.journal,receipt=receipt,event=event,rows=rows,joined=joined)
    def snapshots(self):
        need(self.live() is True)
        named=json.loads(self.probe(NAMED));raw=json.loads(self.probe(TASKS))
        ids=[x['task'] for x in raw['tasks']]
        joined=bind_task_messages(raw,self.tasks(ids) if ids else [],dataset=self.dataset,account=self.account)
        need(self.live() is True)
        return named,joined
    def observe(self,event):
        rows=self.listing();extra=self.owned_rows(event,rows);old=h(self.original(event.old_id));new=tuple((x['id'],h(self.original(x['id'])),x['ingestion_status']) for x in extra)
        named,joined=self.snapshots();empty=False
        if not joined['tasks']:
            self.queue_rows(event,rows,joined);validate(named,phase='after_app');empty=True
        elif len(extra)==1:
            need(validate_active(named,joined,dataset=self.dataset,document=extra[0]['id'],native_rows=self.queue_rows(event,rows,joined)))
        else:raise ValueError('foreign native queue')
        return Observation(self.dataset,self.identity,h(self.source(event.path)),old,empty,new)
    def observe_postcommit(self,event,journal):
        # Only final read-only reconciliation of an already durable completion.
        # Writer/admission/parse queue guards retain their precommit contract.
        from ragbridge.owner_event_lifecycle import EventJournal
        from ragbridge.owner_failed_parse_retry import terminal_postcommit_queue_projection
        need(type(journal) is EventJournal and journal.event==event and journal.prior()=='verified' and self.terminal_quarantine is not None and self.live() is True)
        witness,receipt=self.terminal_quarantine;complete=journal.read('complete');native=complete['value']['candidate']['native'];doc=native['new_id']
        rows=self.listing();need(self.owned_rows(event,rows)==[])
        old=h(self.original(event.old_id));new=h(self.original(doc));source=h(self.source(event.path));need(old==event.old_sha and new==source==event.new_sha)
        named,joined=self.snapshots();validate(named,phase='after_app')
        projected=terminal_postcommit_queue_projection(dataset=self.dataset,graph=witness.graph(),archive=self.archive(),journal=witness.journal,receipt=receipt,completed=journal,complete_receipt=complete,current_identity=self.identity,rows=rows,joined=joined)
        need(len(projected)==len(self.archive()) and self.live() is True and journal.read('complete')==complete)
        return Observation(self.dataset,self.identity,source,old,True,())
    def queue_guard(self,phase,event,doc):
        rows=self.listing();extra=self.owned_rows(event,rows);named,joined=self.snapshots()
        if phase=='before_upload' and len(rows)>=400:return False
        if phase=='parse_owned':
            return len(extra)==1 and extra[0]['id']==doc and validate_active(named,joined,dataset=self.dataset,document=doc,native_rows=self.queue_rows(event,rows,joined))
        validate(named,phase='after_app')
        return verify_queue_claim(joined,phase=phase,dataset=self.dataset,document=doc,native_rows=self.queue_rows(event,rows,joined))
    def retry_queue_owned(self,event,doc,task):
        rows=self.listing();extra=self.owned_rows(event,rows);named,joined=self.snapshots()
        return len(extra)==1 and extra[0]['id']==doc and all(x['task']==task for x in joined['tasks']) and validate_active(named,joined,dataset=self.dataset,document=doc,native_rows=self.queue_rows(event,rows,joined))
    def parse_readback(self,event,doc):
        rows=self.listing();extra=self.owned_rows(event,rows);need(len(extra)==1 and extra[0]['id']==doc)
        row=extra[0];return {'dataset':self.dataset,'document':doc,'source_sha':h(self.original(doc)),'status':row['ingestion_status'],'chunk_count':row['chunk_count']}
    def native_proof(self,event,observation):
        actual=self.observe(event);need(actual==observation and len(actual.rows)==1 and actual.rows[0][1]==event.new_sha)
        doc,sha,status=actual.rows[0];row=self.parse_readback(event,doc);need(row['source_sha']==sha and row['status']==status)
        proof=h(pack({'event':event.key,'identity':self.identity,'native':row,'old_sha':actual.old_sha}))
        native={'dataset':event.dataset,'old_id':event.old_id,'old_sha':actual.old_sha,'new_id':doc,'new_sha':sha,'status':status,'chunk_count':row['chunk_count'],'proof_sha':proof}
        return {'native_id':doc,'source_sha':sha,'proof_sha':proof,'native_observation':native}
    def verify_upload(self,event,obs,receipt):
        # Initial exact upload proof may have UNSTART while current owned row
        # advances to RUNNING/COMPLETED; parse issuance specifically requires UNSTART.
        proof=self.native_proof(event,obs)
        return proof['proof_sha'] if proof['proof_sha']==receipt.get('native_proof_sha') and proof['native_id']==receipt.get('native_id') else None
    def reuse_proof(self,event,doc):
        rows=self.listing();need(doc in self.archive() and self.archive()[doc]==event.new_sha and h(self.source(event.path))==event.new_sha and h(self.original(event.old_id))==event.old_sha and h(self.original(doc))==event.new_sha)
        row=next(x for x in rows if x['id']==doc);need(row['ingestion_status']=='COMPLETED' and row['chunk_count']>0)
        named,joined=self.snapshots();validate(named,phase='after_app');need(not joined['tasks'])
        native={'dataset':event.dataset,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':doc,'new_sha':event.new_sha,'status':row['ingestion_status'],'chunk_count':row['chunk_count']}
        return native|{'proof_sha':h(pack(native))}
    def verify_archive(self,expected,*,require_parsed=False):
        rows=self.listing();held=set()
        if self.terminal_quarantine is not None:
            witness,receipt=self.terminal_quarantine;need(witness.verify(witness.event,receipt)==receipt['sha'])
            held.add(witness.retained_row(rows,receipt));need(not held&set(expected))
        need({x['id'] for x in rows}==set(expected)|held)
        need(all(h(self.original(doc))==sha for doc,sha in expected.items()))
        if require_parsed:
            need(all(x['ingestion_status']=='COMPLETED' and type(x['chunk_count']) is int and x['chunk_count']>0 for x in rows if x['id'] not in held))
        return h(pack(expected))
