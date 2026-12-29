"""Private source-only current-citation selector reconstructed from immutable per-event proof.
Old originals remain physically retained. No transport or actual file/write authority here."""
import hashlib,json,re
from ragbridge.owner_event_lifecycle import Event,EventJournal
from ragbridge.owner_failed_parse_retry import retry_completion_receipt
def h(x):return hashlib.sha256(x).hexdigest()
def pack(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def need(x):
    if not x:raise ValueError('event catalog held')
ID=re.compile('[a-f0-9]{32}\\Z');SHA=re.compile('[a-f0-9]{64}\\Z')
def append_attempt(journal,native):
    # If any retry state exists, the old failed parse can never prove this
    # native completion. Exact new same-task run receipt is mandatory.
    if any(journal.maybe('parse_retry_'+phase) is not None for phase in ('issued','permit','intent','send_intent','native_dispatch','not_sent','completed')):
        receipt=retry_completion_receipt(journal)['value']
        need((receipt['document'],receipt['source_sha'],receipt['status'],receipt['chunks'])==(native['new_id'],native['new_sha'],native['status'],native['chunk_count']))
        return receipt['send_intent_sha']
    need(journal.maybe('parse_not_sent') is None)
    return journal.read('parse_send_intent')['sha']
class EventCatalog:
    def __init__(self,dataset,original):
        need(ID.fullmatch(dataset) and type(original) is dict and len(original)==22 and len({x['id'] for x in original.values()})==22 and all(set(x)=={'id','sha256'} and ID.fullmatch(x['id']) and SHA.fullmatch(x['sha256']) for x in original.values()))
        self.dataset=dataset;self.original={p:x.copy() for p,x in original.items()};self.active={p:x.copy() for p,x in original.items()};self.archive={x['id']:x['sha256'] for x in original.values()};self.chain=[];self.versions={(p,x['sha256']):x['id'] for p,x in original.items()};self.generation=h(pack({'initial':self.active}))
    def graph(self):return {p:x.copy() for p,x in self.active.items()}
    def digest(self):return h(pack(self.active))
    def next_generation(self,event):return h(pack({'previous':self.generation,'event':event.key}))
    def read_only_items(self):return tuple(sorted(x['id'] for x in self.active.values()))
    def accept(self,event,journal,*,native_observation,citations,independent,verify_citations,verify_archive):
        """Only pure reviewed candidate result; verify every old/new physical original and exact active receipts.
        independent receives immutable event and native metadata, must return the exact native proof digest.
        """
        need(type(event) is Event and type(journal) is EventJournal and journal.event==event and event.dataset==self.dataset and event.path in self.active)
        old=self.active[event.path];need((event.generation is None or event.generation==self.generation) and old=={'id':event.old_id,'sha256':event.old_sha})
        proof=journal.read('upload_observation');new=proof['value']['native_id'];need(new not in self.archive and (event.path,event.new_sha) not in self.versions and new!=event.old_id and proof['value']['source_sha']==event.new_sha)
        need(set(native_observation)=={'dataset','old_id','old_sha','new_id','new_sha','status','chunk_count','proof_sha'} and native_observation['dataset']==self.dataset and (native_observation['old_id'],native_observation['old_sha'],native_observation['new_id'],native_observation['new_sha'])==(event.old_id,event.old_sha,new,event.new_sha) and native_observation['status']=='COMPLETED' and type(native_observation['chunk_count']) is int and native_observation['chunk_count']>0 and SHA.fullmatch(native_observation['proof_sha']))
        parse=append_attempt(journal,native_observation)
        need(independent(event,native_observation.copy())==native_observation['proof_sha'])
        archive=self.archive|{new:event.new_sha};archive_sha=h(pack(archive));need(verify_archive(archive.copy())==archive_sha)
        proposed=self.graph();proposed[event.path]={'id':new,'sha256':event.new_sha};ids={x['id'] for x in proposed.values()};need(len(ids)==22 and event.old_id not in ids)
        need(type(citations) is dict and set(citations)==set(proposed) and all(citations[p]==x['sha256'] for p,x in proposed.items()))
        citation_sha=h(pack(citations));need(verify_citations(proposed.copy(),citations.copy())==citation_sha)
        obj={'event':event.key,'mode':'append','previous_generation':self.generation,'next_generation':self.next_generation(event),'previous_graph':self.digest(),'next_graph':h(pack(proposed)),'native':native_observation.copy(),'active_citations':citation_sha,'archive':archive_sha,'parse_attempt':parse}
        prior=journal.maybe('citation')
        if prior is None:journal.record('citation',obj)
        else:need(prior['value']==obj)
        journal.record('complete',{'candidate':obj,'graph':proposed})
        self.active=proposed;self.archive=archive;self.versions[(event.path,event.new_sha)]=new;self.generation=obj['next_generation'];self.chain.append(event.key)
        return self.digest()
    def repair_promote(self,event,journal,repair,*,citations):
        from ragbridge.owner_terminal_repair import record_repair_completed,promote_repair
        need(type(event) is Event and journal.event==event and repair.event==event and repair.journal==journal and self.active[event.path]=={'id':event.old_id,'sha256':event.old_sha})
        issued=journal.read('terminal_repair_issued')['value'];o=issued['observation']
        need(o['generation']==self.generation and o['graph_sha']==self.digest() and issued['graph']==self.graph())
        saved=journal.maybe('terminal_repair_completed')
        if saved is None:
            c=repair.completion_evidence();record_repair_completed(journal,c,verify_native=repair.verify_completed)
        else:
            c=saved['value']['native'];need(repair.verify_completed(event,c)==c['proof_sha'] and journal.read('terminal_repair_completed')==saved)
        doc=c['document'];need(doc not in self.archive and (event.path,event.new_sha) not in self.versions and c['source_sha']==event.new_sha)
        proposed=self.graph();proposed[event.path]={'id':doc,'sha256':event.new_sha}
        archive=self.archive|{doc:event.new_sha};archive_sha=h(pack(archive))
        def witness():
            cited=citations(proposed.copy(),fresh_event=event)
            need(cited['items']=={p:x['sha256'] for p,x in proposed.items()} and cited['proof_sha']==h(pack(cited['items'])))
            need(repair.verify_repair_archive(archive.copy())==archive_sha)
            proof={'generation':self.generation,'next_generation':self.next_generation(event),'predecessor_graph_sha':self.digest(),'graph_sha':h(pack(proposed)),'citation_sha':cited['proof_sha'],'archive_sha':archive_sha}
            return proof|{'proof_sha':h(pack(proof))}
        proof=witness()
        receipt=promote_repair(journal,proof,verify_native=repair.verify_completed,verify_graph_citation_archive=lambda e,g,p:p['proof_sha'] if e==event and g==proposed and p==witness() else None)
        need(receipt['value']['graph']==proposed and receipt['value']['proof']==proof)
        self.active=proposed;self.archive=archive;self.versions[(event.path,event.new_sha)]=doc;self.generation=proof['next_generation'];self.chain.append(event.key)
        return self.digest()
    def repair_restore(self,event,journal,repair,*,citations):
        from ragbridge.owner_terminal_repair import reconstruct_repair
        need(journal.event==event and repair.event==event and self.active[event.path]=={'id':event.old_id,'sha256':event.old_sha})
        r=journal.read('terminal_repair_promoted');c=journal.read('terminal_repair_completed')['value']['native'];doc=c['document']
        need(doc not in self.archive and (event.path,event.new_sha) not in self.versions)
        archive=self.archive|{doc:event.new_sha}
        def prove(e,g,p):
            cited=citations(g,fresh_event=e)
            need(cited['items']=={k:z['sha256'] for k,z in g.items()} and cited['proof_sha']==p['citation_sha'] and repair.verify_repair_archive(archive.copy())==p['archive_sha'] and h(pack({k:z for k,z in p.items() if k!='proof_sha'}))==p['proof_sha'])
            return p['proof_sha']
        result=reconstruct_repair(journal,self.graph(),generation=self.generation,verify_native=repair.verify_completed,verify_graph_citation_archive=prove)
        need(result['graph']==r['value']['graph'] and result['archive_sha']==h(pack(archive)))
        self.active=result['graph'];self.archive=archive;self.versions[(event.path,event.new_sha)]=doc;self.generation=result['generation'];self.chain.append(event.key)
        return self.digest()
    def reuse(self,event,journal,*,native_observation,citations,independent,verify_citations,verify_archive,authorization_sha):
        need(type(event) is Event and event.generation==self.generation and journal.event==event and event.dataset==self.dataset and self.active[event.path]=={'id':event.old_id,'sha256':event.old_sha} and SHA.fullmatch(authorization_sha))
        doc=self.versions[(event.path,event.new_sha)];need(doc!=event.old_id and doc in self.archive)
        need(native_observation['dataset']==self.dataset and native_observation['old_id']==event.old_id and native_observation['old_sha']==event.old_sha and native_observation['new_id']==doc and native_observation['new_sha']==event.new_sha and native_observation['status']=='COMPLETED' and native_observation['chunk_count']>0 and independent(event,native_observation.copy())==native_observation['proof_sha'])
        archive_sha=h(pack(self.archive));need(verify_archive(self.archive.copy())==archive_sha)
        proposed=self.graph();proposed[event.path]={'id':doc,'sha256':event.new_sha};need(len({x['id'] for x in proposed.values()})==22 and {p:x['sha256'] for p,x in proposed.items()}==citations)
        citation_sha=h(pack(citations));need(verify_citations(proposed.copy(),citations.copy())==citation_sha)
        identity=journal.maybe('event_identity')
        from dataclasses import asdict
        if identity is None:journal.record('event_identity',asdict(event))
        else:need(identity['value']==asdict(event))
        receipt=journal.record('reuse_authority',{'authorization_sha':authorization_sha,'native_id':doc,'source_sha':event.new_sha})
        obj={'event':event.key,'mode':'reuse','previous_generation':self.generation,'next_generation':self.next_generation(event),'previous_graph':self.digest(),'next_graph':h(pack(proposed)),'native':native_observation.copy(),'active_citations':citation_sha,'archive':archive_sha,'reuse_authority':receipt}
        journal.record('citation',obj);journal.record('complete',{'candidate':obj,'graph':proposed})
        self.active=proposed;self.generation=obj['next_generation'];self.chain.append(event.key)
        return self.digest()
    def rebuild(self,events,*,native_verify,citation_verify,archive_verify):
        """Read-only cold restore; exact ordered immutable completion proofs only."""
        for event,journal in events:
            need(type(event) is Event and type(journal) is EventJournal and journal.event==event and event.path in self.active and self.active[event.path]=={'id':event.old_id,'sha256':event.old_sha})
            raw=journal.read('complete')['value'];citation=journal.read('citation')['value'];need(raw['candidate']==citation and citation['previous_graph']==self.digest() and citation['previous_generation']==self.generation and citation['next_generation']==self.next_generation(event) and citation['event']==event.key)
            graph=raw['graph'];new=citation['native']['new_id'];want=self.graph();want[event.path]={'id':new,'sha256':event.new_sha}
            if citation['mode']=='append':
                archive=self.archive|{new:event.new_sha};need(new not in self.archive and (event.path,event.new_sha) not in self.versions and citation['parse_attempt']==append_attempt(journal,citation['native']));self.versions[(event.path,event.new_sha)]=new
            elif citation['mode']=='reuse':
                archive=self.archive.copy();need(self.versions[(event.path,event.new_sha)]==new and citation['reuse_authority']==journal.read('reuse_authority')['sha'])
            else:raise ValueError('unknown event mode')
            need(citation['archive']==h(pack(archive)) and archive_verify(archive.copy())==citation['archive'] and graph==want and citation['next_graph']==h(pack(want)) and native_verify(event,citation['native'])==citation['native']['proof_sha'] and citation_verify(want,citation['active_citations']) is True)
            self.active=graph;self.archive=archive;self.generation=citation['next_generation'];self.chain.append(event.key)
        return self.digest()

def cold_restore(dataset,original,journal_root,*,native_rows,read_original,citation_verify,allocated_bytes=None,retry_pending=None,terminal_candidate=None,verify_quarantined=None,not_sent_candidate=None,repair_candidate=None,verify_repair_pending=None,verify_repair_native=None,verify_repair_promotion=None,verify_repair_failure=None):
    """Reconstruct current 22 from immutable receipts, reject unknowable physical extras.
    No source file changes, selector writes or authorization. Caller may keep held
    logical reader upon unknown extras, but cannot start any writer.
    """
    catalog=EventCatalog(dataset,original)
    rows={x['id']:x for x in native_rows};need(len(rows)==len(native_rows) and all(ID.fullmatch(doc) for doc in rows))
    original_bytes={}
    def original_sha(doc):
        if doc not in original_bytes:
            body=read_original(doc);need(type(body) is bytes);original_bytes[doc]=body
        return h(original_bytes[doc])
    def subset_archive(archive):
        need(set(archive)<=set(rows) and all(original_sha(doc)==sha and rows[doc]['ingestion_status']=='COMPLETED' and rows[doc]['chunk_count']>0 for doc,sha in archive.items()))
        return h(pack(archive))
    subset_archive(catalog.archive)
    events=() if journal_root is None else EventJournal.discover(journal_root);pending=[];complete=[]
    for e in events:
        need(e.dataset==dataset and e.path in original)
        j=EventJournal(journal_root,e)
        if j.maybe('complete') or j.maybe('terminal_repair_promoted'):complete.append((e,j))
        else:pending.append((e,j))
    def native_verify(e,n):
        need(n['dataset']==dataset and (n['old_id'],n['old_sha'])==(e.old_id,e.old_sha) and n['new_sha']==e.new_sha and original_sha(n['old_id'])==e.old_sha and original_sha(n['new_id'])==e.new_sha and rows[n['new_id']]['ingestion_status']=='COMPLETED' and rows[n['new_id']]['chunk_count']>0)
        return n['proof_sha']
    while complete:
        def previous(j):
            if j.maybe('terminal_repair_promoted'):
                need(j.maybe('complete') is None)
                return j.read('terminal_repair_promoted')['value']['proof']['generation']
            return j.read('complete')['value']['candidate']['previous_generation']
        next_records=[(e,j) for e,j in complete if previous(j)==catalog.generation]
        need(len(next_records)==1)
        e,j=next_records[0]
        if j.maybe('terminal_repair_promoted'):
            from ragbridge.owner_terminal_repair import reconstruct_repair
            need(callable(verify_repair_native) and callable(verify_repair_promotion))
            c=j.read('terminal_repair_completed')['value']['native'];doc=c['document']
            need(doc not in catalog.archive and (e.path,e.new_sha) not in catalog.versions and original_sha(doc)==e.new_sha and original_sha(e.old_id)==e.old_sha)
            archive=catalog.archive|{doc:e.new_sha}
            def prove(e,g,p):
                need(subset_archive(archive)==p['archive_sha'] and citation_verify(g,p['citation_sha']) is True)
                return verify_repair_promotion(e,g,p)
            result=reconstruct_repair(j,catalog.graph(),generation=catalog.generation,verify_native=verify_repair_native,verify_graph_citation_archive=prove)
            need(result['archive_sha']==h(pack(archive)))
            catalog.active=result['graph'];catalog.archive=archive;catalog.versions[(e.path,e.new_sha)]=doc;catalog.generation=result['generation'];catalog.chain.append(e.key)
        else:catalog.rebuild([(e,j)],native_verify=native_verify,citation_verify=citation_verify,archive_verify=subset_archive)
        complete.remove((e,j))
    extras=set(rows)-set(catalog.archive);recognized=set();ambiguous=False;safe_pending=0;pending_identity=None;quarantined={};quarantined_events=[]
    from ragbridge.owner_failed_parse_retry import terminal_retry_quarantine_receipt,partition_terminal_physical
    remaining=[];repair_pending_count=0
    for e,j in pending:
        receipt=j.maybe('parse_retry_quarantined')
        if receipt is None:remaining.append((e,j));continue
        q=terminal_retry_quarantine_receipt(j);need(callable(verify_quarantined) and q==receipt)
        f=q['value']['failure'];doc=f['document']
        if j.maybe('terminal_repair_failed') is not None:
            from ragbridge.owner_terminal_repair import repair_failed_receipt
            failure=repair_failed_receipt(j);need(callable(verify_repair_failure) and doc in extras and doc not in quarantined and rows[doc]['name']==e.native_name and rows[doc]['ingestion_status']=='FAILED' and rows[doc]['chunk_count']==0 and original_sha(doc)==e.new_sha and catalog.graph()[e.path]=={'id':e.old_id,'sha256':e.old_sha} and verify_repair_failure(e,j,failure,catalog.graph(),catalog.generation)==failure['sha'])
            quarantined[doc]=e.new_sha;quarantined_events.append(e)
            continue
        if j.maybe('terminal_repair_issued') is not None:
            need(type(repair_candidate) is Event and repair_candidate==e and callable(verify_repair_pending) and verify_repair_pending(e,j,rows[doc],catalog.graph(),catalog.generation) is True and doc in extras and catalog.graph()[e.path]=={'id':e.old_id,'sha256':e.old_sha} and rows[doc]['name']==e.native_name and original_sha(doc)==e.new_sha)
            # Recognized repair pending; no ordinary upload/parse eligibility.
            recognized.add(doc);safe_pending+=1;pending_identity=e;repair_pending_count+=1
            continue
        need(doc in extras and doc not in quarantined and catalog.graph()[e.path]=={'id':e.old_id,'sha256':e.old_sha} and rows[doc].get('name')==e.native_name and rows[doc]['ingestion_status']=='FAILED' and rows[doc]['chunk_count']==0 and original_sha(doc)==e.new_sha and verify_quarantined(e,q)==q['sha'])
        quarantined[doc]=e.new_sha;quarantined_events.append(e)
    pending=remaining;extras-=set(quarantined);known_not_sent=0
    for e,j in pending:
        matches=[doc for doc in extras if rows[doc].get('name')==e.native_name]
        if not matches:
            # Explicit same event never-sent marker (actual cross-owner
            # absence and approval proof follows before publication).
            if type(not_sent_candidate) is Event and not_sent_candidate==e and j.prior()=='upload_intent' and j.maybe('upload_not_sent') is not None and j.maybe('upload_native_dispatch') is None and j.maybe('recovery_upload_issued') is None:
                v=j.read('upload_not_sent')['value'];need(v['native_dispatch_sha'] is None and v['native_send_invoked'] is False and v['reason']=='binding_changed' and catalog.graph()[e.path]=={'id':e.old_id,'sha256':e.old_sha})
                known_not_sent+=1;safe_pending+=1;pending_identity=e;continue
            ambiguous=True;continue
        if len(matches)!=1:ambiguous=True;continue
        try:j.native_upload_attempt()
        except (OSError,ValueError,TypeError,KeyError):ambiguous=True;continue
        doc=matches[0]
        if original_sha(doc)!=e.new_sha:ambiguous=True;continue
        recognized.add(doc)
        prior=j.prior();status=rows[doc]['ingestion_status']
        explicit_failed=(type(retry_pending) is Event and retry_pending==e and prior=='parse_intent' and status=='FAILED' and type(rows[doc]['chunk_count']) is int and rows[doc]['chunk_count']==0 and j.maybe('parse_retry_issued') is None and j.maybe('parse_retry_native_dispatch') is None and j.maybe('parse_not_sent') is None and j.read('upload_observation')['value']['native_id']==doc)
        explicit_terminal=(type(terminal_candidate) is Event and terminal_candidate==e and prior=='parse_intent' and status=='FAILED' and type(rows[doc]['chunk_count']) is int and rows[doc]['chunk_count']==0 and j.maybe('parse_retry_issued') is not None and j.maybe('parse_retry_native_dispatch') is not None and j.maybe('parse_retry_not_sent') is None and j.maybe('parse_retry_completed') is None and j.read('upload_observation')['value']['native_id']==doc)
        if prior=='upload_intent' and status in ('UNSTART','COMPLETED') or prior=='parse_intent' and status=='COMPLETED' or explicit_failed or explicit_terminal:
            safe_pending+=1;pending_identity=e
        else:ambiguous=True
    unknown=extras-recognized
    # Unknown rows are deliberately not fetched, cited, deleted, or used as a new source.
    held=bool(unknown or ambiguous or safe_pending!=len(pending)+repair_pending_count or safe_pending>1)
    active=catalog.graph();need(len(active)==22 and citation_verify(active,h(pack({p:x['sha256'] for p,x in active.items()}))) is True)
    stats={'physical_count':len(rows),'active_count':22,'verified_archive_count':len(catalog.archive),'known_pending_count':len(recognized),'known_quarantined_count':len(quarantined),'known_not_sent_count':known_not_sent,'unknown_count':len(unknown),'verified_source_bytes':sum(len(x) for x in original_bytes.values())}
    if allocated_bytes is not None:
        need(type(allocated_bytes) is int and allocated_bytes>=0);stats['actual_allocated_bytes']=allocated_bytes
    return {'catalog':catalog,'active':active,'state':'held_readonly' if held else 'verified_readonly_pending' if pending or repair_pending_count else 'verified_readonly','writer_allowed':False,'stats':stats,'pending_event':pending_identity if not held and safe_pending==1 else None,'quarantined':quarantined,'quarantined_events':tuple(quarantined_events)}
