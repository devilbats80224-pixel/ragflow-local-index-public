"""One exact failed native task continuation; no credentials or transport.

Only the stock no-delete documents/parse route is eligible. Existing native
upload and failed parse ancestry are immutable; a new numbered native run must
retain the same task and document, and verify completion before active citation.
"""
from dataclasses import dataclass,asdict
import hashlib,json,re
from ragbridge.owner_event_lifecycle import Event,EventJournal

def _need(x):
    if not x:raise ValueError('failed same-row parse retry held')
def _hex(x,n):return type(x) is str and re.fullmatch('[0-9a-f]{'+str(n)+'}',x) is not None
def _digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()

@dataclass(frozen=True)
class FailedParseObservation:
    event_key:str
    identity:str
    dataset:str
    old_id:str
    old_sha:str
    document:str
    source_sha:str
    task:str
    log:str
    run_count:int
    failed_event:int
    failed_event_sha:str
    status:str
    chunk_count:int
    index_rows:int
    queue_empty:bool
    reason:str
    prior_dispatch:str
    @property
    def digest(self):return _digest(asdict(self))

@dataclass(frozen=True)
class RetryAuthorization:
    event_key:str
    identity:str
    document:str
    task:str
    prior_log:str
    observation_sha:str
    correction_sha:str
    policy_sha:str
    authority_sha:str

@dataclass(frozen=True)
class RetryPermit:
    event_key:str
    identity:str
    document:str
    task:str
    prior_log:str
    prior_run:int
    observation_sha:str
    correction_sha:str
    authority_sha:str
    expires:int
    minimum_budget:int

def _ancestry(j,o,*,reread=False):
    e=j.event
    _need(type(j) is EventJournal and type(o) is FailedParseObservation and j.prior() in (('parse_intent','verified') if reread else ('parse_intent',)))
    _need((o.event_key,o.dataset,o.old_id,o.old_sha,o.source_sha)==(e.key,e.dataset,e.old_id,e.old_sha,e.new_sha) and o.document!=e.old_id)
    _need(all(_hex(x,32) for x in (o.document,o.task,o.log)) and all(_hex(x,64) for x in (o.identity,o.failed_event_sha,o.prior_dispatch)))
    _need(type(o.run_count) is int and o.run_count>0 and type(o.failed_event) is int and o.failed_event>0 and
          o.status=='FAILED' and type(o.chunk_count) is int and o.chunk_count==0 and type(o.index_rows) is int and o.index_rows==0 and o.queue_empty is True and o.reason=='input_scope')
    _need(j.read('event_identity')['value']==asdict(e) and (reread or j.maybe('complete') is None and j.maybe('citation') is None))
    upload=j.read('upload_observation')['value']
    _need(upload['native_id']==o.document and upload['source_sha']==e.new_sha and _hex(upload['native_proof_sha'],64))
    for key in ('upload','parse'):
        issued=j.read(key+'_issued');permit=j.read(key+'_permit');intent=j.read(key+'_intent');sent=j.read(key+'_send_intent');claim=j.read(key+'_dispatch_claim');dispatch=j.read(key+'_native_dispatch')
        p=permit['value']['permit'];a=issued['value']['authorization'];doc=None if key=='upload' else o.document
        _need(j.maybe(key+'_not_sent') is None and issued['value']['permit']==p and
              (p['event_key'],p['identity'],p['operation'],p['native_id'])==(e.key,upload['identity'],key,doc) and
              (a['event_key'],a['identity'],a['operation'],a['native_id'])==(e.key,upload['identity'],key,doc) and _hex(a['authority_sha'],64))
        _need(permit['value']['issued_sha']==issued['sha']==intent['value']['issued_sha'] and
              intent['value']['permit_sha']==permit['sha']==sent['value']['permit_sha']==dispatch['value']['permit_sha']==claim['value']['permit_sha'] and
              sent['value']['intent_sha']==intent['sha']==dispatch['value']['intent_sha']==claim['value']['intent_sha'] and
              dispatch['value']['send_intent_sha']==sent['sha'] and sent['value']['dispatch_claim']==claim['sha'] and
              dispatch['value']['minimum_budget']==sent['value']['minimum_budget'])
        if key=='upload':_need((upload['intent_sha'],upload['send_sha'],upload['native_dispatch_sha'])==(intent['sha'],sent['sha'],dispatch['sha']))
        else:_need(dispatch['sha']==o.prior_dispatch)
    return True

def _actual(j,observe,verify_native):
    o=observe();_ancestry(j,o);_need(verify_native(j.event,o)==o.digest);return o

def _auth(e,o,a):
    return (type(a) is RetryAuthorization and (a.event_key,a.identity,a.document,a.task,a.prior_log,a.observation_sha)==
            (e.key,o.identity,o.document,o.task,o.log,o.digest) and all(_hex(x,64) for x in (a.correction_sha,a.policy_sha,a.authority_sha)))

def issue_retry(j,*,observe,verify_native,authorize,now,max_seconds,min_budget):
    _need(type(j) is EventJournal and type(max_seconds) is int and type(min_budget) is int and 1<=min_budget<=max_seconds<=300 and j.maybe('parse_retry_issued') is None)
    o=_actual(j,observe,verify_native);a=authorize(j.event,o);_need(_auth(j.event,o,a))
    t=now();_need(type(t) is int)
    p=RetryPermit(j.event.key,o.identity,o.document,o.task,o.log,o.run_count,o.digest,a.correction_sha,a.authority_sha,t+max_seconds,min_budget)
    j.record('parse_retry_issued',{'permit':asdict(p),'observation':asdict(o),'authorization':asdict(a)})
    return p

def _issued(p,j):
    _need(type(p) is RetryPermit and type(j) is EventJournal and p.event_key==j.event.key)
    issued=j.read('parse_retry_issued');x=issued['value']
    _need(x['permit']==asdict(p));o=FailedParseObservation(**x['observation']);a=RetryAuthorization(**x['authorization'])
    _need(_auth(j.event,o,a) and p.observation_sha==o.digest and p.identity==o.identity and p.document==o.document and p.task==o.task and p.prior_log==o.log and p.prior_run==o.run_count and p.correction_sha==a.correction_sha and p.authority_sha==a.authority_sha and type(p.expires) is int and type(p.minimum_budget) is int and 1<=p.minimum_budget<=300)
    return issued,o,a

def _fresh(p,j,o,a,observe,verify_native,verify_authority,now):
    current=_actual(j,observe,verify_native)
    _need(current==o and verify_authority(j.event,current,a)==p.authority_sha)
    t=now();_need(type(t) is int);return p.expires-t

def prepare_retry(p,j,*,observe,verify_native,verify_authority,now):
    issued,o,a=_issued(p,j)
    _need(_fresh(p,j,o,a,observe,verify_native,verify_authority,now)>=p.minimum_budget)
    permit=j.record('parse_retry_permit',{'permit':asdict(p),'issued_sha':issued['sha']})
    intent=j.record('parse_retry_intent',{'permit_sha':permit,'issued_sha':issued['sha'],'prior_dispatch':o.prior_dispatch})
    claim=j.record('parse_retry_dispatch_claim',{'permit_sha':permit,'intent_sha':intent})
    marker=j.record('parse_retry_send_intent',{'permit_sha':permit,'intent_sha':intent,'dispatch_claim':claim,'minimum_budget':p.minimum_budget})
    return marker

def retry_request(p,e):
    _need(type(p) is RetryPermit and type(e) is Event and p.event_key==e.key and _hex(p.document,32) and p.document!=e.old_id)
    return '/api/v1/datasets/'+e.dataset+'/documents/parse',{'document_ids':[p.document]}

def final_retry_guard(p,j,*,marker,observe,verify_native,verify_authority,now):
    """Invoke after pinned transport/argv checks immediately before subprocess."""
    try:
        issued,o,a=_issued(p,j);sent=j.read('parse_retry_send_intent');permit=j.read('parse_retry_permit');intent=j.read('parse_retry_intent');claim=j.read('parse_retry_dispatch_claim')
        _need(marker==sent['sha'] and sent['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim['sha'],'minimum_budget':p.minimum_budget} and permit['value']=={'permit':asdict(p),'issued_sha':issued['sha']} and intent['value']=={'permit_sha':permit['sha'],'issued_sha':issued['sha'],'prior_dispatch':o.prior_dispatch} and claim['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha']})
        if j.maybe('parse_retry_native_dispatch') or j.maybe('parse_retry_not_sent'):return False
        transport=j.record('parse_retry_transport_claim',{'send_intent_sha':marker,'dispatch_claim':claim['sha']})
    except (AssertionError,OSError,ValueError,KeyError,TypeError):return False
    def held(reason,remaining=None,dispatch=None):
        try:j.record('parse_retry_not_sent',{'send_intent_sha':marker,'reason':reason,'remaining':remaining,'native_dispatch_sha':dispatch,'native_send_invoked':False})
        except (OSError,ValueError):pass
        return False
    try:remaining=_fresh(p,j,o,a,observe,verify_native,verify_authority,now)
    except (AssertionError,OSError,ValueError,RuntimeError,TypeError,KeyError):return held('binding_changed')
    if remaining<p.minimum_budget:return held('insufficient_budget',remaining)
    try:dispatch=j.record('parse_retry_native_dispatch',{'send_intent_sha':marker,'permit_sha':permit['sha'],'intent_sha':intent['sha'],'prior_dispatch':o.prior_dispatch,'minimum_budget':p.minimum_budget,'transport_claim':transport})
    except (OSError,ValueError):return False
    try:t=now()
    except (AssertionError,OSError,ValueError,RuntimeError,TypeError,KeyError):return held('clock_invalid',dispatch=dispatch)
    if type(t) is not int or t<p.expires-remaining:return held('clock_invalid',dispatch=dispatch)
    remaining=p.expires-t
    if remaining<p.minimum_budget:return held('insufficient_budget',remaining,dispatch)
    return True

def _retry_chain(j):
    """Pure full original and retry ancestry, no completion inference."""
    issued=j.read('parse_retry_issued');p=RetryPermit(**issued['value']['permit']);_issued(p,j)
    send=j.read('parse_retry_send_intent');dispatch=j.read('parse_retry_native_dispatch')
    permit=j.read('parse_retry_permit');intent=j.read('parse_retry_intent');claim=j.read('parse_retry_dispatch_claim');transport=j.read('parse_retry_transport_claim')
    obs=FailedParseObservation(**issued['value']['observation']);_ancestry(j,obs,reread=True)
    _need(permit['value']=={'permit':asdict(p),'issued_sha':issued['sha']} and
          intent['value']=={'permit_sha':permit['sha'],'issued_sha':issued['sha'],'prior_dispatch':obs.prior_dispatch} and
          claim['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha']} and
          send['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim['sha'],'minimum_budget':p.minimum_budget} and
          transport['value']=={'send_intent_sha':send['sha'],'dispatch_claim':claim['sha']} and
          dispatch['value']=={'send_intent_sha':send['sha'],'permit_sha':permit['sha'],'intent_sha':intent['sha'],'prior_dispatch':obs.prior_dispatch,'minimum_budget':p.minimum_budget,'transport_claim':transport['sha']} and
          j.read('parse_native_dispatch')['sha']==obs.prior_dispatch)
    _need(j.maybe('parse_retry_not_sent') is None and dispatch['value']['send_intent_sha']==send['sha'])
    return p,obs,send,dispatch

def _completion_value(j,*,task,previous_log,current_log,run_count,status,chunks,source_sha,proof_sha):
    p,obs,send,dispatch=_retry_chain(j)
    _need(j.maybe('parse_retry_quarantined') is None and task==p.task and previous_log==p.prior_log and _hex(current_log,32) and current_log!=previous_log and type(run_count) is int and run_count==p.prior_run+1 and status=='COMPLETED' and type(chunks) is int and chunks>0 and source_sha==j.event.new_sha and _hex(proof_sha,64))
    result={'task':task,'document':p.document,'previous_log':previous_log,'current_log':current_log,'run_count':run_count,'status':status,'chunks':chunks,'source_sha':source_sha,'proof_sha':proof_sha,'send_intent_sha':send['sha'],'native_dispatch_sha':dispatch['sha']}
    return result

def completed_retry_attempt(j,*,task,previous_log,current_log,run_count,status,chunks,source_sha,independent,proof_sha):
    result=_completion_value(j,task=task,previous_log=previous_log,current_log=current_log,run_count=run_count,status=status,chunks=chunks,source_sha=source_sha,proof_sha=proof_sha)
    _need(independent(j.event,result.copy())==proof_sha)
    prior=j.maybe('parse_retry_completed')
    if prior is None:j.record('parse_retry_completed',result)
    else:_need(prior['value']==result)
    return result['send_intent_sha']

def retry_completion_receipt(j):
    """Read only exact durable retry completion and full historical ancestry."""
    receipt=j.read('parse_retry_completed');x=receipt['value']
    expected=_completion_value(j,**{k:x[k] for k in ('task','previous_log','current_log','run_count','status','chunks','source_sha','proof_sha')})
    _need(x==expected)
    return receipt

def _terminal_value(j,failure,graph):
    """Retained failed bytes are not a verified archive or an active revision."""
    p,old,send,dispatch=_retry_chain(j);e=j.event
    _need(j.prior()=='parse_intent' and j.maybe('complete') is None and j.maybe('citation') is None and j.maybe('parse_retry_completed') is None)
    keys={'dataset','document','source_sha','task','previous_log','previous_run','previous_event','previous_event_sha','current_log','current_run','current_event','current_event_sha','status','chunks','index_rows','queue_empty','terminal','principal_sha','proof_sha'}
    _need(type(failure) is dict and set(failure)==keys)
    f=failure
    _need((f['dataset'],f['document'],f['source_sha'],f['task'],f['previous_log'],f['previous_run'],f['previous_event'],f['previous_event_sha'])==(e.dataset,p.document,e.new_sha,p.task,p.prior_log,p.prior_run,old.failed_event,old.failed_event_sha))
    _need(type(f['previous_run']) is int and type(f['previous_event']) is int and type(f['current_run']) is int and f['current_run']==p.prior_run+1 and type(f['current_event']) is int and f['current_event']>old.failed_event and _hex(f['current_log'],32) and f['current_log']!=p.prior_log and all(_hex(f[k],64) for k in ('current_event_sha','principal_sha','proof_sha')))
    _need(f['status']=='FAILED' and type(f['chunks']) is int and f['chunks']==0 and type(f['index_rows']) is int and f['index_rows']==0 and f['queue_empty'] is True and f['terminal'] is True)
    _need(type(graph) is dict and len(graph)==22 and all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and _hex(v['id'],32) and _hex(v['sha256'],64) for k,v in graph.items()) and graph.get(e.path)=={'id':e.old_id,'sha256':e.old_sha} and len({v['id'] for v in graph.values()})==22 and p.document not in {v['id'] for v in graph.values()})
    return {'failure':f.copy(),'predecessor_graph':{k:v.copy() for k,v in graph.items()},'predecessor_graph_sha':_digest(graph),'send_intent_sha':send['sha'],'native_dispatch_sha':dispatch['sha']}

def record_terminal_retry_failure(j,failure,graph,*,verify_native,verify_graph):
    """Exclusive local evidence, no native write or new permit.

    The independent verifier must read exact original and failed source bytes,
    both native run logs and task, native indexed count, queue, and principal;
    graph verifier must check every active source and actual citations.
    """
    v=_terminal_value(j,failure,graph)
    _need(verify_native(j.event,failure.copy())==failure['proof_sha'] and verify_graph(j.event,{k:z.copy() for k,z in graph.items()}) is True)
    _need(_terminal_value(j,failure,graph)==v and verify_native(j.event,failure.copy())==failure['proof_sha'])
    prior=j.maybe('parse_retry_quarantined')
    if prior is None:j.record('parse_retry_quarantined',v)
    else:_need(prior['value']==v)
    return terminal_retry_quarantine_receipt(j)

def terminal_retry_quarantine_receipt(j):
    """Structural reread only; actual native and active graph proof is separate."""
    receipt=j.read('parse_retry_quarantined');v=receipt['value']
    _need(v==_terminal_value(j,v['failure'],v['predecessor_graph']))
    return receipt

def partition_terminal_physical(*,dataset,graph,archive,journals,rows,source_sha,verify_terminal,pending_event=None,pending_journal=None):
    """Exact cold/admission physical union: completed archive, verified inactive
    terminal rows, and at most one distinct current event row. No mutation.
    The provided terminal verifier is responsible for actual current same
    principal, both run logs, native status/index/queue and immutable receipt.
    """
    _need(_hex(dataset,32) and type(graph) is dict and len(graph)==22 and type(archive) is dict and 22<=len(archive)<=400 and all(_hex(k,32) and _hex(v,64) for k,v in archive.items()))
    _need(all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and archive.get(v['id'])==v['sha256'] for k,v in graph.items()) and len({v['id'] for v in graph.values()})==22)
    _need(type(rows) in (list,tuple) and len(rows)<=400 and all(type(r) is dict and _hex(r.get('id'),32) and type(r.get('chunk_count')) is int and r['chunk_count']>=0 for r in rows))
    listing={r['id']:r for r in rows};_need(len(listing)==len(rows) and set(archive)<=set(listing))
    _need(all(listing[doc]['ingestion_status']=='COMPLETED' and listing[doc]['chunk_count']>0 and source_sha(doc)==sha for doc,sha in archive.items()))
    _need(type(journals) in (list,tuple) and len(journals)<=22 and all(type(j) is EventJournal and j.event.dataset==dataset for j in journals))
    held={};paths=set();events=set()
    for j in journals:
        e=j.event;receipt=terminal_retry_quarantine_receipt(j);f=receipt['value']['failure'];doc=f['document']
        _need(e.key not in events and e.path not in paths and e.path in graph and graph[e.path]=={'id':e.old_id,'sha256':e.old_sha} and doc not in archive and doc not in held and doc in listing)
        row=listing[doc]
        _need(row.get('name')==e.native_name and row['ingestion_status']=='FAILED' and row['chunk_count']==0 and source_sha(doc)==e.new_sha and verify_terminal(e,receipt)==receipt['sha'])
        events.add(e.key);paths.add(e.path);held[doc]=e.new_sha
    extra=set(listing)-set(archive)-set(held)
    if pending_event is None:_need(not extra and pending_journal is None)
    else:
        _need(type(pending_event) is Event and pending_event.dataset==dataset and pending_event.path not in paths and pending_event.path in graph and graph[pending_event.path]=={'id':pending_event.old_id,'sha256':pending_event.old_sha} and len(extra)<=1)
        if extra:
            _need(type(pending_journal) is EventJournal and pending_journal.event==pending_event)
            pending_journal.native_upload_attempt()
            known=pending_journal.maybe('upload_observation')
            for doc in extra:
                row=listing[doc];_need(row.get('name')==pending_event.native_name and source_sha(doc)==pending_event.new_sha and row['ingestion_status'] in ('UNSTART','RUNNING','COMPLETED','FAILED') and (known is None or (known['value']['native_id'],known['value']['source_sha'])==(doc,pending_event.new_sha)))
        elif pending_journal is not None:_need(type(pending_journal) is EventJournal and pending_journal.event==pending_event)
    return {'quarantined':held,'extra':tuple(sorted(extra))}

def terminal_queue_projection(*,dataset,graph,archive,journal,receipt,event,rows,joined):
    """Project only one exact independently verified inactive terminal row.

    Caller verifies retained native source/log/index independently at each
    queue-empty admission and cold reconstruction. On every queue poll, this
    function rechecks durable receipt, actual full row identity/status and
    joined current task provenance before unmodified stock queue predicates.
    Never filters a generic FAILED row or rewrites native metadata.
    """
    _need(type(journal) is EventJournal and receipt==terminal_retry_quarantine_receipt(journal) and _hex(dataset,32) and journal.event.dataset==dataset and type(event) is Event and event.dataset==dataset and event.path!=journal.event.path)
    f=receipt['value']['failure'];held=f['document']
    _need(type(graph) is dict and len(graph)==22 and type(archive) is dict and 22<=len(archive)<=400 and all(_hex(k,32) and _hex(v,64) for k,v in archive.items()) and all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and archive.get(v['id'])==v['sha256'] for k,v in graph.items()) and len({v['id'] for v in graph.values()})==22)
    _need(graph.get(journal.event.path)=={'id':journal.event.old_id,'sha256':journal.event.old_sha} and graph.get(event.path)=={'id':event.old_id,'sha256':event.old_sha} and held not in archive)
    _need(type(rows) in (list,tuple) and len(rows)<=400 and all(type(r) is dict and _hex(r.get('id'),32) and type(r.get('chunk_count')) is int and r['chunk_count']>=0 for r in rows))
    by={r['id']:r for r in rows};_need(len(by)==len(rows) and set(archive)|{held}<=set(by))
    inactive=by[held];_need(inactive.get('name')==journal.event.native_name and inactive['ingestion_status']=='FAILED' and inactive['chunk_count']==0 and all(by[k]['ingestion_status']=='COMPLETED' and by[k]['chunk_count']>0 for k in archive))
    extra=set(by)-set(archive)-{held};_need(len(extra)<=1)
    for doc in extra:
        row=by[doc];_need(row.get('name')==event.native_name and row['ingestion_status'] in ('UNSTART','SCHEDULED','RUNNING','COMPLETED','FAILED'))
    _need(type(joined) is dict and set(joined)=={'messages','consumers','tasks','read_only'} and joined['read_only'] is True and type(joined['consumers']) is int and joined['consumers']==1 and type(joined['tasks']) is list and type(joined['messages']) is int and joined['messages']==len(joined['tasks'])<=32)
    seen=set()
    for task in joined['tasks']:
        _need(type(task) is dict and set(task)=={'document','dataset','task'} and task['dataset']==dataset and task['document'] in extra and _hex(task['task'],32) and task['task']!=f['task'] and task['task'] not in seen)
        seen.add(task['task'])
    return [row.copy() for row in rows if row['id']!=held]

def terminal_postcommit_queue_projection(*,dataset,graph,archive,journal,receipt,completed,complete_receipt,current_identity,rows,joined):
    """The completed-event READ-ONLY check, never an admission or parse gate.

    The ordinary queue projection must retain the old active row during an
    in-flight event. After durable completion, reconstruct precisely that
    predecessor using the immutable completed event and verify the sole
    substitution. Only the independently quarantined row can be excluded.
    A caller must separately observe actual source bodies/owner and named queue.
    """
    _need(type(completed) is EventJournal and completed.prior()=='verified' and complete_receipt==completed.read('complete') and _hex(current_identity,64))
    event=completed.event
    _need(type(event) is Event and event.dataset==dataset and type(journal) is EventJournal and event.path!=journal.event.path)
    c=completed.read('citation')['value'];value=complete_receipt['value']
    _need(type(value) is dict and set(value)=={'candidate','graph'} and value['candidate']==c and value['graph']==graph and type(c) is dict and set(c)=={'event','mode','previous_generation','next_generation','previous_graph','next_graph','native','active_citations','archive','parse_attempt'})
    _need(c['event']==event.key and c['mode']=='append' and event.generation is not None and c['previous_generation']==event.generation and c['next_generation']==_digest({'previous':event.generation,'event':event.key}))
    native=c['native'];_need(type(native) is dict and set(native)=={'dataset','old_id','old_sha','new_id','new_sha','status','chunk_count','proof_sha'})
    doc=native['new_id']
    _need((native['dataset'],native['old_id'],native['old_sha'],native['new_sha'])==(dataset,event.old_id,event.old_sha,event.new_sha) and doc!=event.old_id and _hex(doc,32) and native['status']=='COMPLETED' and type(native['chunk_count']) is int and native['chunk_count']>0 and native['proof_sha']==_digest({'event':event.key,'identity':current_identity,'native':{'dataset':dataset,'document':doc,'source_sha':event.new_sha,'status':'COMPLETED','chunk_count':native['chunk_count']},'old_sha':event.old_sha}))
    _need(type(graph) is dict and len(graph)==22 and all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and _hex(v['id'],32) and _hex(v['sha256'],64) for k,v in graph.items()) and graph.get(event.path)=={'id':doc,'sha256':event.new_sha} and len({x['id'] for x in graph.values()})==22 and event.old_id not in {x['id'] for x in graph.values()})
    _need(type(archive) is dict and archive.get(event.old_id)==event.old_sha and archive.get(doc)==event.new_sha and c['archive']==_digest(archive) and c['next_graph']==_digest(graph) and c['active_citations']==_digest({p:x['sha256'] for p,x in graph.items()}))
    prior={p:x.copy() for p,x in graph.items()};prior[event.path]={'id':event.old_id,'sha256':event.old_sha}
    _need(c['previous_graph']==_digest(prior))
    # Require exact actual upload and ordinary parse dispatch ancestry. A retry
    # completion is a separate, explicitly verified route, not this helper.
    _need(completed.read('event_identity')['value']==asdict(event) and not any(completed.maybe('parse_retry_'+phase) is not None for phase in ('issued','permit','intent','dispatch_claim','send_intent','native_dispatch','not_sent','completed')) and completed.maybe('parse_not_sent') is None)
    upload=completed.read('upload_observation')['value'];actual=completed.native_upload_attempt()
    _need(upload['native_id']==doc and upload['source_sha']==event.new_sha and upload['identity']==actual['identity']==current_identity and _hex(upload['native_proof_sha'],64) and all(upload[k]==actual[k] for k in ('intent_sha','send_sha','native_dispatch_sha')))
    issued=completed.read('parse_issued');permit=completed.read('parse_permit');intent=completed.read('parse_intent');send=completed.read('parse_send_intent');dispatch=completed.read('parse_native_dispatch');claim=completed.read('parse_dispatch_claim')
    p=permit['value']['permit'];a=issued['value']['authorization']
    _need(issued['value']['permit']==p and (p['event_key'],p['identity'],p['operation'],p['native_id'])==(event.key,current_identity,'parse',doc) and (a['event_key'],a['identity'],a['operation'],a['native_id'])==(event.key,current_identity,'parse',doc) and _hex(a['authority_sha'],64))
    _need(permit['value']['issued_sha']==issued['sha'] and intent['value']=={'permit_sha':permit['sha'],'issued_sha':issued['sha']} and claim['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha']} and send['value']=={'permit_sha':permit['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim['sha'],'minimum_budget':send['value']['minimum_budget']} and dispatch['value']=={'intent_sha':intent['sha'],'send_intent_sha':send['sha'],'permit_sha':permit['sha'],'minimum_budget':send['value']['minimum_budget']} and c['parse_attempt']==send['sha'])
    # Exact postcommit physical union: no pending new row or task at all.
    _need(type(joined) is dict and joined=={'messages':0,'consumers':1,'tasks':[],'read_only':True} and type(joined['messages']) is int and type(joined['consumers']) is int)
    _need(type(rows) in (list,tuple) and all(type(x) is dict for x in rows))
    matches=[x for x in rows if x.get('id')==doc];_need(len(matches)==1 and matches[0].get('name')==event.native_name and matches[0].get('ingestion_status')=='COMPLETED' and type(matches[0].get('chunk_count')) is int and matches[0]['chunk_count']==native['chunk_count'])
    projected=terminal_queue_projection(dataset=dataset,graph=prior,archive=archive,journal=journal,receipt=receipt,event=event,rows=rows,joined=joined)
    _need({x['id'] for x in projected}==set(archive) and len(projected)==len(archive) and completed.read('complete')==complete_receipt and completed.read('citation')['value']==c)
    return projected



@dataclass(frozen=True, init=False)
class TerminalArchiveBinding:
    """Identity-only fence for a terminal witness during one archive check.

    This value is not a native proof or a receipt. Callers still execute the
    complete terminal/body/queue proof independently for each invocation.
    """
    _witness:object
    _receipt_digest:str

    def __init__(self,witness,receipt):
        _need(witness is not None and type(receipt) is dict and _hex(receipt.get('sha'),64))
        object.__setattr__(self,'_witness',witness)
        object.__setattr__(self,'_receipt_digest',_digest(receipt))

    def require(self,attached):
        _need(type(attached) is tuple and len(attached)==2
              and attached[0] is self._witness
              and type(attached[1]) is dict and _digest(attached[1])==self._receipt_digest)
