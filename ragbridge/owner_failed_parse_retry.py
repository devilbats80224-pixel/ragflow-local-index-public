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

def _completion_value(j,*,task,previous_log,current_log,run_count,status,chunks,source_sha,proof_sha):
    """Pure structural validation; independent native proof is separate."""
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
    _need(j.maybe('parse_retry_not_sent') is None and dispatch['value']['send_intent_sha']==send['sha'] and
          task==p.task and previous_log==p.prior_log and _hex(current_log,32) and current_log!=previous_log and type(run_count) is int and run_count==p.prior_run+1 and status=='COMPLETED' and type(chunks) is int and chunks>0 and source_sha==j.event.new_sha and _hex(proof_sha,64))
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
