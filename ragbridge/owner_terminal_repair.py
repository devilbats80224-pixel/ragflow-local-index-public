"""One separately reviewed repair of an immutable, quarantined native parse.
No upload, delete, new event identity, or reuse of a consumed retry.
"""
from dataclasses import dataclass,asdict
from .owner_event_lifecycle import Event,EventJournal
from .owner_failed_parse_retry import terminal_retry_quarantine_receipt,_need,_hex,_digest

def _graph(graph,e):
    _need(type(graph)is dict and len(graph)==22 and all(type(k)is str and type(v)is dict and set(v)=={'id','sha256'} and _hex(v['id'],32) and _hex(v['sha256'],64) for k,v in graph.items()) and len({v['id'] for v in graph.values()})==22 and graph.get(e.path)=={'id':e.old_id,'sha256':e.old_sha})
    return {k:v.copy() for k,v in graph.items()}

@dataclass(frozen=True)
class RepairObservation:
    identity:str
    principal_sha:str
    generation:str
    graph_sha:str
    quarantine_sha:str
    document:str
    task:str
    prior_log:str
    prior_run:int
    prior_event:int
    prior_event_sha:str
    source_sha:str
    status:str
    chunks:int
    index_rows:int
    queue_empty:bool
    proof_sha:str

@dataclass(frozen=True)
class RepairAuthority:
    observation_sha:str
    policy_sha:str
    correction_sha:str
    historical_payload_sha:str
    corrected_witness_sha:str
    authority_sha:str

@dataclass(frozen=True)
class RepairPermit:
    event_key:str
    observation_sha:str
    authority_sha:str
    issued_at:int
    expires:int
    minimum_budget:int

def _shape(j,o,graph):
    _need(type(j)is EventJournal and type(o)is RepairObservation)
    receipt=terminal_retry_quarantine_receipt(j);f=receipt['value']['failure'];g=_graph(graph,j.event)
    _need(all(_hex(x,64) for x in (o.identity,o.principal_sha,o.generation,o.graph_sha,o.quarantine_sha,o.source_sha,o.prior_event_sha,o.proof_sha)) and o.graph_sha==_digest(g) and o.quarantine_sha==receipt['sha'])
    _need((o.principal_sha,o.document,o.task,o.prior_log,o.prior_run,o.prior_event,o.prior_event_sha,o.source_sha)==(f['principal_sha'],f['document'],f['task'],f['current_log'],f['current_run'],f['current_event'],f['current_event_sha'],j.event.new_sha))
    _need(type(o.prior_run)is int and type(o.prior_event)is int and o.document not in {v['id'] for v in g.values()} and o.status=='FAILED' and type(o.chunks)is int and o.chunks==0 and type(o.index_rows)is int and o.index_rows==0 and o.queue_empty is True)
    return g

def _observe(j,observe,verify_native,verify_graph):
    o,graph=observe();g=_shape(j,o,graph)
    _need(verify_native(j.event,o)==o.proof_sha and verify_graph(j.event,o,g) is True)
    return o,g

def _authority(o,a):
    _need(type(a)is RepairAuthority and a.observation_sha==_digest(asdict(o)) and all(_hex(x,64) for x in (a.policy_sha,a.correction_sha,a.historical_payload_sha,a.corrected_witness_sha,a.authority_sha)))

def issue_repair(j,*,observe,verify_native,verify_graph,authorize,now,max_seconds=300,min_budget=60):
    _need(type(j)is EventJournal and j.maybe('terminal_repair_issued') is None and type(max_seconds)is int and type(min_budget)is int and 1<=min_budget<=max_seconds<=300)
    o,g=_observe(j,observe,verify_native,verify_graph);a=authorize(j.event,o,g);_authority(o,a)
    t=now();_need(type(t)is int)
    p=RepairPermit(j.event.key,a.observation_sha,a.authority_sha,t,t+max_seconds,min_budget)
    j.record('terminal_repair_issued',{'permit':asdict(p),'observation':asdict(o),'graph':g,'authority':asdict(a)})
    return p

def _issued(j,p):
    _need(type(p)is RepairPermit and p.event_key==j.event.key)
    r=j.read('terminal_repair_issued');v=r['value'];_need(v['permit']==asdict(p))
    o=RepairObservation(**v['observation']);a=RepairAuthority(**v['authority']);g=_shape(j,o,v['graph']);_authority(o,a)
    _need((p.observation_sha,p.authority_sha)==(a.observation_sha,a.authority_sha) and type(p.issued_at)is int and type(p.expires)is int and type(p.minimum_budget)is int and 1<=p.minimum_budget<=p.expires-p.issued_at<=300)
    return r,o,g,a

def _fresh(j,p,o,g,a,observe,verify_native,verify_graph,verify_authority,now):
    current,graph=_observe(j,observe,verify_native,verify_graph)
    _need(current==o and graph==g and verify_authority(j.event,current,graph,a)==a.authority_sha)
    t=now();_need(type(t)is int and p.issued_at<=t<=p.expires)
    return p.expires-t

def prepare_repair(j,p,*,observe,verify_native,verify_graph,verify_authority,now):
    r,o,g,a=_issued(j,p)
    _need(_fresh(j,p,o,g,a,observe,verify_native,verify_graph,verify_authority,now)>=p.minimum_budget)
    permit=j.record('terminal_repair_permit',{'issued_sha':r['sha'],'permit':asdict(p)})
    intent=j.record('terminal_repair_intent',{'permit_sha':permit,'quarantine_sha':o.quarantine_sha,'graph_sha':o.graph_sha})
    claim=j.record('terminal_repair_claim',{'intent_sha':intent,'permit_sha':permit})
    return j.record('terminal_repair_send',{'intent_sha':intent,'permit_sha':permit,'claim_sha':claim,'minimum_budget':p.minimum_budget})

def repair_request(j,p):
    _,o,_,_=_issued(j,p)
    return '/api/v1/datasets/'+j.event.dataset+'/documents/parse',{'document_ids':[o.document]}

def _send(j,p):
    r,o,g,a=_issued(j,p);permit=j.read('terminal_repair_permit');intent=j.read('terminal_repair_intent');claim=j.read('terminal_repair_claim');send=j.read('terminal_repair_send')
    _need(permit['value']=={'issued_sha':r['sha'],'permit':asdict(p)} and intent['value']=={'permit_sha':permit['sha'],'quarantine_sha':o.quarantine_sha,'graph_sha':o.graph_sha} and claim['value']=={'intent_sha':intent['sha'],'permit_sha':permit['sha']} and send['value']=={'intent_sha':intent['sha'],'permit_sha':permit['sha'],'claim_sha':claim['sha'],'minimum_budget':p.minimum_budget})
    return o,g,a,send

def final_repair_guard(j,p,*,marker,observe,verify_native,verify_graph,verify_authority,now):
    try:
        o,g,a,send=_send(j,p);_need(marker==send['sha'] and j.maybe('terminal_repair_dispatch') is None and j.maybe('terminal_repair_not_sent') is None)
        transport=j.record('terminal_repair_transport',{'send_sha':marker})
    except (ValueError,OSError,AssertionError,KeyError,TypeError):return False
    def not_sent(reason,dispatch=None):
        try:j.record('terminal_repair_not_sent',{'send_sha':marker,'reason':reason,'dispatch_sha':dispatch,'native_send_invoked':False})
        except (ValueError,OSError):pass
        return False
    try:remaining=_fresh(j,p,o,g,a,observe,verify_native,verify_graph,verify_authority,now)
    except (ValueError,OSError,AssertionError,KeyError,TypeError,RuntimeError):return not_sent('binding_changed')
    if remaining<p.minimum_budget:return not_sent('insufficient_budget')
    try:dispatch=j.record('terminal_repair_dispatch',{'send_sha':marker,'transport_sha':transport,'minimum_budget':p.minimum_budget})
    except (ValueError,OSError):return False
    try:t=now()
    except (ValueError,OSError,AssertionError,KeyError,TypeError,RuntimeError):return not_sent('clock_invalid',dispatch)
    if type(t)is not int or t<p.expires-remaining:return not_sent('clock_invalid',dispatch)
    if p.expires-t<p.minimum_budget:return not_sent('insufficient_budget',dispatch)
    return True

def _dispatched(j):
    p=RepairPermit(**j.read('terminal_repair_issued')['value']['permit'])
    o,g,a,send=_send(j,p);transport=j.read('terminal_repair_transport');dispatch=j.read('terminal_repair_dispatch')
    _need(j.maybe('terminal_repair_not_sent') is None and transport['value']=={'send_sha':send['sha']} and dispatch['value']=={'send_sha':send['sha'],'transport_sha':transport['sha'],'minimum_budget':p.minimum_budget})
    return o,g,a,dispatch

def validate_repair_pending_readback(j,evidence,*,verify_native):
    """One narrowly recognized same-owner UNSTART/RUNNING race.

    This is a *read-only* pending result after the existing durable dispatch;
    it never issues a permit, sends a request, allows embedding input, marks
    completion or changes the historical journal. Other queue/status shapes
    stay ambiguous. The independent native verifier authenticates the exact
    current owner/source/task, historical logs and archive inventory.
    """
    _need(type(j)is EventJournal and callable(verify_native) and type(evidence)is dict)
    o,g,a,dispatch=_dispatched(j);e=j.event
    _need(all(j.maybe('terminal_repair_'+phase)is None for phase in ('completed','promoted','failed','not_sent')))
    z=evidence
    _need(set(z)=={'identity','principal','generation','graph_sha','dispatch_sha','source_sha','rows','archive','task','index_rows','history','current','named','joined'})
    _need((z['identity'],z['generation'],z['graph_sha'],z['dispatch_sha'],z['source_sha'])==(o.identity,o.generation,o.graph_sha,dispatch['sha'],e.new_sha))
    principal=z['principal']
    _need(type(principal)is dict and set(principal)=={'account','tenant','dataset','owner','permission','existing_only'} and _hex(principal['account'],32) and _hex(principal['tenant'],32) and principal['dataset']==e.dataset and principal['owner']is True and principal['permission']=='me' and principal['existing_only']is True and _digest(principal)==o.principal_sha)
    _need(type(z['index_rows'])is int and z['index_rows']==0 and z['task']=={'id':o.task,'dataset_id':e.dataset,'user_id':principal['account'],'document_id':o.document,'status':'RUNNING'})
    q=terminal_retry_quarantine_receipt(j)['value']['failure']
    history=[{'log':q[k+'_log'],'run':q[k+'_run'],'event':q[k+'_event'],'event_sha':q[k+'_event_sha'],'status':'FAILED'} for k in ('previous','current')]
    _need(z['history']==history and all(type(x['run'])is int and type(x['event'])is int for x in z['history']))
    current=z['current']
    _need(type(current)is dict and set(current)=={'log','run','event','event_sha','terminal'} and _hex(current['log'],32) and current['log'] not in (q['previous_log'],q['current_log']) and type(current['run'])is int and current['run']==o.prior_run+1 and type(current['event'])is int and current['event']>o.prior_event and _hex(current['event_sha'],64) and current['event_sha'] not in (q['previous_event_sha'],q['current_event_sha']) and current['terminal']is False)
    archive=z['archive'];rows=z['rows']
    _need(type(archive)is dict and o.document not in archive and all(_hex(k,32) and _hex(v,64) for k,v in archive.items()) and all(archive.get(row['id'])==row['sha256'] for row in g.values()))
    _need(type(rows)is list and len(rows)==len(archive)+1 and all(type(x)is dict and set(x)=={'id','name','ingestion_status','chunk_count'} and _hex(x['id'],32) and type(x['name'])is str and type(x['chunk_count'])is int for x in rows) and {x['id'] for x in rows}==set(archive)|{o.document})
    _need(all(x['ingestion_status']=='COMPLETED' and x['chunk_count']>0 for x in rows if x['id']!=o.document))
    row=next(x for x in rows if x['id']==o.document)
    _need(row=={'id':o.document,'name':e.native_name,'ingestion_status':'UNSTART','chunk_count':0})
    # Require one actual already-owned in-flight message and its exact named
    # consumer. Do not project or fabricate a RUNNING document state, and do
    # not change the ordinary model/queue permission checks.
    from .owner_cold_queue import STREAM,CONSUMER
    named=z['named'];joined=z['joined']
    expected_consumer={'name':CONSUMER,'filter_subject':'tasks.>','ack_policy':'explicit','pending':0,'ack_pending':1}
    expected_stream={'name':STREAM,'config':{'name':STREAM,'subjects':['tasks.>'],'retention':'workqueue','storage':'file'},'messages':1,'consumer_count':1,'consumers':[expected_consumer]}
    _need(type(named)is dict and named=={'streams':1,'consumers':1,'messages':1,'details':[expected_stream],'read_only':True} and named['read_only']is True and all(type(named[k])is int for k in ('streams','consumers','messages')) and type(named['details'][0]['messages'])is int and type(named['details'][0]['consumer_count'])is int and all(type(named['details'][0]['consumers'][0][k])is int for k in ('pending','ack_pending')))
    _need(type(joined)is dict and joined=={'messages':1,'consumers':1,'tasks':[{'task':o.task,'document':o.document,'dataset':e.dataset}],'read_only':True} and joined['read_only']is True and type(joined['messages'])is int and type(joined['consumers'])is int)
    digest=_digest(z)
    _need(verify_native(e,z)==digest and _digest(z)==digest and _dispatched(j)==(o,g,a,dispatch) and all(j.maybe('terminal_repair_'+phase)is None for phase in ('completed','promoted','failed','not_sent')))
    return {'status':'await_native_parse','native_writes':0}

def _outcome(j,completed,*,status):
    o,g,a,dispatch=_dispatched(j)
    keys={'identity','readback_identity','principal_sha','document','task','previous_log','previous_event','previous_event_sha','current_log','current_event','current_event_sha','run_count','source_sha','status','chunks','index_rows','queue_empty','proof_sha'}
    _need(type(completed)is dict and set(completed)==keys)
    c=completed;_need(_hex(c['readback_identity'],64));historical=terminal_retry_quarantine_receipt(j)['value']['failure']
    _need(c['current_log'] not in (historical['previous_log'],historical['current_log']) and c['current_event_sha'] not in (historical['previous_event_sha'],historical['current_event_sha']))
    _need((c['identity'],c['principal_sha'],c['document'],c['task'],c['previous_log'],c['previous_event'],c['previous_event_sha'],c['source_sha'])==(o.identity,o.principal_sha,o.document,o.task,o.prior_log,o.prior_event,o.prior_event_sha,o.source_sha) and type(c['previous_event'])is int and type(c['current_event'])is int and c['current_event']>o.prior_event and _hex(c['current_event_sha'],64) and _hex(c['current_log'],32) and c['current_log']!=o.prior_log and type(c['run_count'])is int and c['run_count']==o.prior_run+1 and c['status']==status and type(c['chunks'])is int and type(c['index_rows'])is int and ((status=='COMPLETED' and c['chunks']>0 and c['index_rows']>0) or (status=='FAILED' and c['chunks']==0 and c['index_rows']==0)) and c['queue_empty'] is True and _hex(c['proof_sha'],64))
    return {'native':c.copy(),'dispatch_sha':dispatch['sha'],'generation':o.generation,'predecessor_graph_sha':o.graph_sha}

def _completion(j,completed):
    _need(j.maybe('terminal_repair_failed') is None)
    return _outcome(j,completed,status='COMPLETED')

def record_repair_failed(j,failed,*,verify_native):
    _need(j.maybe('terminal_repair_completed') is None and j.maybe('terminal_repair_promoted') is None)
    v=_outcome(j,failed,status='FAILED');_need(verify_native(j.event,failed.copy())==failed['proof_sha'] and _outcome(j,failed,status='FAILED')==v)
    prior=j.maybe('terminal_repair_failed')
    if prior is None:j.record('terminal_repair_failed',v)
    else:_need(prior['value']==v)
    return repair_failed_receipt(j)

def repair_failed_receipt(j):
    _need(j.maybe('terminal_repair_completed') is None and j.maybe('terminal_repair_promoted') is None)
    r=j.read('terminal_repair_failed');v=r['value']
    _need(v==_outcome(j,v['native'],status='FAILED'))
    return r

def record_repair_completed(j,completed,*,verify_native):
    v=_completion(j,completed);_need(verify_native(j.event,completed.copy())==completed['proof_sha'] and _completion(j,completed)==v)
    prior=j.maybe('terminal_repair_completed')
    if prior is None:j.record('terminal_repair_completed',v)
    else:_need(prior['value']==v)
    return j.read('terminal_repair_completed')

def _promotion(j,proof):
    receipt=j.read('terminal_repair_completed');c=receipt['value']['native'];o,g,a,dispatch=_dispatched(j)
    _need(receipt['value']==_completion(j,c) and type(proof)is dict and set(proof)=={'generation','next_generation','predecessor_graph_sha','graph_sha','citation_sha','archive_sha','proof_sha'} and all(_hex(v,64) for v in proof.values()))
    successor={k:v.copy() for k,v in g.items()};successor[j.event.path]={'id':o.document,'sha256':o.source_sha}
    _need((proof['generation'],proof['next_generation'],proof['predecessor_graph_sha'],proof['graph_sha'])==(o.generation,_digest({'previous':o.generation,'event':j.event.key}),o.graph_sha,_digest(successor)))
    return {'completed_sha':receipt['sha'],'proof':proof.copy(),'graph':successor}

def promote_repair(j,proof,*,verify_native,verify_graph_citation_archive):
    v=_promotion(j,proof);c=j.read('terminal_repair_completed')['value']['native']
    _need(verify_native(j.event,c.copy())==c['proof_sha'] and verify_graph_citation_archive(j.event,{k:x.copy() for k,x in v['graph'].items()},proof.copy())==proof['proof_sha'] and _promotion(j,proof)==v)
    old=j.maybe('terminal_repair_promoted')
    if old is None:j.record('terminal_repair_promoted',v)
    else:_need(old['value']==v)
    return j.read('terminal_repair_promoted')

def reconstruct_repair(j,predecessor,*,generation,verify_native,verify_graph_citation_archive):
    """Cold graph replay only. Must be placed at recorded current generation,
    never replace an unrelated later graph or consume the ordinary retry again.
    """
    r=j.read('terminal_repair_promoted');v=r['value'];_need(v==_promotion(j,v['proof']))
    _,g,_,_=_dispatched(j);_need(predecessor==g and _digest(predecessor)==v['proof']['predecessor_graph_sha'] and generation==v['proof']['generation'])
    c=j.read('terminal_repair_completed')['value']['native']
    _need(verify_native(j.event,c.copy())==c['proof_sha'] and verify_graph_citation_archive(j.event,{k:x.copy() for k,x in v['graph'].items()},v['proof'].copy())==v['proof']['proof_sha'] and _promotion(j,v['proof'])==v)
    return {'graph':v['graph'],'generation':v['proof']['next_generation'],'archive_sha':v['proof']['archive_sha']}
