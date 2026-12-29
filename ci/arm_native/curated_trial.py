"""Synthetic hosted fixture adapter for the exact former scheduler modules.

No live owner identity, private receipt, real source, or external model is used.
"""
import base64
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import traceback
from threading import Event as ThreadEvent,Lock,Thread
from types import SimpleNamespace

from fixture_embedding import NAME,vector
from ragbridge.formal_owner import EmbeddingGate
from ragbridge.formal_model_pump import FormalRelayEpochBridge,model_pump
from ragbridge.relay_maintenance import attach_existing_relay
from ragbridge.owner_event_lifecycle import Authorization,EventJournal
from ragbridge.active_handoff_boundary import snapshot,recovery_classification
from ragbridge.bounded_curated_factory import reviewed_scope,_construct
from ragbridge.owner_cold_queue import PROBE_SOURCE as NAMED
from ragbridge.owner_queue_claim import PROBE_SOURCE as TASKS

_ORIGINAL=Path(__file__).resolve().parents[1]/'curated_original'
sys.path.append(str(_ORIGINAL))
from internal_event_catalog import EventCatalog,h,pack
from internal_event_owner_wiring import ExistingOwnerWiring


def require(ok,message):
    if not ok:raise RuntimeError(message)


@contextmanager
def fixture_relay(docker,owned,model,network,name,temp,sterile,netinfo):
    require(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted','isolated hosted runner required')
    docker_bin=shutil.which('docker',path=sterile['PATH'])
    prefix=[docker_bin,'--host','unix:///var/run/docker.sock']
    def observe():
        require(owned(model) and netinfo()['Internal'] is True,'isolated relay owner')
        fmt='{"id":{{json .Id}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}},"pid":{{json .State.Pid}},"streams":{"state":{{json .State.Status}},"open_stdin":{{json .Config.OpenStdin}},"stdin_once":{{json .Config.StdinOnce}},"tty":{{json .Config.Tty}},"attach_stdin":{{json .Config.AttachStdin}},"attach_stdout":{{json .Config.AttachStdout}}},"networks":{{json .NetworkSettings.Networks}}}'
        row=json.loads(docker('fixture original relay observe','inspect','-f',fmt,model))
        require(row['id']==model and set(row['networks'])=={network},'isolated relay exact identity')
        return row|{'instance':h(pack([row['started'],row['pid']]))}
    state=observe();gate=EmbeddingGate()
    # Incumbent baseline parse and exact retrieval fixture only. The original
    # per-event maintenance scope replaces this guard while the scheduler runs.
    def incumbent(payload):
        return payload.get('model')==NAME and type(payload.get('input')) is list and all(type(v) is str and len(v)<=32768 for v in payload['input'])
    bridge=FormalRelayEpochBridge(incumbent_guard=incumbent,gate=gate,incumbent_identity=state['instance'],observe_identity=lambda:observe()['instance'])
    active=[0]
    def native_embed(payload):
        active[0]+=1
        try:return {'model':NAME,'embeddings':[vector(x) for x in payload['input']]}
        finally:active[0]-=1
    with attach_existing_relay(directory=temp,label='fixture.original.scheduler.pump',docker_prefix=prefix,container_id=model,expected_instance=state['instance'],observe=observe,authorized=lambda:owned(model) and netinfo()['Internal'] is True,prior_client_disconnected=False,spawn=lambda *args,**kwargs:subprocess.Popen(*args,text=True,env=sterile,**kwargs)) as (child,live):
        thread=Thread(target=model_pump,args=(child,),kwargs={'bridge':bridge,'native_embed':native_embed},daemon=True)
        thread.start()
        try:yield SimpleNamespace(relay=child,bridge=bridge,gate=gate,_lock=Lock(),_running=False,_query=None,model_pending=lambda:active[0],live=live)
        finally:pass # attach_existing_relay closes only this fixture's own pump


def verify_cold_fallback(*,did,manifest,api,js,auth,require,expected_state,expected_physical):
    """Actual original ColdReadOnly branch, with the same synthetic stock account."""
    from internal_event_cold_runtime import ColdReadOnly
    graph={name:{'id':row['document'],'sha256':row['digest']} for name,row in manifest.items()}
    prefix='/api/v1/datasets/'+did
    native,_=js('fixture original cold native list','GET',prefix+'/documents?page=1&page_size=100',auth)
    def read_original(doc):return api('fixture original cold native original','GET',prefix+'/documents/'+doc,auth)[0]
    cold=ColdReadOnly(dataset=did,original=graph,journal_root=None,native_rows=native['docs'],read_original=read_original)
    receipt=cold.projection_receipt()
    require(receipt['state']==expected_state and receipt['physical']==expected_physical and cold.current_graph()==graph,'original cold projection exact')
    require(cold.write_guard() is False and cold.run_existing()=={'status':'readonly_no_standing_scope','native_writes':0},'original cold branch refuses writer without standing authority')
    ids=sorted(x['id'] for x in graph.values());by_id={v['id']:v['sha256'] for v in graph.values()}
    def call(request):
        args=request.get('params',{}).get('arguments',{})
        if set(args)!={'query','limit'}:return {'id':request['id'],'error':{'code':-32602}}
        data,_=js('fixture original cold citation','POST','/api/v1/retrieval',auth,{'question':args['query'],'dataset_ids':[did],'document_ids':ids,'page_size':16,'use_kg':False,'include_knowledge_compilation':False})
        hits=data['chunks'];require(all(x['document_id'] in by_id for x in hits),'original cold exact scope')
        result={'indexed_current_notes':22,'results':[{'sha256':by_id[x['document_id']]} for x in hits]}
        return {'id':request['id'],'result':{'content':[{'text':json.dumps(result)}]}}
    require(cold.verify_current(call),'original cold two actual native read-only witnesses')
    print('PASS: original ColdReadOnly no-authority fallback; original 22 scoped witnesses retained; state='+expected_state,flush=True)


def run_curated(*,mounted,did,principal,docs,manifest,retained,updates,api,js,auth,observe_app,stock_before,docker,model,temp,require,exact_transport):
    """Execute the exact prior scheduler on actual fixture stock, one event at a time."""
    def live():return mounted.live() is True and observe_app()==stock_before
    require(live(),'synthetic owner currently live')
    graph={k:{'id':v['document'],'sha256':v['digest']} for k,v in manifest.items()}
    curated=frozenset(graph)
    source=docs|updates
    identity=h(pack(stock_before));policy=h(b'synthetic test-only explicit 22-path authority')
    def read_policy(p,paths):
        return policy if p==principal and paths==curated and live() else None
    root=Path(temp)/'fixture-curated-journal';root.mkdir(mode=0o700)
    catalog=EventCatalog(did,graph)
    archive={v['document']:v['digest'] for v in retained.values()}
    require(len(archive)==52,'synthetic cold archive cardinality')
    # This is an explicitly synthetic cold-archive precondition, not a forged
    # production journal. Every physical byte and parsed row is checked below.
    catalog.archive=archive.copy()
    generation=catalog.generation
    cold={'catalog':catalog,'active':catalog.graph(),'state':'verified_readonly','stats':{'physical_count':52,'active_count':22,'verified_archive_count':52,'known_pending_count':0,'unknown_count':0}}
    def get(path):
        b,_=api('fixture actual stock GET','GET',path,auth);return b
    prefix='/api/v1/datasets/'+did
    def stock_run(which,path,method,body,mime,ids,write,valid):
        require(live() and path.startswith(prefix+'/'),'same fixture dataset')
        if write:
            require(which in ('upload','parse') and method=='POST' and valid() is True and callable(valid.before_dispatch),'original final native dispatch gate')
            require(path==prefix+('/documents' if which=='upload' else '/chunks'),'exact former normal dispatch route')
            body=base64.b64decode(body,validate=True) if which=='upload' else json.dumps(body,separators=(',',':')).encode()
        else:
            require(method=='GET' and which in ('list','original') and valid is None,'original readonly route')
        if write:print('Fixture original native dispatch requested: '+which,flush=True)
        try:
            if write:
                # The exact old envelope expects multipart base64 and JSON dict.
                original_body=base64.b64encode(body).decode() if which=='upload' else json.loads(body)
                raw=exact_transport(which,path,method,original_body,mime,ids,write,valid).stdout
            else:raw,_=api('fixture exact former '+which,method,path,auth,body,mime)
        except Exception as e:
            print('Fixture original stock '+which+' failed: '+type(e).__name__,flush=True);raise
        if write:print('Fixture original native dispatch accepted: '+which,flush=True)
        require(live(),'fixture owner remained live')
        return SimpleNamespace(returncode=0,stdout=raw)
    def probe_exec(code):
        require(code in (NAMED,TASKS) and live(),'exact original read-only NATS probe')
        try:return docker('fixture exact native queue probe','exec',model,'python','-c',code)
        except Exception as e:
            print('Fixture NATS probe failed: '+type(e).__name__,flush=True);raise
    def task_metadata(ids):
        require(live() and len(ids)<=32,'fixture same task scope')
        data,_=js('fixture native task metadata','GET','/api/v1/datasets/ingestion/tasks',auth,{'dataset_id':did})
        require(type(data) is list and len(data)<=64,'actual native task cardinality')
        require(all(r['dataset_id']==did and r['user_id']==principal['account'] for r in data),'actual native task owner')
        selected=[{k:r[k] for k in ('id','dataset_id','user_id','document_id','status')} for r in data if r.get('id') in ids]
        require({r['id'] for r in selected}==set(ids),'actual native task identifiers')
        return selected
    def authsha(event,obs,operation,doc):
        require(read_policy(principal,curated)==policy and event.path in curated and obs.identity==identity and obs.source_sha==h(source[event.path]) and event.dataset==did,'synthetic event identity scope')
        return h(pack([policy,event.key,identity,operation,doc]))
    def authorize(event,obs,decision):
        return Authorization(event.key,identity,decision.action,decision.native_id,authsha(event,obs,decision.action,decision.native_id))
    def verify_authority(event,obs,a):
        return authsha(event,obs,a.operation,a.native_id)
    def source_read(path):return source[path]
    def source_digests(paths):
        require(paths==curated,'exact 22 originals scope')
        return {p:h(source[p]) for p in paths}
    def scope_factory(raw,sha,name,question):
        # Only these isolated synthetic source and derived title strings.
        require(h(raw)==sha,'event source exact scope')
        text=raw.decode()
        def normalized(x):return ' '.join(x.replace('#',' ').split())
        allowed=[normalized(x) for x in (text,name,name.removesuffix('.md'),question,name+' '+text,name.removesuffix('.md')+' '+text,text+' '+name)]
        return lambda p:p.get('model')==NAME and all(any(normalized(x) in target for target in allowed) for x in p.get('input',[]))
    cache=set()
    def citations(proposed):
        ids=sorted(x['id'] for x in proposed.values());items={}
        require(len(ids)==22 and live(),'exact active citation allowlist')
        for path,row in proposed.items():
            raw=get(prefix+'/documents/'+row['id']);require(h(raw)==row['sha256'],'native original before citation')
            k=(row['id'],row['sha256'])
            if k not in cache:
                heading=next(z.lstrip('# ').strip() for z in raw.decode().splitlines() if z.startswith('#'))
                data,_=js('fixture native active citation','POST','/api/v1/retrieval',auth,{'question':heading,'dataset_ids':[did],'document_ids':ids,'page_size':16,'use_kg':False,'include_knowledge_compilation':False})
                chunks=data['chunks'];require(all(z['document_id'] in ids for z in chunks) and any(z['document_id']==row['id'] for z in chunks),'actual scoped original citation')
                cache.add(k)
            items[path]=row['sha256']
        return {'items':items,'proof_sha':h(pack(items))}
    # The original factory's standing scope excludes historically consumed eight.
    # These synthetic markers represent unchanged earlier revisions, never new scope.
    historical=frozenset((p,h(docs[p])) for p in sorted(curated)[:8])
    statuses=[];cancelled=ThreadEvent();clock_sample={'capture':False,'first':None,'steady':None}
    def original_clock():
        now=int(time.time())
        if clock_sample['capture'] and clock_sample['first'] is None:clock_sample['first']=now
        return now
    def record_status(x):
        status=x.get('status','unknown');statuses.append(status)
        if status=='embedding_scope_denied' and x.get('reason') in ('queue_observation_error','queue_scope','source_observation_error','source_projection'):
            print('Fixture guarded embedding denied: '+x['reason'],flush=True)
        if status in ('verified_active_event','no_change'):
            print('PASS: original scheduler status '+status+'; verified events='+str(len(catalog.chain)),flush=True)
        if status=='no_change' and len(catalog.chain)==6:
            clock_sample['steady']=(clock_sample['first'],wiring.scheduler.next_at);cancelled.set()
        if status.startswith(('hold_','not_sent_')) or status in ('held_terminal_path_other_sources_current','embedding_scope_denied'):
            print('Fixture original scheduler first hold: '+status+' '+str(x.get('error_type','')),flush=True);cancelled.set()
    scope=reviewed_scope(did,principal,graph,catalog.graph(),archive,historical,policy)
    wiring_inputs=dict(dataset=did,principal=principal,identity=identity,original_graph=graph,mounted=mounted,stock_run=stock_run,probe_exec=probe_exec,task_metadata=task_metadata,owner_live=live,observe_identity=lambda:identity if live() else '',source_read=source_read,source_digests=source_digests,standing_policy=policy,read_policy=read_policy,authorize_event=authorize,verify_authority=verify_authority,scope_factory=scope_factory,journal_for=lambda e:EventJournal(root,e),prior_scope_events=historical,citation_readback=citations,record_status=record_status,question=lambda e:source[e.path].decode().splitlines()[0].lstrip('# ').strip(),clock=original_clock,cold_result=cold)
    # Pure construction seam under real hosted test-only native stock identity;
    # this fixture never calls the production native authorization gate.
    wiring=_construct(scope,wiring_inputs)
    require(type(wiring) is ExistingOwnerWiring,'exact former scheduler constructed by bounded scope factory')
    print('PASS: bounded curated scope factory constructed exact original native wiring; synthetic authority only.',flush=True)
    def report_failure(label,callback):
        def checked(*args,**kwargs):
            try:
                out=callback(*args,**kwargs)
                if out is False:print('Fixture original callback refused: '+label,flush=True)
                return out
            except Exception as e:
                frames=traceback.extract_tb(e.__traceback__)
                location=next((f'{Path(f.filename).name}:{f.name}:{f.lineno}' for f in reversed(frames) if Path(f.filename).name.startswith('internal_event_') or Path(f.filename).parent.name=='ragbridge' or Path(f.filename).name=='curated_trial.py'),'outside reviewed fixture modules')
                print('Fixture original callback held: '+label+' '+type(e).__name__+' '+location,flush=True);raise
        return checked
    original_tick=wiring.scheduler.tick
    def trace_tick():
        clock_sample['capture']=True;clock_sample['first']=None
        try:return original_tick()
        finally:clock_sample['capture']=False
    wiring.scheduler.tick=trace_tick
    wiring.scheduler.step=report_failure('event_step',wiring.scheduler.step)
    wiring.scheduler.observe=report_failure('native_observation',wiring.scheduler.observe)
    wiring.executor.queue=report_failure('queue_scope',wiring.executor.queue)
    wiring.executor.parse_readback=report_failure('parse_readback',wiring.executor.parse_readback)
    wiring.scheduler.citations=report_failure('native_citation',wiring.scheduler.citations)
    wiring.scheduler.archive=report_failure('native_archive',wiring.scheduler.archive)
    prior_catalog=scope['archive_sha']
    require(prior_catalog==h(pack(archive)),'true parsed baseline 52 native originals verified inside bounded factory')
    prior_journal=snapshot(root)
    require(recovery_classification(prior_journal,root,prior_catalog,prior_catalog)=='candidate_preappend_unchanged','before native append journal/catalog boundary')
    print('PASS: exact former ExistingOwnerWiring admitted independently verified synthetic cold archive 52.',flush=True)
    # Prove the same scoped native transport's read route before its exact guarded writes.
    one=next(iter(graph.values()));raw=exact_transport('original',prefix+'/documents/'+one['id'],'GET',None,None,(one['id'],),False,None).stdout
    require(h(raw)==one['sha256'],'exact original scoped transport native readback')
    print('PASS: original byte-pinned scoped transport native read; writes use original run_guarded final permit.',flush=True)
    # Execute the original owner loop, not just a replacement tick loop.
    thread=Thread(target=wiring.run_existing,args=(cancelled,lambda:live(),lambda:live()),daemon=True)
    thread.start();thread.join(800)
    if thread.is_alive():cancelled.set();thread.join(10)
    require(not thread.is_alive() and statuses and statuses[-1]=='no_change','original scheduler outcome: '+str(statuses[-1] if statuses else 'no_status'))
    require(len(catalog.chain)==6 and len(catalog.archive)==58 and len(catalog.graph())==22,'six original scheduler verified promotions')
    require(sum(graph[k]!=catalog.graph()[k] for k in graph)==6 and all(catalog.graph()[k]['sha256']==h(source[k]) for k in graph),'exact changed paths')
    new_catalog=wiring.view.verify_archive(catalog.archive,require_parsed=True)
    require(new_catalog==h(pack(catalog.archive)),'58 exact retained native originals')
    require(recovery_classification(prior_journal,root,prior_catalog,new_catalog)=='preserve_and_reconcile','after native append must preserve journal and reconcile, never restore stale projection')
    print('PASS: actual isolated native 52→58 first-append boundary preserves original journal and new physical originals.',flush=True)
    current=catalog.graph()
    witness=(sorted(updates)[0],sorted(set(graph)-set(updates))[0])
    for path in witness:cache.discard((current[path]['id'],current[path]['sha256']))
    require(citations(current)['items']=={k:h(v) for k,v in source.items()},'promoted source exact citations and two fresh native witnesses')
    scheduled=clock_sample['steady'];require(scheduled is not None and scheduled[0] is not None and scheduled[1]==scheduled[0]+600 and wiring.scheduler.next_at==scheduled[1] and wiring.scheduler.tick()['status']=='not_due','exact original 600-second steady scheduling from same tick clock')
    print('PASS: exact former 600-second scheduler, six native gated normal dispatch promotions, 58 verified originals and 22 current search scope.',flush=True)
