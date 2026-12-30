"""Actual scheduler and private immutable EventJournal; synthetic native fixture only."""
import sys,unittest,tempfile,threading,os
from pathlib import Path
from types import SimpleNamespace
from contextlib import contextmanager
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ci/curated_original'))
from internal_event_scheduler import CuratedScheduler
from internal_event_catalog import EventCatalog,h,pack
from internal_event_native_boundary import SameOwnerEventBoundary
from internal_event_relay import SameRelayEventExecutor
from ragbridge.owner_event_lifecycle import StepCoordinator,EventJournal,Observation,Authorization

class OnDemandTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=os.environ.get("RAGFLOW_TEST_TMP"));self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name).resolve();self.path.chmod(0o700)
        self.dataset='a'*32;self.identity='b'*64;self.authority='c'*64
        self.graph={f'fixture{i}.md':{'id':f'{i:032x}','sha256':'d'*64} for i in range(1,23)}
        self.catalog=EventCatalog(self.dataset,self.graph)
        self.catalog.archive.update({f'{i:032x}':'e'*64 for i in range(23,53)})
        self.digests={k:v['sha256'] for k,v in self.graph.items()}
        self.receipt='f'*64;self.cancel=threading.Event();self.native=[];self.status=[]
        self.archive=lambda rows:h(pack(rows));self.citations=lambda rows:{'items':{p:r['sha256'] for p,r in rows.items()},'proof_sha':h(pack({p:r['sha256'] for p,r in rows.items()}))}
        gate=object();mount=SimpleNamespace(gate=gate,bridge=SimpleNamespace(_gate=gate),relay=SimpleNamespace(stdin=object(),stdout=object()))
        boundary=SameOwnerEventBoundary(dataset=self.dataset,curated=frozenset(self.graph),principal={'dataset':self.dataset,'owner':True,'permission':'me','existing_only':True},identity=self.identity,standing_authority=self.authority,observe_identity=lambda:self.identity,observe_authority=lambda *_:self.authority)
        executor=SameRelayEventExecutor(mounted=mount,boundary=boundary,stock_run=lambda *args:self.fail('native transport not authorized in fixture'),queue_guard=lambda *args:False,scope_factory=lambda *args:None,source_read=lambda *_:b'',clock=lambda:1)
        self.s=CuratedScheduler(dataset=self.dataset,curated=frozenset(self.graph),catalog=self.catalog,executor=executor,coordinator=StepCoordinator(),read_digests=lambda _:self.digests.copy(),standing_authority=self.authority,read_authority=lambda _:self.authority,historic_attempts=frozenset(),journal_for=lambda e:EventJournal(self.path,e),observe=lambda e:Observation(self.dataset,self.identity,e.new_sha,e.old_sha,True,()),authorize=lambda *args:self.fail('no fresh native permit'),verify_authority=lambda *args:None,verify_upload=lambda *args:None,read_native_proof=lambda *args:None,native_citations=self.citations,archive_proof=self.archive,record_status=self.status.append,question=lambda _:None,publish_active=lambda _:self.catalog.digest())
    @contextmanager
    def claim(self,plan):
        # Synthetic independent durable one-time claim; no production provider.
        path=self.path/('fixture-claim-'+plan.digest)
        try:
            with open(path,'xb') as f:f.write(plan.digest.encode());f.flush();os.fsync(f.fileno())
        except FileExistsError:
            yield None;return
        yield SimpleNamespace(valid=lambda q:q==plan and path.read_bytes()==plan.digest.encode())
    def plan(self):
        return self.s.plan_on_demand(self.digests,self.receipt,max_seconds=3)
    def execute(self,plan=None,**kw):
        args=dict(cancelled=self.cancel,ready=lambda:True,resource_guard=lambda:True,approved=lambda p:True,claim=self.claim,max_seconds=3)
        args.update(kw)
        return self.s.run_on_demand_owner(plan or self.plan(),**args)
    def test_no_change_is_read_back_and_terminates_once(self):
        p=self.plan();result=self.execute(p)
        self.assertEqual(result['status'],'verified_no_change');self.assertEqual(result['remaining'],0);self.assertEqual(result['native_writes'],0);self.assertEqual(result['physical'],52)
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_claim')
    def test_missing_and_changed_after_seal_refuse_before_dispatch(self):
        p=self.plan();self.digests.pop('fixture1.md')
        self.assertIsNone(self.plan());self.assertEqual(self.execute(p)['status'],'hold_on_demand_stale')
        self.assertEqual(self.native,[])
    def test_unapproved_and_interrupted_existing_journal_never_resend(self):
        self.digests['fixture1.md']='1'*64;p=self.plan()
        self.assertEqual(self.execute(p,approved=lambda _:False)['status'],'hold_on_demand_authority')
        from ragbridge.owner_event_lifecycle import curated_diff
        event=curated_diff(self.dataset,self.catalog.graph(),self.digests,self.s.curated,generation=self.catalog.generation)['events'][0]
        j=EventJournal(self.path,event);before=j.record('upload_intent',{'synthetic':'possibly_sent'})
        result=self.execute(p)
        self.assertEqual(result['status'],'hold_ambiguous');self.assertEqual(j.read('upload_intent')['sha'],before)
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_claim')
    def test_historical_hold_is_not_zero_change(self):
        self.digests['fixture1.md']='1'*64;self.s.historic.add(('fixture1.md','2'*64))
        result=self.execute();self.assertEqual(result['status'],'partial_history_hold');self.assertEqual(result['remaining'],1);self.assertEqual(result['native_writes'],0)
    def test_seven_dynamic_verified_revisions_reuse_actual_catalog_without_rewriting_history(self):
        for i in range(1,8):
            path=f'fixture{i}.md';doc=f'{22+i:032x}'
            self.digests[path]='e'*64;self.catalog.versions[(path,'e'*64)]=doc
        before=self.catalog.archive.copy();self.s.authorize=lambda e,o,d:Authorization(e.key,o.identity,d.action,d.native_id,'1'*64)
        self.s.verify_authority=lambda e,o,a:a.authority_sha
        self.s.reuse_proof=lambda e,doc:{'dataset':e.dataset,'old_id':e.old_id,'old_sha':e.old_sha,'new_id':doc,'new_sha':e.new_sha,'status':'COMPLETED','chunk_count':1,'proof_sha':'2'*64}
        p=self.plan();result=self.execute(p)
        self.assertEqual(result,{'status':'verified_on_demand_complete','native_writes':0,'remaining':0,'physical':52,'no_retry':True})
        self.assertEqual(self.catalog.archive,before);self.assertEqual(len(self.catalog.chain),7)
        self.assertEqual(len(list(self.path.glob('*-complete.json'))),7)
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_stale')
    def test_duration_and_final_readback_refuse(self):
        p=self.plan();self.assertEqual(self.execute(p,max_seconds=4)['status'],'hold_on_demand_stale')
        self.s.archive=lambda _: '0'*64
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_readback')
    def test_source_change_inside_tick_and_exclusive_runner_stop(self):
        p=self.plan();self.s._exclusive_run.acquire()
        try:self.assertEqual(self.execute(p)['status'],'hold_on_demand_busy')
        finally:self.s._exclusive_run.release()
        original=self.s.read_digests;calls=[0]
        def changed(scope):
            calls[0]+=1
            if calls[0]>=3:return original(scope)|{'fixture1.md':'1'*64}
            return original(scope)
        self.s.read_digests=changed
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_source_changed')
    def test_revocation_after_item_authorization_prevents_native_send(self):
        self.digests['fixture1.md']='1'*64;live=[True]
        @contextmanager
        def claim(plan):
            yield SimpleNamespace(valid=lambda q:q==plan and live[0])
        def auth(e,o,d):
            live[0]=False
            return Authorization(e.key,o.identity,d.action,d.native_id,'1'*64)
        self.s.authorize=auth;self.s.verify_authority=lambda e,o,a:a.authority_sha
        result=self.execute(claim=claim)
        self.assertTrue(result['status'].startswith('hold'));self.assertFalse(list(self.path.glob('*-native_dispatch.json')))
        self.assertEqual(self.catalog.archive,{x['id']:x['sha256'] for x in self.graph.values()}|{f'{i:032x}':'e'*64 for i in range(23,53)})
    def test_historic_repair_not_implicitly_enabled(self):
        self.s.failed_retry=object()
        self.assertEqual(self.execute()['status'],'hold_on_demand_historical_repair')
    def test_resource_wait_has_finite_deadline_and_owner_swap_refuses(self):
        p=self.plan();clock=[0]
        class Cancel:
            def is_set(self):return False
            def wait(self,delay):clock[0]+=delay
        result=self.execute(p,cancelled=Cancel(),resource_guard=lambda:False,monotonic=lambda:clock[0])
        self.assertEqual(result['status'],'hold_on_demand_deadline');self.assertEqual(clock[0],3)
        self.assertEqual(result['native_writes'],0)
        self.s.executor.boundary.observe_identity=lambda:'0'*64
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_stale')
    def test_final_readback_cancellation_cannot_claim_verified(self):
        saved=self.s.citations
        def cancel_after_citations(graph):
            proof=saved(graph);self.cancel.set();return proof
        self.s.citations=cancel_after_citations
        self.assertEqual(self.execute()['status'],'hold_on_demand_cancelled')
    def test_actual_relay_executor_forwards_scope_to_pinned_final_guard(self):
        from ragbridge.owner_event_lifecycle import Event
        raw=b'fixture only';digest=h(raw);ev=Event(self.dataset,'fixture1.md',f'{1:032x}','d'*64,digest,self.catalog.generation)
        j=EventJournal(self.path,ev);obs=Observation(self.dataset,self.identity,digest,ev.old_sha,True,())
        auth=lambda e,o,d:Authorization(e.key,o.identity,d.action,d.native_id,'1'*64)
        verify=lambda e,o,a:a.authority_sha;live=[True];sent=[]
        permit=j.issue(observe=lambda:obs,authorize=auth,now=lambda:0,max_seconds=90);j.consume(permit,obs,1,verify_authority=verify)
        gate=SimpleNamespace(_session=threading.Lock(),_set=lambda _:None)
        @contextmanager
        def maintenance(**kw):yield
        mount=SimpleNamespace(gate=gate,bridge=SimpleNamespace(_gate=gate,maintenance=maintenance),relay=SimpleNamespace(stdin=object(),stdout=object()),_lock=threading.Lock(),_running=False,_query=None,model_pending=lambda:0)
        def stock(*args):
            valid=args[-1];live[0]=False
            if valid.before_dispatch():sent.append('unexpected native subprocess')
            return SimpleNamespace(returncode=1,stdout=b'')
        executor=SameRelayEventExecutor(mounted=mount,boundary=self.s.executor.boundary,stock_run=stock,queue_guard=lambda *args:True,scope_factory=lambda *args:None,source_read=lambda _:raw,clock=lambda:2)
        with self.assertRaises(ValueError):
            executor.dispatch(ev,permit,j,observe=lambda:obs,verify_authority=verify,min_budget=60,operation_current=lambda:live[0])
        self.assertEqual(sent,[]);self.assertIsNone(j.maybe('upload_native_dispatch'));self.assertEqual(j.read('upload_not_sent')['value']['native_send_invoked'],False)
        self.assertFalse(mount._running)
    def test_final_dispatch_after_scope_revoke_no_native_send(self):
        from ragbridge.owner_event_lifecycle import Event,send_boundary,final_subprocess_guard
        for revoke_at in (1,2):
            with self.subTest(revoke_at=revoke_at):
                ev=Event(self.dataset,f'fixture{revoke_at}.md',f'{revoke_at:032x}','d'*64,'1'*64,self.catalog.generation)
                j=EventJournal(self.path,ev);obs=Observation(self.dataset,self.identity,ev.new_sha,ev.old_sha,True,())
                auth=lambda e,o,d:Authorization(e.key,o.identity,d.action,d.native_id,'1'*64)
                verify=lambda e,o,a:a.authority_sha
                permit=j.issue(observe=lambda:obs,authorize=auth,now=lambda:0,max_seconds=90)
                j.consume(permit,obs,1,verify_authority=verify);checks=[0];sent=[]
                def scope():checks[0]+=1;return checks[0]<revoke_at
                def dispatch(p,marker):
                    ok=final_subprocess_guard(p,j,marker=marker,verify_live=lambda:True,verify_operation_current=scope,now=lambda:2,min_budget=60)
                    if ok:sent.append('unexpected')
                    return ok
                self.assertFalse(send_boundary(permit,j,observe=lambda:obs,now=lambda:2,min_budget=60,send=dispatch,verify_authority=verify))
                self.assertEqual(sent,[])
                self.assertEqual(j.read('upload_not_sent')['value']['native_send_invoked'],False)
                self.assertEqual(j.maybe('upload_native_dispatch') is not None,revoke_at==2)
    def test_cancellation_and_source_drift_stop(self):
        p=self.plan();self.cancel.set();self.assertEqual(self.execute(p)['status'],'hold_on_demand_cancelled')
        self.cancel.clear();self.digests['fixture2.md']='1'*64
        self.assertEqual(self.execute(p)['status'],'hold_on_demand_stale')

if __name__=='__main__':unittest.main()
