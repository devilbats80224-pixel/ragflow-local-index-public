"""Synthetic durable terminal repair; no actual transport or native mutation."""
import unittest
from dataclasses import replace
import test_owner_failed_parse_retry as f
from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,_digest
from ragbridge.owner_terminal_repair import RepairObservation,RepairAuthority,issue_repair,prepare_repair,repair_request,final_repair_guard,record_repair_completed,record_repair_failed,repair_failed_receipt,promote_repair,reconstruct_repair

class RepairTests(unittest.TestCase):
    def setUp(self):
        self.principal={'account':'a'*32,'tenant':'6'*32,'dataset':f.D,'owner':True,'permission':'me','existing_only':True};self.principal_sha=_digest(self.principal)
        fixture=f.Test();fixture.setUp();self.addCleanup(fixture.doCleanups)
        self.j=fixture.j;self.e=f.E;self.clock=[10]
        p=fixture.issue();m=fixture.prepare(p);self.assertTrue(fixture.guard(p,m))
        self.graph={f.E.path:{'id':f.OLD,'sha256':f.A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        failure={'dataset':f.D,'document':f.NEW,'source_sha':f.B,'task':f.TASK,'previous_log':f.LOG,'previous_run':1,'previous_event':98,'previous_event_sha':f.ERROR,'current_log':f.NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'8'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':self.principal_sha,'proof_sha':'a'*64}
        q=record_terminal_retry_failure(self.j,failure,self.graph,verify_native=lambda *_:'a'*64,verify_graph=lambda *_:True)
        # Current active graph may have progressed on another path.
        self.graph['f0.md']={'id':'d'*32,'sha256':'b'*64}
        self.obs=RepairObservation(f.I,self.principal_sha,'c'*64,_digest(self.graph),q['sha'],f.NEW,f.TASK,f.NEWLOG,2,99,'8'*64,f.B,'FAILED',0,0,True,'a'*64)
        self.q=q;self.previous_dispatch=self.j.read('parse_retry_native_dispatch')['sha']
    def observe(self):return self.obs,self.graph
    def vn(self,_,o):return o.proof_sha if type(o)is RepairObservation else o['proof_sha']
    def vg(self,*_):return True
    def authorize(self,e,o,g):
        from dataclasses import asdict
        return RepairAuthority(_digest(asdict(o)),f.POLICY,f.CORRECTION,'d'*64,'e'*64,f.AUTH)
    def va(self,*_):return f.AUTH
    def now(self):return self.clock[0]
    def issue(self):return issue_repair(self.j,observe=self.observe,verify_native=self.vn,verify_graph=self.vg,authorize=self.authorize,now=self.now)
    def prepare(self,p):return prepare_repair(self.j,p,observe=self.observe,verify_native=self.vn,verify_graph=self.vg,verify_authority=self.va,now=self.now)
    def guard(self,p,m):return final_repair_guard(self.j,p,marker=m,observe=self.observe,verify_native=self.vn,verify_graph=self.vg,verify_authority=self.va,now=self.now)
    def completed(self):
        return {'identity':f.I,'readback_identity':f.I,'principal_sha':self.principal_sha,'document':f.NEW,'task':f.TASK,'previous_log':f.NEWLOG,'previous_event':99,'previous_event_sha':'8'*64,'current_log':'5'*32,'current_event':100,'current_event_sha':'4'*64,'run_count':3,'source_sha':f.B,'status':'COMPLETED','chunks':4,'index_rows':4,'queue_empty':True,'proof_sha':'6'*64}
    def test_single_repair_no_delete_upload_and_cold_promotion(self):
        p=self.issue();m=self.prepare(p)
        self.assertEqual(repair_request(self.j,p),('/api/v1/datasets/'+f.D+'/documents/parse',{'document_ids':[f.NEW]}))
        self.assertTrue(self.guard(p,m));self.assertFalse(self.guard(p,m))
        with self.assertRaises(ValueError):self.issue()
        c=self.completed();receipt=record_repair_completed(self.j,c,verify_native=self.vn)
        self.assertEqual(receipt,record_repair_completed(self.j,c,verify_native=self.vn))
        successor=self.graph|{self.e.path:{'id':f.NEW,'sha256':f.B}}
        proof={'generation':self.obs.generation,'next_generation':_digest({'previous':self.obs.generation,'event':self.e.key}),'predecessor_graph_sha':_digest(self.graph),'graph_sha':_digest(successor),'citation_sha':'1'*64,'archive_sha':'2'*64,'proof_sha':'3'*64}
        r=promote_repair(self.j,proof,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64)
        self.assertEqual(r,promote_repair(self.j,proof,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64))
        self.assertEqual(reconstruct_repair(self.j,self.graph,generation=self.obs.generation,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64)['graph'],successor)
        with self.assertRaises(ValueError):reconstruct_repair(self.j,successor,generation=self.obs.generation,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64)
        with self.assertRaises(ValueError):reconstruct_repair(self.j,self.graph,generation='0'*64,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64)
        self.assertEqual(self.j.read('parse_retry_quarantined'),self.q)
        self.assertEqual(self.j.read('parse_retry_native_dispatch')['sha'],self.previous_dispatch)
        self.assertIsNone(self.j.maybe('complete'));self.assertIsNone(self.j.maybe('citation'))
    def test_binding_changed_or_stale_graph_denies(self):
        original=self.obs
        for mod in ({'queue_empty':False},{'document':f.OLD},{'prior_run':1},{'source_sha':f.A},{'principal_sha':'0'*64},{'graph_sha':'0'*64},{'index_rows':1}):
            self.obs=replace(original,**mod)
            with self.assertRaises(ValueError):self.issue()
        self.obs=original;p=self.issue();m=self.prepare(p)
        self.obs=replace(original,generation='0'*64)
        self.assertFalse(self.guard(p,m))
        self.assertIsNone(self.j.maybe('terminal_repair_dispatch'))
    def test_recovery_completion_wrong_log_run_task_and_no_dispatch(self):
        with self.assertRaises((ValueError,FileNotFoundError)):record_repair_completed(self.j,self.completed(),verify_native=self.vn)
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        for k,v in [('task',f.OLD),('current_log',f.NEWLOG),('current_log',f.LOG),('current_event_sha',f.ERROR),('current_event_sha','8'*64),('previous_log',f.LOG),('previous_event',98),('current_event',99),('current_event_sha','bad'),('run_count',2),('source_sha',f.A),('queue_empty',False),('chunks',0)]:
            c=self.completed();c[k]=v
            with self.assertRaises(ValueError):record_repair_completed(self.j,c,verify_native=self.vn)
        self.assertIsNone(self.j.maybe('terminal_repair_completed'))
    def test_late_final_clock_never_send(self):
        p=self.issue();m=self.prepare(p);samples=iter([10,p.expires-59])
        self.assertFalse(final_repair_guard(self.j,p,marker=m,observe=self.observe,verify_native=self.vn,verify_graph=self.vg,verify_authority=self.va,now=lambda:next(samples)))
        self.assertEqual(self.j.read('terminal_repair_not_sent')['value']['reason'],'insufficient_budget')
        self.assertFalse(self.guard(p,m))

    def test_backward_clock_before_issuance_denies(self):
        p=self.issue();self.clock[0]=9
        with self.assertRaises(ValueError):self.prepare(p)
        self.assertIsNone(self.j.maybe('terminal_repair_permit'))
        self.clock[0]=10;m=self.prepare(p);self.clock[0]=-1000
        self.assertFalse(self.guard(p,m))
        self.assertIsNone(self.j.maybe('terminal_repair_dispatch'))

    def test_coordinator_quarantine_single_start_then_readback_and_release(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator();calls=[];current=[self.graph,self.obs.generation]
        self.assertEqual(c.adopt_verified_terminal_quarantine(self.e,self.j,self.graph,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:True)['status'],'verified_inactive_terminal_failure')
        def start(e,q):
            calls.append('start');p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
            return {'status':'native_operation_completed_readback_pending','native_writes':1}
        def readback(e,q):
            calls.append('readback');record_repair_completed(self.j,self.completed(),verify_native=self.vn)
            target=self.graph|{self.e.path:{'id':f.NEW,'sha256':f.B}}
            next_gen=_digest({'previous':self.obs.generation,'event':self.e.key})
            proof={'generation':self.obs.generation,'next_generation':next_gen,'predecessor_graph_sha':_digest(self.graph),'graph_sha':_digest(target),'citation_sha':'1'*64,'archive_sha':'2'*64,'proof_sha':'3'*64}
            promote_repair(self.j,proof,verify_native=self.vn,verify_graph_citation_archive=lambda *_:'3'*64);current[:]=[target,next_gen]
            return {'status':'verified_terminal_repair','native_writes':0}
        def run(coordinator=c,verify=lambda e,r,g,n:r['sha']):
            return coordinator.terminal_repair_step(self.e,self.j,observe_graph=lambda:tuple(current),verify_quarantine=lambda e,r,g,n:r['sha'],start=start,readback=readback,verify_promotion=verify,verify_failure=lambda *_:None,disarm=lambda:None,record=lambda *_:None)
        self.assertEqual(c.ordinary(lambda:run())['status'],'busy_owner_item')
        self.assertEqual(run()['status'],'native_operation_completed_readback_pending')
        self.assertEqual(run(verify=lambda *_:None)['status'],'hold_terminal_repair')
        self.assertEqual(calls,['start','readback'])
        self.assertEqual(run()['status'],'verified_terminal_repair')
        self.assertEqual(run(StepCoordinator())['status'],'verified_terminal_repair')
        self.assertEqual(calls,['start','readback'])
    def test_third_failed_is_immutable_and_no_fourth_distinct_other_graph(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator()
        self.assertEqual(c.adopt_verified_terminal_quarantine(self.e,self.j,self.graph,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:True)['status'],'verified_inactive_terminal_failure')
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        failed=self.completed()|{'status':'FAILED','chunks':0,'index_rows':0}
        receipt=record_repair_failed(self.j,failed,verify_native=self.vn)
        self.assertEqual(receipt,repair_failed_receipt(self.j))
        with self.assertRaises(ValueError):self.issue()
        with self.assertRaises(ValueError):record_repair_completed(self.j,self.completed(),verify_native=self.vn)
        graph=self.graph|{'f1.md':{'id':'e'*32,'sha256':'4'*64}}
        def never(*_):self.fail('native start/readback replay')
        out=c.terminal_repair_step(self.e,self.j,observe_graph=lambda:(graph,'7'*64),verify_quarantine=never,start=never,readback=never,verify_promotion=never,verify_failure=lambda e,r,g,n:r['sha'],disarm=lambda:None,record=lambda *_:None)
        self.assertEqual(out['status'],'verified_terminal_repair_failed')
        self.assertEqual(self.j.read('parse_retry_quarantined'),self.q)

    def test_first_start_cannot_claim_verified_without_durable_chain(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator()
        self.assertEqual(c.adopt_verified_terminal_quarantine(self.e,self.j,self.graph,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:True)['status'],'verified_inactive_terminal_failure')
        def run(status,writes):
            return c.terminal_repair_step(self.e,self.j,observe_graph=lambda:(self.graph,self.obs.generation),verify_quarantine=lambda e,r,g,n:r['sha'],start=lambda *_:{'status':status,'native_writes':writes},readback=lambda *_:None,verify_promotion=lambda *_:None,verify_failure=lambda *_:None,disarm=lambda:None,record=lambda *_:None)
        for status,writes in [('verified_terminal_repair',0),('verified_terminal_repair_failed',0),('native_operation_completed_readback_pending',1),('native_operation_completed_readback_pending',True),('arbitrary_success',0)]:
            self.assertEqual(run(status,writes)['status'],'hold_terminal_repair')
            self.assertIsNone(self.j.maybe('terminal_repair_issued'))

    def test_lost_ack_reboot_readback_same_principal_distinct_identity(self):
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        actual=self.completed()|{'readback_identity':'a'*64}
        def verify(e,c):
            return c['proof_sha'] if e==self.e and c==actual else None
        for changed in (actual|{'identity':'b'*64},actual|{'readback_identity':'b'*64},actual|{'principal_sha':'b'*64}):
            with self.assertRaises(ValueError):record_repair_completed(self.j,changed,verify_native=verify)
        r=record_repair_completed(self.j,actual,verify_native=verify)
        self.assertEqual(r['value']['native']['identity'],f.I)
        self.assertEqual(r['value']['native']['readback_identity'],'a'*64)
        self.assertFalse(self.guard(p,m))

    def test_disarm_after_dispatch_fault_reports_unknown_without_resend(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator()
        self.assertEqual(c.adopt_verified_terminal_quarantine(self.e,self.j,self.graph,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:True)['status'],'verified_inactive_terminal_failure')
        def start(*_):
            p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
            return {'status':'native_operation_completed_readback_pending','native_writes':1}
        def fail():raise RuntimeError('synthetic disarm fault')
        result=c.terminal_repair_step(self.e,self.j,observe_graph=lambda:(self.graph,self.obs.generation),verify_quarantine=lambda e,r,g,n:r['sha'],start=start,readback=lambda *_:None,verify_promotion=lambda *_:None,verify_failure=lambda *_:None,disarm=fail,record=lambda *_:None)
        self.assertEqual(result['status'],'hold_terminal_repair')
        self.assertIsNone(result['native_writes'])
        self.assertIsNotNone(self.j.maybe('terminal_repair_dispatch'))

    def test_boolean_readback_count_not_accepted(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator()
        self.assertEqual(c.adopt_verified_terminal_quarantine(self.e,self.j,self.graph,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:True)['status'],'verified_inactive_terminal_failure')
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        out=c.terminal_repair_step(self.e,self.j,observe_graph=lambda:(self.graph,self.obs.generation),verify_quarantine=lambda *_:None,start=lambda *_:self.fail('resend'),readback=lambda *_:{'status':'await_native_parse','native_writes':False},verify_promotion=lambda *_:None,verify_failure=lambda *_:None,disarm=lambda:None,record=lambda *_:None)
        self.assertEqual(out['status'],'hold_terminal_repair')

    def pending_evidence(self):
        archive={x['id']:x['sha256'] for x in self.graph.values()}
        rows=[{'id':doc,'name':'archived.md','ingestion_status':'COMPLETED','chunk_count':3} for doc in archive]
        rows.append({'id':f.NEW,'name':self.e.native_name,'ingestion_status':'UNSTART','chunk_count':0})
        old=self.q['value']['failure']
        history=[{'log':old[k+'_log'],'run':old[k+'_run'],'event':old[k+'_event'],'event_sha':old[k+'_event_sha'],'status':'FAILED'} for k in ('previous','current')]
        consumer={'name':'RAGFLOW_CONSUMER','filter_subject':'tasks.>','ack_policy':'explicit','pending':0,'ack_pending':1}
        named={'streams':1,'consumers':1,'messages':1,'read_only':True,'details':[{'name':'RAGFLOW_TASKS','config':{'name':'RAGFLOW_TASKS','subjects':['tasks.>'],'retention':'workqueue','storage':'file'},'messages':1,'consumer_count':1,'consumers':[consumer]}]}
        joined={'messages':1,'consumers':1,'read_only':True,'tasks':[{'task':f.TASK,'document':f.NEW,'dataset':f.D}]}
        return {'identity':self.obs.identity,'principal':self.principal.copy(),'generation':self.obs.generation,'graph_sha':self.obs.graph_sha,'dispatch_sha':self.j.read('terminal_repair_dispatch')['sha'],'source_sha':f.B,'rows':rows,'archive':archive,'task':{'id':f.TASK,'dataset_id':f.D,'user_id':self.principal['account'],'document_id':f.NEW,'status':'RUNNING'},'index_rows':0,'history':history,'current':{'log':'5'*32,'run':3,'event':100,'event_sha':'4'*64,'terminal':False},'named':named,'joined':joined}
    def test_exact_unstart_running_pending_readback_never_reissues(self):
        from ragbridge.owner_terminal_repair import validate_repair_pending_readback
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        data=self.pending_evidence();before={x.name:x.read_bytes() for x in self.j.root.iterdir()}
        calls=[]
        def verify(e,z):calls.append(e.key);return _digest(z)
        self.assertEqual(validate_repair_pending_readback(self.j,data,verify_native=verify),{'status':'await_native_parse','native_writes':0})
        self.assertEqual(calls,[self.e.key]);self.assertEqual(before,{x.name:x.read_bytes() for x in self.j.root.iterdir()})
        self.assertFalse(self.guard(p,m))
        with self.assertRaises(ValueError):self.issue()
        self.assertIsNone(self.j.maybe('terminal_repair_completed'))
    def test_pending_mixed_foreign_and_unproven_shapes_hold(self):
        from copy import deepcopy
        from ragbridge.owner_terminal_repair import validate_repair_pending_readback
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        for change in (
            lambda z:z.update(identity='0'*64),lambda z:z['principal'].update(account='7'*32),lambda z:z.update(source_sha=f.A),lambda z:z.update(dispatch_sha='0'*64),
            lambda z:z['task'].update(id=f.OLD),lambda z:z['task'].update(document_id=f.OLD),lambda z:z['task'].update(user_id='7'*32),lambda z:z['task'].update(status='COMPLETED'),
            lambda z:z['rows'][-1].update(id=f.OLD),lambda z:z['rows'][-1].update(name='foreign.md'),lambda z:z['rows'][-1].update(chunk_count=1),lambda z:z['rows'][-1].update(ingestion_status='COMPLETED'),
            lambda z:z['rows'][0].update(ingestion_status='FAILED'),lambda z:z.update(index_rows=1),lambda z:z['history'][0].update(event_sha='0'*64),lambda z:z['current'].update(log=f.LOG),lambda z:z['current'].update(event_sha=f.ERROR),lambda z:z['current'].update(terminal=True),lambda z:z['current'].update(run=2),
            lambda z:z['joined']['tasks'][0].update(task=f.OLD),lambda z:z['joined'].update(messages=0,tasks=[]),lambda z:z['named']['details'][0]['consumers'][0].update(ack_pending=0),
        ):
            data=self.pending_evidence();change(data)
            with self.assertRaises(ValueError):validate_repair_pending_readback(self.j,data,verify_native=lambda *_:self.fail('structurally invalid callback'))
        data=self.pending_evidence()
        with self.assertRaises(ValueError):validate_repair_pending_readback(self.j,data,verify_native=lambda *_:None)
        old=self.j.root/(self.e.key+'-parse_native_dispatch.json')
        raw=old.read_bytes();old.write_bytes(raw+b' ')
        try:
            with self.assertRaises(ValueError):validate_repair_pending_readback(self.j,data,verify_native=lambda *_:self.fail('old prefix changed'))
        finally:old.write_bytes(raw)
        self.assertIsNone(self.j.maybe('terminal_repair_completed'))
