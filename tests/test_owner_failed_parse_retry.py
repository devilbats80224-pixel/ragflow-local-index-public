"""Synthetic same-row no-delete retry, never a live native operation."""
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from copy import deepcopy
from ragbridge.owner_event_lifecycle import Event,EventJournal,Observation,Authorization,send_boundary,final_subprocess_guard
from ragbridge.owner_failed_parse_retry import FailedParseObservation,RetryAuthorization,issue_retry,prepare_retry,final_retry_guard,retry_request,completed_retry_attempt
D='a'*32;OLD='b'*32;NEW='c'*32;A='d'*64;B='e'*64;I='f'*64;J='0'*64;TASK='1'*32;LOG='2'*32;NEWLOG='3'*32;CORRECTION='4'*64;POLICY='5'*64;ERROR='6'*64;AUTH='7'*64
E=Event(D,'fixture.md',OLD,A,B)
def auth(e,o,d):return Authorization(e.key,o.identity,d.action,d.native_id,AUTH)
def verify(e,o,a):return AUTH
class Test(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=Path.cwd());self.addCleanup(self.temp.cleanup)
        self.j=EventJournal(Path(self.temp.name).resolve(),E);self.clock=[10]
        u=Observation(D,I,B,A,True,());v=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),))
        p=self.j.issue(observe=lambda:u,authorize=auth,now=lambda:10,max_seconds=300)
        self.j.consume(p,u,11,verify_authority=verify)
        send_boundary(p,self.j,observe=lambda:u,now=lambda:12,min_budget=60,verify_authority=verify,send=lambda p,m:final_subprocess_guard(p,self.j,marker=m,verify_live=lambda:True,now=lambda:12,min_budget=60))
        self.j.attest_upload(v,native_proof_sha='8'*64,independent=lambda *_:'8'*64)
        p=self.j.issue(observe=lambda:v,authorize=auth,now=lambda:20,max_seconds=300,verify_upload=lambda *_:'8'*64)
        self.j.consume(p,v,21,verify_authority=verify,verify_upload=lambda *_:'8'*64)
        send_boundary(p,self.j,observe=lambda:v,now=lambda:22,min_budget=60,verify_authority=verify,verify_upload=lambda *_:'8'*64,send=lambda p,m:final_subprocess_guard(p,self.j,marker=m,verify_live=lambda:True,now=lambda:22,min_budget=60))
        self.old=self.j.read('parse_native_dispatch')['sha'];self.obs=FailedParseObservation(E.key,J,D,OLD,A,NEW,B,TASK,LOG,1,98,ERROR,'FAILED',0,0,True,'input_scope',self.old)
        self.now=lambda:self.clock[0]
    def authority(self,e,o):
        return RetryAuthorization(e.key,o.identity,o.document,o.task,o.log,o.digest,CORRECTION,POLICY,AUTH)
    def issue(self):
        return issue_retry(self.j,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,authorize=self.authority,now=self.now,max_seconds=180,min_budget=60)
    def prepare(self,p):
        return prepare_retry(p,self.j,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,verify_authority=lambda e,o,a:AUTH,now=self.now)
    def guard(self,p,marker):
        return final_retry_guard(p,self.j,marker=marker,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,verify_authority=lambda e,o,a:AUTH,now=self.now)
    def test_exact_same_row_task_no_delete_single_dispatch(self):
        p=self.issue();marker=self.prepare(p);path,body=retry_request(p,E)
        self.assertEqual(path,'/api/v1/datasets/'+D+'/documents/parse')
        self.assertEqual(body,{'document_ids':[NEW]})
        self.assertTrue(self.guard(p,marker))
        with self.assertRaises((FileExistsError,ValueError)):self.issue()
        with self.assertRaises((FileExistsError,ValueError)):self.prepare(p)
        self.assertFalse(self.guard(p,marker))
        self.assertEqual(self.j.read('parse_native_dispatch')['sha'],self.old)
        self.assertEqual(self.j.prior(),'parse_intent')
        self.assertEqual(completed_retry_attempt(self.j,task=TASK,previous_log=LOG,current_log=NEWLOG,run_count=2,status='COMPLETED',chunks=3,source_sha=B,independent=lambda *_:'9'*64,proof_sha='9'*64),marker)
    def test_wrong_owner_foreign_native_or_failed_index_nonempty(self):
        baseline=self.obs
        for k,v in [('status','RUNNING'),('document',OLD),('task','x'),('log','x'),('source_sha',A),('queue_empty',False),('chunk_count',1),('index_rows',1),('reason','other'),('prior_dispatch','a'*64),('run_count',0)]:
            self.obs=replace(baseline,**{k:v})
            with self.assertRaises(ValueError):self.issue()
        self.assertIsNone(self.j.maybe('parse_retry_issued'))
    def test_late_final_observation_never_dispatch(self):
        p=self.issue();m=self.prepare(p)
        def slow(e,o):self.clock[0]+=130;return o.digest
        self.assertFalse(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=slow,verify_authority=lambda *_:AUTH,now=self.now))
        self.assertIsNone(self.j.maybe('parse_retry_native_dispatch'))
        self.assertIsNotNone(self.j.maybe('parse_retry_not_sent'))
    def test_drift_after_prepare_no_native(self):
        p=self.issue();m=self.prepare(p);self.obs=replace(self.obs,failed_event=99)
        self.assertFalse(self.guard(p,m))
        self.assertIsNone(self.j.maybe('parse_retry_native_dispatch'))
    def test_manual_permit_or_failed_native_proof_rejected(self):
        p=self.issue()
        with self.assertRaises(ValueError):self.prepare(replace(p,expires=p.expires+1))
        m=self.prepare(p);self.assertFalse(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=lambda *_:'0'*64,verify_authority=lambda *_:AUTH,now=self.now))
        self.assertIsNone(self.j.maybe('parse_retry_native_dispatch'))

    def test_one_transport_claim_before_slow_callback(self):
        p=self.issue();m=self.prepare(p);calls=[]
        def verify(e,o):
            # A duplicate attempt cannot issue a second claim or write NOT_SENT
            # while the first exact transport guard is in its fresh probe.
            self.assertFalse(self.guard(p,m))
            calls.append(1);return o.digest
        self.assertTrue(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=verify,verify_authority=lambda *_:AUTH,now=self.now))
        self.assertEqual(calls,[1]);self.assertIsNone(self.j.maybe('parse_retry_not_sent'))
    def test_completed_retry_requires_new_run_and_old_log(self):
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        for task,log,new,count in ((OLD,LOG,NEWLOG,2),(TASK,OLD,NEWLOG,2),(TASK,LOG,LOG,2),(TASK,LOG,NEWLOG,3)):
            with self.assertRaises(ValueError):completed_retry_attempt(self.j,task=task,previous_log=log,current_log=new,run_count=count,status='COMPLETED',chunks=3,source_sha=B,independent=lambda *_:'9'*64,proof_sha='9'*64)
        self.assertIsNone(self.j.maybe('parse_retry_completed'))

    def test_invalid_final_clock_after_dispatch_receipt_no_send(self):
        p=self.issue();m=self.prepare(p);samples=iter([10,False])
        self.assertFalse(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,verify_authority=lambda *_:AUTH,now=lambda:next(samples)))
        self.assertIsNotNone(self.j.maybe('parse_retry_native_dispatch'))
        self.assertIsNotNone(self.j.maybe('parse_retry_not_sent'))

    def test_late_final_clock_after_dispatch_receipt_no_send(self):
        p=self.issue();m=self.prepare(p);samples=iter([10,p.expires-59])
        self.assertFalse(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,verify_authority=lambda *_:AUTH,now=lambda:next(samples)))
        self.assertEqual(self.j.read('parse_retry_not_sent')['value']['reason'],'insufficient_budget')
    def test_backwards_final_clock_after_dispatch_receipt_no_send(self):
        p=self.issue();m=self.prepare(p);samples=iter([10,9])
        self.assertFalse(final_retry_guard(p,self.j,marker=m,observe=lambda:self.obs,verify_native=lambda e,o:o.digest,verify_authority=lambda *_:AUTH,now=lambda:next(samples)))
        self.assertEqual(self.j.read('parse_retry_not_sent')['value']['reason'],'clock_invalid')

    def test_lost_retry_ack_reconciles_only_exact_new_completion(self):
        import hashlib,json
        from ragbridge.owner_event_lifecycle import StepCoordinator
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        target=graph|{E.path:{'id':NEW,'sha256':B}}
        digest=hashlib.sha256(json.dumps(target,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        c=StepCoordinator();calls=[]
        def fail():raise TimeoutError('synthetic lost ACK')
        c.item(fail,event=E,predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'retry')
        o=Observation(D,J,B,A,True,((NEW,B,'COMPLETED'),))
        native={'dataset':D,'old_id':OLD,'old_sha':A,'new_id':NEW,'new_sha':B,'status':'COMPLETED','chunk_count':3,'proof_sha':'8'*64}
        proof={'native_id':NEW,'source_sha':B,'proof_sha':'8'*64,'native_observation':native}
        def retry(e,obs):
            calls.append('retry_read')
            return completed_retry_attempt(self.j,task=TASK,previous_log=LOG,current_log=NEWLOG,run_count=2,status='COMPLETED',chunks=3,source_sha=B,independent=lambda *_:'9'*64,proof_sha='9'*64)
        def reconcile(e,obs,z):
            calls.append('cite')
            citation={'event':E.key,'mode':'append','native':native,'parse_attempt':m,'next_graph':digest,'active_citations':'a'*64,'archive':'b'*64}
            self.j.record('citation',citation);self.j.record('complete',{'candidate':citation,'graph':target})
            return {'status':'verified_active_event','native_writes':0,'graph':digest}
        def run(verify_retry=lambda e,r:r['sha'],verify_complete=lambda *_:None,observation=o):
            return c.reconcile_failed_retry_completed(E,self.j,observe=lambda:observation,record_retry_completion=retry,verify_retry=verify_retry,native_proof=lambda *_:proof,verify_native=lambda *_:proof['proof_sha'],reconcile_readonly=reconcile,verify_complete=verify_complete)
        self.assertEqual(run(observation=replace(o,identity=I))['status'],'hold_ambiguous')
        self.assertEqual(calls,[])
        self.assertEqual(run(verify_retry=lambda *_:'0'*64)['status'],'hold_ambiguous')
        self.assertEqual(calls,['retry_read'])
        self.assertEqual(run()['status'],'hold_ambiguous')
        self.assertEqual(calls,['retry_read','retry_read','cite'])
        self.assertEqual(run(verify_complete=lambda e,r,retry_receipt:digest)['status'],'verified_active_event')
        self.assertEqual(calls,['retry_read','retry_read','cite'])
        self.assertFalse(c.held_for(E));self.assertEqual(c.ordinary(lambda:'ordinary healthy'),'ordinary healthy')

    def test_legacy_completed_path_denies_same_identity_retry_before_callbacks(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        self.obs=replace(self.obs,identity=I);p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        c=StepCoordinator()
        def fail():raise TimeoutError()
        c.item(fail,event=E,predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'retry')
        calls=[];o=Observation(D,I,B,A,True,((NEW,B,'COMPLETED'),))
        native={'dataset':D,'old_id':OLD,'old_sha':A,'new_id':NEW,'new_sha':B,'status':'COMPLETED','chunk_count':3,'proof_sha':'8'*64}
        proof={'native_id':NEW,'source_sha':B,'proof_sha':'8'*64,'native_observation':native}
        result=c.reconcile_completed(E,self.j,observe=lambda:calls.append('observe') or o,native_proof=lambda *_:proof,verify_native=lambda *_:'8'*64,reconcile_readonly=lambda *_:calls.append('legacy cite'),verify_complete=lambda *_:None)
        self.assertEqual(result['status'],'hold_ambiguous');self.assertEqual(calls,[])
    def test_retry_completion_reread_rejects_tampered_old_chain(self):
        import json
        from ragbridge.owner_failed_parse_retry import retry_completion_receipt
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        completed_retry_attempt(self.j,task=TASK,previous_log=LOG,current_log=NEWLOG,run_count=2,status='COMPLETED',chunks=3,source_sha=B,independent=lambda *_:'9'*64,proof_sha='9'*64)
        old=self.j.root/self.j._name('upload_intent');x=json.loads(old.read_text());x['value']['permit_sha']='0'*64
        old.write_text(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False))
        with self.assertRaises(ValueError):retry_completion_receipt(self.j)

    def test_terminal_failed_retry_isolated_without_native_replay(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,terminal_retry_quarantine_receipt
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        f={'dataset':D,'document':NEW,'source_sha':B,'task':TASK,'previous_log':LOG,'previous_run':1,'previous_event':98,'previous_event_sha':ERROR,'current_log':NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'9'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'a'*64,'proof_sha':'b'*64}
        c=StepCoordinator();calls=[]
        c.item(lambda:{'status':'hold_ambiguous'},event=E,predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'parse_retry')
        def terminal():return record_terminal_retry_failure(self.j,f,graph,verify_native=lambda e,z:f['proof_sha'],verify_graph=lambda e,g: g==graph)
        self.assertEqual(c.isolate_terminal_failed_retry(E,self.j,record_terminal=terminal,verify_terminal=lambda e,z:z['sha'],verify_graph=lambda e,g:g==graph)['status'],'verified_inactive_terminal_failure')
        self.assertFalse(c.held_for(E));self.assertIsNone(self.j.maybe('complete'))
        self.assertEqual(terminal_retry_quarantine_receipt(self.j)['value']['failure'],f)
        self.assertEqual(c.item(lambda:calls.append('distinct') or {'status':'eligible'},event=Event(D,'f0.md',graph['f0.md']['id'],graph['f0.md']['sha256'],'c'*64),predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'next')['status'],'eligible')
        self.assertEqual(c.item(lambda:calls.append('blocked'),event=E,predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'no_replay')['status'],'hold_ambiguous')
        self.assertEqual(calls,['distinct']);self.assertFalse(self.guard(p,m))
        self.assertEqual(self.j.prior(),'parse_intent')
        self.assertEqual(c.ordinary(lambda:'reader available'),'reader available')
        receipt=terminal_retry_quarantine_receipt(self.j)
        # Restart after a distinct source completion: retained failed row
        # remains inactive, other source legitimately changed independently.
        current=graph|{'f0.md':{'id':'4'*32,'sha256':'c'*64}}
        cold=StepCoordinator();callbacks=[]
        self.assertEqual(cold.adopt_verified_terminal_quarantine(E,self.j,current,verify_terminal=lambda *_:'0'*64,verify_graph=lambda *_:True)['status'],'hold_ambiguous')
        self.assertEqual(cold.adopt_verified_terminal_quarantine(E,self.j,current,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda *_:False)['status'],'hold_ambiguous')
        self.assertEqual(cold.adopt_verified_terminal_quarantine(E,self.j,current,verify_terminal=lambda e,r:r['sha'],verify_graph=lambda e,g:g==current)['status'],'verified_inactive_terminal_failure')
        self.assertEqual(cold.item(lambda:callbacks.append('blocked'),event=E,predecessor_graph=current,disarm=lambda:None,record=lambda _:None,phase=lambda:'same quarantined path')['status'],'hold_ambiguous')
        self.assertEqual(cold.item(lambda:callbacks.append('allowed') or {'status':'eligible'},event=Event(D,'f1.md',current['f1.md']['id'],current['f1.md']['sha256'],'c'*64),predecessor_graph=current,disarm=lambda:None,record=lambda _:None,phase=lambda:'distinct')['status'],'eligible')
        self.assertEqual(callbacks,['allowed'])
        self.assertEqual(terminal_retry_quarantine_receipt(self.j),receipt)

    def test_terminal_failure_refuses_unknown_or_changed_native(self):
        from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,terminal_retry_quarantine_receipt
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        f={'dataset':D,'document':NEW,'source_sha':B,'task':TASK,'previous_log':LOG,'previous_run':1,'previous_event':98,'previous_event_sha':ERROR,'current_log':NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'9'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'a'*64,'proof_sha':'b'*64}
        for k,v in [('dataset','f'*32),('document',OLD),('source_sha',A),('task',OLD),('previous_log',NEWLOG),('previous_event',1),('previous_event_sha',A),('current_log',LOG),('current_run',3),('status','RUNNING'),('chunks',1),('index_rows',1),('queue_empty',False),('terminal',False)]:
            with self.assertRaises(ValueError):record_terminal_retry_failure(self.j,f|{k:v},graph,verify_native=lambda *_:f['proof_sha'],verify_graph=lambda *_:True)
        for changed in (graph|{E.path:{'id':NEW,'sha256':B}},graph|{'f0.md':{'id':NEW,'sha256':B}}):
            with self.assertRaises(ValueError):record_terminal_retry_failure(self.j,f,changed,verify_native=lambda *_:f['proof_sha'],verify_graph=lambda *_:True)
        with self.assertRaises(ValueError):record_terminal_retry_failure(self.j,f,graph,verify_native=lambda *_:A,verify_graph=lambda *_:True)
        self.assertIsNone(self.j.maybe('parse_retry_quarantined'))

    def test_exact_physical_union_quarantine_is_inactive_and_cold_reconstructible(self):
        from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,partition_terminal_physical
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        f={'dataset':D,'document':NEW,'source_sha':B,'task':TASK,'previous_log':LOG,'previous_run':1,'previous_event':98,'previous_event_sha':ERROR,'current_log':NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'9'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'a'*64,'proof_sha':'b'*64}
        q=record_terminal_retry_failure(self.j,f,graph,verify_native=lambda *_:f['proof_sha'],verify_graph=lambda *_:True)
        archive={v['id']:v['sha256'] for v in graph.values()}
        next_event=Event(D,'f0.md',graph['f0.md']['id'],graph['f0.md']['sha256'],'c'*64)
        next_doc='4'*32
        bodies=archive|{NEW:B,next_doc:next_event.new_sha}
        rows=[{'id':doc,'ingestion_status':'COMPLETED','chunk_count':2,'name':'archived'} for doc in archive]
        failed={'id':NEW,'ingestion_status':'FAILED','chunk_count':0,'name':E.native_name};new={'id':next_doc,'ingestion_status':'UNSTART','chunk_count':0,'name':next_event.native_name}
        nj=EventJournal(self.j.root,next_event)
        def run(rows,event=None,read=lambda doc:bodies[doc],verify=lambda e,z:z['sha']):
            return partition_terminal_physical(dataset=D,graph=graph,archive=archive,journals=(self.j,),rows=rows,source_sha=read,verify_terminal=verify,pending_event=event,pending_journal=nj if event==next_event else None)
        cold=run(rows+[failed]);self.assertEqual(cold,{'quarantined':{NEW:B},'extra':()})
        with self.assertRaises((ValueError,FileNotFoundError)):run(rows+[failed,new],next_event)
        u=Observation(D,I,next_event.new_sha,next_event.old_sha,True,());np=nj.issue(observe=lambda:u,authorize=auth,now=lambda:10,max_seconds=300);nj.consume(np,u,11,verify_authority=verify)
        send_boundary(np,nj,observe=lambda:u,now=lambda:12,min_budget=60,verify_authority=verify,send=lambda p,m:final_subprocess_guard(p,nj,marker=m,verify_live=lambda:True,now=lambda:12,min_budget=60))
        self.assertEqual(run(rows+[failed,new],next_event)['extra'],(next_doc,))
        self.assertEqual(run(rows+[failed,new],next_event)['quarantined'],{NEW:B})
        for changed in (rows,rows+[failed|{'ingestion_status':'RUNNING'}],rows+[failed|{'chunk_count':1}],rows+[failed,new],rows+[failed,failed],rows+[failed,new|{'name':'foreign'}]):
            with self.assertRaises(ValueError):run(changed)
        with self.assertRaises(ValueError):run(rows+[failed],read=lambda doc:A if doc==NEW else bodies[doc])
        with self.assertRaises(ValueError):run(rows+[failed],verify=lambda *_:'0'*64)
        with self.assertRaises(ValueError):run(rows+[failed],E)

    def test_terminal_quarantine_exact_queue_projection_all_phases(self):
        from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,terminal_queue_projection
        from ragbridge.owner_queue_claim import verify_queue_claim
        from ragbridge.owner_cold_queue import validate_active
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        graph={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        f={'dataset':D,'document':NEW,'source_sha':B,'task':TASK,'previous_log':LOG,'previous_run':1,'previous_event':98,'previous_event_sha':ERROR,'current_log':NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'9'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'a'*64,'proof_sha':'b'*64}
        receipt=record_terminal_retry_failure(self.j,f,graph,verify_native=lambda *_:f['proof_sha'],verify_graph=lambda *_:True)
        archive={v['id']:v['sha256'] for v in graph.values()};rows=[{'id':doc,'ingestion_status':'COMPLETED','chunk_count':2,'name':'archived'} for doc in archive]
        failed={'id':NEW,'ingestion_status':'FAILED','chunk_count':0,'name':E.native_name};event=Event(D,'f0.md',graph['f0.md']['id'],graph['f0.md']['sha256'],'c'*64);doc='4'*32;task='5'*32
        empty={'messages':0,'consumers':1,'tasks':[],'read_only':True}
        pending={'messages':1,'consumers':1,'tasks':[{'document':doc,'dataset':D,'task':task}],'read_only':True}
        named={'streams':1,'consumers':1,'messages':1,'read_only':True,'details':[{'name':'RAGFLOW_TASKS','config':{'name':'RAGFLOW_TASKS','subjects':['tasks.>'],'retention':'workqueue','storage':'file'},'messages':1,'consumer_count':1,'consumers':[{'name':'RAGFLOW_CONSUMER','filter_subject':'tasks.>','ack_policy':'explicit','pending':0,'ack_pending':1}]}]}
        def project(full,queue=empty,ev=event):return terminal_queue_projection(dataset=D,graph=graph,archive=archive,journal=self.j,receipt=receipt,event=ev,rows=full,joined=queue)
        self.assertFalse(verify_queue_claim(empty,phase='before_upload',dataset=D,document=None,native_rows=rows+[failed]))
        self.assertTrue(verify_queue_claim(empty,phase='before_upload',dataset=D,document=None,native_rows=project(rows+[failed])))
        extra={'id':doc,'ingestion_status':'UNSTART','chunk_count':0,'name':event.native_name}
        for phase in ('after_upload','before_parse'):
            self.assertTrue(verify_queue_claim(empty,phase=phase,dataset=D,document=doc,native_rows=project(rows+[failed,extra])))
        running=extra|{'ingestion_status':'RUNNING'}
        self.assertTrue(validate_active(named,pending,dataset=D,document=doc,native_rows=project(rows+[failed,running],pending)))
        complete=extra|{'ingestion_status':'COMPLETED','chunk_count':3}
        self.assertTrue(verify_queue_claim(empty,phase='after_parse',dataset=D,document=doc,native_rows=project(rows+[failed,complete])))
        for changed in (rows,rows+[failed|{'ingestion_status':'COMPLETED'}],rows+[failed|{'chunk_count':1}],rows+[failed|{'name':'foreign'}],rows+[failed,failed],rows+[failed,extra|{'name':'foreign'}],rows+[failed,{'id':'6'*32,'name':'unknown','ingestion_status':'FAILED','chunk_count':0}],(rows[1:]+[rows[0]|{'ingestion_status':'FAILED','chunk_count':0}])+[failed]):
            with self.assertRaises(ValueError):project(changed)
        for foreign in (pending|{'tasks':[{'document':NEW,'dataset':D,'task':TASK}]},pending|{'tasks':[{'document':doc,'dataset':D,'task':TASK}]},pending|{'tasks':[{'document':doc,'dataset':'0'*32,'task':task}]}):
            with self.assertRaises(ValueError):project(rows+[failed,running],foreign)
        with self.assertRaises(ValueError):project(rows+[failed],ev=E)

    def test_terminal_postcommit_readback_exact_completed_graph_only(self):
        from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,terminal_queue_projection
        from ragbridge.owner_queue_claim import verify_queue_claim
        from ragbridge.owner_failed_parse_retry import terminal_postcommit_queue_projection
        import hashlib,json
        digest=lambda x:hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        p=self.issue();m=self.prepare(p);self.assertTrue(self.guard(p,m))
        prior={E.path:{'id':OLD,'sha256':A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        f={'dataset':D,'document':NEW,'source_sha':B,'task':TASK,'previous_log':LOG,'previous_run':1,'previous_event':98,'previous_event_sha':ERROR,'current_log':NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'9'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'a'*64,'proof_sha':'b'*64}
        receipt=record_terminal_retry_failure(self.j,f,prior,verify_native=lambda *_:f['proof_sha'],verify_graph=lambda *_:True)
        generation=digest({'initial':prior});event=Event(D,'f0.md',prior['f0.md']['id'],prior['f0.md']['sha256'],'c'*64,generation);doc='4'*32
        j=EventJournal(Path(self.temp.name).resolve(),event)
        u=Observation(D,I,event.new_sha,event.old_sha,True,());v=Observation(D,I,event.new_sha,event.old_sha,True,((doc,event.new_sha,'UNSTART'),))
        a=j.issue(observe=lambda:u,authorize=auth,now=lambda:10,max_seconds=300);j.consume(a,u,11,verify_authority=verify)
        send_boundary(a,j,observe=lambda:u,now=lambda:12,min_budget=60,verify_authority=verify,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:12,min_budget=60))
        j.attest_upload(v,native_proof_sha='8'*64,independent=lambda *_:'8'*64)
        a=j.issue(observe=lambda:v,authorize=auth,now=lambda:20,max_seconds=300,verify_upload=lambda *_:'8'*64);j.consume(a,v,21,verify_authority=verify,verify_upload=lambda *_:'8'*64)
        send_boundary(a,j,observe=lambda:v,now=lambda:22,min_budget=60,verify_authority=verify,verify_upload=lambda *_:'8'*64,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:22,min_budget=60))
        graph=deepcopy(prior);graph[event.path]={'id':doc,'sha256':event.new_sha}
        archive={x['id']:x['sha256'] for x in prior.values()}|{doc:event.new_sha}
        rows=[{'id':d,'ingestion_status':'COMPLETED','chunk_count':43 if d==doc else 2,'name':event.native_name if d==doc else 'archived'} for d in archive]
        failed={'id':NEW,'ingestion_status':'FAILED','chunk_count':0,'name':E.native_name};empty={'messages':0,'consumers':1,'tasks':[],'read_only':True}
        native={'dataset':D,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':doc,'new_sha':event.new_sha,'status':'COMPLETED','chunk_count':43};native['proof_sha']=digest({'event':event.key,'identity':I,'native':{'dataset':D,'document':doc,'source_sha':event.new_sha,'status':'COMPLETED','chunk_count':43},'old_sha':event.old_sha})
        c={'event':event.key,'mode':'append','previous_generation':generation,'next_generation':digest({'previous':generation,'event':event.key}),'previous_graph':digest(prior),'next_graph':digest(graph),'native':native,'active_citations':digest({p:x['sha256'] for p,x in graph.items()}),'archive':digest(archive),'parse_attempt':j.read('parse_send_intent')['sha']}
        j.record('citation',c);j.record('complete',{'candidate':c,'graph':graph});proof=j.read('complete')
        with self.assertRaises(ValueError):terminal_queue_projection(dataset=D,graph=graph,archive=archive,journal=self.j,receipt=receipt,event=event,rows=rows+[failed],joined=empty)
        def project(**overrides):
            return terminal_postcommit_queue_projection(**(dict(dataset=D,graph=graph,archive=archive,journal=self.j,receipt=receipt,completed=j,complete_receipt=proof,current_identity=I,rows=rows+[failed],joined=empty)|overrides))
        self.assertEqual(project(),rows)
        self.assertTrue(verify_queue_claim(empty,phase='before_upload',dataset=D,document=None,native_rows=project()))
        drift=deepcopy(graph);drift['f1.md']={'id':graph['f2.md']['id'],'sha256':graph['f2.md']['sha256']}
        foreign=deepcopy(graph);foreign[event.path]={'id':event.old_id,'sha256':event.old_sha}
        wrong=deepcopy(proof);wrong['value']['candidate']['parse_attempt']='0'*64
        for bad in ({'graph':prior},{'graph':drift},{'graph':foreign},{'graph':graph|{'f1.md':None}},{'archive':archive|{doc:'0'*64}},{'current_identity':J},{'complete_receipt':wrong},{'completed':self.j},{'rows':rows},{'rows':rows+[failed,failed]},{'rows':rows+[failed,{'id':'6'*32,'ingestion_status':'FAILED','name':'foreign','chunk_count':0}]},{'rows':[x|{'chunk_count':42} if x['id']==doc else x for x in rows]+[failed]},{'joined':empty|{'messages':1,'tasks':[{'document':doc,'dataset':D,'task':'5'*32}]}}):
            with self.assertRaises(ValueError):project(**bad)

class ExactTerminalArchiveBindingTests(unittest.TestCase):
    def test_receipt_copy_is_valid_but_another_witness_or_modified_receipt_is_not(self):
        from ragbridge.owner_failed_parse_retry import TerminalArchiveBinding
        witness=object();receipt={'sha':'a'*64,'value':{'proof':'b'*64}}
        pin=TerminalArchiveBinding(witness,receipt)
        pin.require((witness,deepcopy(receipt)))
        for wrong in ((object(),deepcopy(receipt)),(witness,{'sha':'a'*64,'value':{'proof':'c'*64}}),None, [witness,receipt],(witness,receipt,None)):
            with self.assertRaises(ValueError):pin.require(wrong)
    def test_late_mutation_cannot_become_its_own_expected_value(self):
        from ragbridge.owner_failed_parse_retry import TerminalArchiveBinding
        witness=object();receipt={'sha':'a'*64,'value':{'proof':'b'*64}}
        pin=TerminalArchiveBinding(witness,receipt)
        pin.require((witness,receipt))
        receipt['value']['proof']='c'*64
        with self.assertRaises(ValueError):pin.require((witness,receipt))
