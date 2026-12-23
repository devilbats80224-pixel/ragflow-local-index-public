"""Synthetic durable terminal repair; no actual transport or native mutation."""
import unittest
from dataclasses import replace
import test_owner_failed_parse_retry as f
from ragbridge.owner_failed_parse_retry import record_terminal_retry_failure,_digest
from ragbridge.owner_terminal_repair import RepairObservation,RepairAuthority,issue_repair,prepare_repair,repair_request,final_repair_guard,record_repair_completed,promote_repair,reconstruct_repair

class RepairTests(unittest.TestCase):
    def setUp(self):
        fixture=f.Test();fixture.setUp();self.addCleanup(fixture.doCleanups)
        self.j=fixture.j;self.e=f.E;self.clock=[10]
        p=fixture.issue();m=fixture.prepare(p);self.assertTrue(fixture.guard(p,m))
        self.graph={f.E.path:{'id':f.OLD,'sha256':f.A}}|{f'f{i}.md':{'id':f'{i+20:032x}','sha256':f'{i+20:064x}'} for i in range(21)}
        failure={'dataset':f.D,'document':f.NEW,'source_sha':f.B,'task':f.TASK,'previous_log':f.LOG,'previous_run':1,'previous_event':98,'previous_event_sha':f.ERROR,'current_log':f.NEWLOG,'current_run':2,'current_event':99,'current_event_sha':'8'*64,'status':'FAILED','chunks':0,'index_rows':0,'queue_empty':True,'terminal':True,'principal_sha':'9'*64,'proof_sha':'a'*64}
        q=record_terminal_retry_failure(self.j,failure,self.graph,verify_native=lambda *_:'a'*64,verify_graph=lambda *_:True)
        # Current active graph may have progressed on another path.
        self.graph['f0.md']={'id':'d'*32,'sha256':'b'*64}
        self.obs=RepairObservation(f.I,'9'*64,'c'*64,_digest(self.graph),q['sha'],f.NEW,f.TASK,f.NEWLOG,2,99,'8'*64,f.B,'FAILED',0,0,True,'a'*64)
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
        return {'identity':f.I,'principal_sha':'9'*64,'document':f.NEW,'task':f.TASK,'previous_log':f.NEWLOG,'previous_event':99,'previous_event_sha':'8'*64,'current_log':'5'*32,'current_event':100,'current_event_sha':'4'*64,'run_count':3,'source_sha':f.B,'status':'COMPLETED','chunks':4,'index_rows':4,'queue_empty':True,'proof_sha':'6'*64}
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
