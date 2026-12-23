"""Synthetic same-row no-delete retry, never a live native operation."""
import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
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
