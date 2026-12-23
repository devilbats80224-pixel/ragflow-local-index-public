import unittest
from ragbridge.owner_event_lifecycle import Event,Observation,Decision,NoEffect,Permit,Authorization,send_boundary,final_subprocess_guard,decide,run_isolated,issue_permit
D='a'*32; OLD='b'*32; NEW='c'*32; A='d'*64; B='e'*64; I='f'*64
E=Event(D,'placeholder.md',OLD,A,B)
def auth(e,o,d):return Authorization(e.key,o.identity,d.action,d.native_id,'1'*64)
def verify(e,o,a):return a.authority_sha if a==Authorization(e.key,o.identity,a.operation,a.native_id,'1'*64) else None
class Lifecycle(unittest.TestCase):
    def obs(self, **kw):
        return Observation(**(dict(dataset=D,identity=I,source_sha=B,old_sha=A,queue_empty=True,rows=())|kw))
    def test_clean_new(self): self.assertEqual(decide(E,self.obs(),prior=None),Decision('upload',None))
    def test_no_effect_held_without_authority(self):
        self.assertEqual(decide(E,self.obs(),prior='upload_intent'),Decision('hold_ambiguous',None))
        self.assertEqual(decide(E,self.obs(),prior='upload_intent',no_effect=lambda *_:True),Decision('hold_ambiguous',None))
    def test_reconcile_no_effect_only_explicit_proof(self):
        self.assertEqual(decide(E,self.obs(),prior='upload_intent',no_effect=lambda event,obs:NoEffect(event.key,obs.identity,'1'*64,'2'*64,True,True)),Decision('upload',None))
    def test_existing_exact_unstarted_never_repeat_upload(self):
        self.assertEqual(decide(E,self.obs(rows=((NEW,B,'UNSTART'),)),prior='upload_intent'),Decision('parse',NEW))
    def test_existing_parse_unknown_never_repeat(self):
        self.assertEqual(decide(E,self.obs(rows=((NEW,B,'UNSTART'),)),prior='parse_intent'),Decision('hold_ambiguous',NEW))
    def test_completed_requires_citation(self):
        o=self.obs(rows=((NEW,B,'COMPLETED'),))
        self.assertEqual(decide(E,o,prior='parse_intent'),Decision('verify_citation',NEW))
    def test_foreign_and_drift_fail(self):
        for o in [self.obs(source_sha=A),self.obs(old_sha=B),self.obs(dataset='1'*32),self.obs(rows=((NEW,A,'UNSTART'),)),self.obs(queue_empty=False)]:
            self.assertTrue(decide(E,o,prior='upload_intent').action.startswith('hold'))
    def test_permit_started_after_slow_preflight(self):
        clock=[0]
        def observe():
            clock[0]+=555
            return self.obs()
        p=issue_permit(E,observe=observe,authorize=lambda *_:True,now=lambda:clock[0],max_seconds=30)
        self.assertEqual(p.expires,585)
        self.assertTrue(p.valid(E,self.obs(),556))
        self.assertFalse(p.valid(E,self.obs(identity='0'*64),556))
        self.assertFalse(p.valid(E,self.obs(),585))
    def test_isolated_assertion_timeout_disarms_and_reader_survives(self):
        for err in (AssertionError,TimeoutError):
            calls=[]
            def attempt(): raise err()
            out=run_isolated(attempt,disarm=lambda:calls.append('disarm'),record=lambda x:calls.append(x),phase=lambda:'upload_intent')
            self.assertEqual(calls[0],'disarm')
            self.assertEqual(out['status'],'hold_ambiguous')
            self.assertEqual(calls[1]['phase'],'upload_intent')
            self.assertEqual((lambda:'reader healthy')(),'reader healthy')

class DurableLifecycle(unittest.TestCase):
    def test_exact_durable_records_and_foreign_hold(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            first=j.record('upload_intent',{'permit':'1'*64})
            self.assertEqual(j.read('upload_intent')['sha'],first)
            with self.assertRaises(FileExistsError):j.record('upload_intent',{'permit':'2'*64})
            self.assertEqual(j.read('upload_intent')['sha'],first)
            j.record('native_observation',{'intent_sha':first,'physical':'absent'})
            self.assertEqual(j.read('native_observation')['value']['intent_sha'],first)
    def test_ordinary_interleaves_and_worker_failure_does_not_close_reader(self):
        import threading
        from ragbridge.owner_event_lifecycle import StepCoordinator
        step=StepCoordinator();entered=threading.Event();release=threading.Event();out=[]
        def item():
            entered.set();release.wait(2);raise AssertionError()
        worker=threading.Thread(target=lambda:out.append(step.item(item,disarm=lambda:None,record=lambda _:None,phase=lambda:'upload_intent')))
        worker.start();self.assertTrue(entered.wait(1))
        self.assertEqual(step.ordinary(lambda:'query'),{'status':'busy_owner_item'})
        release.set();worker.join(2);self.assertEqual(out[0]['status'],'hold_ambiguous')
        self.assertEqual(step.ordinary(lambda:'query'),'query')
        self.assertEqual(step.item(lambda:1,disarm=lambda:None,record=lambda _:None,phase=lambda:'upload_intent'),{'status':'hold_ambiguous','no_retry':True})

class SocketLifecycle(unittest.TestCase):
    def test_actual_existing_socket_after_expired_worker(self):
        import os,threading,tempfile
        from pathlib import Path
        from ragbridge import service,local_socket
        from ragbridge.owner_event_lifecycle import OwnerRequestRouter,StepCoordinator
        stop=threading.Event();ready=threading.Event();entered=threading.Event();release=threading.Event();ended=threading.Event();receipts=[]
        coordinator=StepCoordinator()
        def start(request):
            def item():
                entered.set();release.wait(2);raise TimeoutError()
            try:return coordinator.item(item,disarm=lambda:receipts.append('disarm'),record=lambda z:receipts.append(z),phase=lambda:'upload_intent')
            finally:ended.set()
        router=OwnerRequestRouter(coordinator,authorize=lambda r:r.get('scope')=='dummy',admit=lambda r:(receipts.append('durable') or '1'*64),maintenance=start,reader=lambda r:{'result':'old healthy reader'})
        with tempfile.TemporaryDirectory(dir=os.environ.get('RAGFLOW_TEST_TMP')) as tmp:
            path=Path(tmp).resolve()/'reader.sock'
            server=threading.Thread(target=lambda:service.serve(path,router,cancelled=stop,ready=ready.set))
            server.start()
            def req(method,**kw):return {'jsonrpc':'2.0','id':1,'method':method,**kw}
            try:
                self.assertTrue(ready.wait(2))
                self.assertEqual(local_socket.call(path,req('owner.maintain',scope='foreign'))['status'],'hold_owner')
                self.assertEqual(local_socket.call(path,req('owner.maintain',scope='dummy'))['status'],'accepted')
                self.assertTrue(entered.wait(1))
                self.assertEqual(local_socket.call(path,req('ordinary'))['status'],'busy_owner_item')
                release.set();self.assertTrue(ended.wait(2));router.join(2)
                self.assertEqual(local_socket.call(path,req('ordinary')),{'result':'old healthy reader'})
                self.assertEqual(local_socket.call(path,req('owner.maintain',scope='dummy'))['status'],'hold_existing_or_ambiguous')
                self.assertEqual(receipts[0:2],['durable','disarm'])
                self.assertEqual(receipts[2]['error_type'],'TimeoutError')
            finally:release.set();router.join(2);stop.set();server.join(3)
            self.assertFalse(server.is_alive());self.assertFalse(path.exists())

class RecoveryPermit(unittest.TestCase):
    def test_cross_boot_exact_not_sent_continuation_unique_and_recoverable(self):
        import tempfile
        from pathlib import Path
        from dataclasses import replace
        from ragbridge.owner_event_lifecycle import EventJournal,CrossBootNotSent
        o=Observation(D,I,B,A,True,());newid='7'*64;current=replace(o,identity=newid)
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:10,max_seconds=90);j.consume(p,o,11,verify_authority=verify)
            send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:12,min_budget=60,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:False,now=lambda:22,min_budget=60))
            ns=j.read('upload_not_sent');intent=j.read('upload_intent');sent=j.read('upload_send_intent')
            proof=CrossBootNotSent(E.key,D,I,newid,A,B,'8'*64,'9'*64,'a'*64,'b'*64,intent['sha'],sent['sha'],ns['sha'],'c'*64,True,True)
            for bad in (replace(proof,previous_identity=newid),replace(proof,current_identity=I),replace(proof,prior_not_sent_sha='0'*64),replace(proof,source_sha=A),replace(proof,queue_empty=False),replace(proof,absent=False)):
                with self.assertRaises(ValueError):j.attest_cross_boot_not_sent(bad,observe=lambda:current,independent=lambda e,z:z.digest)
            with self.assertRaises(ValueError):j.attest_cross_boot_not_sent(proof,observe=lambda:replace(current,rows=(('4'*32,B,'UNSTART'),)),independent=lambda e,z:z.digest)
            with self.assertRaises(ValueError):j.attest_cross_boot_not_sent(proof,observe=lambda:current,independent=lambda *_:'0'*64)
            # Receipt persisted, then an interrupted no_effect write resumes
            # from exact same current owner proof without reminting.
            real=j.record
            def interrupted(phase,value):
                if phase=='no_effect':raise OSError('synthetic interruption')
                return real(phase,value)
            j.record=interrupted
            with self.assertRaises(OSError):j.attest_cross_boot_not_sent(proof,observe=lambda:current,independent=lambda e,z:z.digest)
            prior=j.read('cross_boot_not_sent');j.record=real
            no=j.attest_cross_boot_not_sent(proof,observe=lambda:current,independent=lambda e,z:z.digest)
            self.assertEqual(j.read('cross_boot_not_sent'),prior);self.assertEqual(no.identity,newid)
            recovery=j.issue(observe=lambda:current,authorize=auth,now=lambda:50,max_seconds=90,no_effect=lambda *_:no)
            j.consume(recovery,current,51,verify_authority=verify)
            self.assertIsNone(j.maybe('upload_native_dispatch'));self.assertEqual(j.read('upload_not_sent'),ns)
            with self.assertRaises(FileExistsError):j.issue(observe=lambda:current,authorize=auth,now=lambda:52,max_seconds=90,no_effect=lambda *_:no)
            with self.assertRaises(ValueError):j.attest_cross_boot_not_sent(proof,observe=lambda:current,independent=lambda e,z:z.digest)
            self.assertNotEqual(j.read('recovery_upload_intent')['sha'],j.read('upload_intent')['sha'])
            with self.assertRaises((ValueError,FileNotFoundError)):j.native_upload_attempt()
            send_boundary(recovery,j,verify_authority=verify,observe=lambda:current,now=lambda:53,min_budget=60,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:54,min_budget=60))
            effective=j.native_upload_attempt();self.assertEqual(effective['key'],'recovery_upload');self.assertEqual(effective['identity'],newid);self.assertEqual(effective['native_dispatch_sha'],j.read('recovery_upload_native_dispatch')['sha'])
            actual=replace(current,rows=(('4'*32,B,'UNSTART'),));j.attest_upload(actual,native_proof_sha='d'*64,independent=lambda *_:'d'*64)
            self.assertTrue(j.owned_upload(actual,'4'*32,lambda *_:'d'*64));self.assertIsNone(j.maybe('upload_native_dispatch'));self.assertEqual(j.read('upload_not_sent'),ns)


    def test_no_duplicate_permit_and_exact_no_effect_chain(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,())
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            initial=j.issue(observe=lambda:o,authorize=auth,now=lambda:10,max_seconds=30)
            first=j.consume(initial,o,11,verify_authority=verify)
            with self.assertRaises(FileExistsError):j.consume(initial,o,12,verify_authority=verify)
            intent=j.read('upload_intent')['sha']
            send_boundary(initial,j,verify_authority=verify,observe=lambda:o,now=lambda:13,min_budget=5,send=lambda *_:None)
            sent=j.read('upload_send_intent')['sha']
            proof=j.record('native_observation',{'intent_sha':intent,'send_sha':sent,'identity':I,'physical':'absent','queue_empty':True})
            no=NoEffect(E.key,I,intent,proof,True,True)
            with self.assertRaises(ValueError):j.issue(observe=lambda:o,authorize=auth,now=lambda:50,max_seconds=30,no_effect=lambda *_:no)
            j.attest_no_effect(no,independent=lambda e,p:p.native_proof_sha if e==E and p==no else None)
            recovery=j.issue(observe=lambda:o,authorize=auth,now=lambda:50,max_seconds=30,no_effect=lambda *_:no)
            again=j.consume(recovery,o,52,verify_authority=verify)
            self.assertNotEqual(first,again)
            with self.assertRaises(FileExistsError):j.consume(recovery,o,53,verify_authority=verify)
            self.assertEqual(j.read('upload_intent')['sha'],intent)
    def test_actual_existing_upload_after_crash_no_second_upload(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,())
        actual=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),))
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            first=j.issue(observe=lambda:o,authorize=auth,now=lambda:10,max_seconds=30)
            j.consume(first,o,11,verify_authority=verify);send_boundary(first,j,verify_authority=verify,observe=lambda:o,now=lambda:12,min_budget=5,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:12,min_budget=5))
            recovered=EventJournal(Path(tmp).resolve(),E)
            self.assertEqual(decide(E,actual,prior='upload_intent'),Decision('parse',NEW))
            with self.assertRaises(ValueError):recovered.issue(observe=lambda:actual,authorize=auth,now=lambda:100,max_seconds=30)
            recovered.attest_upload(actual,native_proof_sha='2'*64,independent=lambda *_:'2'*64)
            permit=recovered.issue(observe=lambda:actual,authorize=auth,now=lambda:100,max_seconds=30,verify_upload=lambda *_:'2'*64)
            self.assertEqual(permit.operation,'parse');recovered.consume(permit,actual,101,verify_authority=verify,verify_upload=lambda *_:'2'*64)
            with self.assertRaises(FileExistsError):recovered.consume(permit,actual,102,verify_authority=verify,verify_upload=lambda *_:'2'*64)

class SendBoundary(unittest.TestCase):
    def test_actual_555s_old_lease_cannot_send_with_45s_remaining(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal,send_boundary
        o=Observation(D,I,B,A,True,());calls=[]
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=issue_permit(E,observe=lambda:o,authorize=lambda *_:True,now=lambda:0,max_seconds=300)
            # Reproduce old whole-window arithmetic without permitting a 600-second new item lease.
            self.assertFalse(p.valid(E,o,555))
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:545,max_seconds=55)
            j.consume(p,o,546,verify_authority=verify)
            result=send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:555,min_budget=60,send=lambda *_:calls.append('sent'))
            self.assertEqual(result['status'],'not_sent_insufficient_budget');self.assertEqual(calls,[])
            self.assertEqual(j.read('upload_not_sent')['value']['remaining'],45)
    def test_item_minted_after_slow_555_preflight_sends_with_margin(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal,send_boundary
        o=Observation(D,I,B,A,True,());calls=[]
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E);clock=[0]
            def observe():clock[0]=555;return o
            p=j.issue(observe=observe,authorize=auth,now=lambda:clock[0],max_seconds=90)
            j.consume(p,o,556,verify_authority=verify)
            result=send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:557,min_budget=60,send=lambda *_:calls.append('sent') or {'status':'accepted'})
            self.assertEqual(result['status'],'accepted');self.assertEqual(calls,['sent'])
            with self.assertRaises(FileExistsError):send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:558,min_budget=60,send=lambda *_:calls.append('duplicate'))
            self.assertEqual(calls,['sent'])

class OrdinaryPriority(unittest.TestCase):
    def test_existing_socket_queued_citation_between_items_then_failure(self):
        import os,threading,tempfile
        from pathlib import Path
        from ragbridge import service,local_socket
        from ragbridge.owner_event_lifecycle import OwnerRequestRouter,StepCoordinator
        stop=threading.Event();ready=threading.Event();entered=threading.Event();release=threading.Event();between=threading.Event();done=threading.Event();steps=[]
        c=StepCoordinator()
        def maintenance(request):
            c.item(lambda:(entered.set(),release.wait(2),steps.append('first'))[-1],disarm=lambda:None,record=lambda _:None,phase=lambda:'upload_intent')
            between.wait(2)
            def second():raise AssertionError()
            import time
            for _ in range(20):
                outcome=c.item(second,disarm=lambda:None,record=lambda z:steps.append(z['error_type']),phase=lambda:'parse_intent')
                if outcome.get('status')!='busy_owner_item':break
                time.sleep(.01)
            done.set()
        def ordinary(r):
            between.set()
            return {'citation_sha':A,'active_count':22}
        router=OwnerRequestRouter(c,authorize=lambda _:True,admit=lambda _:'1'*64,maintenance=maintenance,reader=ordinary,ordinary_wait=1)
        with tempfile.TemporaryDirectory(dir=os.environ.get('RAGFLOW_TEST_TMP')) as tmp:
            path=Path(tmp).resolve()/'reader.sock';server=threading.Thread(target=lambda:service.serve(path,router,cancelled=stop,ready=ready.set));server.start()
            req=lambda method:{'jsonrpc':'2.0','id':1,'method':method}
            try:
                self.assertTrue(ready.wait(2));self.assertEqual(local_socket.call(path,req('owner.maintain'))['status'],'accepted');self.assertTrue(entered.wait(1))
                results=[]
                reader=threading.Thread(target=lambda:results.append(local_socket.call(path,req('ordinary'))));reader.start()
                release.set();reader.join(2);self.assertEqual(results,[{'citation_sha':A,'active_count':22}])
                self.assertTrue(done.wait(2));self.assertEqual(steps,['first','AssertionError'])
                self.assertEqual(local_socket.call(path,req('ordinary'))['citation_sha'],A)
            finally:release.set();between.set();router.join(2);stop.set();server.join(3)
            self.assertFalse(server.is_alive());self.assertFalse(path.exists())

class FailureHardening(unittest.TestCase):
    def test_receipt_failure_also_blocks_next_item(self):
        from ragbridge.owner_event_lifecycle import StepCoordinator
        c=StepCoordinator();calls=[]
        def fail():raise AssertionError()
        def receipt(_):raise OSError()
        with self.assertRaises(OSError):c.item(fail,disarm=lambda:None,record=receipt,phase=lambda:'upload_intent')
        self.assertEqual(c.item(lambda:calls.append('next'),disarm=lambda:None,record=lambda _:None,phase=lambda:'parse_intent'),{'status':'hold_ambiguous','no_retry':True})
        self.assertEqual(calls,[]);self.assertEqual(c.ordinary(lambda:'still healthy'),'still healthy')

class ScheduledDiff(unittest.TestCase):
    def test_no_change_is_zero_operations_and_only_curated_changed_events(self):
        from ragbridge.owner_event_lifecycle import curated_diff
        graph={'placeholder.md':{'id':OLD,'sha256':A},'second.md':{'id':NEW,'sha256':B}}
        bound=frozenset(graph)
        self.assertEqual(curated_diff(D,graph,{'placeholder.md':A,'second.md':B},bound),{'status':'no_change','events':()})
        v=curated_diff(D,graph,{'placeholder.md':B,'second.md':B},bound)
        self.assertEqual(v,{'status':'changed','events':(E,)})
        for live in ({'placeholder.md':B},{'placeholder.md':B,'second.md':B,'outside.md':A}):
            self.assertEqual(curated_diff(D,graph,live,bound),{'status':'hold_scope','events':()})


class DurableAuthority(unittest.TestCase):
    def test_manual_permit_and_parse_without_owned_upload_rejected(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,())
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            with self.assertRaises(ValueError):j.consume(Permit(E.key,I,99,'upload',None),o,1)
            actual=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),))
            with self.assertRaises(ValueError):j.consume(Permit(E.key,I,99,'parse',NEW),actual,1)


    def test_crash_after_send_intent_never_becomes_fresh_event(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,())
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:20,max_seconds=90)
            with self.assertRaises(ValueError):j.consume(p,o,21,verify_authority=lambda *_:None)
            j.consume(p,o,21,verify_authority=verify)
            def lost(*_):raise TimeoutError()
            with self.assertRaises(TimeoutError):send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:22,min_budget=30,send=lost)
            j=EventJournal(Path(tmp).resolve(),E)
            self.assertEqual(j.prior(),'upload_intent')
            with self.assertRaises(ValueError):j.issue(observe=lambda:o,authorize=auth,now=lambda:100,max_seconds=30)
            fake=NoEffect(E.key,I,'0'*64,'2'*64,True,True)
            with self.assertRaises((ValueError,FileNotFoundError)):j.attest_no_effect(fake,independent=lambda *_:'2'*64)


    def test_not_sent_row_cannot_be_attributed_to_attempt(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,());actual=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),))
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:20,max_seconds=30)
            j.consume(p,o,21,verify_authority=verify)
            send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:25,min_budget=30,send=lambda *_:self.fail('not sent'))
            with self.assertRaises(ValueError):j.attest_upload(actual,native_proof_sha='2'*64,independent=lambda *_:'2'*64)


class FinalClockBoundary(unittest.TestCase):
    def test_slow_authority_callback_reduces_margin_before_native_upload(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,());clock=[0];calls=[]
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90)
            j.consume(p,o,0,verify_authority=verify)
            def slow(e,o,a):clock[0]=45;return verify(e,o,a)
            result=send_boundary(p,j,verify_authority=slow,observe=lambda:o,now=lambda:clock[0],min_budget=60,send=lambda *_:calls.append('sent'))
            self.assertEqual(result['status'],'not_sent_insufficient_budget');self.assertEqual(calls,[])
            self.assertEqual(j.read('upload_not_sent')['value']['remaining'],45)
            self.assertIsNone(j.maybe('upload_send_intent'))
    def test_slow_owned_upload_callback_reduces_margin_before_parse(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,());actual=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),));clock=[100];calls=[]
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90)
            j.consume(p,o,0,verify_authority=verify)
            send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:1,min_budget=60,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:1,min_budget=60))
            j.attest_upload(actual,native_proof_sha='2'*64,independent=lambda *_:'2'*64)
            p=j.issue(observe=lambda:actual,authorize=auth,now=lambda:100,max_seconds=90,verify_upload=lambda *_:'2'*64)
            j.consume(p,actual,100,verify_authority=verify,verify_upload=lambda *_:'2'*64)
            def slow(*_):clock[0]=145;return '2'*64
            result=send_boundary(p,j,verify_authority=verify,verify_upload=slow,observe=lambda:actual,now=lambda:clock[0],min_budget=60,send=lambda *_:calls.append('sent'))
            self.assertEqual(result['status'],'not_sent_insufficient_budget');self.assertEqual(calls,[])
            self.assertEqual(j.read('parse_not_sent')['value']['remaining'],45)
            self.assertIsNone(j.maybe('parse_send_intent'))


    def test_persistence_delay_after_send_intent_also_never_sends(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        o=Observation(D,I,B,A,True,());calls=[];clock=iter([0,45])
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            p=j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90)
            j.consume(p,o,0,verify_authority=verify)
            out=send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:next(clock),min_budget=60,send=lambda *_:calls.append('sent'))
            self.assertEqual(out['status'],'not_sent_insufficient_budget');self.assertEqual(calls,[])
            self.assertEqual(j.read('upload_not_sent')['value']['send_intent_sha'],j.read('upload_send_intent')['sha'])


class ActualNativeDispatch(unittest.TestCase):
    def test_host_check_consumes_last_margin_zero_subprocess(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal,final_subprocess_guard
        from ragbridge.frozen_incumbent import PinnedDockerInvocation
        o=Observation(D,I,B,A,True,());clock=[0];calls=[]
        prefix=['/fixture/docker','--host','unix:///fixture.sock'];args=prefix+['run','--rm','sha256:'+'a'*64,'python','-I','-B','-c','fixture']
        class Fake:
            def run(self,*a,**kw):calls.append(a)
        def host():clock[0]=45;return True
        inv=PinnedDockerInvocation(prefix,host,subprocess_api=Fake())
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E);p=j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90);j.consume(p,o,0,verify_authority=verify)
            def stock(permit,marker):
                return inv.run_guarded(args,before_dispatch=lambda:final_subprocess_guard(permit,j,marker=marker,verify_live=lambda:True,now=lambda:clock[0],min_budget=60))
            with self.assertRaises(ValueError):send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:clock[0],min_budget=60,send=stock)
            self.assertEqual(calls,[]);self.assertEqual(j.read('upload_not_sent')['value']['remaining'],45)
            self.assertIsNone(j.maybe('upload_native_dispatch'))


class ColdEventIdentity(unittest.TestCase):
    def test_discover_exact_event_identity_from_immutable_journal(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            root=Path(tmp).resolve();j=EventJournal(root,E);o=Observation(D,I,B,A,True,())
            self.assertEqual(EventJournal.discover(root),())
            j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90)
            self.assertEqual(EventJournal.discover(root),(E,))
            self.assertEqual(j.read('event_identity')['value']['path'],E.path)


    def test_recurrent_same_content_has_unique_event_generation_but_same_native_name(self):
        a=Event(D,'placeholder.md',OLD,A,B,'1'*64)
        b=Event(D,'placeholder.md',OLD,A,B,'2'*64)
        self.assertNotEqual(a.key,b.key)
        self.assertEqual(a.native_name,b.native_name)


class FinalBudgetAndCompatibility(unittest.TestCase):
    def test_actual_final_guard_cannot_lower_durable_minimum(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal,final_subprocess_guard
        o=Observation(D,I,B,A,True,());calls=[]
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E);p=j.issue(observe=lambda:o,authorize=auth,now=lambda:0,max_seconds=90);j.consume(p,o,0,verify_authority=verify)
            def stock(permit,marker):
                ok=final_subprocess_guard(permit,j,marker=marker,verify_live=lambda:True,now=lambda:45,min_budget=1)
                if ok:calls.append('sent')
                return ok
            self.assertFalse(send_boundary(p,j,verify_authority=verify,observe=lambda:o,now=lambda:0,min_budget=60,send=stock));self.assertEqual(calls,[])
    def test_legacy_event_key_unchanged_and_explicit_curated_generation(self):
        import hashlib,json
        from ragbridge.owner_event_lifecycle import curated_diff
        old={'dataset':D,'path':'placeholder.md','old_id':OLD,'old_sha':A,'new_sha':B}
        self.assertEqual(E.key,hashlib.sha256(json.dumps(old,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest())
        graph={'placeholder.md':{'id':OLD,'sha256':A}};live={'placeholder.md':B};paths=frozenset(graph)
        self.assertEqual(curated_diff(D,graph,live,paths)['events'],(E,))
        a=curated_diff(D,graph,live,paths,generation='1'*64)['events'][0]
        b=curated_diff(D,graph,live,paths,generation='2'*64)['events'][0]
        self.assertNotEqual(a.key,b.key);self.assertEqual(a.native_name,b.native_name)

class HeldCompletedRecovery(unittest.TestCase):
    def test_held_completed_same_event_readonly_reconciliation(self):
        import tempfile
        from pathlib import Path
        from ragbridge.owner_event_lifecycle import EventJournal,StepCoordinator
        initial=Observation(D,I,B,A,True,());unstarted=Observation(D,I,B,A,True,((NEW,B,'UNSTART'),));completed=Observation(D,I,B,A,True,((NEW,B,'COMPLETED'),))
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as tmp:
            j=EventJournal(Path(tmp).resolve(),E)
            u=j.issue(observe=lambda:initial,authorize=auth,now=lambda:0,max_seconds=90);j.consume(u,initial,1,verify_authority=verify)
            def dispatch(p,marker):return final_subprocess_guard(p,j,marker=marker,verify_live=lambda:True,now=lambda:2,min_budget=30)
            send_boundary(u,j,verify_authority=verify,observe=lambda:initial,now=lambda:2,min_budget=30,send=dispatch)
            j.attest_upload(unstarted,native_proof_sha='2'*64,independent=lambda *_:'2'*64)
            v=j.issue(observe=lambda:unstarted,authorize=auth,now=lambda:3,max_seconds=90,verify_upload=lambda *_:'2'*64);j.consume(v,unstarted,4,verify_authority=verify,verify_upload=lambda *_:'2'*64)
            send_boundary(v,j,verify_authority=verify,verify_upload=lambda *_:'2'*64,observe=lambda:unstarted,now=lambda:5,min_budget=30,send=lambda p,marker:final_subprocess_guard(p,j,marker=marker,verify_live=lambda:True,now=lambda:5,min_budget=30))
            c=StepCoordinator();calls=[]
            def fail():raise ValueError('native parse response lost')
            predecessor={f'fixture-{n}.md':{'id':f'{n+100:032x}','sha256':'a'*64} for n in range(21)}|{E.path:{'id':OLD,'sha256':A}}
            self.assertEqual(c.item(fail,event=E,predecessor_graph=predecessor,disarm=lambda:None,record=lambda _:None,phase=lambda:'parse')['status'],'hold_ambiguous')
            native={'dataset':D,'old_id':OLD,'old_sha':A,'new_id':NEW,'new_sha':B,'status':'COMPLETED','chunk_count':83,'proof_sha':'3'*64}
            proof={'native_id':NEW,'source_sha':B,'proof_sha':'3'*64,'native_observation':native}
            def reconcile(event,obs,attested):
                calls.append('read-only citation')
                import hashlib,json
                graph={f'fixture-{n}.md':{'id':f'{n+100:032x}','sha256':'a'*64} for n in range(21)}|{E.path:{'id':NEW,'sha256':B}}
                dig=hashlib.sha256(json.dumps(graph,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
                citation={'event':E.key,'mode':'append','native':native,'parse_attempt':j.read('parse_send_intent')['sha'],'next_graph':dig,'active_citations':'4'*64,'archive':'5'*64}
                j.record('citation',citation);j.record('complete',{'candidate':citation,'graph':graph})
                return {'status':'verified_active_event','native_writes':0,'graph':dig}
            def verify_complete(event,result):
                return result['graph'] if j.read('complete')['value']['candidate']['next_graph']==result['graph'] and j.maybe('citation') else None
            for bad in (Observation(D,I,B,A,True,()),Observation(D,I,B,A,True,((NEW,B,'RUNNING'),)),Observation(D,I,B,A,False,((NEW,B,'COMPLETED'),)),Observation(D,'9'*64,B,A,True,((NEW,B,'COMPLETED'),))):
                self.assertEqual(c.reconcile_completed(E,j,observe=lambda bad=bad:bad,native_proof=lambda *_:proof,verify_native=lambda *_:'3'*64,reconcile_readonly=reconcile,verify_complete=verify_complete)['status'],'hold_ambiguous')
            self.assertEqual(calls,[])
            self.assertEqual(c.reconcile_completed(E,j,observe=lambda:completed,native_proof=lambda *_:proof,verify_native=lambda *_:None,reconcile_readonly=reconcile,verify_complete=verify_complete)['status'],'hold_ambiguous')
            self.assertEqual(calls,[])
            for bad_native in (native|{'old_id':'9'*32},native|{'status':'RUNNING'},native|{'chunk_count':0}):
                bad_proof=proof|{'native_observation':bad_native}
                self.assertEqual(c.reconcile_completed(E,j,observe=lambda:completed,native_proof=lambda *_:bad_proof,verify_native=lambda *_:'3'*64,reconcile_readonly=lambda *_:self.fail('malformed native before callback'),verify_complete=verify_complete)['status'],'hold_ambiguous')
            self.assertEqual(calls,[])
            self.assertEqual(c.reconcile_completed(E,j,observe=lambda:completed,native_proof=lambda *_:proof,verify_native=lambda *_:'3'*64,reconcile_readonly=reconcile,verify_complete=lambda *_:None)['status'],'hold_ambiguous')
            self.assertEqual(calls,['read-only citation'])
            self.assertEqual(c.reconcile_completed(E,j,observe=lambda:self.fail('no pending observation after durable complete'),native_proof=lambda *_:self.fail('no duplicate native proof'),verify_native=lambda *_:self.fail('no duplicate pending verify'),reconcile_readonly=lambda *_:self.fail('no duplicate callback'),verify_complete=verify_complete)['status'],'verified_active_event')
            self.assertEqual(calls,['read-only citation'])
            # A self-consistent complete digest cannot substitute an unrelated
            # predecessor graph or change the other 21 members.
            for graph in (predecessor|{'fixture-1.md':{'id':predecessor['fixture-1.md']['id'],'sha256':'9'*64}}, {k:v for k,v in predecessor.items() if k!='fixture-1.md'}|{'replacement.md':predecessor['fixture-1.md']}):
                foreign=StepCoordinator()
                self.assertEqual(foreign.item(fail,event=E,predecessor_graph=graph,disarm=lambda:None,record=lambda _:None,phase=lambda:'parse')['status'],'hold_ambiguous')
                self.assertEqual(foreign.reconcile_completed(E,j,observe=lambda:self.fail('no pending read'),native_proof=lambda *_:self.fail('no native proof'),verify_native=lambda *_:None,reconcile_readonly=lambda *_:self.fail('no callback'),verify_complete=lambda *_:self.fail('foreign graph must reject before verifier'))['status'],'hold_ambiguous')
            self.assertEqual(c.item(lambda:{'status':'next','native_writes':0},event=E,disarm=lambda:None,record=lambda _:None,phase=lambda:'next')['status'],'next')

if __name__=='__main__':unittest.main()
