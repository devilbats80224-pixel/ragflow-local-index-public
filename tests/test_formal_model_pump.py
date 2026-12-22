import os
import tempfile
import unittest
from ragbridge.native_hold import DurableNativeHold
from ragbridge.formal_model_pump import FormalRelayEpochBridge,owner_transaction,model_pump,authorize_handoff
class Tests(unittest.TestCase):
    def hold_latch(self, verify=lambda *a:False):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fd=os.open(temp.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.addCleanup(os.close,fd)
        st=os.fstat(fd)
        return DurableNativeHold(fd,(st.st_dev,st.st_ino),
             observe_dir=lambda:(os.stat(temp.name).st_dev,os.stat(temp.name).st_ino),verify_receipt=verify)
    def setUp(self):
        self.live=True; self.runtime='a'*64; self.calls=[]
        class Gate:
            def admit(_,p):
                return (lambda f:f(p)) if p=={'input':['approved-eight-exact-source']} else None
        self.gate=Gate()
        self.bridge=FormalRelayEpochBridge(incumbent_guard=lambda p:p=={'input':['old-query']},
            gate=self.gate,incumbent_identity='a'*64,observe_identity=lambda:self.runtime)
    def act(self,p):self.calls.append(p);return len(self.calls)
    def active(self):return self.live
    def test_serial_route_and_expiry(self):
        old=self.bridge.admission({'input':['old-query']})
        self.assertEqual(old(self.act),1)
        def ops():
            self.assertIsNone(old(self.act))
            self.assertIsNone(self.bridge.admission({'input':['old-query']}))
            self.assertIsNone(self.bridge.admission({'input':['out-of-scope']}))
            parse=self.bridge.admission({'input':['approved-eight-exact-source']})
            self.assertEqual(parse(self.act),2)
            self.live=False
            self.assertIsNone(parse(self.act))
            return parse
        stale=owner_transaction(bridge=self.bridge,mounted_gate=self.gate,active=self.active,execute_v3=ops)
        self.assertIsNone(stale(self.act))
        self.assertEqual(self.bridge.admission({'input':['old-query']})(self.act),3)
    def test_absent_gate_prevents_even_upload(self):
        for gate in (None,object()):
            with self.assertRaises(ValueError):
                owner_transaction(bridge=self.bridge,mounted_gate=gate,active=self.active,execute_v3=lambda:self.calls.append('upload'))
        self.assertFalse(self.calls)
    def test_drift_prevents_queued_callback(self):
        queued=self.bridge.admission({'input':['old-query']})
        self.runtime='b'*64
        self.assertIsNone(queued(self.act))
        self.assertIsNone(self.bridge.admission({'input':['old-query']}))
        self.assertFalse(self.calls)
    def test_exception_restores_incumbent(self):
        with self.assertRaises(ZeroDivisionError):
            owner_transaction(bridge=self.bridge,mounted_gate=self.gate,active=self.active,execute_v3=lambda:1/0)
        self.assertTrue(self.bridge.admission({'input':['old-query']}))

    def test_model_pump_with_real_gate_and_single_existing_stream(self):
        from io import StringIO
        from types import SimpleNamespace
        import json
        from ragbridge.formal_owner import EmbeddingGate

        gate=EmbeddingGate()
        bridge=FormalRelayEpochBridge(incumbent_guard=lambda p:p=={'input':['old-query']},
            gate=gate,incumbent_identity='a'*64,observe_identity=lambda:self.runtime)
        seen=[]
        def run(rows):
            relay=SimpleNamespace(stdout=StringIO(''.join(json.dumps(r)+'\n' for r in rows)),stdin=StringIO())
            def embed(payload):
                seen.append(payload)
                return {'model':'verified-local','embeddings':[[0.5]*1024]}
            model_pump(relay,bridge=bridge,native_embed=embed)
            return [json.loads(v) for v in relay.stdin.getvalue().splitlines()]
        old={'input':['old-query']}; target={'input':['positive approved caption']}
        malformed={'input':'not-a-list'}; foreign={'input':['foreign']}
        self.assertEqual(len(run([old,malformed])[0]['embeddings']),1)
        def active_run():
            return gate.query('positive approved caption',lambda v:v==target,
                              lambda:run([old,target,foreign]))
        replies=owner_transaction(bridge=bridge,mounted_gate=gate,active=self.active,execute_v3=active_run)
        self.assertEqual(replies[0],{})
        self.assertEqual(replies[1]['model'],'verified-local')
        self.assertEqual(replies[2],{})
        self.assertEqual(run([target,old])[0],{})
        self.assertEqual(seen,[old,target,old])

    def test_handoff_refuses_teardown_and_nonzero_queue(self):
        expected={key:char*64 for key,char in zip(
            ('launcher','reader','relay','provider','model','generation'),'abcdef')}
        observed={'bindings':expected,'old_launcher_owned_teardown':True,'old_launcher_restartable':False,
                  'same_relay_single_owner':True,'same_controller_gate_attached':True}
        quiet={'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True}
        rollback={k:expected[k] for k in ('launcher','reader','relay','generation')}
        rollback['independent_can_reacquire']=True
        check=lambda:authorize_handoff(expected=expected,observed=observed,quiesced=quiet,rollback=rollback)
        self.assertFalse(check())
        observed['old_launcher_owned_teardown']=False;observed['old_launcher_restartable']=True
        self.assertTrue(check())
        quiet['active_parses']=1;self.assertFalse(check())
        quiet['active_parses']=0;rollback['independent_can_reacquire']=False
        self.assertFalse(check())

    def test_same_relay_transition_retains_original_pipes_on_failure(self):
        from io import StringIO
        from types import SimpleNamespace
        from ragbridge.formal_model_pump import ExistingRelayController
        expected={key:char*64 for key,char in zip(
            ('launcher','reader','relay','provider','model','generation'),'abcdef')}
        state={'observed':{'bindings':expected,'old_launcher_owned_teardown':False,
                           'old_launcher_restartable':True,'same_relay_single_owner':True,
                           'same_controller_gate_attached':True},
               'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True},
               'rollback':{k:expected[k] for k in ('launcher','reader','relay','generation')}}
        state['rollback']['independent_can_reacquire']=True
        pipes=StringIO(),StringIO()
        def not_allowed(*a):self.fail('handoff attempted to terminate incumbent process')
        relay=SimpleNamespace(stdin=pipes[0],stdout=pipes[1],terminate=not_allowed,kill=not_allowed)
        execute=[]
        controller=ExistingRelayController(held_relay=relay,bridge=self.bridge,gate=self.gate,
                    native_embed=self.act,observe_state=lambda:state,hold_latch=self.hold_latch())
        state['observed']['old_launcher_owned_teardown']=True
        self.assertEqual(controller.transition(expected=expected,active=self.active,
              run_v3=lambda *_:execute.append('upload'))['status'],'hold_relay_handoff')
        self.assertFalse(execute)
        state['observed']['old_launcher_owned_teardown']=False
        def raises(*_):
            execute.append('entered')
            raise RuntimeError('isolated fixture')
        with self.assertRaises(RuntimeError):
            controller.transition(expected=expected,active=self.active,run_v3=raises)
        self.assertEqual(execute,['entered'])
        self.assertEqual((relay.stdin,relay.stdout),pipes)
        self.assertFalse(any(p.closed for p in pipes))
        self.assertTrue(self.bridge.admission({'input':['old-query']}))

    def test_pending_model_admission_rejected_after_pipe_and_identity_drift(self):
        from io import StringIO
        from types import SimpleNamespace
        from ragbridge.formal_model_pump import ExistingRelayController
        expected={key:char*64 for key,char in zip(
            ('launcher','reader','relay','provider','model','generation'),'abcdef')}
        state={'observed':{'bindings':expected,'old_launcher_owned_teardown':False,
                           'old_launcher_restartable':True,'same_relay_single_owner':True,
                           'same_controller_gate_attached':True},
               'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True},
               'rollback':{k:expected[k] for k in ('launcher','reader','relay','generation')}}
        state['rollback']['independent_can_reacquire']=True
        relay=SimpleNamespace(stdin=StringIO(),stdout=StringIO())
        controller=ExistingRelayController(held_relay=relay,bridge=self.bridge,gate=self.gate,
                    native_embed=self.act,observe_state=lambda:state,hold_latch=self.hold_latch())
        def work(*lease):
            pending=self.bridge.admission({'input':['approved-eight-exact-source']})
            self.assertIsNotNone(pending)
            relay.stdout=StringIO()
            state['observed']['same_controller_gate_attached']=False
            self.assertIsNone(pending(self.act))
            self.assertFalse(self.calls)
            if lease:self.assertFalse(lease[0]())
            return 'held'
        self.assertEqual(controller.transition(expected=expected,active=self.active,run_v3=work),
                         {'status':'hold_native_readback_required','written':None,'receipt':None,'attempt':None})

    def test_own_native_counters_advance_foreign_race_refuses(self):
        from io import StringIO
        from types import SimpleNamespace
        from ragbridge.formal_model_pump import ExistingRelayController
        from ragbridge.formal_owner import EmbeddingGate
        pins={k:c*64 for k,c in zip(('launcher','reader','relay','provider','model','generation'),'abcdef')}
        state={'observed':{'bindings':pins,'old_launcher_owned_teardown':False,
                           'old_launcher_restartable':True,'same_relay_single_owner':True,
                           'same_controller_gate_attached':True},
               'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True},
               'rollback':{k:pins[k] for k in ('launcher','reader','relay','generation')}}
        state['rollback']['independent_can_reacquire']=True
        relay=SimpleNamespace(stdin=StringIO(),stdout=StringIO())
        gate=EmbeddingGate()
        bridge=FormalRelayEpochBridge(incumbent_guard=lambda p:p=={'input':['old-query']},
            gate=gate,incumbent_identity='a'*64,observe_identity=lambda:self.runtime)
        controller=ExistingRelayController(held_relay=relay,bridge=bridge,gate=gate,
                    native_embed=self.act,observe_state=lambda:state,hold_latch=self.hold_latch())
        expected={'source':'d'*64,'lease':'9'*64}
        known=lambda p:p.keys()=={'source','lease','kind'} and all(p[k]==v for k,v in expected.items())
        target={'input':['approved-eight-exact-source']}
        def good(active,own):
            for kind,counter in [('upload','active_uploads'),('parse','active_parses')]:
                job=expected|{'kind':kind}
                with own(job):
                    state['owned_job']=job
                    state['quiesced'][counter]=1
                    self.assertTrue(active())
                    if kind=='parse':
                        state['quiesced']['pending_model_requests']=1
                        self.assertEqual(gate.query('approved-eight-exact-source',lambda p:p==target,
                                                   lambda:bridge.admission(target)(self.act)),1)
                        state['quiesced']['pending_model_requests']=0
                    state['quiesced'][counter]=0
                    del state['owned_job']
                    self.assertTrue(active())
            return 'owned_upload_parse_poll_complete'
        self.assertEqual(controller.transition(expected=pins,active=self.active,run_v3=good,
                          verify_claim=known),'owned_upload_parse_poll_complete')
        def foreign(active,own):
            job=expected|{'kind':'parse'}
            with own(job):
                state['owned_job']=job|{'lease':'0'*64}
                state['quiesced']['pending_model_requests']=1
                self.assertFalse(active())
                self.assertIsNone(bridge.admission(target))
        with self.assertRaises(ValueError):
            controller.transition(expected=pins,active=self.active,run_v3=foreign,verify_claim=known)
        self.assertEqual(self.calls,[target])

    def test_actual_native_attempt_then_drift_writes_typed_hold_receipt(self):
        from io import StringIO
        from types import SimpleNamespace
        from ragbridge.formal_model_pump import ExistingRelayController
        pins={k:c*64 for k,c in zip(('launcher','reader','relay','provider','model','generation'),'abcdef')}
        state={'observed':{'bindings':pins,'old_launcher_owned_teardown':False,
                           'old_launcher_restartable':True,'same_relay_single_owner':True,
                           'same_controller_gate_attached':True},
               'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True},
               'rollback':{k:pins[k] for k in ('launcher','reader','relay','generation')}}
        state['rollback']['independent_can_reacquire']=True
        relay=SimpleNamespace(stdin=StringIO(),stdout=StringIO())
        controller=ExistingRelayController(held_relay=relay,bridge=self.bridge,gate=self.gate,
                   native_embed=self.act,observe_state=lambda:state,hold_latch=self.hold_latch())
        job={'kind':'upload','source':'a'*64,'lease':'b'*64}
        sealed=[]
        def receipt(doc):
            sealed.append(doc)
            return 'e'*64
        attempts=[]; attempt_ids=[]
        def work(active,own):
            with own(job) as lease:
                attempt_ids.append(lease.native_attempt())
                attempts.append('one simulated native upload')
                state['observed']['same_controller_gate_attached']=False
        result=controller.transition(expected=pins,active=self.active,run_v3=work,
                         verify_claim=lambda c:c==job,record_hold=receipt)
        self.assertEqual(result,{'status':'hold_native_readback_required','written':None,'receipt':'e'*64,'attempt':attempt_ids[0]})
        self.assertEqual(attempts,['one simulated native upload'])
        self.assertEqual(sealed,[{'status':'hold_native_readback_required','written':None,
                                  'no_retry':True,'attempt':attempt_ids[0],'job':job,'bindings':pins}])

    def test_oserror_blocks_next_controller_until_independent_readback(self):
        from io import StringIO
        from types import SimpleNamespace
        from ragbridge.formal_model_pump import ExistingRelayController
        pins={k:c*64 for k,c in zip(('launcher','reader','relay','provider','model','generation'),'abcdef')}
        state={'observed':{'bindings':pins,'old_launcher_owned_teardown':False,
                           'old_launcher_restartable':True,'same_relay_single_owner':True,
                           'same_controller_gate_attached':True},
               'quiesced':{'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True},
               'rollback':{k:pins[k] for k in ('launcher','reader','relay','generation')}}
        state['rollback']['independent_can_reacquire']=True
        relay=SimpleNamespace(stdin=StringIO(),stdout=StringIO())
        job={'kind':'upload','source':'0'*64,'lease':'1'*64}
        accepted={}
        hold=self.hold_latch(lambda value,attempt,record: value['job']==job and
                 value['bindings']==pins and accepted.get(attempt)==record)
        def build():
            return ExistingRelayController(held_relay=relay,bridge=self.bridge,gate=self.gate,
                native_embed=self.act,observe_state=lambda:state,hold_latch=hold)
        calls=[]
        def lost(active,own):
            with own(job) as gate:
                attempt=gate.native_attempt()
                calls.append(attempt)
                raise OSError('socket closed after native request')
        a=build().transition(expected=pins,active=self.active,run_v3=lost,verify_claim=lambda c:c==job)
        self.assertEqual(a['status'],'hold_native_readback_required')
        self.assertIsNone(a['written'])
        self.assertEqual(calls,[a['attempt']])
        b=build().transition(expected=pins,active=self.active,run_v3=lost,verify_claim=lambda c:c==job)
        self.assertEqual(b,{'status':'hold_previous_native_readback','written':None})
        self.assertEqual(len(calls),1)
        with hold.lease() as journal:
            with self.assertRaises(ValueError):
                journal.resolve(a['attempt'],'2'*64)
            self.assertFalse(journal.clear())
            accepted[a['attempt']]='3'*64
            journal.resolve(a['attempt'],'3'*64)
            self.assertTrue(journal.clear())
        self.assertEqual(build().transition(expected=pins,active=self.active,run_v3=lambda *_:'readback_satisfied'),
                         'readback_satisfied')
        self.assertEqual(len(calls),1)
