from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import os
import unittest
from unittest.mock import patch

from ragbridge.sequence import digest

def sh(raw):
    return sha256(raw).hexdigest()


class FormalOwnerRuntime(unittest.TestCase):
    def setUp(self):
        from ragbridge.formal_owner import EmbeddingGate
        self.gate=EmbeddingGate()
        self.raw=b'Synthetic exact approved source'
        self.old={'one.md':sh(b'old'),'two.md':sh(b'unrelated old')}
        self.current={'one.md':sh(self.raw),'two.md':sh(b'unrelated new')}
        self.graph={'one.md':'b'*32,'two.md':'c'*32}
        self.request=dict(dataset='a'*32,instance='a'*64,reader='b'*64,relay='c'*64,
                          account_uid=os.geteuid(),graph=self.graph,bound=self.old,final=self.current,
                          active=self.old,question='find revised note',directory=Path('/fixture/private'),
                          attest_events=lambda old,new:[('one.md',self.old['one.md'],self.current['one.md']),
                                                       ('two.md',self.old['two.md'],self.current['two.md'])],
                          verify_completion=lambda *event:False,
                          verify_final=lambda fingerprint:fingerprint==digest(self.current))
        self.calls=[]

    def payload(self, raw):
        return {'input':[raw]}

    def test_real_mode_is_bound_to_current_instance_event_and_fails_closed_after(self):
        @contextmanager
        def capability(binding):
            self.assertEqual(binding['full_generation'],digest(self.current))
            self.assertEqual(binding['source'],sh(self.raw))
            self.assertEqual(binding['old_id'],self.graph['one.md'])
            self.assertEqual(binding['instance'],self.request['instance'])
            yield SimpleNamespace(binding=binding,valid=lambda b:b==binding,load_source=lambda p:self.raw,
                arm_source=lambda raw,source,name,question:
                    lambda data:data==self.payload(raw.decode()) or data==self.payload(question),
                native=SimpleNamespace(**{k:lambda *a:None for k in
                    ['authorization','connect','indexed_citation','catalog','retrieve','original']}))

        def advance(directory,before,after,**kw):
            self.assertEqual(set(after),set(before))
            self.assertEqual(after['two.md'],self.old['two.md'])
            self.assertEqual(kw['load_source']('one.md'),self.raw)
            self.assertEqual(self.gate.embed(self.payload(self.raw.decode()),lambda _:1),1)
            self.assertIsNone(self.gate.embed(self.payload('unrelated'),self.fail))
            self.assertIsNone(self.gate.query('unrelated query',lambda _:True,self.fail))
            self.calls.append('advance')
            return {'status':'verified_candidate_no_switch','switch':False}

        with patch('ragbridge.formal_owner.owner_append.advance',side_effect=advance):
            result=self.gate.advance(capability=capability,**self.request)
        self.assertEqual(result['status'],'verified_candidate_no_switch')
        self.assertEqual(self.calls,['advance'])
        self.assertIsNone(self.gate.embed(self.payload(self.raw.decode()),self.fail))
        self.assertEqual(self.gate.query('existing query',lambda x:set(x)=={'input'},lambda:
            self.gate.embed(self.payload('existing query'),lambda _:2)),2)
        self.assertIsNone(self.gate.embed(self.payload('existing query'),self.fail))
        self.assertIsNone(self.gate.query('existing query',lambda x:set(x)=={'input'},lambda:
            self.gate.embed(self.payload('existing query')|{'foreign':True},self.fail)))

    def test_rejects_copied_or_wrong_grant_and_drift_before_native(self):
        @contextmanager
        def wrong_grant(binding):
            yield SimpleNamespace(binding=binding|{'dataset':'f'*32})

        @contextmanager
        def drifted(binding):
            yield SimpleNamespace(binding=binding,valid=lambda b:b==binding,load_source=lambda _:b'unapproved',
                                  arm_source=self.fail)

        with patch('ragbridge.formal_owner.owner_append.advance',side_effect=self.fail):
            for capability in (wrong_grant,drifted):
                with self.subTest(capability=capability):
                    self.assertEqual(self.gate.advance(capability=capability,**self.request)['status'],'hold_owner_append')
        self.assertIsNone(self.gate.embed(self.payload(self.raw.decode()),self.fail))

    def test_context_failure_disarms_existing_model_worker(self):
        @contextmanager
        def capability(binding):
            yield SimpleNamespace(binding=binding,valid=lambda b:b==binding,load_source=lambda p:self.raw,
                arm_source=lambda *a:lambda _:True,
                native=SimpleNamespace(**{k:lambda *a:None for k in
                    ['authorization','connect','indexed_citation','catalog','retrieve','original']}))
        with patch('ragbridge.formal_owner.owner_append.advance',side_effect=OSError):
            self.assertEqual(self.gate.advance(capability=capability,**self.request)['status'],'hold_owner_append')
        self.assertIsNone(self.gate.embed(self.payload(self.raw.decode()),self.fail))


    def test_no_native_callback_after_lease_revocation(self):
        valid=True
        @contextmanager
        def capability(binding):
            yield SimpleNamespace(binding=binding,valid=lambda _:valid,
                load_source=lambda p:self.raw,arm_source=lambda *a:lambda _:True,
                native=SimpleNamespace(**{k:self.fail for k in
                    ['authorization','connect','indexed_citation','catalog','retrieve','original']}))
        def advance(*a,**kw):
            nonlocal valid
            valid=False
            self.assertIsNone(self.gate.embed(self.payload('expired'),self.fail))
            return kw['connect']('127.0.0.1',80,10)
        with patch('ragbridge.formal_owner.owner_append.advance',side_effect=advance):
            self.assertEqual(self.gate.advance(capability=capability,**self.request)['status'],'hold_owner_append')


    def test_delayed_same_query_payload_cannot_cross_mode_epoch(self):
        payload=self.payload('same query')
        old=self.gate.query('same query',lambda _:True,lambda:self.gate.admit(payload))
        assert callable(old)
        def next_epoch():
            self.assertIsNone(old(self.fail))
            current=self.gate.admit(payload)
            self.assertIsNotNone(current)
            return current(lambda _:3)
        self.assertEqual(self.gate.query('same query',lambda _:True,next_epoch),3)

    def test_model_thread_executes_scoped_request_and_competing_query_stays_closed(self):
        from threading import Thread
        answer=[]
        payload=self.payload('same query')
        def inside():
            allowed=self.gate.admit(payload)
            def worker():
                answer.append(self.gate.query('competing query',lambda _:True,self.fail))
                answer.append(allowed(lambda x:x))
            t=Thread(target=worker)
            t.start()
            t.join(2)
            self.assertFalse(t.is_alive())
        self.gate.query('same query',lambda _:True,inside)
        self.assertEqual(answer,[None,payload])
