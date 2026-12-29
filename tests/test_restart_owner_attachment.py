"""Synthetic current owner resolver contract; no live resources."""
import copy
import json
import unittest
from contextlib import contextmanager

from ragbridge.frozen_incumbent import BootQueryGate
from test_restart_registration_review import example,digest
from ragbridge import restart_owner_attachment as a


class AttachmentTests(unittest.TestCase):
    def fixture(self, *, bad_owner=False, refuse=False, bad_session=False,
                wrong_scope=False, revoke=False, retire=False, resolver_error=False, retire_owner=False, revoke_owner_at=None, witness_rename=False, receipt_log=None, replay=None, reviewer=a.review_owner_attachment):
        r,s,c=example()
        owner={k:digest(k) for k in ('principal','host','resolver','permission')}
        identity={k:v for k,v in c.items() if k not in ('citations','wrong_scope')}
        calls=[];gate=BootQueryGate();scope=None;owner_valid=True;session_checks=0
        witnesses=[{'query':f'Invented heading {i}','sha256':v}
                   for i,v in enumerate(list(r['active'].values())[:2])]
        if witness_rename:witnesses[0]['query']='Changed invented heading'
        lookup={x['query']:x['sha256'] for x in witnesses}
        ordinary={'jsonrpc':'2.0','id':'ordinary','method':'tools/call','params':{}}

        class Session:
            def __init__(self,binding):
                self.binding=copy.deepcopy(binding)
                if bad_session:self.binding['dataset']='b'*32
            def current(self,binding):
                nonlocal owner_valid,session_checks
                session_checks+=1
                if session_checks==revoke_owner_at:owner_valid=False
                return self.binding==binding and not (revoke and 'catalog' in calls)
            def catalog(self):
                calls.append('catalog')
                if not owner_valid:calls.append('unauthorized-read')
                return [{'id':f'{n:032x}','ingestion_status':'COMPLETED' if n!=34 else 'FAIL',
                         'chunk_count':1 if n!=34 else 0} for n in range(1,35)]
            def original(self,doc):
                calls.append(doc)
                if not owner_valid:calls.append('unauthorized-read')
                return f'document-{int(doc,16)}'.encode()
            def startup_query(self,request):
                if not owner_valid:calls.append('unauthorized-read')
                def served(q):
                    self_test.assertTrue(gate.admit(q))
                    self_test.assertFalse(gate.admit(q))
                    self_test.assertFalse(gate.admit(ordinary))
                    if 'source_root' in q['params']['arguments']:
                        calls.append('wrong-scope')
                        if wrong_scope:return {'id':q['id'],'result':{'isError':False}}
                        return {'id':q['id'],'error':{'code':-32602}}
                    calls.append('citation')
                    return {'id':q['id'],'result':{'content':[{'text':json.dumps(
                        {'indexed_current_notes':22,'results':[{'sha256':lookup[q['params']['arguments']['query']]}]})}]}}
                return gate.once(request,served)

        self_test=self
        def attest(binding):
            nonlocal scope
            calls.append('attest')
            if replay is not None:return copy.deepcopy(replay)
            scope=copy.deepcopy(binding)
            receipt={'binding':copy.deepcopy(binding),'attestation':digest('independent owner receipt')}
            if bad_owner:receipt['binding']['owner']['principal']=digest('foreign principal')
            if receipt_log is not None:receipt_log.update(copy.deepcopy(receipt))
            return receipt
        def verify(binding,receipt):
            return owner_valid and not refuse and receipt=={'binding':binding,'attestation':digest('independent owner receipt')}
        @contextmanager
        def resolver(binding,receipt):
            calls.append('resolve')
            if resolver_error:raise RuntimeError('synthetic confidential resolver detail')
            try:yield Session(binding)
            finally:calls.append('closed')
        def independently_verify_evidence(req,snap,evidence,binding,receipt,queries):
            calls.append('verified-evidence')
            return (binding==receipt['binding'] and binding['witness_sha']==a.digest(queries)
                    and queries==witnesses and evidence['candidate_instance']==identity['candidate_instance']
                    and len(evidence['citations'])==2 and evidence['wrong_scope']['refused'] is True
                    and not gate.admit(ordinary))
        def run():
            def observe():
                nonlocal owner_valid
                snapshot=copy.deepcopy(s)
                if retire_owner and 'attest' in calls:owner_valid=False
                if retire and 'attest' in calls:snapshot['owner_count']=1
                return snapshot
            return reviewer(r,owner,witnesses,observe=observe,
                candidate_identity=lambda:copy.deepcopy(identity),
                candidate_current=lambda v:v==identity and not gate.admit(ordinary),
                attest_owner=attest,verify_owner=verify,resolve_existing_readonly=resolver,
                verify_evidence=independently_verify_evidence)
        return run,calls,gate,ordinary

    def test_current_owner_readonly_attachment_reviews_and_closes(self):
        run,calls,gate,ordinary=self.fixture()
        result=run()
        self.assertFalse(result['activation_authorized'])
        self.assertFalse(result['write_enabled'])
        self.assertEqual(result['active_count'],22)
        self.assertEqual(calls[:3],['attest','resolve','catalog'])
        self.assertEqual(calls.count('catalog'),2)
        self.assertEqual(calls.count('citation'),2)
        self.assertEqual(calls.count('wrong-scope'),1)
        self.assertEqual(calls.count('closed'),1)
        self.assertEqual(calls[-1],'closed')
        self.assertFalse(gate.admit(ordinary))

    def test_foreign_owner_or_unapproved_attestation_never_resolves(self):
        for case in ({'bad_owner':True},{'refuse':True}):
            with self.subTest(case=case):
                run,calls,*_=self.fixture(**case)
                with self.assertRaises(ValueError):run()
                self.assertEqual(calls,['attest'])

    def test_foreign_session_is_closed_without_native_inputs(self):
        run,calls,*_=self.fixture(bad_session=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['attest','resolve','closed'])

    def test_session_retired_in_catalog_is_closed_without_originals(self):
        run,calls,*_=self.fixture(revoke=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['attest','resolve','catalog','closed'])

    def test_wrong_scope_is_rejected_and_candidate_unpublished(self):
        run,calls,gate,ordinary=self.fixture(wrong_scope=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls[-1],'closed')
        self.assertNotIn('verified-evidence',calls)
        self.assertFalse(gate.admit(ordinary))

    def test_stock_change_during_attestation_prevents_resolution(self):
        run,calls,*_=self.fixture(retire=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['attest'])

    def test_unexpected_resolver_error_is_sanitized(self):
        run,calls,*_=self.fixture(resolver_error=True)
        with self.assertRaisesRegex(ValueError,'^existing authenticated read-only restart attachment held$') as caught:
            run()
        self.assertNotIn('synthetic confidential',str(caught.exception))
        self.assertEqual(calls,['attest','resolve'])

    def test_owner_revoked_by_stock_observer_before_resolver(self):
        run,calls,*_=self.fixture(retire_owner=True)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['attest'])

    def test_owner_revoked_by_session_check_never_reaches_native_read(self):
        for cutoff in range(1,25):
            with self.subTest(cutoff=cutoff):
                run,calls,*_=self.fixture(revoke_owner_at=cutoff)
                with self.assertRaises(ValueError):run()
                self.assertNotIn('unauthorized-read',calls)
                self.assertEqual(calls[-1],'closed')

    def test_changed_witness_text_cannot_reuse_same_source_owner_receipt(self):
        first={}
        run,*_=self.fixture(receipt_log=first)
        self.assertFalse(run()['activation_authorized'])
        run,calls,*_=self.fixture(witness_rename=True,replay=first)
        with self.assertRaises(ValueError):run()
        self.assertEqual(calls,['attest'])
