"""Synthetic policy evidence only; no filesystem, service, or native access."""
import copy
import hashlib
import unittest

from ragbridge.owned_cohort_recovery import ROLES, OwnedStartSession
from ragbridge import restart_registration_review as review

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def example():
    pins={r:{k:digest(f'{r}:{k}') for k in ('id','image','mount','network','config')} for r in ROLES}
    cohort={r:dict(pins[r],state='running',instance=digest(r+':new')) for r in ROLES}
    registry={r:{'sha':digest(r),'inode':[1,n]} for n,r in enumerate(('wrapper','baseline','daily'),1)}
    active={f'{n:032x}':digest(f'document-{n}') for n in range(1,23)}
    request={'prior_boot':digest('prior boot'),'review_id':digest('fresh review'),
             'label':'example.reader','endpoint':digest('same endpoint'),'dataset':'a'*32,
             'registry':registry,'pins':pins,'cohort':cohort,'graph':digest('current graph'),
             'active':active,'active_manifest':{f'current/{n}.md':{'document':f'{n:032x}','digest':digest(f'document-{n}')} for n in range(1,23)},
             'retained_manifest':{f'archive/{n}.md':{'document':f'{n:032x}','digest':digest(f'document-{n}')} for n in range(23,35)},'retained_graph':digest('retained graph'),'retained_count':34,'journal':digest('current durable journal'),'expected_candidate':digest('candidate code'),'prior_socket':[1,8],'prior_reader':digest('prior reader instance')}
    snapshot={'registry':registry,'cohort':cohort,'graph':request['graph'],'retained_graph':request['retained_graph'],'retained_count':34,'journal':request['journal'],'dataset':request['dataset'],
              'label':request['label'],'endpoint':request['endpoint'],'owner_count':0,
              'socket':None,'writer_enabled':False,'pending':0,'unknown':0,'known_not_sent':0}
    candidate={'review_id':request['review_id'],'code':request['expected_candidate'],
               'label':request['label'],'endpoint':request['endpoint'],'dataset':request['dataset'],
               'graph':request['graph'],'active':active,'retained_graph':request['retained_graph'],'retained_count':34,'socket':[1,9],
               'candidate_instance':digest('fresh reader instance'),'candidate_owner_count':1,'published':False,'writer_enabled':False,
               'native_writes':0,'query_only':True,
               'citations':[{'document':k,'sha':v,'challenge':digest('fresh'+k)}
                            for k,v in list(active.items())[:2]],
               'wrong_scope':{'challenge':digest('new negative'),'refused':True}}
    return tuple(copy.deepcopy(x) for x in (request,snapshot,candidate))

class RestartRegistrationReview(unittest.TestCase):
    def test_original_once_gate_rejects_already_running(self):
        request, live, _=example()
        stopped={r:dict(p,state='stopped',instance=None) for r,p in request['pins'].items()}
        calls=[]
        with self.assertRaises(ValueError):
            OwnedStartSession(request['pins'],lambda:live['cohort'],stopped,
                              authorize=lambda:True,receipt_out=lambda *a:calls.append(a) or digest('receipt'))
        self.assertEqual(calls,[],'original one-shot gate never adopts current running instances')

    def run_review(self, request, snapshot, candidate, *, trusted=True, monitor=None, active_current=None, rows=None, original=None, admitted=True, readback=None, verified=None):
        identity={k:v for k,v in candidate.items() if k not in ('citations','wrong_scope')}
        return review.review_restart(request, observe=monitor or (lambda:copy.deepcopy(snapshot)),
            candidate_identity=lambda:copy.deepcopy(identity),
            candidate_readback=readback or (lambda:copy.deepcopy(candidate)),
            candidate_current=active_current or (lambda evidence:evidence==identity),
            native_catalog=rows or (lambda:[{'id':f'{n:032x}','ingestion_status':'COMPLETED' if n!=34 else 'FAIL','chunk_count':1 if n!=34 else 0} for n in range(1,35)]),
            native_original=original or (lambda document:f'document-{int(document,16)}'.encode()),
            independently_admit=lambda *_:admitted, independently_verify=verified or (lambda *_:trusted))

    def test_exact_synthetic_evidence_is_review_only(self):
        request,snapshot,candidate=example()
        result=self.run_review(request,snapshot,candidate)
        self.assertEqual(result['status'],'reviewed_readonly_restart_candidate')
        self.assertEqual(result['active_count'],22)
        self.assertFalse(result['activation_authorized'])
        self.assertFalse(result['write_enabled'])
        self.assertFalse(result['registry_changed'])
        self.assertEqual(result['native_writes'],0)

    def test_current_predecessor_and_ownership_holds(self):
        for change in (
            lambda r,s,c:s['registry']['wrapper'].update(sha=digest('foreign')),
            lambda r,s,c:s['registry']['daily'].update(inode=[1,20]),
            lambda r,s,c:s['cohort']['relay'].update(instance=digest('foreign instance')),
            lambda r,s,c:s['cohort']['app'].update(state='stopped',instance=None),
            lambda r,s,c:s.update(owner_count=1),
            lambda r,s,c:s.update(socket=[1,8]),
            lambda r,s,c:s.update(pending=1),
            lambda r,s,c:s.update(unknown=1),
            lambda r,s,c:s.update(known_not_sent=1),
            lambda r,s,c:s.update(journal=digest('changed journal')),
            lambda r,s,c:s.update(writer_enabled=True),
            lambda r,s,c:s.update(graph=digest('changed graph')),
            lambda r,s,c:s.update(retained_graph=digest('changed retained graph')),
            lambda r,s,c:s.update(retained_count=33),
            lambda r,s,c:s.update(dataset='b'*32),
        ):
            with self.subTest(change=change):
                r,s,c=example();change(r,s,c)
                with self.assertRaises(ValueError):self.run_review(r,s,c)

    def test_candidate_and_fresh_readback_holds(self):
        for change in (
            lambda r,s,c:c.update(socket=r['prior_socket']),
            lambda r,s,c:c.update(review_id=r['prior_boot']),
            lambda r,s,c:c.update(code=digest('foreign code')),
            lambda r,s,c:c.update(endpoint=digest('foreign endpoint')),
            lambda r,s,c:c.update(candidate_owner_count=2),
            lambda r,s,c:c.update(candidate_instance=r['prior_reader']),
            lambda r,s,c:c.update(published=True),
            lambda r,s,c:c.update(query_only=False),
            lambda r,s,c:c.update(writer_enabled=True),
            lambda r,s,c:c.update(native_writes=1),
            lambda r,s,c:c.update(retained_count=33),
            lambda r,s,c:c.update(retained_graph=digest('foreign retained graph')),
            lambda r,s,c:c['active'].pop(next(iter(c['active']))),
            lambda r,s,c:c['citations'][0].update(sha=digest('foreign source')),
            lambda r,s,c:c['citations'][1].update(c['citations'][0]),
            lambda r,s,c:c['wrong_scope'].update(refused=False),
            lambda r,s,c:c['wrong_scope'].update(challenge=c['citations'][0]['challenge']),
        ):
            with self.subTest(change=change):
                r,s,c=example();change(r,s,c)
                with self.assertRaises(ValueError):self.run_review(r,s,c)
        r,s,c=example()
        with self.assertRaises(ValueError):self.run_review(r,s,c,trusted=False)

    def test_monitor_rechecks_after_independent_evidence(self):
        r,s,c=example();count=0
        def monitor():
            nonlocal count
            count+=1
            observed=copy.deepcopy(s)
            if count>=2:observed['registry']['wrapper']['inode']=[1,100]
            return observed
        with self.assertRaises(ValueError):self.run_review(r,s,c,monitor=monitor)

    def test_candidate_revoked_after_independent_readback(self):
        r,s,c=example();calls=0
        def current(evidence):
            nonlocal calls
            self.assertEqual(evidence,{k:v for k,v in c.items() if k not in ('citations','wrong_scope')})
            calls+=1
            return calls==1
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,active_current=current)
        self.assertEqual(calls,2)

    def test_exact_catalog_and_originals_use_only_pinned_ids(self):
        r,s,c=example();reads=[]
        def original(document):
            reads.append(document)
            return f'document-{int(document,16)}'.encode()
        self.assertEqual(self.run_review(r,s,c,original=original)['active_count'],22)
        self.assertEqual(reads,[f'{n:032x}' for n in range(1,35)])
        reads.clear()
        def foreign_inventory():
            return [{'id':f'{n:032x}','ingestion_status':'COMPLETED','chunk_count':1} for n in range(2,36)]
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,rows=foreign_inventory,original=original)
        self.assertEqual(reads,[],'foreign inventory never reads any original')
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,original=lambda doc:b'wrong original')
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,rows=lambda:[{'id':f'{n:032x}','ingestion_status':'FAIL' if n==1 else 'COMPLETED','chunk_count':1} for n in range(1,35)])

    def test_no_native_input_before_independent_admission(self):
        r,s,c=example()
        reads=[]
        def catalog():
            reads.append('inventory')
            return []
        def original(doc):
            reads.append(doc)
            return b'synthetic'
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,rows=catalog,original=original,admitted=False,readback=lambda:reads.append('citations'))
        self.assertEqual(reads,[])

    def test_candidate_readback_must_still_match_admitted_identity(self):
        r,s,c=example()
        foreign=copy.deepcopy(c);foreign['socket']=[1,27]
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,readback=lambda:foreign)

    def test_candidate_retired_by_stock_observer_before_native_read(self):
        r,s,c=example();live=True;observations=0;reads=[]
        def monitor():
            nonlocal live,observations
            observations+=1
            if observations==4:live=False
            return copy.deepcopy(s)
        def catalog():
            reads.append('inventory')
            return []
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,monitor=monitor,active_current=lambda _:live,rows=catalog)
        self.assertEqual(reads,[],'candidate retirement in stock observer must hold before native access')

    def test_candidate_retired_during_terminal_observation_cannot_pass(self):
        r,s,c=example();live=True;verified=False
        def verify(*_):
            nonlocal verified
            verified=True
            return True
        def monitor():
            nonlocal live
            if verified:live=False
            return copy.deepcopy(s)
        with self.assertRaises(ValueError):
            self.run_review(r,s,c,monitor=monitor,active_current=lambda _:live,verified=verify)

    def test_existing_prepublication_query_gate_and_citation_verifier_interoperate(self):
        # Existing public gate and native citation verifier, with invented
        # in-process source/read response only. Never call publish or a socket.
        import json
        from ragbridge.frozen_incumbent import BootQueryGate
        from ragbridge.owner_generation_guard import native_attested_citations
        for wrong_scope_accepted in (False,True):
            with self.subTest(wrong_scope_accepted=wrong_scope_accepted):
                r,s,c=example();gate=BootQueryGate();observed=[];evidence={}
                selected=list(r['active'].items())[:2]
                graph={path:{'id':row['document'],'sha256':row['digest']}
                       for path,row in r['active_manifest'].items()}
                witnesses=[{'query':f'Invented heading {n}','sha256':v}
                           for n,(_,v) in enumerate(selected,1)]
                source_by_query={w['query']:entry for w,entry in zip(witnesses,selected)}
                foreign={'jsonrpc':'2.0','id':'unrelated','method':'tools/call','params':{}}
                self.assertFalse(gate.admit(foreign))
                def fictional_reader(request):
                    self.assertFalse(gate.admit(foreign))
                    self.assertTrue(gate.admit(request),'actual exact one-shot query gate')
                    self.assertFalse(gate.admit(request),'same startup challenge consumed')
                    args=request['params']['arguments'];observed.append(request['id'])
                    if 'source_root' in args:
                        evidence['wrong_scope']={'challenge':request['id'],'refused':not wrong_scope_accepted}
                        if not wrong_scope_accepted:
                            return {'id':request['id'],'error':{'code':-32602}}
                        return {'id':request['id'],'result':{'isError':False}}
                    doc,sha=source_by_query[args['query']]
                    evidence.setdefault('citations',[]).append({'document':doc,'sha':sha,'challenge':request['id']})
                    return {'id':request['id'],'result':{'content':[{'text':json.dumps(
                        {'indexed_current_notes':22,'results':[{'sha256':sha}]})}]}}
                def readback():
                    self.assertTrue(native_attested_citations(graph,witnesses,
                        lambda request:gate.once(request,fictional_reader)))
                    self.assertFalse(gate.admit(foreign))
                    return dict(c,**evidence)
                def independent_verify(req,snapshot,result):
                    return len(observed)==3 and len(set(observed))==3 and evidence=={
                        k:result[k] for k in ('citations','wrong_scope')} and not gate.admit(foreign)
                if wrong_scope_accepted:
                    with self.assertRaises(ValueError):
                        self.run_review(r,s,c,readback=readback,verified=independent_verify)
                else:
                    result=self.run_review(r,s,c,readback=readback,verified=independent_verify)
                    self.assertFalse(result['activation_authorized'])
                self.assertFalse(gate.admit(foreign),'candidate remains unpublished')
                self.assertEqual(len(observed),3)
