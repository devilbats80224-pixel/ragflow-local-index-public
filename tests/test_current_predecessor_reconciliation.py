"""Synthetic immutable predecessor evidence; no host, secrets or services."""
import copy
import hashlib
import json
import unittest

from ragbridge import current_predecessor_reconciliation as r
from test_restart_registration_review import example,digest
import test_restart_owner_attachment as previous

ROLES=('wrapper','baseline','daily')
def encode(v):
    return json.dumps(v,indent=2,ensure_ascii=False).encode()
def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def fixture():
    request,snapshot,candidate=example()
    owner={k:digest(k) for k in ('principal','host','resolver','permission')}
    witnesses=[{'query':f'Invented heading {i}','sha256':v}
               for i,v in enumerate(list(request['active'].values())[:2])]
    historic_graph=digest('prior registered graph before valid appended events')
    boot_sha=digest('independent approved boot record')
    docs={
      'native_published':{'active_projection':'verified_readonly','exact_changed_socket_citations':3,
        'native_originals':22,'owner_only_unix':True,'pid':123,'published':True,
        'registered_witnesses':witnesses,'unchanged_socket_citations':1,
        'write_enabled':False,'wrong_scope_refused':True},
      'registered_published':{'active_graph_sha':historic_graph,'active_latest':22,
        'old22':False,'registered_citations':2,'writer_enabled':False},
      'intent':{'active_graph':historic_graph,'after':{k:v['sha'] for k,v in request['registry'].items()},
        'before':{k:digest('old '+k) for k in ROLES},'boot_sha':boot_sha,'old_inodes':{k:[2,n] for n,k in enumerate(ROLES,1)},
        'pid':123,'prior_receipt':digest('prior historical receipt'),'socket':request['prior_socket']}
    }
    for k in ROLES:
        docs[k+'_intent']={'after':docs['intent']['after'][k],'before':docs['intent']['before'][k],
          'new_inode':request['registry'][k]['inode'],'old_inode':docs['intent']['old_inodes'][k]}
        docs[k+'_readback']={'sha':docs['intent']['after'][k]}
    raws={k:encode(v) for k,v in docs.items()}
    pins={'prior_boot':request['prior_boot'],'boot_sha':boot_sha,'registration_graph':historic_graph,
      'receipt_hashes':{k:sha(v) for k,v in raws.items()},'reader_identity':request['prior_reader'],
      'prior_socket':request['prior_socket'],'registry':request['registry'],
      'scope':{'label':request['label'],'endpoint':request['endpoint'],'dataset':request['dataset'],
        'owner':owner,'permission':'existing_read_only'},
      'review_graph':request['graph'],'journal':request['journal']}
    return tuple(copy.deepcopy(v) for v in (request,owner,witnesses,pins,raws,snapshot))

class ReconciliationTests(unittest.TestCase):
    def test_receipts_are_review_evidence_only(self):
        q,owner,w,pins,raw,snapshot=fixture()
        calls=[]
        got=r.reconcile(q,owner,w,pins,raw,observe=lambda:copy.deepcopy(snapshot),
                        authenticate_latest=lambda *a:calls.append('authenticated') or True)
        self.assertEqual(got,{'status':'current_published_predecessor_reconciled',
            'active_count':22,'activation_authorized':False,'write_enabled':False})
        self.assertEqual(calls,['authenticated','authenticated'])

    def test_old_or_tampered_or_wrong_scope_holds_before_authentication(self):
        for mutation in ('old-boot','bad-bytes','old-registry','wrong-scope','wrong-inode','old-graph','owner-present','socket-present','writer','pending'):
            with self.subTest(mutation=mutation):
                q,o,w,p,raw,s=fixture();calls=[]
                if mutation=='old-boot':p['prior_boot']=digest('stale predecessor')
                if mutation=='bad-bytes':raw['wrapper_intent']+=b' '
                if mutation=='old-registry':p['registry']['daily']['sha']=digest('old')
                if mutation=='wrong-scope':o['principal']=digest('another authenticated owner')
                if mutation=='wrong-inode':s['registry']['baseline']['inode']=[9,9]
                if mutation=='old-graph':p['review_graph']=p['registration_graph']
                if mutation=='owner-present':s['owner_count']=1
                if mutation=='socket-present':s['socket']=[1,7]
                if mutation=='writer':s['writer_enabled']=True
                if mutation=='pending':s['pending']=1
                with self.assertRaises(ValueError):
                    r.reconcile(q,o,w,p,raw,observe=lambda:s,authenticate_latest=lambda *_:calls.append('auth') or True)
                self.assertEqual(calls,[])

    def test_schema_rehash_is_not_external_authentication(self):
        q,o,w,p,raw,s=fixture()
        altered=json.loads(raw['registered_published']);altered['active_latest']=21
        raw['registered_published']=encode(altered);p['receipt_hashes']['registered_published']=sha(raw['registered_published'])
        with self.assertRaises(ValueError):r.reconcile(q,o,w,p,raw,observe=lambda:s,authenticate_latest=lambda *_:True)
        q,o,w,p,raw,s=fixture()
        with self.assertRaises(ValueError):r.reconcile(q,o,w,p,raw,observe=lambda:s,authenticate_latest=lambda *_:False)

    def test_current_state_changes_and_revoked_provenance_fail_closed(self):
        for change in ('registry','provenance'):
            q,o,w,p,raw,s=fixture();calls=[]
            def authenticate(*_):
                calls.append(1)
                if change=='registry':s['registry']['wrapper']['inode']=[9,9]
                return not (change=='provenance' and len(calls)>1)
            with self.assertRaises(ValueError):r.reconcile(q,o,w,p,raw,observe=lambda:copy.deepcopy(s),authenticate_latest=authenticate)

    def test_reconciled_wrapper_runs_existing_full_readonly_pipeline(self):
        request,owner,w,pins,raw,snapshot=fixture()
        def reviewer(q,o,witnesses,**kwargs):
            self.assertEqual((q,o,witnesses),(request,owner,w))
            return r.review_reconciled_owner_attachment(q,o,witnesses,pins,raw,
                authenticate_latest=lambda *_:True,**kwargs)
        run,calls,gate,ordinary=previous.AttachmentTests().fixture(reviewer=reviewer)
        got=run()
        self.assertEqual(got['active_count'],22)
        self.assertFalse(got['activation_authorized'])
        self.assertFalse(got['write_enabled'])
        self.assertEqual(calls.count('citation'),2)
        self.assertEqual(calls.count('wrong-scope'),1)
        self.assertEqual(calls[-1],'closed')
        self.assertFalse(gate.admit(ordinary))
        for option in ({'refuse':True},{'bad_owner':True},{'retire_owner':True}):
            run,calls,*_=previous.AttachmentTests().fixture(reviewer=reviewer,**option)
            with self.assertRaises(ValueError):run()
            self.assertNotIn('resolve',calls)

    def test_duplicate_receipt_keys_fail_even_when_digest_is_self_rehashed(self):
        q,o,w,p,raw,s=fixture()
        body=raw['wrapper_readback'].decode()
        raw['wrapper_readback']=body[:-1].encode()+b', "sha": "'+p['registry']['wrapper']['sha'].encode()+b'"}'
        p['receipt_hashes']['wrapper_readback']=sha(raw['wrapper_readback'])
        with self.assertRaises(ValueError):r.reconcile(q,o,w,p,raw,observe=lambda:s,authenticate_latest=lambda *_:True)

    def test_history_never_substitutes_for_living_owner(self):
        q,o,w,p,raw,s=fixture();calls=[]
        # The existing #61 adapter requires a genuinely independently verified
        # owner supervisor/resolver; historical reconciliation cannot supply it.
        with self.assertRaises(ValueError):
            r.review_reconciled_owner_attachment(q,o,w,p,raw,observe=lambda:copy.deepcopy(s),
                authenticate_latest=lambda *_:True,
                candidate_identity=lambda:None,candidate_current=lambda *_:False,
                attest_owner=lambda *_:calls.append('attest'),verify_owner=lambda *_:False,
                resolve_existing_readonly=lambda *_:calls.append('resolve'),
                verify_evidence=lambda *_:False)
        self.assertNotIn('resolve',calls)

if __name__=='__main__':unittest.main()
