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

    def test_async_parse_can_embed_before_open_scope_ends(self):
        @contextmanager
        def capability(binding):
            yield SimpleNamespace(binding=binding,valid=lambda b:b==binding,load_source=lambda p:self.raw,
                arm_source=lambda *args:lambda _:True,
                native=SimpleNamespace(**{k:lambda *a:None for k in
                    ['authorization','connect','indexed_citation','catalog','retrieve','original']}))
        phases=[]
        def advance(*args,**kwargs):
            phases.append('readback')
            if len(phases)==1:
                return {'status':'await_parse','switch':False}
            self.assertEqual(self.gate.embed(self.payload(self.raw.decode()),lambda _:1),1)
            return {'status':'verified_candidate_no_switch','switch':False}
        with patch('ragbridge.formal_owner.owner_append.advance',side_effect=advance):
            result=self.gate.advance(capability=capability,**self.request)
        self.assertEqual(result,{'status':'verified_candidate_no_switch','switch':False})
        self.assertEqual(len(phases),2)
        self.assertIsNone(self.gate.embed(self.payload(self.raw.decode()),self.fail))

    def test_eight_async_revisions_use_real_journal_and_keep_original_catalog(self):
        from tempfile import TemporaryDirectory
        from ragbridge import generation
        import json
        import re

        ds=self.request['dataset']
        prefix=f'/api/v1/datasets/{ds}'
        ids={f'{i}.md':f'{i+1:032x}' for i in range(22)}
        originals={key:('original '+key).encode() for key in ids}
        inputs={key:('replacement '+key).encode() for key in list(ids)[:8]}
        start={key:sh(value) for key,value in originals.items()}
        full=start|{key:sh(value) for key,value in inputs.items()}
        events=[(key,start[key],full[key]) for key in inputs]
        catalog={doc:dict(original=originals[key],name=key,status='COMPLETED',count=1)
                 for key,doc in ids.items()}
        prior=dict(ids)
        active=dict(start)
        completed=set()
        uploads,parses,embeddings=[],[],[]
        initial=[dict(document=doc,digest=active[key]) for key,doc in ids.items()]
        scope_denied=[]
        pending={}

        def rows():
            for doc,raw in list(pending.items()):
                invoked=self.gate.embed(self.payload(raw.decode()),lambda _:True)
                if invoked is not True:
                    scope_denied.append(doc)
                    continue
                embeddings.append(doc)
                catalog[doc].update(status='COMPLETED',count=1)
                pending.pop(doc)
            return [{'id':doc,'name':v['name'],'ingestion_status':v['status'],'chunk_count':v['count']}
                    for doc,v in catalog.items()]

        def connect(host,port,timeout):
            self.assertEqual((host,port),('127.0.0.1',80))
            http=SimpleNamespace()
            def request(method,route,payload,headers):
                if method=='GET' and route==prefix+'/documents?page=1&page_size=100':
                    records=rows()
                    data=json.dumps({'code':0,'data':{'total':len(records),'docs':records}}).encode()
                elif method=='GET' and route.startswith(prefix+'/documents/'):
                    data=catalog[route.rsplit('/',1)[1]]['original']
                elif method=='POST' and route==prefix+'/documents':
                    fn=re.search(br'filename="([^"]+)"',payload).group(1).decode()
                    name,raw=current[0]
                    self.assertEqual(fn,name)
                    self.assertIn(raw,payload)
                    self.assertFalse(any(v['name']==fn for v in catalog.values()))
                    doc=f'{len(catalog)+1:032x}'
                    uploads.append(doc)
                    catalog[doc]=dict(name=fn,original=raw,status='UNSTART',count=0)
                    data=b'{"code":0,"data":[]}'
                elif method=='POST' and route==prefix+'/chunks':
                    doc,=json.loads(payload)['document_ids']
                    self.assertEqual(doc,uploads[-1])
                    self.assertNotIn(doc,parses)
                    parses.append(doc)
                    catalog[doc]['status']='RUNNING'
                    pending[doc]=catalog[doc]['original']
                    data=b'{"code":0,"data":null}'
                else:
                    self.fail('out-of-scope request')
                http.getresponse=lambda:SimpleNamespace(status=200,read=lambda bound:data)
            http.request=request
            http.close=lambda:None
            return http

        current=[]
        @contextmanager
        def capability(binding):
            key=binding['path']
            raw=inputs[key]
            name='sealed-increment-'+sh(key.encode()+b'\0'+sh(raw).encode())+'.md'
            current[:]=[(name,raw)]
            old=ids[key]
            def pair():
                return {'dataset':ds,'before':list(ids.values()),
                        'after':[uploads[-1] if value==old else value for value in ids.values()]}
            def retrieve(dataset,scope,question):
                selected=old if old in scope else uploads[-1]
                return [{'dataset':ds,'document':selected,'chunk':selected}]
            yield SimpleNamespace(binding=binding,valid=lambda x:x==binding,load_source=lambda _:raw,
               arm_source=lambda source,new,filename,query:lambda payload:payload==self.payload(source.decode()),
               native=SimpleNamespace(authorization=lambda:{},connect=connect,catalog=pair,
                    retrieve=retrieve,original=lambda _,doc:catalog[doc]['original'],
                    indexed_citation=lambda doc,value:catalog[doc]['status']=='COMPLETED' and
                       sh(catalog[doc]['original'])==value))

        with TemporaryDirectory() as directory:
            for key in inputs:
                result=self.gate.advance(dataset=ds,instance=self.request['instance'],
                    reader=self.request['reader'],relay=self.request['relay'],account_uid=os.getuid(),
                    directory=Path(directory).resolve(),graph=ids,bound=start,active=active,final=full,
                    question=self.request['question'],attest_events=lambda *_:events,
                    verify_completion=lambda before,after,path,old,new:path in completed,
                    verify_final=lambda proof:proof==digest(full),capability=capability)
                self.assertEqual(result,{'status':'verified_candidate_no_switch','switch':False})
                completed.add(key)
                active[key]=full[key]
                ids[key]=uploads[-1]

        old={key:row for key,row in zip(prior,initial)}
        new={key:dict(document=doc,digest=active[key]) for key,doc in ids.items()}
        chosen=generation.read_native_projection(new,old,rows,lambda d:catalog[d]['original'])
        self.assertEqual(len(catalog),30)
        self.assertEqual(len(chosen),22)
        self.assertEqual(set(chosen),set(ids.values()))
        self.assertEqual(uploads,parses)
        self.assertEqual(uploads,embeddings)
        self.assertEqual(len(uploads),8)
        self.assertEqual(scope_denied,[])
        self.assertTrue(all(catalog[doc]['original']==originals[key] for key,doc in prior.items()))
