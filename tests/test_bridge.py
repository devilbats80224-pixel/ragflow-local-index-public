"""All test inputs are synthetic; no Docker, network, or local user data."""
import hashlib
import queue
import socket
import stat
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from ragbridge import dispatch, increment, local_socket, scope

DATASET, DOC, FOREIGN = (c * 32 for c in 'abc')
BASE = '/api/v1/datasets/' + DATASET

def query(**overrides):
    return dict(question='synthetic lookup', dataset_ids=[DATASET], document_ids=[DOC],
                use_kg=False, include_knowledge_compilation=False, page_size=16) | overrides

class GateTests(unittest.TestCase):
    def test_exact_retrieval(self):
        self.assertEqual(scope.plan('POST','/api/v1/retrieval',DATASET,{DOC},query()), 'retrieval')

    def test_foreign_duplicate_and_malformed_ids(self):
        for ids in ([FOREIGN], [DOC,DOC], [[DOC]], [{'id': DOC}], [None]):
            with self.subTest(ids=ids), self.assertRaises(scope.ScopeError):
                scope.plan('POST','/api/v1/retrieval',DATASET,{DOC},query(document_ids=ids))

    def test_rejected_unsafe_operations(self):
        for method,target,payload in [
            ('DELETE',BASE+'/documents/'+DOC,None),
            ('POST',BASE+'/documents',b'private'),
            ('GET','//example.invalid'+BASE+'/documents',None),
            ('GET',BASE+'/documents?page=1&page=2',None),
            ('GET',BASE+'/documents/%2e%2e',None),
            ('POST','/api/v1/retrieval',query(page_size=True)),
            ('POST','/api/v1/retrieval',query(dataset_ids=[FOREIGN])),
            ('POST','/api/v1/retrieval',query(use_kg=True)),
        ]:
            with self.subTest(target=target), self.assertRaises(scope.ScopeError):
                scope.plan(method,target,DATASET,{DOC},payload)

    def test_metadata_original_chunks(self):
        cases = [('/api/v1/datasets?id='+DATASET,'metadata'),
                 (BASE+'/documents','list'),
                 (BASE+'/documents/'+DOC,'original'),
                 (BASE+'/documents/'+DOC+'/chunks?page=1','chunks')]
        for path, expected in cases:
            self.assertEqual(scope.plan('GET',path,DATASET,{DOC}),expected)

class DispatchTests(unittest.TestCase):
    def test_preserves_legacy_and_no_fallback_after_switch(self):
        calls=[]
        def old(msg):
            calls.append('legacy')
            return 'legacy'
        def new(msg):
            calls.append('new')
            raise RuntimeError('synthetic offline')
        def msg(name):
            return {'jsonrpc':'2.0','id':8,'method':'tools/call','params':{'name':name}}
        self.assertEqual(dispatch.dispatch(msg('openwiki_search'),old,new,'approved-new'),'legacy')
        self.assertTrue(dispatch.dispatch(msg(dispatch.RAG),old,new,'approved-new')['result']['isError'])
        self.assertTrue(dispatch.dispatch(msg(dispatch.RAG),old,new,'unknown')['result']['isError'])
        self.assertEqual(calls,['legacy','new'])

class IncrementTests(unittest.TestCase):
    def test_unchanged_delta_and_missing_never_deletes(self):
        a,b = (hashlib.sha256(bytes([i])).hexdigest() for i in (1,2))
        self.assertEqual(increment.plan({'A.md':a},{'A.md':a})['disposition'],'no_change')
        self.assertEqual(increment.plan({'A.md':a},{'A.md':a,'B.md':b})['stage'],[('B.md',b)])
        held=increment.plan({'A.md':a,'B.md':b},{'A.md':b})
        self.assertEqual(held['hold_stale_prior'],['A.md','B.md'])
        self.assertEqual(held['delete'],[])
        for path in ('../A.md','/A.md','A//B.md'):
            with self.assertRaises(increment.Hold):
                increment.plan({'A.md':a},{path:b})

class SocketTests(unittest.TestCase):
    def test_real_owner_socket_and_existing_path_refusal(self):
        with tempfile.TemporaryDirectory(dir='/tmp') as temp:
            path=Path(temp).resolve()/'bridge'
            errors=queue.Queue()
            request={'jsonrpc':'2.0','method':'synthetic','id':1}
            with local_socket.create(path) as server:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o600)
                with self.assertRaises(PermissionError):
                    local_socket.create(path)
                def receive():
                    try: local_socket.accept_one(server,lambda msg: {'id':msg['id'],'result':'ok'})
                    except Exception as e: errors.put(e)
                t=threading.Thread(target=receive,daemon=True)
                t.start()
                self.assertEqual(local_socket.call(path,request),{'id':1,'result':'ok'})
                t.join(3)
                self.assertFalse(t.is_alive())
                self.assertTrue(errors.empty())
    def test_oversize_and_regular_file_fail_closed(self):
        a,b=socket.socketpair()
        with a,b:
            a.sendall(struct.pack('>I',local_socket.CAP+1))
            with self.assertRaises(ValueError):
                local_socket.packet(b,local_socket.CAP)
        with tempfile.TemporaryDirectory(dir='/tmp') as temp:
            path=Path(temp).resolve()/'bridge'
            path.write_text('synthetic')
            with self.assertRaises(PermissionError):
                local_socket.call(path,{})
