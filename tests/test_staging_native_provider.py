import importlib
import json
import os
import unittest

APP = '7' * 64
TARGET = '8' * 32
OLD = '9' * 32
FALLBACK = 'a' * 32
DOC = 'b' * 32
NAME = 'verification-dataset-once'
R = '/api/v1/datasets'


class ProviderTest(unittest.TestCase):
    def setUp(self):
        try:
            self.module = importlib.import_module('ragbridge.staging_native_provider')
        except ModuleNotFoundError as exc:
            if exc.name != 'ragbridge.staging_native_provider':
                raise
            self.fail('provider boundary missing; cannot send native scoped operations')
        self.calls = []
        self.touched = False
        self.proof = self.role
        self.result_id = TARGET

    def role(self, req):
        return dict(req)

    def transport(self, pin, method, path, data, content_type):
        self.calls.append((pin, method, path, content_type))
        if method == 'GET' and path.startswith(R + '?'):
            return 200, json.dumps({'code':0,'data': [] if not self.touched else
                [{'id':self.result_id,'name':NAME,'permission':'me'}]}).encode()
        if method == 'POST' and path == R:
            self.touched = True
            return 200, json.dumps({'code':0,'data':{'name':NAME,'id':self.result_id,'permission':'me'}}).encode()
        if method == 'GET' and path == R+'/'+TARGET+'/documents?page=1&page_size=2':
            return 200, b'{"code":0,"data":{"docs":[],"total":0}}'
        if method == 'POST' and path == R+'/'+TARGET+'/documents':
            return 200, json.dumps({'code':0,'data':[{'id':DOC}]}).encode()
        if method == 'GET' and path == R+'/'+TARGET+'/documents/'+DOC:
            return 200, b'synthetic body'
        if method == 'POST' and path == R+'/'+TARGET+'/chunks':
            self.assertEqual(json.loads(data),{'document_ids':[DOC]})
            return 200, b'{"code":0,"data":null}'
        raise AssertionError(('unexpected',method,path))

    def broker_provider(self):
        return self.module.Provider(instance=APP, owner_uid=os.getuid(), fixed_name=NAME,
                excluded=(OLD,FALLBACK), transport=self.transport, attest=lambda q:self.proof(q))

    def ready(self):
        p=self.broker_provider()
        self.assertEqual(p('fixed_name_lookup',{'name':NAME}),[])
        self.assertEqual(p('create_private',{'name':NAME,'private':True})['dataset'],TARGET)
        self.assertEqual(p('exact_metadata',{'dataset':TARGET})['documents'],0)
        return p

    def test_fixed_create_burns_once_and_rejects_arbitrary_paths(self):
        p=self.ready()
        with self.assertRaises(self.module.Held):
            p('create_private',{'name':NAME,'private':True})
        with self.assertRaises(self.module.Held):
            p('request',{'path':R+'/'+OLD,'method':'DELETE'})
        self.assertEqual(sum(method=='POST' for _,method,_,_ in self.calls),1)

    def test_excluded_id_is_never_used_even_after_create(self):
        self.result_id=OLD
        p=self.broker_provider()
        with self.assertRaises(self.module.Held):
            p('create_private',{'name':NAME,'private':True})
        self.assertEqual(self.calls,[(APP,'POST',R,'application/json')])

    def test_private_role_denial_prevents_parse_and_provider_auth_not_forwarded(self):
        p=self.ready()
        result=p('seed_exact',{'dataset':TARGET,'slot':'001','body':b'synthetic body'})
        self.assertEqual(result['document'],DOC)
        self.assertEqual(p('seed_original_exact',{'dataset':TARGET,'document':DOC}),b'synthetic body')
        self.proof=lambda q: None if q['role']=='local_model' else q
        with self.assertRaises(self.module.Held):
            p('seed_parse_exact',{'dataset':TARGET,'document':DOC})
        self.assertFalse(any(path.endswith('/chunks') for _,_,path,_ in self.calls))
        self.proof=self.role
        self.assertTrue(p('seed_parse_exact',{'dataset':TARGET,'document':DOC})['accepted'])
        self.assertTrue(all(row[0]==APP for row in self.calls))

    def test_wrong_target_never_reaches_transport(self):
        p=self.ready()
        for op,args in [
            ('seed_exact',{'dataset':OLD,'slot':'001','body':b'synthetic body'}),
            ('exact_metadata',{'dataset':FALLBACK}),
            ('seed_original_exact',{'dataset':TARGET,'document':DOC})]:
            with self.assertRaises(self.module.Held):
                p(op,args)
        self.assertEqual(len(self.calls),4)

    def test_redirect_unavailable_role_fails_closed(self):
        p=self.broker_provider()
        self.proof=lambda _:None
        with self.assertRaises(self.module.Held):
            p('fixed_name_lookup',{'name':NAME})
        self.assertEqual(self.calls,[])
