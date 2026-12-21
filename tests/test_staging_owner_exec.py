import importlib
import os
import unittest

from ragbridge.sequence import digest

C = 'c'*64
N = 'owner-private-net'
STAMP = '2026-12-17T06:12:20.143656586Z'
TARGET = '1'*32
RUNTIME = {'id':C,'started_at':STAMP,'network':N,'published':False,'running':True}
PIN = digest(RUNTIME)


class OwnerExecTest(unittest.TestCase):
    def setUp(self):
        try:
            self.m=importlib.import_module('ragbridge.staging_owner_exec')
        except ModuleNotFoundError as exc:
            if exc.name!='ragbridge.staging_owner_exec':
                raise
            self.fail('protected owner exec binding missing')
        self.spawns=[]
        self.runtime=dict(RUNTIME)
        self.receipt=lambda req:req
        self.body=b'{"code":0,"data":[]}'
        self.secret_reads=[]

    def spawn(self,args,cfg):
        self.spawns.append((args,cfg))
        return self.body+b'\n200'

    def capability(self,receipt):
        self.secret_reads.append(receipt)
        return 'Bearer fictional-synthetic-key'

    def adapter(self,uid=None):
        return self.m.OwnerExec(runtime_pin=PIN, owner_uid=os.getuid() if uid is None else uid,
            creator_name='verification-dataset-once', attest=lambda r:self.receipt(r),
            inspect=lambda:dict(self.runtime), capability=self.capability, execute=self.spawn)

    def test_credential_only_child_input_not_args_and_explicit_nonredirect(self):
        self.assertEqual(self.adapter()(PIN,'GET','/api/v1/datasets?name=verification-dataset-once&page_size=2',None,None),(200,self.body))
        args,cfg=self.spawns[0]
        self.assertNotIn('fictional-synthetic-key',' '.join(args))
        self.assertIn(b'fictional-synthetic-key',cfg)
        self.assertEqual(args[0:3],('exec','-i',C))
        self.assertIn('--max-redirs',args)
        self.assertNotIn('-L',args)
        self.assertIn(b'url = "http://127.0.0.1:80/',cfg)

    def test_wrong_uid_or_runtime_never_reads_capability(self):
        with self.assertRaises(self.m.Held):
            self.adapter(uid=os.getuid()+1)
        self.runtime['started_at']='2026-12-18T06:12:20Z'
        with self.assertRaises(self.m.Held):
            self.adapter()(PIN,'GET','/api/v1/datasets?name=verification-dataset-once&page_size=2',None,None)
        self.assertFalse(self.secret_reads)
        self.assertFalse(self.spawns)

    def test_wrong_destination_delete_and_redirect_held(self):
        a=self.adapter()
        for method,path in [('GET','https://example.invalid/v1/'),('DELETE','/api/v1/datasets/'+TARGET),
                            ('GET','/api/v1/datasets/../x')]:
            with self.assertRaises(self.m.Held):
                a(PIN,method,path,None,None)
        self.assertFalse(self.secret_reads)
        self.body=b'not a permitted redirect'
        a=self.adapter()
        a._execute=lambda *_: self.body+b'\n302'
        with self.assertRaises(self.m.Held):
            a(PIN,'GET','/api/v1/datasets?name=verification-dataset-once&page_size=2',None,None)

    def test_owner_receipt_is_required_before_secret_resolver(self):
        self.receipt=lambda _:None
        with self.assertRaises(self.m.Held):
            self.adapter()(PIN,'GET','/api/v1/datasets?name=verification-dataset-once&page_size=2',None,None)
        self.assertFalse(self.secret_reads)

    def test_dataset_routes_require_independent_created_uuid_receipt(self):
        a=self.adapter()
        with self.assertRaises(self.m.Held):
            a(PIN,'GET','/api/v1/datasets/'+TARGET+'/documents?page=1&page_size=2',None,None)
        self.assertFalse(self.secret_reads)
        a=self.m.OwnerExec(runtime_pin=PIN, owner_uid=os.getuid(),
            creator_name='verification-dataset-once', attest=lambda r:r,
            inspect=lambda:dict(RUNTIME), capability=self.capability, execute=self.spawn,
            attest_created=lambda r:r if r['created_dataset']==TARGET else None)
        with self.assertRaises(self.m.Held):
            a(PIN,'GET','/api/v1/datasets/'+'d'*32+'/documents?page=1&page_size=2',None,None)
        self.assertFalse(self.secret_reads)
        a(PIN,'GET','/api/v1/datasets/'+TARGET+'/documents?page=1&page_size=2',None,None)
        self.assertEqual(len(self.secret_reads),1)
