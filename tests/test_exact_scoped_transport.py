"""Exact original envelope/gate composition without network, real native CI separately."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ci/arm_native'))
from scoped_transport_fixture import source_code,fixture_transport

class ExactTransport(unittest.TestCase):
    def setUp(self):
        self.scope={'__name__':'synthetic_unit_only'}
        exec(compile(source_code(),'original_scoped_transport_test','exec'),self.scope)
        self.dataset='a'*32;self.doc='b'*32
        self.packet={'operation':'original','method':'GET','path':'/api/v1/datasets/'+self.dataset+'/documents/'+self.doc,'dataset':self.dataset,'docs':[self.doc],'token':'ragflow-FIXTUREONLY123456','writer':False,'payload':None,'content_type':None}
    def prepare(self,packet):
        return self.scope['prepare'](packet,'10.203.1.2','10.203.1.0/28')
    def test_original_strict_read_and_only_exact_parse(self):
        self.assertEqual(self.prepare(self.packet)[0],'original')
        parse=self.packet|{'operation':'parse','method':'POST','path':'/api/v1/datasets/'+self.dataset+'/chunks','writer':True,'payload':{'document_ids':[self.doc]},'content_type':'application/json'}
        self.assertEqual(self.prepare(parse)[0],'parse')
        for bad in (parse|{'writer':False},parse|{'payload':{'document_ids':['c'*32]}},parse|{'path':'/api/v1/datasets/'+'d'*32+'/chunks'},parse|{'method':'DELETE'}):
            with self.assertRaises(ValueError):self.prepare(bad)
    def test_original_envelope_refuses_foreign_scope_or_destination(self):
        with self.assertRaises(ValueError):self.prepare(self.packet|{'docs':['c'*32]})
        with self.assertRaises(ValueError):self.scope['prepare'](self.packet,'192.0.2.1','192.0.2.0/28')
    def test_fixture_adapter_refuses_any_local_or_other_runner(self):
        # Intentionally no credentials or actual Docker functions supplied.
        with self.assertRaises(RuntimeError):fixture_transport(docker=None,app=None,probe=None,owned=None,network=None,fixture_name='',netinfo=None,observe_app=None,expected=None,auth=None,dataset=None)
