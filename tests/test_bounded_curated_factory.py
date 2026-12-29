"""Scope mismatch and missing live provider fail before constructing native wiring."""
import copy
import unittest
from types import SimpleNamespace
from ragbridge.bounded_curated_factory import ScopeHold, reviewed_scope, verify_scope, bind_live

class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.dataset='a'*32
        self.principal={'dataset':self.dataset,'account':'b'*32,'tenant':'c'*32,'owner':'fixture','runtime':'d'*64}
        self.graph={f'fixture{i}.md':{'id':f'{i:032x}','sha256':'e'*64} for i in range(1,23)}
        self.archive={x['id']:x['sha256'] for x in self.graph.values()}|{f'{i:032x}':'f'*64 for i in range(23,53)}
        self.historic=frozenset((x,'1'*64) for x in sorted(self.graph)[:8])
        self.scope=reviewed_scope(self.dataset,self.principal,self.graph,self.graph,self.archive,self.historic,'2'*64)
        self.cold={'state':'verified_readonly','catalog':SimpleNamespace(archive=self.archive,graph=lambda:self.graph),'active':self.graph,'stats':{'physical_count':52,'active_count':22,'verified_archive_count':52,'known_pending_count':0,'unknown_count':0}}
    def inputs(self):return dict(dataset=self.dataset,principal=self.principal,original_graph=self.graph,cold_result=self.cold,prior_scope_events=self.historic,standing_policy='2'*64)
    def test_exact_scope_and_native_projection(self):
        self.assertTrue(verify_scope(self.scope,self.inputs()))
    def test_scope_cannot_broaden_operations_or_interval(self):
        for field,value in [('operations',['read','delete']),('interval_seconds',60),('writer_enabled',False)]:
            with self.subTest(field=field):
                p=copy.deepcopy(self.scope);p[field]=value
                with self.assertRaises(ScopeHold):verify_scope(p,self.inputs())
    def test_wrong_source_or_account_or_native_stage_is_denied(self):
        for key,values in [('principal',self.principal|{'account':'0'*32}),('dataset','9'*32),('original_graph',self.graph|{'outside.md':{'id':'0'*32,'sha256':'0'*64}}),('cold_result',self.cold|{'state':'held_readonly'})]:
            with self.subTest(key=key):
                with self.assertRaises(ScopeHold):verify_scope(self.scope,self.inputs()|{key:values})
    def test_missing_real_native_provider_cannot_construct_wiring(self):
        with self.assertRaises(ScopeHold):bind_live(None,None,self.inputs())
        with self.assertRaises(ScopeHold):bind_live(SimpleNamespace(current=lambda:True),lambda:True,self.inputs())
