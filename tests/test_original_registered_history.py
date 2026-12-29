"""Exact original structural journal reconstruction with synthetic historical types.
No live receipts, source, transport, key or authorization is used.
"""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
import sys
import hashlib
import tempfile
import shutil
import unittest
import test_owner_failed_parse_retry as f
import test_owner_terminal_repair as terminal_fixture
from ragbridge.owner_event_lifecycle import Event,EventJournal,Observation,CrossBootNotSent,send_boundary,final_subprocess_guard
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ci/curated_original'))
from internal_event_catalog import EventCatalog,h,pack
from internal_event_registered_projection import structural_projection
from ragbridge.original_history_catalog import original_structural_catalog

class RegisteredHistory(unittest.TestCase):
    def setUp(self):
        source=Path(__file__).resolve().parents[1]/'ci/curated_original/internal_event_registered_projection.py'
        self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(),'532ddbc1ddd5fed768b50ef6654fdeb96d62f8536ccc45d8ea93a17a4fc1fb4f')
        self.fixture=terminal_fixture.RepairTests();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.original=self.fixture.graph.copy();self.catalog=EventCatalog(f.D,self.original)
        self.fixture.obs=replace(self.fixture.obs,generation=self.catalog.generation)

    def terminal(self):
        t=self.fixture;p=t.issue();m=t.prepare(p);self.assertTrue(t.guard(p,m))
        repair=SimpleNamespace(event=t.e,journal=t.j,completion_evidence=t.completed,verify_completed=t.vn,verify_repair_archive=lambda a:h(pack(a)))
        def citations(graph,**_):
            items={k:v['sha256'] for k,v in graph.items()};return {'items':items,'proof_sha':h(pack(items))}
        self.catalog.repair_promote(t.e,t.j,repair,citations=citations)

    def ordinary_cross_boot_append(self):
        old=self.catalog.graph()['f1.md'];e=Event(f.D,'f1.md',old['id'],old['sha256'],'1'*64,self.catalog.generation)
        j=EventJournal(self.fixture.j.root,e);o=Observation(f.D,f.I,e.new_sha,e.old_sha,True,());newid='7'*64;current=replace(o,identity=newid)
        p=j.issue(observe=lambda:o,authorize=f.auth,now=lambda:10,max_seconds=90);j.consume(p,o,11,verify_authority=f.verify)
        send_boundary(p,j,verify_authority=f.verify,observe=lambda:o,now=lambda:12,min_budget=60,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:False,now=lambda:22,min_budget=60))
        ns=j.read('upload_not_sent');intent=j.read('upload_intent');sent=j.read('upload_send_intent')
        proof=CrossBootNotSent(e.key,f.D,f.I,newid,e.old_sha,e.new_sha,'8'*64,'9'*64,'a'*64,'b'*64,intent['sha'],sent['sha'],ns['sha'],'c'*64,True,True)
        no=j.attest_cross_boot_not_sent(proof,observe=lambda:current,independent=lambda ev,z:z.digest)
        r=j.issue(observe=lambda:current,authorize=f.auth,now=lambda:50,max_seconds=90,no_effect=lambda *_:no);j.consume(r,current,51,verify_authority=f.verify)
        send_boundary(r,j,verify_authority=f.verify,observe=lambda:current,now=lambda:53,min_budget=60,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:54,min_budget=60))
        new='4'*32;v=replace(current,rows=((new,e.new_sha,'UNSTART'),));j.attest_upload(v,native_proof_sha='8'*64,independent=lambda *_:'8'*64)
        r=j.issue(observe=lambda:v,authorize=f.auth,now=lambda:70,max_seconds=300,verify_upload=lambda *_:'8'*64);j.consume(r,v,71,verify_authority=f.verify,verify_upload=lambda *_:'8'*64)
        send_boundary(r,j,observe=lambda:v,now=lambda:72,min_budget=60,verify_authority=f.verify,verify_upload=lambda *_:'8'*64,send=lambda p,m:final_subprocess_guard(p,j,marker=m,verify_live=lambda:True,now=lambda:73,min_budget=60))
        successor=self.catalog.graph()|{e.path:{'id':new,'sha256':e.new_sha}}
        native={'dataset':e.dataset,'old_id':e.old_id,'old_sha':e.old_sha,'new_id':new,'new_sha':e.new_sha,'status':'COMPLETED','chunk_count':1,'proof_sha':'0'*64}
        self.catalog.accept(e,j,native_observation=native,citations={k:x['sha256'] for k,x in successor.items()},independent=lambda e,z:z['proof_sha'],verify_citations=lambda _,c:h(pack(c)),verify_archive=lambda a:h(pack(a)))
        self.assertIsNotNone(j.maybe('cross_boot_not_sent'))

    def test_mixed_terminal_repair_and_cross_boot_history_keeps_all_sources(self):
        self.terminal();self.ordinary_cross_boot_append()
        result=structural_projection(f.D,self.original,self.fixture.j.root)
        self.assertEqual(result['active'],self.catalog.graph());self.assertEqual(result['archive'],self.catalog.archive)
        self.assertEqual(len(result['active']),22);self.assertEqual(len(result['archive']),24)
        self.assertEqual(result['pending_events'],());self.assertEqual(result['quarantined'],{})
        self.assertFalse(result['native_verified']) # structural is never native or boot authority
        source=Path(__file__).resolve().parents[1]/'ci/curated_original/internal_event_registered_projection.py'
        parent=tempfile.TemporaryDirectory();self.addCleanup(parent.cleanup);safe=Path(parent.name).resolve();safe.chmod(0o700)
        copied=safe/'synthetic-journal';shutil.copytree(self.fixture.j.root,copied);copied.chmod(0o700)
        lifted,catalog=original_structural_catalog(source.read_bytes(),f.D,self.original,copied)
        self.assertEqual(lifted,result);self.assertEqual(catalog.graph(),self.catalog.graph());self.assertEqual(catalog.archive,self.catalog.archive)
        self.assertEqual(catalog.versions,self.catalog.versions);self.assertEqual(catalog.chain,self.catalog.chain);self.assertEqual(catalog.generation,self.catalog.generation)
        with self.assertRaises(ValueError):original_structural_catalog(source.read_bytes()+b'\n',f.D,self.original,copied)
        with self.assertRaises(ValueError):original_structural_catalog(source.read_bytes(),f.D,self.original,safe/'absent')

    def test_missing_terminal_completion_cannot_claim_reconstructed_active(self):
        self.terminal()
        (self.fixture.j.root/(self.fixture.e.key+'-terminal_repair_completed.json')).unlink()
        with self.assertRaises((ValueError,OSError)):
            structural_projection(f.D,self.original,self.fixture.j.root)
