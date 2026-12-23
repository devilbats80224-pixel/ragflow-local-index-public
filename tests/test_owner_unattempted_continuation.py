"""Synthetic exact pre-inner hold continuation; no actual private paths or native I/O."""
import tempfile,unittest,json,time
from pathlib import Path
from ragbridge.owner_unattempted_continuation import consume,h,MARKER,canonical,zero_journal
from ragbridge.owner_generation_cas import put_receipt
class Test(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(dir=Path(__file__).parent);self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
  self.events=[{'path':f'測試-{i}.md','old_native_id':f'{i+1:032x}','old_sha256':'a'*64,'new_reviewed_sha256':'b'*64} for i in range(8)]
  self.scope={'schema':1,'dataset':'c'*32,'scope_sha':'d'*64,'original_graph':'e'*64,'events':self.events};self.scope_raw=canonical(self.scope);put_receipt(self.root/'scope.json',self.scope_raw)
  rows=[{'path':x['path'],'old_id':x['old_native_id'],'old_sha':x['old_sha256'],'new_sha':x['new_reviewed_sha256']} for x in self.events]
  self.now=int(time.time());self.old={'dataset':'c'*32,'runtime':'1'*64,'relay':'2'*64,'reader':'3'*64,'nonce':'4'*64,'before':'5'*64,'final':'6'*64,'graph':'7'*64,'expiry':self.now-100,'sources':rows};self.raw=canonical(self.old)
  self.fresh=canonical(self.old|{'runtime':'8'*64,'relay':'9'*64,'reader':'0'*64,'nonce':'a'*64,'expiry':self.now+500})
  self.claim=canonical({'manifest':h(self.raw),'scope':'d'*64,'proof':'f'*64});put_receipt(self.root/'approved-eight-once.json',self.claim)
  for d in ('claim','native-hold','native-readback','source-receipts','writer-journal'):(self.root/d).mkdir(mode=0o700)
  put_receipt(self.root/'native-hold/native-hold.lock',b'')
  self.evidence={'reason':'utf8_manifest_pre_inner_claim','old_claim_sha':h(self.claim),'old_manifest_sha':h(self.raw),'old_proof_sha':'f'*64,'scope_sha':'d'*64,'original_graph':'e'*64,'physical':22,'verified_old_hashes':22,'old_ids_exact':True,'all_parsed':True,'native_intents':0,'inner_claims':0,'writer_journal':0,'native_readback_sha':'a'*64,'registered_proof_sha':'b'*64,'queue':{'phase':'after_app','stream':'RAGFLOW_TASKS','consumers':1,'messages':0,'tasks':[],'read_only':True}}
 def call(self,**kwargs):
  return consume(self.root,**({'claim_sha':h(self.claim),'scope_file_sha':h(self.scope_raw),'original_raw':self.raw,'fresh_raw':self.fresh,'evidence':self.evidence,'user_authorization':'f'*64,'approve':lambda _:True,'verify_evidence':lambda _:True,'verify_fresh_owner':lambda _:True,'now':lambda:self.now}|kwargs))
 def test_once_preserves_original_claim(self):
  value=self.call();self.assertEqual(value['old_claim_sha'],h(self.claim));self.assertEqual((self.root/'approved-eight-once.json').read_bytes(),self.claim);self.assertTrue((self.root/MARKER).is_file())
  with self.assertRaises(ValueError):self.call()
 def test_no_approval_or_native_proof_no_receipt(self):
  for key in ('approve','verify_evidence','verify_fresh_owner'):
   with self.assertRaises(ValueError):self.call(**{key:lambda _:False})
  self.assertFalse((self.root/MARKER).exists())
 def test_changed_source_or_owner_nonce_held(self):
  a=json.loads(self.fresh);a['sources'][0]['new_sha']='c'*64
  with self.assertRaises(ValueError):self.call(fresh_raw=canonical(a))
  a=json.loads(self.fresh);a['nonce']=self.old['nonce']
  with self.assertRaises(ValueError):self.call(fresh_raw=canonical(a))
 def test_existing_native_or_inner_intent_held(self):
  for dir in ('claim','writer-journal','native-hold','native-readback','source-receipts'):
   p=self.root/dir/'unexpected';put_receipt(p,b'fixture')
   with self.assertRaises(ValueError):self.call()
   p.unlink()
 def test_wrong_physical_or_queue_held(self):
  for key,v in [('physical',23),('verified_old_hashes',21),('native_intents',1),('old_ids_exact',False)]:
   with self.assertRaises(ValueError):self.call(evidence=self.evidence|{key:v})
  with self.assertRaises(ValueError):self.call(evidence=self.evidence|{'queue':self.evidence['queue']|{'messages':1}})
