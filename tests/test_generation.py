import unittest
from ragbridge.generation import verify, Hold
def mark(c,n):return c*n
class TestGeneration(unittest.TestCase):
 def setUp(self):
  key='source.md'
  self.old={key:{'document':mark('a',32),'digest':mark('b',64)}}
  self.target={key:{'document':mark('c',32),'digest':mark('d',64)}}
  self.source={key:mark('d',64)}
  self.observed={mark('a',32):mark('b',64),mark('c',32):mark('d',64)}
 def test_changed_source_uses_new_id_and_preserves_old(self):
  self.assertEqual(len(verify(self.old,self.target,self.source,self.observed)),64)
 def test_no_delta_no_activation(self):
  with self.assertRaises(Hold):verify(self.old,self.old,{'source.md':mark('b',64)},self.observed)
 def test_missing_or_overwritten_old_is_refused(self):
  for ids in ({mark('c',32):mark('d',64)},self.observed|{mark('a',32):mark('d',64)}):
   with self.assertRaises(Hold):verify(self.old,self.target,self.source,ids)
 def test_staged_source_and_exact_native_bytes_must_match(self):
  with self.assertRaises(Hold):verify(self.old,self.target,{'source.md':mark('e',64)},self.observed)
 def test_no_pruning_or_wildcard_membership(self):
  with self.assertRaises(Hold):verify(self.old,{}, {},self.observed)
  with self.assertRaises(Hold):verify(self.old,self.target,self.source,self.observed|{mark('e',32):mark('f',64)})

 def test_validated_additive_generation_feeds_exact_atomic_switch_and_backout(self):
  import hashlib,json,tempfile
  from pathlib import Path
  from ragbridge import supervisor
  generation=verify(self.old,self.target,self.source,self.observed)
  with tempfile.TemporaryDirectory() as folder:
   root=Path(folder).resolve()
   pointer=root/'active.json'; original=b'{"mode":"held"}\n'
   pointer.write_bytes(original);pointer.chmod(0o600)
   b={'dataset':'d'*32,'release_sha256':'e'*64,'source_sha256':generation,'reader_sha256':'1'*64,'writer_sha256':'2'*64}
   c={'target_dataset':b['dataset'],'evidence':'real_private_source','release_sha256':b['release_sha256'],'source_sha256':generation}
   reader=c|{'reader_sha256':b['reader_sha256'],'exact_citations':2}
   writer=c|{'writer_sha256':b['writer_sha256'],'prior_unchanged':True,'legacy_writer_isolated':True,'writer_can_delete':False,'exact_citation':True,'first_uploads':1,'repeat_uploads':0}
   def pinned(name,payload):
    path=root/name
    raw=json.dumps(payload).encode();path.write_bytes(raw);path.chmod(0o600)
    return path,hashlib.sha256(raw).hexdigest()
   proof=supervisor.load_proofs(b,*pinned('reader',reader),*pinned('writer',writer))
   pin=hashlib.sha256(original).hexdigest()
   def validate():
    return json.loads(pointer.read_bytes())['source_sha256']==generation
   self.assertFalse(supervisor.switch(root,pin,proof,lambda: False))
   self.assertEqual(pointer.read_bytes(),original)
   self.assertTrue(supervisor.switch(root,pin,proof,validate))

class TestFormalReaderProjection(unittest.TestCase):
 def test_selects_active_documents_before_and_after_same_dataset_update(self):
  from ragbridge import generation
  old={f'note-{i}.md':{'document':f'{i:032x}','digest':f'{i:064x}'} for i in range(1,23)}
  target=dict(old)
  for i in range(1,9):
   target[f'note-{i}.md']={'document':f'{i+22:032x}','digest':f'{i+22:064x}'}
  observed={r['document']:r['digest'] for r in [*old.values(),*target.values()]}
  old_ids={r['document'] for r in old.values()}
  new_ids={r['document'] for r in target.values()}
  # The 8 originals may already be stored while only the old 22 can be searched.
  self.assertEqual(set(generation.reader_documents(old, target, observed, old_ids)),old_ids)
  self.assertEqual(set(generation.reader_documents(target, old, observed, set(observed))),new_ids)
  self.assertEqual(len(old_ids & new_ids),14)
  self.assertEqual(len(observed),30)
  with self.assertRaises(Hold):
   generation.reader_documents(target, old, observed, old_ids)

 def test_refuses_unknown_missing_or_modified_stored_originals(self):
  from ragbridge import generation
  old={'source.md':{'document':'a'*32,'digest':'b'*64}}
  new={'source.md':{'document':'c'*32,'digest':'d'*64}}
  catalog={'a'*32:'b'*64,'c'*32:'d'*64}
  for observed in [catalog|{'e'*32:'f'*64}, {'c'*32:'d'*64}, catalog|{'a'*32:'e'*64}]:
   with self.subTest(observed=observed), self.assertRaises(Hold):
    generation.reader_documents(new, old, observed, {'c'*32})
  with self.assertRaises(Hold):
   generation.reader_documents(new, {'source.md':{'document':'c'*32,'digest':'e'*64}}, catalog, {'c'*32})

class TestNativeReaderProjection(unittest.TestCase):
 def test_queries_only_active_id_while_retaining_verified_old_original(self):
  from hashlib import sha256
  from ragbridge import generation
  raw={'a'*32:b'old','b'*32:b'new'}
  old={'note.md':{'document':'a'*32,'digest':sha256(b'old').hexdigest()}}
  current={'note.md':{'document':'b'*32,'digest':sha256(b'new').hexdigest()}}
  rows=[{'id':doc,'ingestion_status':'COMPLETED','chunk_count':1} for doc in raw]
  self.assertEqual(generation.read_native_projection(current,old,lambda:rows,raw.__getitem__),('b'*32,))
  rows[1]['chunk_count']=0
  with self.assertRaises(Hold):
   generation.read_native_projection(current,old,lambda:rows,raw.__getitem__)
  self.assertEqual(generation.read_native_projection(old,current,lambda:rows,raw.__getitem__),('a'*32,))

 def test_unknown_or_duplicate_id_is_refused_before_reading_any_original(self):
  from hashlib import sha256
  from ragbridge import generation
  old={'note.md':{'document':'a'*32,'digest':sha256(b'old').hexdigest()}}
  row={'id':'a'*32,'ingestion_status':'COMPLETED','chunk_count':1}
  for rows in ([row,row], [row,row|{'id':'c'*32}]):
   with self.assertRaises(Hold):
    generation.read_native_projection(old,old,lambda:rows,lambda _:self.fail('read an unchecked ID'))

 def test_refuses_catalog_change_between_original_read_and_second_list(self):
  from hashlib import sha256
  from ragbridge import generation
  prev={'note.md':{'document':'a'*32,'digest':sha256(b'old').hexdigest()}}
  row={'id':'a'*32,'ingestion_status':'COMPLETED','chunk_count':1}
  listings=iter(([row],[row|{'chunk_count':2}]))
  with self.assertRaisesRegex(Hold,'catalog changed'):
   generation.read_native_projection(prev,prev,lambda:next(listings),lambda _:b'old')
