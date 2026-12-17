import hashlib
import unittest
from ragbridge.append_facade import Facade, Held
D='a'*32; OLD='b'*32; NEW='c'*32; BODY=b'local synthetic fixture'
DIGEST=hashlib.sha256(BODY).hexdigest()
NAME='sealed-increment-'+'d'*64+'.md'
class TestFacade(unittest.TestCase):
 def test_single_append_native_shapes_and_readback(self):
  request=[]
  def stock(verb,path,body):
   request.append((verb,path))
   if path.endswith('/'+NEW):return BODY
   return {'document':NEW}
  f=Facade(D,NAME,DIGEST,{OLD},stock)
  self.assertEqual(f.upload(NAME,BODY),NEW)
  with self.assertRaises(Held):f.parse(NEW)
  self.assertEqual(f.verify_original(NEW),DIGEST)
  f.parse(NEW)
  with self.assertRaises(Held):f.parse(NEW)
  with self.assertRaises(Held):f.upload(NAME,BODY)
  self.assertEqual(request,[('POST','/api/v1/datasets/'+D+'/documents'),('GET','/api/v1/datasets/'+D+'/documents/'+NEW),('POST','/api/v1/datasets/'+D+'/chunks')])
 def test_mutation_mismatch_and_old_native_id_block(self):
  calls=[]
  def stock(verb,path,body):calls.append(verb);return {'document':OLD}
  f=Facade(D,NAME,DIGEST,{OLD},stock)
  with self.assertRaises(Held):f.upload(NAME,b'some other body')
  with self.assertRaises(Held):f.upload(NAME,BODY)
  with self.assertRaises(Held):f.parse(OLD)
  self.assertEqual(calls,['POST'])
