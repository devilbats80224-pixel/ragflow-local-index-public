import unittest,copy,json
from ragbridge.owner_cold_queue import validate,observe,PROBE_SOURCE
def snapshot(n=0):
 c={"name":"RAGFLOW_CONSUMER","filter_subject":"tasks.>","ack_policy":"explicit","pending":0,"ack_pending":0}
 return {"streams":1,"consumers":n,"messages":0,"read_only":True,"details":[{"name":"RAGFLOW_TASKS","config":{"name":"RAGFLOW_TASKS","subjects":["tasks.>"],"retention":"workqueue","storage":"file"},"messages":0,"consumer_count":n,"consumers":[copy.deepcopy(c) for _ in range(n)]}]}
class Test(unittest.TestCase):
 def test_before_missing_native_consumer_valid(self):
  self.assertEqual(validate(snapshot(),phase="before_app")["consumers"],0)
 def test_before_existing_expected_and_after_valid(self):
  self.assertEqual(validate(snapshot(1),phase="before_app")["consumers"],1)
  self.assertEqual(validate(snapshot(1),phase="after_app")["tasks"],[])
 def test_after_missing_consumer_and_duplicate_denied(self):
  for n in (0,2):
   with self.assertRaises(ValueError):validate(snapshot(n),phase="after_app")
 def test_foreign_stream_or_consumer_denied(self):
  for field in ("name","filter_subject","ack_policy","pending","ack_pending"):
   v=snapshot(1);v["details"][0]["consumers"][0][field]="foreign"
   with self.assertRaises(ValueError):validate(v,phase="before_app")
  v=snapshot();v["details"][0]["name"]="FOREIGN"
  with self.assertRaises(ValueError):validate(v,phase="before_app")
 def test_queued_and_boolean_denied(self):
  for key,value in (("messages",1),("messages",False),("consumers",False),("streams",True)):
   v=snapshot();v[key]=value
   with self.assertRaises(ValueError):validate(v,phase="before_app")
 def test_transport_metadata_get_only(self):
  self.assertIn("/jsz?streams=true&consumers=true&config=true",PROBE_SOURCE)
  self.assertEqual(observe(lambda _:json.dumps(snapshot(1)).encode(),phase="after_app")["messages"],0)
