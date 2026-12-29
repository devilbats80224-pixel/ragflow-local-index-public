"""Private rehearsal metadata contract; synthetic and never authorizes live use."""
import unittest
from ragbridge.curated_rehearsal_provider import validate_rehearsal,ScopeHold

class RehearsalTests(unittest.TestCase):
 def setUp(self):
  self.plan={'scope':'existing_read_only','writer_enabled':False,'physical_count':52}
  self.native={'stock_originals':22,'physical_originals':52,'native_citations':2,'writer_enabled':False,'socket':[1,2],'pid':3,'helper_pid':4}
  self.commit={'plan':'a'*64,'receipt_sha256':'b'*64,'candidate_pin':[1,2,3,4,5,6]}
  self.evidence={'plan':'a'*64,'coordinator':'d'*64,'native_receipt_sha':'b'*64,'install_commit_sha':'c'*64,'descriptor_sha':'e'*64,'descriptor_pin':self.commit['candidate_pin'],'peer':[1,2,3],'helper_pid':4,'stock_originals':22,'physical_originals':52,'native_citations':2,'writer_enabled':False,'six_roles_unchanged':True,'same_relay_id':True}
 def verify(self,evidence=None):return validate_rehearsal(self.plan,self.native,self.commit,self.evidence if evidence is None else evidence,plan_sha='a'*64,native_sha='b'*64,commit_sha='c'*64,coordinator_sha='d'*64)
 def test_exact_readonly_evidence_is_not_writer_authority(self):
  self.assertTrue(self.verify());self.assertIs(self.evidence['writer_enabled'],False)
 def test_mismatched_or_absent_native_evidence_holds(self):
  for update in ({'native_citations':1},{'physical_originals':51},{'writer_enabled':True},{'same_relay_id':False},{'six_roles_unchanged':False},{'peer':[1,2,9]},{'coordinator':'f'*64},{'install_commit_sha':'0'*64}):
   with self.subTest(update=update):
    with self.assertRaises(ScopeHold):self.verify(self.evidence|update)
