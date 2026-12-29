import unittest
from ragbridge.mac_owner_authority import registered_pid
class MacOwnerAuthority(unittest.TestCase):
 def test_exact_live_registered_parent(self):
  text='service = {\n path = /a.plist\n state = running\n pid = 123\n}'
  self.assertTrue(registered_pid(text,'/a.plist',123))
  self.assertFalse(registered_pid(text,'/wrong.plist',123))
  self.assertFalse(registered_pid(text,'/a.plist',456))
  self.assertFalse(registered_pid(text+'\n pid = 456','/a.plist',123))
