import unittest
from ragbridge.private_bootstrap import prepare, check_created

class Bootstrap(unittest.TestCase):
    def setUp(self):
        self.s={"a.md":"a"*64,"b.md":"b"*64}
        self.args=dict(project="ragflow-private-g213",subnet="10.54.1.0/28",
          snapshots=self.s,sealed=self.s.copy(),used_projects={"ragflow-private-old"},
          used_subnets={"10.54.2.0/24"},owner="a"*32,old_dataset="b"*32)
    def test_exact_private_separate_plan(self):
        p=prepare(**self.args)
        self.assertEqual(p["permission"],"me")
        self.assertTrue(check_created(p,[{"id":"c"*32,"name":p["project"],"permission":"me",
                                         "tenant_id":p["owner"]}],[]))
    def test_conflicting_subnet_or_source_denied(self):
        self.assertIsNone(prepare(**(self.args|{"used_subnets":{"10.54.1.0/24"}})))
        self.assertIsNone(prepare(**(self.args|{"sealed":{"a.md":"a"*64}})))
    def test_nonempty_old_or_shared_refused(self):
        p=prepare(**self.args)
        row={"id":"c"*32,"name":p["project"],"permission":"me","tenant_id":p["owner"]}
        for docs, override in ((["unexpected"],{}),([],{"id":p["old_dataset"]}),([],{"permission":"team"}),
                               ([],{"tenant_id":"d"*32})):
            self.assertFalse(check_created(p,[row|override],docs))
