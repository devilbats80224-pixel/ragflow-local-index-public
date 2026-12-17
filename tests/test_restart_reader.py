import unittest
from ragbridge import restart_reader as r

def row(name,state):
 return {'role':name,'container_sha256':'a'*64,'image_sha256':'b'*64,'mount_sha256':'c'*64,
         'network_sha256':'d'*64,'state':state}

class Restart(unittest.TestCase):
 def check(self,rows,**kw):
  pins=[dict((k,v) for k,v in row(name,'stopped').items() if k!='state') for name in r.ROLES]
  return r.plan(pins,rows,expected_snapshot='a'*64,current_snapshot='a'*64,
                ordinary_marker_present=True,listener_present=False,**kw)
 def test_exact_owned_dependency_modes(self):
  self.assertEqual(self.check([row(n,'stopped') for n in r.ROLES])['mode'],'START_EXACT_STOPPED_DEPENDENCIES')
  self.assertEqual(self.check([row(n,'running') for n in r.ROLES])['mode'],'ATTACH_EXACT_RUNNING_DEPENDENCIES')
 def test_fail_closed_for_partial_or_identity_change(self):
  rows=[row(n,'running') for n in r.ROLES]
  rows[0]['state']='stopped'
  with self.assertRaises(ValueError): self.check(rows)
  rows[0]['state']='running';rows[0]['mount_sha256']='e'*64
  with self.assertRaises(ValueError): self.check(rows)
 def test_existing_listener_or_missing_marker_is_never_restarted(self):
  observed=[row(n,'running') for n in r.ROLES]
  pins=[{k:v for k,v in x.items() if k!='state'} for x in observed]
  base=dict(expected_snapshot='a'*64,current_snapshot='a'*64,ordinary_marker_present=True,listener_present=False)
  for changed in ({'listener_present':True},{'ordinary_marker_present':False},{'current_snapshot':'c'*64}):
   with self.subTest(changed=changed),self.assertRaises(ValueError):
    r.plan(pins,observed,**(base|changed))


class StopOwnership(unittest.TestCase):
 def setUp(self):
  self.rows=[row(n,'stopped')|{'instance':None} for n in ('app',)+r.ROLES]
  self.live=[dict(x,state='running',instance=str(i)*64) for i,x in enumerate(self.rows,1)]
  self.boot='f'*64
  self.started={x['role']:x['instance'] for x in self.live}
 def test_wholly_stopped_grants_only_observed_instances(self):
  lease,seal=r.seal_stop_lease(self.rows,self.live,boot_sha=self.boot,just_started=self.started)
  self.assertEqual(r.authorized_stops(lease,seal,self.live,boot_sha=self.boot),tuple(x['role'] for x in self.live))
  replaced=[*self.live];replaced[0]=dict(replaced[0],instance='e'*64)
  with self.assertRaises(ValueError):r.authorized_stops(lease,seal,replaced,boot_sha=self.boot)
  with self.assertRaises(ValueError):r.authorized_stops(lease,seal,self.live,boot_sha='a'*64)
 def test_preexisting_or_partial_cohort_cannot_get_stop_lease(self):
  for n in (1,len(self.live)):
   with self.assertRaises(ValueError):r.seal_stop_lease(self.live[:n]+self.rows[n:],self.live,boot_sha=self.boot,just_started=self.started)
  with self.assertRaises(ValueError):r.seal_stop_lease(self.rows,self.live[:2]+self.rows[2:],boot_sha=self.boot,just_started=self.started)

 def test_mismatched_start_receipt_denied(self):
  with self.assertRaises(ValueError):
   r.seal_stop_lease(self.rows,self.live,boot_sha=self.boot,just_started={})
