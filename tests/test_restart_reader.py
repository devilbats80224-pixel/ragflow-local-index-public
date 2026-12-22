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


class RunningReadAttachment(unittest.TestCase):
 def setUp(self):
  from contextlib import contextmanager
  from hashlib import sha256
  from types import SimpleNamespace
  self.rows=[row(role,'running')|{'instance':f'{i:064x}'} for i,role in enumerate(('app',)+r.ROLES,1)]
  self.live=list(self.rows)
  self.dataset='a'*32
  self.endpoint='f'*64
  self.old={f'{i}.md':{'document':f'{i+1:032x}','digest':sha256(f'old-{i}'.encode()).hexdigest()}
            for i in range(22)}
  self.current=dict(self.old)
  for i in range(8):
   self.current[f'{i}.md']={'document':f'{i+23:032x}','digest':sha256(f'new-{i}'.encode()).hexdigest()}
  self.data={f'{i+1:032x}':f'old-{i}'.encode() for i in range(22)}
  self.data.update({f'{i+23:032x}':f'new-{i}'.encode() for i in range(8)})
  self.witnesses={'first citation':self.old['0.md']['document'],
                  'second citation':self.old['1.md']['document']}
  self.retrieval=[]
  self.seen_leases=[]
  self.accept=True
  self.stale=False
  self.outside=False
  def retrieve(question,ids,nonce):
   self.retrieval.append((question,ids,nonce))
   hit=self.current['0.md']['document'] if self.outside else self.witnesses.get(question,ids[0])
   return {'request':nonce if not self.stale else 'a'*64,
           'hits':[{'dataset':self.dataset,'document_id':hit,'chunk_id':'checked'}]}
  @contextmanager
  def owner(request):
   self.seen_leases.append(request)
   yield SimpleNamespace(binding=request,valid=lambda b:self.accept and b==request,
      list_documents=lambda:[{'id':d,'ingestion_status':'COMPLETED','chunk_count':1} for d in self.data],
      original=self.data.__getitem__,retrieve=retrieve)
  self.owner=owner

 def attach(self):
  return r.attach_running_reader(self.rows,self.old,self.current,dataset=self.dataset,
     endpoint=self.endpoint,observe=lambda:self.live,owner_reader=self.owner,
     verify_witnesses=lambda:self.witnesses)

 def test_attach_already_running_app_allows_only_old_authenticated_22_ids(self):
  reader=self.attach()
  self.assertEqual(len(self.retrieval),2)
  self.assertNotEqual(self.retrieval[0][2],self.retrieval[1][2])
  self.assertTrue(all(x['permission']=='read_only' and x['endpoint']==self.endpoint
                      for x in self.seen_leases))
  hits=reader('first citation')
  self.assertEqual(hits[0]['document_id'],self.old['0.md']['document'])
  self.assertEqual(set(self.retrieval[-1][1]),{x['document'] for x in self.old.values()})
  self.assertEqual(len(self.data),30)

 def test_changed_app_or_invalid_witness_cannot_produce_reader(self):
  self.live=[dict(self.rows[0],instance='d'*64),*self.rows[1:]]
  with self.assertRaises(ValueError):self.attach()
  self.assertEqual(self.seen_leases,[])
  self.live=list(self.rows)
  self.stale=True
  with self.assertRaises(ValueError):self.attach()
  self.stale=False
  self.outside=True
  with self.assertRaises(ValueError):self.attach()

 def test_live_owner_access_loss_or_app_replacement_blocks_returned_reader(self):
  reader=self.attach()
  self.accept=False
  with self.assertRaises(ValueError):reader('first citation')
  self.accept=True
  self.live=[dict(self.rows[0],instance='d'*64),*self.rows[1:]]
  with self.assertRaises(ValueError):reader('first citation')
