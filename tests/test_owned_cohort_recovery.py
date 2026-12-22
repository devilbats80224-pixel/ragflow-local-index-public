import copy, unittest
from ragbridge.owned_cohort_recovery import restore,ROLES

class Recovery(unittest.TestCase):
    def setUp(self):
        self.pins={key:char*64 for key,char in zip(('graph','entry','model','selector','old_queries','boot'),'abcdef')}
        self.pins['roles']={name:{'id':f'{i:064x}','image':'a'*64,'mount':'b'*64,'network':'c'*64,
                                'config':'d'*64} for i,name in enumerate(ROLES)}
        self.stopped={name:r|{'state':'stopped','instance':None} for name,r in self.pins['roles'].items()}
        self.live=copy.deepcopy(self.stopped); self.receipts={};self.actions=[];self.fail=None
        self.witness={k:self.pins[k] for k in ('graph','entry','model','selector','old_queries')}
        self.witness|=dict(count=22,query_only=True,writes=0)
    def start_exact(self,cid):
        role=next(r for r in ROLES if self.live[r]['id']==cid)
        self.actions.append(('start',role))
        if self.fail==role:raise OSError()
        assert self.live[role]['state']=='stopped'
        instance=f'{len(self.actions)+15:064x}'
        self.live[role]|=dict(state='running',instance=instance)
        return instance
    def bind_same_relay_model(self,model,relay,instance):
        self.actions.append(('bind','relay'))
        return model==self.pins['model'] and (relay,instance)==(self.live['relay']['id'],self.live['relay']['instance'])
    def wait_health(self,cid,instance):
        return any(row['id']==cid and row['instance']==instance for row in self.live.values())
    def output(self,phase,data):
        k=self.pins['boot'],phase
        if k in self.receipts:raise OSError()
        self.receipts[k]=copy.deepcopy(data)
        return 'e'*64
    def verify(self,entry,graph):
        self.actions.append(('queries','prior+unchanged'))
        return self.witness if entry==self.pins['entry'] and graph==self.pins['graph'] else {}
    def run_case(self,**kw):
        return restore(pins=self.pins,observed=lambda:self.live,stopped_receipt=self.stopped,
            trusted_lease='fixture',authenticate=lambda lease,*a:lease=='fixture',runtime=self,
            receipt_out=self.output,witness_before=self.witness,verify_queries=self.verify,**kw)
    def test_same_cohort_readonly_no_create_stop_delete(self):
        self.assertEqual(self.run_case()['status'],'restored_readonly_same_cohort')
        self.assertEqual([r for op,r in self.actions if op=='start'],list(ROLES))
        self.assertTrue(('queries','prior+unchanged') in self.actions)
        self.assertEqual(self.actions[-3:], [('bind','relay'),('start','app'),('queries','prior+unchanged')])
    def test_failed_app_resumes_authenticated_owned_prefix_no_restart(self):
        self.fail='app'
        self.assertEqual(self.run_case()['status'],'hold_recovery_owned_subset')
        held=self.receipts[(self.pins['boot'],'hold')]
        self.pins['boot']='1'*64;self.fail=None;self.actions.clear()
        self.assertEqual(self.run_case(resume_receipt=held,authenticate_resume=lambda r,*_:r==held)['status'],
                         'restored_readonly_same_cohort')
        self.assertEqual(self.actions,[('bind','relay'),('start','app'),('queries','prior+unchanged')])
    def test_replace_mount_stops_before_start(self):
        self.live['app']['mount']='f'*64
        with self.assertRaises(ValueError):self.run_case()
        self.assertFalse(self.actions)
    def test_unknown_partial_never_touched(self):
        self.live['nats']|={'state':'running','instance':'1'*64}
        with self.assertRaises(ValueError):self.run_case()
        self.assertFalse(self.actions)
    def test_missing_old_graph_stops_before_start(self):
        self.witness['graph']='0'*64
        with self.assertRaises(ValueError):self.run_case()
        self.assertFalse(self.actions)

    def test_crash_after_start_before_readback_is_not_inferred(self):
        class Panic(BaseException):pass
        existing=self.start_exact
        def abrupt(cid):
            instance=existing(cid)
            if len(self.actions)==3:raise Panic()
            return instance
        self.start_exact=abrupt
        with self.assertRaises(Panic):self.run_case()
        old=self.pins['boot']
        self.assertIn((old,'intent-minio'),self.receipts)
        self.assertNotIn((old,'readback-minio'),self.receipts)
        last=self.receipts[old,'readback-es01']
        proposal={k:last[k] for k in ('boot','graph','initial','started')}
        self.pins['boot']='2'*64
        with self.assertRaises(ValueError):
            self.run_case(resume_receipt=proposal,authenticate_resume=lambda *a:True)
        self.assertEqual(self.actions[-1],('start','minio'))

    def test_per_role_readback_precedes_next_intent(self):
        self.assertEqual(self.run_case()['status'],'restored_readonly_same_cohort')
        phases=[phase for _,phase in self.receipts]
        want=['intent']+[phase+'-'+role for role in ROLES for phase in ('intent','readback')]+['ready']
        self.assertEqual(phases,want)
