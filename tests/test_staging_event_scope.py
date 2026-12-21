import importlib
import os
import unittest

from ragbridge.sequence import digest

TARGET, FORMAL, FALLBACK = '1'*32, '2'*32, '3'*32
BOUND = {f'{i:02d}.md': f'{i:064x}' for i in range(22)}
FINAL = BOUND | {'09.md':'c'*64,'13.md':'d'*64}
ORDER = [(k,BOUND[k],FINAL[k]) for k in ('09.md','13.md')]
GRAPH = {k:f'{10 + i:032x}' for i,k in enumerate(BOUND)}


class EventTest(unittest.TestCase):
    def setUp(self):
        try:
            self.m = importlib.import_module('ragbridge.staging_event_scope')
        except ModuleNotFoundError as exc:
            if exc.name != 'ragbridge.staging_event_scope':
                raise
            self.fail('owner two-event binding missing')
        self.calls = []

    def run_case(self, *, active=None, finished=(), target=TARGET, deny=None):
        def owner(req):
            return None if req.get('phase')==deny else req
        def before(b,a):
            return ORDER if (b,a)==(digest(BOUND),digest(FINAL)) else None
        def completion(b,a,k,old,new):
            return (k,old,new) in finished
        def dispatch(event, step_before, step_after):
            self.calls.append(event)
            self.assertEqual(sum(step_before[k]!=step_after[k] for k in step_before),1)
            return {'status':'verified_candidate_no_switch','switch':False}
        return self.m.advance(BOUND,FINAL,active if active is not None else BOUND,GRAPH,
            target=target,excluded=(FORMAL,FALLBACK), uid=os.getuid(), instance='4'*64,
            order=before,prior_proof=completion,attest=owner,run_one=dispatch,usage_checkpoint=lambda *_:True,
            native_receipt=lambda event: {'event':digest(event),'dataset':TARGET,'source_sha256':event['new'],
                'old_id':event['old_id'],'document':'f'*32,'exact_original':True,'exact_citation':True})

    def test_one_of_two_isolated_requires_independent_predecessor(self):
        out=self.run_case()
        self.assertEqual(out['status'],'verified_single_candidate_event')
        self.assertEqual(out['remaining'],1)
        self.assertEqual(self.calls[0]['slot'],'09.md')

    def test_second_not_dispatched_before_prior_native_receipt(self):
        out=self.run_case(active=BOUND|{'09.md':FINAL['09.md']})
        self.assertEqual(out['status'],'hold_sealed_order')
        self.assertFalse(self.calls)
        out=self.run_case(active=BOUND|{'09.md':FINAL['09.md']},finished=ORDER[:1])
        self.assertEqual(out['status'],'verified_single_candidate_event')
        self.assertEqual(out['remaining'],0)
        self.assertEqual(self.calls[0]['slot'],'13.md')

    def test_excluded_target_and_missing_attestation_never_dispatch(self):
        self.assertEqual(self.run_case(target=FORMAL)['status'],'hold_event_scope')
        self.assertEqual(self.run_case(deny='dispatch')['status'],'hold_owner_role')
        self.assertFalse(self.calls)
