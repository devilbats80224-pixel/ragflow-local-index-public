import time
import unittest
from unittest.mock import patch

from ragbridge import reader_route, route_preflight
import test_route_preflight as fixtures


class Recovery(unittest.TestCase):
    def setUp(self):
        f=fixtures.RoutePreflight()
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.control=(str(f.control),fixtures.sha(f.control_bytes))
        self.new=f.put('candidate',f.candidate)
        self.new_live=f.put('new-live',f.proof(f.candidate))
        self.old_history=f.put('old-history',{
            **f.proof(f.binding),'evidence':'historical_owner_local_native_readback',
            'socket_identity':[1,2]})
        self.launcher=f.put('launcher',{'synthetic':'launcher bytes'})
        self.manifest=f.put('manifest',{'synthetic':'binding bytes'})
        self.refusal={'evidence':'current_owner_local_native_refusal','reason':'source_drift',
                      'binding':f.binding,'socket_identity':f.proof(f.binding)['socket_identity'],
                      'launcher_sha256':self.launcher[1],'manifest_sha256':self.manifest[1],
                      'historical_receipt_sha256':self.old_history[1],'observed_unix':int(time.time())}

    def args(self):
        return (self.control,self.new,self.f.put('refusal',self.refusal),self.old_history,
                self.new_live,self.launcher,self.manifest)

    def test_explicit_mode_and_no_healthy_claim(self):
        args=self.args()
        plan=route_preflight.prepare_degraded_recovery(*args)
        self.assertEqual(plan['result'],'RECOVERY_PREFLIGHT_ONLY_NOT_SWITCHED')
        self.assertEqual(plan['rollback_availability'],'SOURCE_DRIFT_REFUSAL_NOT_AVAILABLE')
        self.assertEqual(self.f.control.read_bytes(),self.f.control_bytes)
        with self.assertRaises(ValueError):
            route_preflight.prepare(*args[:3],args[4])

    def test_missing_or_wrong_evidence_cannot_approve(self):
        for field,bad in [('reason','timeout'),('launcher_sha256','e'*64),('socket_identity',[0,0]),
                          ('historical_receipt_sha256','e'*64),('observed_unix',0)]:
            before=self.refusal[field]
            self.refusal[field]=bad
            with self.subTest(field=field),self.assertRaises(ValueError):
                route_preflight.prepare_degraded_recovery(*self.args())
            self.refusal[field]=before

    def test_exact_failure_rollback_and_independent_post_check(self):
        args=self.args()
        with patch.object(reader_route,'promote',side_effect=AssertionError('normal path distinct')):
            self.assertFalse(reader_route.recover_degraded(*args,approve_recovery=lambda p:
                p['rollback_availability']=='SOURCE_DRIFT_REFUSAL_NOT_AVAILABLE',
                validate_active=lambda:False))
        self.assertEqual(self.f.control.read_bytes(),self.f.control_bytes)
        with self.assertRaises(ValueError):
            reader_route.recover_degraded(*args,approve_recovery=lambda p:False,validate_active=lambda:True)
        self.assertEqual(self.f.control.read_bytes(),self.f.control_bytes)
        self.assertTrue(reader_route.recover_degraded(*args,approve_recovery=lambda p:True,validate_active=lambda:True))
        self.assertNotEqual(self.f.control.read_bytes(),self.f.control_bytes)
