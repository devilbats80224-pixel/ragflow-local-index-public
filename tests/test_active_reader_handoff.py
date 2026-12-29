"""No actual service action: bounded handoff transitions and failure behavior."""
import importlib.util
from pathlib import Path
import unittest
p=Path(__file__).resolve().parents[1]/'macos/active_reader_handoff.py'
spec=importlib.util.spec_from_file_location('active_handoff',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class ActiveHandoff(unittest.TestCase):
    def run_fixture(self,*,ready=True,stopped=True,consistent=True,install=True):
        calls=[];ticks=[0]
        def monotonic():return ticks[0]
        def preflight():calls.append('verify_live');return 'exact' if consistent else None
        def stop(proof):self.assertEqual(proof,'exact');calls.append('graceful_exact_worker')
        def inactive(proof,deadline):self.assertEqual(proof,'exact');self.assertEqual(deadline,420);calls.append('verify_inactive');return stopped
        def activate(deadline):calls.append('exact_old_installer');self.assertEqual(deadline,420);return install
        def verify():calls.append('verify_new_readonly');return ready
        try:m.controlled_handoff(preflight,stop,inactive,activate,verify,clock=monotonic)
        except ValueError:pass
        return calls
    def test_only_exact_standby_after_graceful_release(self):
        self.assertEqual(self.run_fixture(),['verify_live','graceful_exact_worker','verify_inactive','exact_old_installer','verify_new_readonly'])
    def test_live_drift_or_no_release_never_activates(self):
        self.assertEqual(self.run_fixture(consistent=False),['verify_live'])
        self.assertEqual(self.run_fixture(stopped=False),['verify_live','graceful_exact_worker','verify_inactive'])
    def test_install_failure_never_blind_retries_or_claims_success(self):
        self.assertEqual(self.run_fixture(install=False),['verify_live','graceful_exact_worker','verify_inactive','exact_old_installer'])
        self.assertEqual(self.run_fixture(ready=False),['verify_live','graceful_exact_worker','verify_inactive','exact_old_installer','verify_new_readonly'])
