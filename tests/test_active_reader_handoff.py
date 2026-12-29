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
    def test_actual_synthetic_child_socket_graceful_handoff(self):
        import os,signal,socket,subprocess,sys,tempfile,time
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();path=root/'fixture.sock';children=[]
            code='''import os,signal,socket,sys,fcntl
from pathlib import Path
root=Path(sys.argv[1]);lock=open(root/'fixture.owner','a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
path=root/'fixture.sock';s=socket.socket(socket.AF_UNIX);s.bind(str(path));s.listen(1)
def stop(*_):
 s.close();path.unlink();sys.exit(0)
signal.signal(signal.SIGTERM,stop)
print('ready',flush=True)
while True: signal.pause()
'''
            def start():
                child=subprocess.Popen([sys.executable,'-B','-c',code,str(root)],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True);children.append(child)
                import select
                self.assertTrue(select.select([child.stdout],[],[],10)[0]);self.assertEqual(child.stdout.readline().strip(),'ready');return child
            old=start();state={'next':None};original_inode=path.lstat().st_ino
            def preflight():return old.pid if old.poll() is None and path.exists() else None
            def stop(pid):self.assertEqual(pid,old.pid);old.send_signal(signal.SIGTERM)
            def inactive(pid,deadline):return old.wait(timeout=10)==0 and not path.exists() and time.monotonic()<deadline
            def activate(deadline):state['next']=start();return time.monotonic()<deadline
            def ready():return state['next'].pid!=old.pid and state['next'].poll() is None and path.exists()
            try:
                self.assertTrue(m.controlled_handoff(preflight,stop,inactive,activate,ready))
                self.assertEqual(old.poll(),0);self.assertIsNotNone(state['next']);self.assertNotEqual(old.pid,state['next'].pid)
            finally:
                for child in children:
                    if child.poll() is None:child.send_signal(signal.SIGTERM);child.wait(timeout=10)
                    if child.stdout is not None:child.stdout.close()
                self.assertFalse(path.exists())

    def test_exact_app_worker_requires_one_fixed_path_hash_and_signature(self):
        from unittest.mock import patch
        root=Path('/Library/Frameworks/Python.framework/Versions/3.12')
        app=root/'Resources/Python.app/Contents/MacOS/Python'
        launcher=root/'bin/python3.12'
        pin={'schema':1,'framework':'3.12','sha256':'a'*64}
        with patch.object(m,'verified_python_app_sha',return_value='a'*64):
            self.assertTrue(m.exact_worker_executable(app,launcher,pin))
            with self.assertRaises(ValueError):m.exact_worker_executable(root/'unrelated/Python',launcher,pin)
            with self.assertRaises(ValueError):m.exact_worker_executable(app,launcher,pin|{'sha256':'b'*64})
            with self.assertRaises(ValueError):m.exact_worker_executable(app,launcher,pin|{'framework':'3.13'})
        with patch.object(m,'verified_python_app_sha',side_effect=ValueError):
            with self.assertRaises(ValueError):m.exact_worker_executable(app,launcher,pin)
