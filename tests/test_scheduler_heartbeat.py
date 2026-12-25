import json, os, stat, tempfile, unittest
from pathlib import Path
from ragbridge.scheduler_heartbeat import SchedulerHeartbeat

class SchedulerHeartbeatTests(unittest.TestCase):
    def test_actual_no_change_tick_replaces_single_receipt_not_event_journal(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060)
            h.record_no_change(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0})
            self.assertEqual(json.loads((p/'scheduler-heartbeat.json').read_bytes()),{'lastTick':1000,'nextTick':1600,'sourceCount':22})
            h.clock=lambda:1660
            h.record_no_change(started_at=1600,next_at=2200,source_count=22,status={'status':'no_change','native_writes':0})
            self.assertEqual(list(p.iterdir()),[p/'scheduler-heartbeat.json']);self.assertEqual(stat.S_IMODE((p/'scheduler-heartbeat.json').stat().st_mode),0o600)
            self.assertEqual(json.loads((p/'scheduler-heartbeat.json').read_bytes())['lastTick'],1600)
    def test_reject_false_tick_or_foreign_scope_and_preserve_previous(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060);args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0})
            h.record_no_change(**args);before=(p/'scheduler-heartbeat.json').read_bytes()
            for changes in [dict(source_count=23),dict(next_at=1601),dict(started_at=1200,next_at=1800),dict(status={'status':'not_due','native_writes':0}),dict(status={'status':'no_change','native_writes':1}),dict(started_at=999,next_at=1599),dict(status={'status':'no_change','native_writes':0,'note':'not allowed'})]:
                with self.subTest(changes=changes),self.assertRaises(ValueError):h.record_no_change(**(args|changes))
            self.assertEqual((p/'scheduler-heartbeat.json').read_bytes(),before)
    def test_symlink_or_nonprivate_existing_receipt_refused(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);foreign=p/'foreign';foreign.write_text('preserve');(p/'scheduler-heartbeat.json').symlink_to(foreign)
            h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060)
            with self.assertRaises(ValueError):h.record_no_change(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0})
            self.assertEqual(foreign.read_text(),'preserve')
    def test_owner_mode_and_directory_binding(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);private=p/'private';private.mkdir(mode=0o700);foreign=p/'link';foreign.symlink_to(private,target_is_directory=True)
            args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0})
            with self.assertRaises(ValueError):SchedulerHeartbeat(foreign,scope_size=22,clock=lambda:1060).record_no_change(**args)
            self.assertFalse(list(private.iterdir()))
            h=SchedulerHeartbeat(private,scope_size=22,clock=lambda:1060);h.record_no_change(**args);f=private/'scheduler-heartbeat.json';before=f.read_bytes();f.chmod(0o644);h.clock=lambda:1660
            with self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.read_bytes(),before)
    def test_stale_completion_and_duplicate_keys_refused(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:10000);args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0})
            with self.assertRaises(ValueError):h.record_no_change(**args)
            self.assertFalse(list(p.iterdir()));h.clock=lambda:1060;h.record_no_change(**args)
            f=p/'scheduler-heartbeat.json';f.write_text('{"lastTick":1000,"lastTick":1000,"nextTick":1600,"sourceCount":22}')
            before=f.read_bytes();h.clock=lambda:1660
            with self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.read_bytes(),before)
    def test_prior_value_changed_same_inode_during_seal_refused(self):
        from unittest.mock import patch
        from ragbridge import scheduler_heartbeat as module
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060);args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0});h.record_no_change(**args)
            f=p/'scheduler-heartbeat.json';h.clock=lambda:1660;before=f.stat().st_ino;changed=b'{"lastTick":1001,"nextTick":1601,"sourceCount":22}\n';realfsync=module.os.fsync;done=False
            def fsync(fd):
                nonlocal done
                realfsync(fd)
                if not done and stat.S_ISREG(os.fstat(fd).st_mode):done=True;f.write_bytes(changed)
            with patch.object(module.os,'fsync',fsync),self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.stat().st_ino,before);self.assertEqual(f.read_bytes(),changed)
    def test_nonfinite_receipt_and_window_expiry_before_replace_refused(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060);args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0});h.record_no_change(**args)
            f=p/'scheduler-heartbeat.json';original=f.read_bytes()
            for corrupted in (b'{"lastTick":NaN,"nextTick":1600,"sourceCount":22}',b'{"lastTick":1000,"nextTick":Infinity,"sourceCount":22}'):
                f.write_bytes(corrupted);h.clock=lambda:1660
                with self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
                self.assertEqual(f.read_bytes(),corrupted)
            f.write_bytes(original);times=iter([2199,2200]);h.clock=lambda:next(times)
            with self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.read_bytes(),original)
    def test_window_expiry_during_final_prior_read_refused(self):
        from unittest.mock import patch
        from ragbridge import scheduler_heartbeat as module
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=22,clock=lambda:1060);args=dict(started_at=1000,next_at=1600,source_count=22,status={'status':'no_change','native_writes':0});h.record_no_change(**args)
            f=p/'scheduler-heartbeat.json';old=f.read_bytes();clock=[2199];h.clock=lambda:clock[0];realread=module._read;calls=0
            def read(fd):
                nonlocal calls
                result=realread(fd);calls+=1
                if calls==2:clock[0]=2200
                return result
            with patch.object(module,'_read',read),self.assertRaises(ValueError):h.record_no_change(**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.read_bytes(),old)
    def test_real_comparison_gate_requires_exact_source_and_native_generation(self):
        from ragbridge.scheduler_heartbeat import record_verified_no_change
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=2,clock=lambda:1060);scope=frozenset({'a.md','b.md'});graph={'a.md':{'id':'1'*32,'sha256':'a'*64},'b.md':{'id':'2'*32,'sha256':'b'*64}};digests={k:v['sha256'] for k,v in graph.items()};gen='c'*64;live={'owner':True,'gen':gen,'native':graph}
            args=dict(dataset='d'*32,graph=graph,digests=digests,curated=scope,generation=gen,native_graph=lambda:live['native'],live_generation=lambda:live['gen'],owner_current=lambda:live['owner'],started_at=1000,next_at=1600,status={'status':'no_change','native_writes':0})
            self.assertEqual(record_verified_no_change(h,**args)['sourceCount'],2);f=p/'scheduler-heartbeat.json';old=f.read_bytes();h.clock=lambda:1660;args.update(started_at=1600,next_at=2200)
            for diff in [dict(digests={'a.md':'f'*64,'b.md':'b'*64}),dict(curated=frozenset({'a.md'})),dict(native_graph=lambda:{}),dict(live_generation=lambda:'f'*64),dict(owner_current=lambda:False),dict(status={'status':'verified_active_event','native_writes':0})]:
                with self.subTest(diff=diff),self.assertRaises(ValueError):record_verified_no_change(h,**(args|diff))
                self.assertEqual(f.read_bytes(),old)
    def test_verified_snapshot_live_drift_before_atomic_replace_refused(self):
        from unittest.mock import patch
        from ragbridge import scheduler_heartbeat as module
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as d:
            p=Path(d);h=SchedulerHeartbeat(p,scope_size=1,clock=lambda:1060);scope=frozenset({'a.md'});graph={'a.md':{'id':'1'*32,'sha256':'a'*64}};digests={'a.md':'a'*64};gen='b'*64;state={'gen':gen};args=dict(dataset='c'*32,graph=graph,digests=digests,curated=scope,generation=gen,native_graph=lambda:graph,live_generation=lambda:state['gen'],owner_current=lambda:True,started_at=1000,next_at=1600,status={'status':'no_change','native_writes':0});module.record_verified_no_change(h,**args)
            f=p/'scheduler-heartbeat.json';old=f.read_bytes();h.clock=lambda:1660;realfsync=module.os.fsync;done=False
            def fsync(fd):
                nonlocal done
                realfsync(fd)
                if not done and stat.S_ISREG(os.fstat(fd).st_mode):done=True;state['gen']='d'*64
            with patch.object(module.os,'fsync',fsync),self.assertRaises(ValueError):module.record_verified_no_change(h,**(args|{'started_at':1600,'next_at':2200}))
            self.assertEqual(f.read_bytes(),old)
