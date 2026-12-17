import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from ragbridge import local_socket, reader_route, supervisor


class Pointer(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name).resolve()/'active.json'
        self.old={'schema':1,'dataset':'a'*32,'generation':'b'*64,'reader_sha256':'a'*64,'socket':'/tmp/old'}
        self.new={**self.old,'dataset':'b'*32,'generation':'c'*64,'socket':'/tmp/new'}
        self.old_bytes=(json.dumps(self.old)+'\n').encode()
        self.path.write_bytes(self.old_bytes)
        self.path.chmod(0o600)
        self.config=(str(self.path),supervisor._sha(self.old_bytes))
        self.plan={'result':'PREFLIGHT_ONLY_NOT_SWITCHED','expected_control_sha256':self.config[1],
                   'rollback_control_sha256':self.config[1],'candidate':self.new,
                   'candidate_binding_sha256':'b'*64,'old_receipt_sha256':'c'*64,'new_receipt_sha256':'d'*64}
        prep=patch.object(reader_route.route_preflight,'prepare',return_value=self.plan)
        self.mock=prep.start()
        self.addCleanup(prep.stop)

    def test_old_compatibility_and_explicit_new_success(self):
        routed=reader_route.make_reader(self.path,self.old,self.new,old_reader=lambda req:'legacy',
                                        new_reader=lambda req:'shadow')
        self.assertEqual(routed({}),'legacy')
        self.assertTrue(reader_route.promote(self.config,1,2,3,
                            approve=lambda plan:True, validate_active=lambda:routed({})=='shadow'))
        self.assertEqual(routed({}),'shadow')
        self.assertEqual(self.mock.call_count,2)

    def test_old_exact_bytes_restored_on_failed_live_probe(self):
        self.assertFalse(reader_route.promote(self.config,1,2,3,approve=lambda _:True,
                                               validate_active=lambda:False))
        self.assertEqual(self.path.read_bytes(),self.old_bytes)

    def test_authority_deny_and_bad_pointer_are_not_fallback(self):
        with self.assertRaises(ValueError):
            reader_route.promote(self.config,1,2,3,approve=lambda _:False,validate_active=lambda:True)
        self.assertEqual(self.path.read_bytes(),self.old_bytes)
        routed=reader_route.make_reader(self.path,self.old,self.new,old_reader=lambda _:'legacy',
                                        new_reader=lambda _:'shadow')
        self.path.unlink()
        with self.assertRaises(ValueError):
            routed({})
        self.assertEqual(reader_route.make_reader(None,self.old,self.new,old_reader=lambda _:'original',
                                                  new_reader=lambda _:'must not call')({}),'original')

    def test_changed_pointer_never_overwritten_by_rollback(self):
        def external_change():
            self.path.write_bytes(b'out-of-band mutation')
            return False
        with self.assertRaises(ValueError):
            reader_route.promote(self.config,1,2,3,approve=lambda _:True,validate_active=external_change)
        self.assertEqual(self.path.read_bytes(),b'out-of-band mutation')


    def test_shadow_actual_unix_reuse_and_close_never_touches_old(self):
        old_socket=self.path.parent/'old.sock'
        new_socket=self.path.parent/'shadow.sock'
        old={**self.old,'socket':str(old_socket)}
        new={**self.new,'socket':str(new_socket)}
        old_handle=local_socket.create(old_socket)
        self.addCleanup(old_handle.close)
        original=old_socket.stat()
        ready=threading.Event()
        done=threading.Event()
        worker=threading.Thread(target=reader_route.serve_shadow,args=(new,old,lambda q:{'id':q['id']}),
                                kwargs={'cancelled':done,'ready':ready.set},daemon=True)
        worker.start()
        try:
            self.assertTrue(ready.wait(3))
            reply=local_socket.call(new_socket,{'jsonrpc':'2.0','method':'test','id':3})
            self.assertEqual(reply,{'id':3})
            with self.assertRaises(ValueError):
                reader_route.serve_shadow(old,old,lambda q:q,cancelled=done)
        finally:
            done.set()
            worker.join(3)
        self.assertFalse(worker.is_alive())
        self.assertFalse(new_socket.exists())
        self.assertEqual(old_socket.stat().st_ino,original.st_ino)

    def test_preflight_is_rechecked_after_approval(self):
        self.mock.side_effect=[self.plan,{**self.plan,'new_receipt_sha256':'0'*64}]
        with self.assertRaises(ValueError):
            reader_route.promote(self.config,1,2,3,approve=lambda _:True,
                                 validate_active=lambda:self.fail('changed preflight must not activate'))
        self.assertEqual(self.path.read_bytes(),self.old_bytes)
