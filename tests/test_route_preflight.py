import hashlib
import json
import pathlib
import socket
import tempfile
import unittest

from ragbridge import route_preflight as route


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class RoutePreflight(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir='/tmp')
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name).resolve()
        self.old = self.root/'old.sock'
        self.new = self.root/'shadow.sock'
        for path in (self.old,self.new):
            sock = socket.socket(socket.AF_UNIX)
            self.addCleanup(sock.close)
            sock.bind(str(path))
            path.chmod(0o600)
            sock.listen()
        self.binding = {'schema':1,'dataset':'a'*32,'generation':'a'*64,'reader_sha256':'b'*64,
                        'socket':str(self.old)}
        self.candidate = {**self.binding,'dataset':'b'*32,'generation':'c'*64,'socket':str(self.new)}
        self.control = self.root/'active.json'
        self.control_bytes = (json.dumps(self.binding)+'\n').encode()
        self.control.write_bytes(self.control_bytes)
        self.control.chmod(0o600)

    def put(self,name,obj):
        path=self.root/name
        data=json.dumps(obj).encode()
        path.write_bytes(data)
        path.chmod(0o600)
        return str(path),sha(data)

    def proof(self,obj):
        p=pathlib.Path(obj['socket']).stat()
        return {'binding':obj,'evidence':'owner_local_native_readback','socket_identity':[p.st_dev,p.st_ino],
                'citation_sha256':['c'*64,'d'*64],'wrong_scope_refused':True}

    def staged(self, changes=None, *, stale=False):
        candidate=self.put('candidate',self.candidate)
        proof=self.proof(self.candidate)
        proof.update(changes or {})
        new=self.put('proof-new',proof)
        old=self.put('proof-old',self.proof(self.binding))
        return route.prepare((str(self.control),'0'*64 if stale else sha(self.control_bytes)),candidate,old,new)

    def test_plan_preserves_exact_rollback_and_does_not_write(self):
        plan=self.staged()
        self.assertEqual(self.control.read_bytes(),self.control_bytes)
        self.assertEqual(plan['rollback_control_sha256'],sha(self.control_bytes))
        self.assertEqual(plan['result'],'PREFLIGHT_ONLY_NOT_SWITCHED')
        self.assertEqual(plan['candidate'],self.candidate)

    def test_bad_proof_and_stale_control_deny(self):
        for mutations in ({'citation_sha256':['c'*64,'c'*64]}, {'wrong_scope_refused':False},
                          {'socket_identity':[0,0]}, {'evidence':'synthetic'}):
            with self.subTest(mutations=mutations),self.assertRaises(ValueError):
                self.staged(mutations)
        with self.assertRaises(ValueError):
            self.staged(stale=True)
        self.assertEqual(self.control.read_bytes(),self.control_bytes)

    def test_shadow_socket_collision_deny(self):
        self.candidate['socket']=str(self.old)
        with self.assertRaises(ValueError):
            self.staged()
