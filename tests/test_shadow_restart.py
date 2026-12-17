"""Real kernel Unix socket lifecycle, synthetic native provider and owned stack only."""
import os
import threading
import unittest

from ragbridge import boot_reader, local_socket, restart_reader, service
import test_route_preflight as fixtures
import test_restart_reader as restart


class ShadowRestart(unittest.TestCase):
 def test_restart_uses_fresh_private_socket_proof_only(self):
  f=fixtures.RoutePreflight();f.setUp();self.addCleanup(f.doCleanups)
  socket=f.root/'restart.sock'
  route={**f.candidate,'socket':str(socket)}
  binding=f.put('restart-binding',route)
  incumbent=f.old.stat()
  rows=[restart.row(n,'stopped') for n in restart_reader.ROLES]
  pins=[{k:v for k,v in x.items() if k!='state'} for x in rows]
  options=dict(expected_snapshot='a'*64,current_snapshot='a'*64,ordinary_marker_present=True)
  self.assertEqual(restart_reader.plan(pins,rows,listener_present=False,**options)['mode'],
                   'START_EXACT_STOPPED_DEPENDENCIES')
  rows=[dict(x,state='running') for x in rows]
  stale=None
  for epoch in ('a'*64,'b'*64):
   cancelled,ready=threading.Event(),threading.Event()
   calls=[]
   def provider(req):
    calls.append(req.get('method'))
    return {'result': {'sha256':'c'*64 if req.get('method')=='note-one' else 'd'*64}
            } if req.get('method') in ('note-one','note-two') else {'error':{'code':-32601}}
   worker=threading.Thread(target=service.serve,args=(socket,provider),
                           kwargs={'cancelled':cancelled,'ready':ready.set},daemon=True)
   worker.start()
   try:
    self.assertTrue(ready.wait(3))
    with self.assertRaises(ValueError):
     restart_reader.plan(pins,rows,listener_present=True,**options)
    if stale:
     with self.assertRaises(ValueError):
      boot_reader.rebind(binding,stale,epoch)
     self.assertEqual(calls,[])
    def query(method):
     return local_socket.call(socket,{'jsonrpc':'2.0','method':method})
    proof=f.proof(route); proof['citation_sha256']=[query(x)['result']['sha256'] for x in ('note-one','note-two')]
    proof['wrong_scope_refused']=query('foreign')['error']['code']==-32601
    proof['boot_nonce_sha256']=epoch
    stale=f.put('restart-receipt',proof)
    self.assertEqual(boot_reader.rebind(binding,stale,epoch),tuple(proof['socket_identity']))
    self.assertEqual(calls,['note-one','note-two','foreign'])
   finally:
    cancelled.set();worker.join(3)
   self.assertFalse(worker.is_alive());self.assertFalse(os.path.lexists(socket))
   self.assertEqual(f.old.stat().st_ino,incumbent.st_ino)
  self.assertEqual(restart_reader.plan(pins,rows,listener_present=False,**options)['mode'],
                   'ATTACH_EXACT_RUNNING_DEPENDENCIES')
