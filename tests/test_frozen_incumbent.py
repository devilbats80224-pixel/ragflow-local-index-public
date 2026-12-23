import unittest
import hashlib,json
from ragbridge.frozen_incumbent import FrozenIncumbent, compile_pinned_repair


def h(b):return hashlib.sha256(b).hexdigest()
def stable(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()


class FrozenTest(unittest.TestCase):
    def setUp(self):
        self.orig={f"{i:032x}":(f"{i}.md",h(f"original {i}".encode()),f"original {i}".encode()) for i in range(22)}
        self.graph=h(stable({p:{"id":doc,"sha256":s} for doc,(p,s,b) in self.orig.items()}))
        self.seal=h(stable({p:s for p,s,b in self.orig.values()}))
    def frozen(self,orig=None,graph=None,seal=None):
        return FrozenIncumbent(orig or self.orig,graph or self.graph,seal or self.seal,"p"*64,verified=True)
    def test_old_22_usable_after_eight_current_edits(self):
        f=self.frozen(); current=f.corpus()
        for i in range(8): current[f"{i}.md"]=b"later editable source"
        self.assertEqual(f.snapshot("dataset",self.orig,owner_live=lambda:True)[2],self.orig)
        self.assertNotEqual(current,f.corpus())
    def test_changed_source_graph_or_native_scope_denied(self):
        actual=self.orig.copy(); d=next(iter(actual));p,s,b=actual[d];actual[d]=(p,s,b"tamper")
        with self.assertRaises(ValueError): self.frozen(actual)
        with self.assertRaises(ValueError): self.frozen(graph="a"*64)
        with self.assertRaises(ValueError): self.frozen(seal="a"*64)
        f=self.frozen()
        with self.assertRaises(ValueError): f.snapshot("dataset",actual,owner_live=lambda:True)
        with self.assertRaises(ValueError): f.snapshot("dataset",self.orig,owner_live=lambda:False)
    def test_legacy_transform_is_exact_and_compile_only(self):
        raw=b"x=1\n"
        code,digest,changed=compile_pinned_repair(raw,h(raw),[("x=1","x=2")],"test")
        self.assertEqual(changed,"x=2\n");env={};exec(code,env);self.assertEqual(env["x"],2)
        for incorrect,edits in [("a"*64,[("x=1","x=2")]),(h(raw),[("absent","x=2")]),(h(raw),[("x=1","x=1")])]:
            with self.assertRaises(ValueError): compile_pinned_repair(raw,incorrect,edits,"test")
        repeated=b"x=1\nx=1\n"
        with self.assertRaises(ValueError):compile_pinned_repair(repeated,h(repeated),[("x=1","x=2")],"test")


class ReceiptsTest(unittest.TestCase):
    def test_exclusive_owner_receipts_and_prior_preservation(self):
        import tempfile,os
        from pathlib import Path
        from ragbridge.frozen_incumbent import BootReceipts
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as tmp:
            root=Path(tmp)
            previous=root/"previous";previous.write_bytes(b"unchanged")
            allow=lambda:True
            custody=lambda p:p==root and p.is_dir()
            b=BootReceipts(root,"a"*64,authorize=allow,verify_parent=custody)
            b.event("stage1");b.event("stage2")
            with b.open_model_log() as f:f.write(b"model output")
            b.write_new("ready.json",{"read_only":True})
            self.assertEqual(previous.read_bytes(),b"unchanged")
            self.assertEqual(len((b.path/"events.jsonl").read_bytes().splitlines()),2)
            with self.assertRaises(FileExistsError):b.write_new("ready.json",{})
            with self.assertRaises(FileExistsError):BootReceipts(root,"a"*64,authorize=allow,verify_parent=custody)
            with self.assertRaises(ValueError):BootReceipts(root,"b"*64,authorize=lambda:False,verify_parent=custody)
            b.authorize=lambda:False
            with self.assertRaises(ValueError):b.event("unsafe")


class StartupRouteTest(unittest.TestCase):
    def test_gate_only_one_private_request_until_independent_attestation(self):
        from ragbridge.frozen_incumbent import BootQueryGate
        g=BootQueryGate();r={"jsonrpc":"2.0","id":"private-unique","method":"tools/call"}
        self.assertFalse(g.admit(r))
        def check(req):
            self.assertFalse(g.admit(req|{"id":"outsider"}));self.assertTrue(g.admit(req));self.assertFalse(g.admit(req));return True
        self.assertTrue(g.once(r,check));self.assertFalse(g.admit(r))
        with self.assertRaises(ValueError):g.publish(lambda:False)
        self.assertFalse(g.admit(r));g.publish(lambda:True);self.assertTrue(g.admit(r))
    def test_relay_handshake_failure_retains_exact_child_and_never_broad_stops(self):
        from ragbridge.frozen_incumbent import RelayChildHold
        held=[]
        class Child:pid=487;poll=lambda self:None
        c=Child();slot=RelayChildHold(held.append)
        def bad(child):raise RuntimeError("bad handshake")
        with self.assertRaises(RuntimeError):slot.attach(lambda:c,bad)
        self.assertIs(slot.child,c);self.assertEqual(held,[c]);self.assertTrue(slot.held)

    def test_pinned_docker_wrong_context_or_changed_socket_never_spawns(self):
        from ragbridge.frozen_incumbent import PinnedDockerInvocation
        calls=[];valid=[True];prefix=["/usr/local/bin/docker","--host","unix:///verified.sock"]
        class Fake:
            def Popen(self,argv,**kw):calls.append((argv,kw));return True
        inv=PinnedDockerInvocation(prefix,lambda:valid[0],subprocess_api=Fake())
        with self.assertRaises(ValueError):inv.popen([prefix[0],"start","-ai","exact"])
        with self.assertRaises(ValueError):inv.popen(prefix+["--context","foreign","start","exact"])
        for flag in ('--context','-H','--host','--context=foreign','-Hunix:///foreign.sock','-cforeign'):
            with self.assertRaises(ValueError):inv.popen(prefix+['start',flag,'exact'])
        image='sha256:'+'f'*64
        legal=prefix+['run','--rm',image,'python','-I','-B','-c','fixture']
        self.assertEqual(inv.argv(legal),legal)
        with self.assertRaises(ValueError):inv.argv(prefix+['run','--context','foreign',image,'python','-I','-B','-c','fixture'])
        valid[0]=False
        with self.assertRaises(ValueError):inv.popen(prefix+["start","-ai","exact"])
        self.assertEqual(calls,[])
        valid[0]=True; self.assertTrue(inv.popen(prefix+["start","-ai","exact"]))
        self.assertEqual(calls[0][1]["env"],{})

    def test_dirty_head_equivalent_or_replaced_module_denies_before_use(self):
        from ragbridge.frozen_incumbent import verify_reviewed_sources
        expected={"ragbridge/a.py":b"reviewed"};live=expected.copy()
        self.assertTrue(verify_reviewed_sources(expected,live,head_match=True,clean=True))
        for args in ((expected,live,True,False),(expected,{"ragbridge/a.py":b"changed"},True,True),(expected,live,False,True),(expected,live|{"ragbridge/shadow.py":b"extra"},True,True)):
            with self.assertRaises(ValueError):verify_reviewed_sources(args[0],args[1],head_match=args[2],clean=args[3])

    def test_guarded_native_run_checks_after_actual_host_validation(self):
        from ragbridge.frozen_incumbent import PinnedDockerInvocation
        prefix=['/fixture/docker','--host','unix:///fixture.sock'];image='sha256:'+'a'*64
        args=prefix+['run','--rm',image,'python','-I','-B','-c','fixture']
        clock=[0];calls=[];checks=[]
        class Fake:
            def run(self,*a,**kw):calls.append((a,kw));return 'ok'
        def host():
            clock[0]=45
            return True
        inv=PinnedDockerInvocation(prefix,host,subprocess_api=Fake())
        def final():
            checks.append(clock[0]);return clock[0]+60<=90
        with self.assertRaises(ValueError):inv.run_guarded(args,before_dispatch=final,input=b'fixture',timeout=32)
        self.assertEqual(checks,[45]);self.assertEqual(calls,[])
        def ready():return True
        self.assertEqual(inv.run_guarded(args,before_dispatch=ready,input=b'fixture',timeout=32),'ok')
        self.assertEqual(len(calls),1);self.assertEqual(calls[0][1]['env'],{})
