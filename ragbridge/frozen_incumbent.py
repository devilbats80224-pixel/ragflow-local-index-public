"""Pure sealed prior-generation projection, never reads later editable sources."""
import hashlib
import json
from types import MappingProxyType


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _stable(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()


class FrozenIncumbent:
    def __init__(self, original, graph, old_digest, pointer, *, verified):
        if verified is not True or len(original)!=22:
            raise ValueError("independently verified exact 22 required")
        self._original=MappingProxyType(dict(original))
        self._graph=graph
        self._old_digest=old_digest
        self._pointer=pointer
        self.check()

    def check(self):
        by_path={}
        for doc,(path,digest,raw) in self._original.items():
            if path in by_path or not isinstance(raw,bytes) or _digest(raw)!=digest:
                raise ValueError("incumbent original altered")
            by_path[path]={"id":doc,"sha256":digest}
        if len(by_path)!=22 or _digest(_stable(by_path))!=self._graph:
            raise ValueError("incumbent source/ID graph altered")
        if _digest(_stable({path:x["sha256"] for path,x in by_path.items()}))!=self._old_digest:
            raise ValueError("historical reader source seal altered")

    def corpus(self):
        self.check()
        return {path:raw for path,_,raw in self._original.values()}

    def snapshot(self,dataset,expected,*,owner_live):
        self.check()
        if owner_live() is not True or dict(expected)!=dict(self._original):
            raise ValueError("incumbent native binding changed")
        return (self._graph,self._pointer),{"dataset_id":dataset},dict(self._original)


def compile_pinned_repair(raw, expected_sha, replacements, filename):
    """Compile exact immutable legacy bytes and explicit single-match anchors; no execution."""
    if _digest(raw)!=expected_sha or not replacements:
        raise ValueError("legacy entry identity changed")
    changed=raw.decode("utf-8")
    for old,new in replacements:
        if not old or old==new or changed.count(old)!=1:
            raise ValueError("legacy repair anchor is ambiguous or absent")
        changed=changed.replace(old,new)
    return compile(changed,filename,"exec",optimize=0),_digest(changed.encode()),changed


class BootReceipts:
    """One exclusive owner directory; never overwrite prior startup receipts."""
    def __init__(self,parent,nonce,*,authorize,verify_parent):
        import os,stat,re
        if not re.fullmatch(r"[a-f0-9]{64}",nonce) or authorize() is not True or verify_parent(parent) is not True:
            raise ValueError("boot receipt scope denied")
        self.parent=parent; self.verify_parent=verify_parent; self.authorize=authorize
        self.path=parent/("boot-"+nonce)
        d=os.open(parent,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        try:
            before=os.fstat(d);visible=parent.lstat()
            if (before.st_dev,before.st_ino,before.st_uid)!=(visible.st_dev,visible.st_ino,visible.st_uid) or before.st_uid!=os.getuid() or verify_parent(parent) is not True:
                raise ValueError("unsafe receipt parent")
            os.mkdir(self.path.name,mode=0o700,dir_fd=d)
            self._identity=os.stat(self.path.name,dir_fd=d,follow_symlinks=False)
            if not stat.S_ISDIR(self._identity.st_mode) or self._identity.st_uid!=os.getuid() or self._identity.st_mode&0o077:
                raise ValueError("unsafe receipt scope")
            os.fsync(d)
        finally:os.close(d)
        self.write_new("intent.json",{"boot":nonce,"read_only":True})

    def _dir(self):
        import os,stat
        if self.authorize() is not True or self.verify_parent(self.parent) is not True:
            raise ValueError("receipt owner scope lost")
        fd=os.open(self.path,os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW)
        x=os.fstat(fd);y=self._identity
        if (x.st_dev,x.st_ino,x.st_uid)!=(y.st_dev,y.st_ino,y.st_uid) or x.st_mode&0o077:
            os.close(fd);raise ValueError("receipt directory changed")
        return fd

    def _create(self,name):
        import os
        if name not in ("intent.json","events.jsonl","model.log","attested.json","published.json","ready.json"):
            raise ValueError("unexpected receipt name")
        directory=self._dir()
        try:
            fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
            os.fsync(directory)
            return fd
        finally:os.close(directory)

    def write_new(self,name,value):
        import os
        with os.fdopen(self._create(name),"wb") as f:
            f.write(_stable(value)+b"\n");f.flush();os.fsync(f.fileno())

    def open_model_log(self):
        import os
        return os.fdopen(self._create("model.log"),"wb")

    def event(self,stage,**fields):
        import os,time,stat
        directory=self._dir()
        try:
            try:fd=os.open("events.jsonl",os.O_WRONLY|os.O_APPEND|os.O_EXCL|os.O_CREAT|os.O_NOFOLLOW,0o600,dir_fd=directory)
            except FileExistsError:fd=os.open("events.jsonl",os.O_WRONLY|os.O_APPEND|os.O_NOFOLLOW,dir_fd=directory)
            with os.fdopen(fd,"ab") as f:
                x=os.fstat(f.fileno())
                if not stat.S_ISREG(x.st_mode) or x.st_uid!=os.getuid() or x.st_nlink!=1 or x.st_mode&0o077:
                    raise ValueError("unsafe event stream")
                f.write(_stable({"stage":stage,"at":time.time(),**fields})+b"\n");f.flush();os.fsync(f.fileno())
            os.fsync(directory)
        finally:os.close(directory)


class BootQueryGate:
    """Existing owner-only socket rejects all but one in-process challenge until attested."""
    def __init__(self):
        from threading import Lock
        self._lock=Lock();self._pending=None;self._consumed=False;self._published=False
    def admit(self,request):
        with self._lock:
            if self._published:return True
            if self._pending is not None and not self._consumed and _stable(request)==self._pending:
                self._consumed=True;return True
            return False
    def once(self,request,call):
        with self._lock:
            if self._published or self._pending is not None or not isinstance(request.get('id'),str):
                raise ValueError("exclusive startup self-check challenge required")
            self._pending=_stable(request);self._consumed=False
        try:
            result=call(request)
            with self._lock:
                if not self._consumed:raise ValueError("self-check challenge not actually served")
            return result
        finally:
            with self._lock:self._pending=None;self._consumed=False
    def revoke(self):
        with self._lock:self._published=False;self._pending=None;self._consumed=False
    def publish(self,verify):
        with self._lock:
            if self._published or self._pending is not None:
                raise ValueError("boot query publication already changed")
        if verify() is not True:raise ValueError("independent old22 citation required")
        with self._lock:
            if self._published or self._pending is not None:raise ValueError("boot challenge in progress")
            self._published=True


class RelayChildHold:
    """Keep the exact Popen object immediately, including failed handshakes."""
    def __init__(self,hold):self.child=None;self.held=False;self._hold=hold
    def attach(self,spawn,handshake):
        if self.child is not None or self.held:raise ValueError("relay already attempted")
        self.child=spawn()
        try:
            if handshake(self.child) is not True:raise ValueError("exact relay handshake failed")
            return self.child
        except BaseException:
            self.held=True
            try:self._hold(self.child)
            except Exception:pass # exact child retained even if receipt sink fails
            raise


class PinnedDockerInvocation:
    """Only exact previously verified executable/socket; no ambient Docker context."""
    def __init__(self,prefix,verify,*,subprocess_api=None):
        import subprocess
        if len(prefix)!=3 or prefix[1]!='--host' or not prefix[2].startswith('unix:///') or not prefix[0].startswith('/'):
            raise ValueError("exact local Docker host pin required")
        self.prefix=tuple(prefix);self.verify=verify;self.api=subprocess_api or subprocess
    def argv(self,args):
        import re
        if self.verify() is not True or tuple(args[:3])!=self.prefix or len(args)<4:
            raise ValueError("Docker host identity/context drift")
        if args[3] not in ('run','inspect','network','start','stop'):
            raise ValueError("unscoped Docker command")
        options=list(args[4:])
        if args[3]=='run':
            # Existing scoped native probe runs one immutable image with a Python
            # command. The Python -c is data after the image, not a Docker flag.
            images=[i for i,item in enumerate(options) if re.fullmatch(r'sha256:[a-f0-9]{64}',item)]
            if len(images)!=1 or options[images[0]+1:images[0]+5]!=['python','-I','-B','-c']:
                raise ValueError("unpinned Docker image or command")
            options=options[:images[0]]
        if any(item in ('--host','-H','--context','-c') or item.startswith(('--host=','--context=','-H','-c')) for item in options):
            raise ValueError("Docker host identity/context drift")
        return list(args)
    def popen(self,args,**kw):
        if 'env' in kw:raise ValueError("ambient Docker env rejected")
        return self.api.Popen(self.argv(args),env={},**kw)
    def check_output(self,args,**kw):
        if 'env' in kw:raise ValueError("ambient Docker env rejected")
        result=self.api.check_output(self.argv(args),env={},**kw);self.argv(args);return result
    def run(self,args,**kw):
        if 'env' in kw:raise ValueError("ambient Docker env rejected")
        result=self.api.run(self.argv(args),env={},**kw);self.argv(args);return result
    def run_guarded(self,args,*,before_dispatch,**kw):
        """Existing immutable run route only. Check final native permit AFTER host/argv proof."""
        if 'env' in kw or not callable(before_dispatch):raise ValueError("exact guarded local run required")
        argv=self.argv(args)
        if argv[3]!='run' or before_dispatch() is not True:raise ValueError("native dispatch held before subprocess")
        result=self.api.run(argv,env={},**kw);self.argv(args);return result


def verify_reviewed_sources(expected,live,*,head_match,clean):
    """Exact source bytes and inventory, not HEAD identity alone."""
    if head_match is not True or clean is not True or not expected or set(expected)!=set(live):
        raise ValueError("reviewed source inventory or commit changed")
    if any(type(raw) is not bytes or type(live[name]) is not bytes or raw!=live[name] for name,raw in expected.items()):
        raise ValueError("reviewed module bytes changed")
    return True
