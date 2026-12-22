"""Owner-private append-only native attempt/readback latch. No network or retry."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat

H=re.compile(r'[a-f0-9]{64}\Z')
KEYS={'launcher','reader','relay','provider','model','generation'}
FLAGS=os.O_NOFOLLOW|os.O_CLOEXEC
LIMIT=16384

def required(ok):
    if not ok:raise ValueError('native durable hold unverified')
def is_hash(s):return type(s) is str and H.fullmatch(s) is not None
def raw(x):return json.dumps(x,sort_keys=True,separators=(',',':')).encode()
def digest(b):return hashlib.sha256(b).hexdigest()

class DurableNativeHold:
    """Same owner-pinned dedicated directory fd; no deletion or automatic retry.

    Independent verifier receives exact durable intent, its digest, and native
    receipt digest. Revalidates resolutions on subsequent transitions.
    """
    def __init__(self,dirfd,identity,*,observe_dir,verify_receipt):
        self.fd=dirfd;self.identity=identity
        self.observe=observe_dir;self.verify=verify_receipt
    def check(self):
        s=os.fstat(self.fd)
        required(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077 and
                 (s.st_dev,s.st_ino)==self.identity and self.observe()==self.identity)
    def state(self,name):
        self.check()
        try:fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|FLAGS,dir_fd=self.fd)
        except FileNotFoundError:return None
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            required(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid()
                     and stat.S_IMODE(s.st_mode)==0o600 and 0<s.st_size<=LIMIT)
            b=f.read(LIMIT+1); after=os.fstat(f.fileno())
            def meta(v):return v.st_dev,v.st_ino,v.st_size,v.st_mtime_ns,v.st_ctime_ns
            required(len(b)==s.st_size and meta(s)==meta(after)==meta(os.stat(name,dir_fd=self.fd,follow_symlinks=False)))
        self.check()
        return b
    def create(self,name,content):
        self.check()
        required(len(content)<=LIMIT)
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|FLAGS,0o600,dir_fd=self.fd)
        with os.fdopen(fd,'wb') as f:
            f.write(content);f.flush();os.fsync(f.fileno())
        os.fsync(self.fd)
        required(self.state(name)==content)
    @contextmanager
    def lease(self):
        self.check()
        fd=os.open('native-hold.lock',os.O_RDWR|os.O_CREAT|os.O_NONBLOCK|FLAGS,0o600,dir_fd=self.fd)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            s=os.fstat(fd);n=os.stat('native-hold.lock',dir_fd=self.fd,follow_symlinks=False)
            required(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and
                     stat.S_IMODE(s.st_mode)==0o600 and (s.st_dev,s.st_ino)==(n.st_dev,n.st_ino))
            self.check()
            view=_Lease(self,fd,(s.st_dev,s.st_ino))
            try:yield view
            finally:view.closed=True
        finally:os.close(fd)

class _Lease:
    def __init__(self,journal,fd,identity):
        self.journal=journal;self.fd=fd;self.identity=identity;self.closed=False
    def check(self):
        required(not self.closed)
        self.journal.check()
        n=os.stat('native-hold.lock',dir_fd=self.journal.fd,follow_symlinks=False)
        required((n.st_dev,n.st_ino)==self.identity)
    def intent(self,k):
        self.check()
        required(is_hash(k))
        data=self.journal.state('attempt-'+k+'.json')
        required(data is not None and digest(data)==k)
        item=json.loads(data)
        required(set(item)=={'schema','nonce','job','bindings'} and item['schema']==1 and is_hash(item['nonce']))
        self.validate(item['job'],item['bindings'])
        return item
    def valid_resolution(self,k,item):
        b=self.journal.state('resolved-'+k+'.json')
        if b is None:return False
        answer=json.loads(b)
        required(set(answer)=={'attempt','native_readback'} and answer['attempt']==k and is_hash(answer['native_readback']))
        return self.journal.verify(item,k,answer['native_readback']) is True
    def clear(self):
        self.check()
        with os.scandir(self.journal.fd) as stream:
            files=set()
            for entry in stream:
                files.add(entry.name);required(len(files)<=4097)
        attempts={n[8:-5] for n in files if n.startswith('attempt-') and n.endswith('.json')}
        resolves={n[9:-5] for n in files if n.startswith('resolved-') and n.endswith('.json')}
        required(files=={'native-hold.lock'}|{'attempt-'+k+'.json' for k in attempts}|{'resolved-'+k+'.json' for k in resolves}
                 and resolves<=attempts and all(is_hash(k) for k in attempts|resolves))
        return all(self.valid_resolution(k,self.intent(k)) for k in sorted(attempts))
    @staticmethod
    def validate(job,bindings):
        required(type(bindings) is dict and bindings.keys()==KEYS and all(is_hash(x) for x in bindings.values()) and
                 type(job) is dict and job.keys()=={'kind','source','lease'} and job['kind'] in ('upload','parse') and
                 is_hash(job['source']) and is_hash(job['lease']))
    def arm(self,job,bindings):
        self.check();self.validate(job,bindings)
        required(self.clear())
        data=raw({'schema':1,'nonce':secrets.token_hex(32),'job':job,'bindings':bindings})
        k=digest(data)
        self.journal.create('attempt-'+k+'.json',data)
        return k
    def resolve(self,k,receipt):
        self.check()
        required(is_hash(receipt))
        item=self.intent(k)
        required(self.journal.verify(item,k,receipt) is True)
        old=self.journal.state('resolved-'+k+'.json')
        data=raw({'attempt':k,'native_readback':receipt})
        if old is None:self.journal.create('resolved-'+k+'.json',data)
        else:required(old==data)
        required(self.valid_resolution(k,item))
