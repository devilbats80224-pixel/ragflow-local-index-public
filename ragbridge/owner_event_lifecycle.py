"""Per-event owner reconciliation policy. No credentials, native calls or default authority."""
from dataclasses import dataclass,asdict
import hashlib
import json
import re

HEX32=re.compile(r'[0-9a-f]{32}\Z')
HEX64=re.compile(r'[0-9a-f]{64}\Z')
def _hex(value,rx):return isinstance(value,str) and rx.fullmatch(value) is not None

@dataclass(frozen=True)
class Event:
    dataset:str
    path:str
    old_id:str
    old_sha:str
    new_sha:str
    def __post_init__(self):
        if not (_hex(self.dataset,HEX32) and _hex(self.old_id,HEX32) and
                _hex(self.old_sha,HEX64) and _hex(self.new_sha,HEX64) and
                self.old_sha!=self.new_sha and isinstance(self.path,str) and
                self.path.endswith('.md') and not self.path.startswith('/') and
                '..' not in self.path.split('/') and '\0' not in self.path):
            raise ValueError('event identity')
    @property
    def key(self):
        return hashlib.sha256(json.dumps(vars(self),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    @property
    def native_name(self):
        return 'sealed-increment-'+hashlib.sha256(self.path.encode()+b'\0'+self.new_sha.encode()).hexdigest()+'.md'

@dataclass(frozen=True)
class Observation:
    dataset:str
    identity:str
    source_sha:str
    old_sha:str
    queue_empty:bool
    rows:tuple

@dataclass(frozen=True)
class Decision:
    action:str
    native_id:str|None

@dataclass(frozen=True)
class NoEffect:
    """Must be provided by independent, actual native observer and explicit scope authorizer."""
    event_key:str
    identity:str
    prior_intent_sha:str
    native_proof_sha:str
    queue_empty:bool
    authorized_continuation:bool

def _valid(event,obs):
    return (type(event) is Event and type(obs) is Observation and
            event.dataset==obs.dataset and _hex(obs.identity,HEX64) and
            event.new_sha==obs.source_sha and event.old_sha==obs.old_sha and
            type(obs.queue_empty) is bool and type(obs.rows) is tuple and
            all(type(x) is tuple and len(x)==3 and _hex(x[0],HEX32) and
                _hex(x[1],HEX64) and x[2] in ('UNSTART','SCHEDULED','RUNNING','COMPLETED') for x in obs.rows))

def decide(event,obs,*,prior,no_effect=None):
    """Only a deterministic exact-name census, independently proven old/source bytes, under owner custody.
    No caller-provided boolean turns an ambiguous native intent into an eligible replay.
    """
    if not _valid(event,obs) or prior not in (None,'upload_intent','parse_intent','verified'):
        return Decision('hold_binding',None)
    if len(obs.rows)>1 or any(x[1]!=event.new_sha or x[0]==event.old_id for x in obs.rows):
        return Decision('hold_remote_identity',None)
    if not obs.rows:
        if not obs.queue_empty:return Decision('hold_queue',None)
        if prior is None:return Decision('upload',None)
        if prior=='upload_intent' and callable(no_effect):
            p=no_effect(event,obs)
            if (type(p) is NoEffect and p.event_key==event.key and p.identity==obs.identity and
                    _hex(p.prior_intent_sha,HEX64) and _hex(p.native_proof_sha,HEX64) and
                    p.queue_empty is True and p.authorized_continuation is True):
                return Decision('upload',None)
        return Decision('hold_ambiguous',None)
    doc,_,status=obs.rows[0]
    if prior is None:return Decision('hold_preexisting',doc)
    if status=='COMPLETED':return Decision('verify_citation',doc)
    if status in ('RUNNING','SCHEDULED'):return Decision('await_parse',doc)
    if prior!='upload_intent':return Decision('hold_ambiguous',doc)
    if not obs.queue_empty:return Decision('hold_queue',doc)
    return Decision('parse',doc)

@dataclass(frozen=True)
class Permit:
    event_key:str
    identity:str
    expires:int
    operation:str
    native_id:str|None
    recovered:NoEffect|None=None
    def valid(self,event,obs,now):
        return (type(now) is int and now<self.expires and _valid(event,obs) and
                event.key==self.event_key and obs.identity==self.identity and
                obs.queue_empty is True and
                ((self.operation=='upload' and not obs.rows and self.native_id is None) or
                 (self.operation=='parse' and len(obs.rows)==1 and
                  obs.rows[0]==(self.native_id,event.new_sha,'UNSTART'))))

def issue_permit(event,*,observe,authorize,now,max_seconds,prior=None,no_effect=None):
    """Preflight is explicitly outside item lease. Revalidate before native operation."""
    if not type(max_seconds) is int or not 1<=max_seconds<=300:raise ValueError('event lease limit')
    obs=observe();recovery=no_effect(event,obs) if prior=='upload_intent' and not obs.rows and callable(no_effect) else None
    d=decide(event,obs,prior=prior,no_effect=lambda *_:recovery)
    if d.action not in ('upload','parse') or authorize(event,obs,d) is not True:
        raise ValueError('event operation held')
    issued=now()
    if type(issued) is not int:raise ValueError('event clock')
    return Permit(event.key,obs.identity,issued+max_seconds,d.action,d.native_id,recovery if type(recovery) is NoEffect and d.action=='upload' else None)

def run_isolated(attempt,*,disarm,record,phase):
    """Maintenance-level faults never terminate an otherwise healthy reader.
    Record ambiguity exactly once after disarm. Never use this for backend-integrity faults.
    """
    failure=None
    try:return attempt()
    except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError) as exc:
        failure={'status':'hold_ambiguous','phase':phase(),'error_type':type(exc).__name__,'no_retry':True}
    finally:disarm()
    record(failure)
    return failure

class EventJournal:
    """Private immutable per-event records. Never replaces a prior attempt or proof."""
    def __init__(self,root,event):
        import os,stat
        from pathlib import Path
        if not isinstance(root,Path) or root.resolve()!=root or type(event) is not Event:
            raise ValueError('journal directory')
        info=root.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError('journal directory')
        self.root=root;self.event=event;self.identity=(info.st_dev,info.st_ino)
    def _name(self,phase):
        if phase not in ('upload_intent','parse_intent','native_observation','citation','no_effect','complete','hold','upload_permit','parse_permit','recovery_upload_permit','upload_send_intent','parse_send_intent','recovery_upload_send_intent','upload_not_sent','parse_not_sent','recovery_upload_not_sent'):
            raise ValueError('journal phase')
        return self.event.key+'-'+phase+'.json'
    def _directory(self):
        import os
        fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        s=os.fstat(fd)
        if (s.st_dev,s.st_ino)!=self.identity:
            os.close(fd);raise ValueError('journal directory replaced')
        return fd
    def record(self,phase,value):
        import os
        name=self._name(phase)
        raw=json.dumps({'event':self.event.key,'phase':phase,'value':value},sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
        if not 0<len(raw)<=16384:raise ValueError('journal size')
        fd=self._directory()
        try:
            member=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
            with os.fdopen(member,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
            os.fsync(fd)
        finally:os.close(fd)
        result=self.read(phase)
        if result['sha']!=hashlib.sha256(raw).hexdigest():raise ValueError('journal readback')
        return result['sha']
    def read(self,phase):
        import os,stat
        name=self._name(phase);fd=self._directory()
        try:
            m=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(m,'rb') as f:
                before=os.fstat(f.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or not 0<before.st_size<=16384:
                    raise ValueError('journal receipt')
                raw=f.read(16385);after=os.fstat(f.fileno());path=os.stat(name,dir_fd=fd,follow_symlinks=False)
                pin=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                if len(raw)!=before.st_size or pin(before)!=pin(after) or pin(before)!=pin(path):raise ValueError('journal receipt changed')
            z=json.loads(raw)
            if type(z) is not dict or set(z)!={'event','phase','value'} or z['event']!=self.event.key or z['phase']!=phase:
                raise ValueError('journal receipt mismatch')
            return {'sha':hashlib.sha256(raw).hexdigest(),'value':z['value']}
        finally:os.close(fd)
    def consume(self,permit,observation,now):
        """Unique operation permit consumption BEFORE the native attempt; no replay."""
        if type(permit) is not Permit or not permit.valid(self.event,observation,now):
            raise ValueError('expired or changed permit')
        if permit.recovered is None:return self.record(permit.operation+'_permit',asdict(permit))
        if permit.operation!='upload' or permit.recovered.event_key!=self.event.key or permit.recovered.identity!=observation.identity:
            raise ValueError('recovery permit binding')
        try:prior=self.read('no_effect')
        except FileNotFoundError:raise ValueError('no durable reconciliation') from None
        if prior['value']!=asdict(permit.recovered):raise ValueError('recovery receipt mismatch')
        return self.record('recovery_upload_permit',asdict(permit))
    def attest_no_effect(self,proof,*,independent):
        if type(proof) is not NoEffect or proof.event_key!=self.event.key or proof.queue_empty is not True or proof.authorized_continuation is not True or not all(_hex(x,HEX64) for x in (proof.identity,proof.native_proof_sha,proof.prior_intent_sha)):
            raise ValueError('no-effect proof shape')
        intent=self.read('upload_intent');native=self.read('native_observation')
        if intent['sha']!=proof.prior_intent_sha or native['sha']!=proof.native_proof_sha or native['value']!={'intent_sha':intent['sha'],'physical':'absent','queue_empty':True} or independent(self.event,proof)!=proof.native_proof_sha:
            raise ValueError('independent no-effect proof required')
        return self.record('no_effect',asdict(proof))

class StepCoordinator:
    """One bounded relay operation at a time, ordinary reader independently retained.
    Reader calls between steps work normally; during a native operation a caller
    receives explicit busy instead of blocking behind an unbounded multi-item batch.
    """
    def __init__(self):
        from threading import Lock
        self._lock=Lock();self._state=Lock();self._ordinary_waiters=0;self._held=False
    def ordinary(self,query,*,wait=0):
        if not isinstance(wait,(int,float)) or not 0<=wait<=10:raise ValueError('ordinary wait')
        with self._state:self._ordinary_waiters+=1
        try:acquired=self._lock.acquire(timeout=wait)
        finally:
            with self._state:self._ordinary_waiters-=1
        if not acquired:return {'status':'busy_owner_item'}
        try:return query()
        finally:self._lock.release()
    def item(self,attempt,*,disarm,record,phase):
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item'}
        try:
            if self._held:return {'status':'hold_ambiguous','no_retry':True}
            try:result=run_isolated(attempt,disarm=disarm,record=record,phase=phase)
            except BaseException:
                self._held=True
                raise
            if isinstance(result,dict) and result.get('status','').startswith('hold'):self._held=True
            return result
        finally:self._lock.release()

class OwnerRequestRouter:
    """Adapt existing reader callback; same socket, one admitted owner job.
    Admission is a separate authenticated durable callback. No automatic grant.
    Maintenance must use the supplied step coordinator for each shared native operation.
    """
    def __init__(self,coordinator,*,authorize,admit,maintenance,reader,ordinary_wait=0):
        from threading import Lock
        if type(coordinator) is not StepCoordinator or not all(callable(x) for x in (authorize,admit,maintenance,reader)):
            raise ValueError('owner callbacks required')
        self.coordinator=coordinator;self.authorize=authorize;self.admit=admit
        if not isinstance(ordinary_wait,(int,float)) or not 0<=ordinary_wait<=10:raise ValueError('ordinary wait')
        self.ordinary_wait=ordinary_wait;self.maintenance=maintenance;self.reader=reader;self._lock=Lock();self._accepted=False;self._thread=None
    def __call__(self,request):
        from threading import Thread
        if type(request) is not dict or request.get('method')!='owner.maintain':
            return self.coordinator.ordinary(lambda:self.reader(request),wait=self.ordinary_wait)
        with self._lock:
            if self._accepted:return {'status':'hold_existing_or_ambiguous'}
            try:
                if self.authorize(request.copy()) is not True:return {'status':'hold_owner'}
                receipt=self.admit(request.copy())
                if not _hex(receipt,HEX64):return {'status':'hold_durable_admission'}
            except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError):
                return {'status':'hold_owner'}
            self._accepted=True
            # Work is bounded by per-event permits, never by an implicit writer flag.
            # Ordinary reader socket thread is not the maintenance worker.
            def run():self.maintenance(request.copy())
            self._thread=Thread(target=run,daemon=False);self._thread.start()
            return {'status':'accepted','receipt':receipt}
    def join(self,timeout):
        t=self._thread
        if t is not None:t.join(timeout)

def send_boundary(permit,journal,*,observe,now,min_budget,send):
    """Consume durable per-item permit once. Prove remaining budget immediately before dispatch.
    A not-sent receipt is valid only when this function never invoked native send.
    Ambiguous transport failure is never converted to not-sent or an automatic retry.
    """
    if type(permit) is not Permit or type(journal) is not EventJournal or not type(min_budget) is int or not 1<=min_budget<=300:
        raise ValueError('send boundary')
    key='recovery_upload' if permit.recovered is not None else permit.operation
    saved=journal.read(key+'_permit')
    if saved['value']!=asdict(permit):raise ValueError('permit receipt mismatch')
    marker=journal.record(key+'_send_intent',{'permit_sha':saved['sha'],'minimum_budget':min_budget})
    obs=observe();t=now()
    margin=permit.expires-t
    if not permit.valid(journal.event,obs,t) or margin<min_budget:
        journal.record(key+'_not_sent',{'intent_sha':marker,'remaining':margin,'reason':'insufficient_budget' if margin<min_budget else 'binding_changed','native_send_invoked':False})
        return {'status':'not_sent_insufficient_budget' if margin<min_budget else 'not_sent_binding_changed','native_send_invoked':False}
    return send(permit,marker)

def curated_diff(dataset,active_graph,current,curated):
    """Deterministic read-only schedule diff. Never grants authority to new paths or deletion."""
    held={'status':'hold_scope','events':()}
    try:
        if (not _hex(dataset,HEX32) or type(active_graph) is not dict or type(current) is not dict or
                type(curated) is not frozenset or not curated or set(active_graph)!=curated or set(current)!=curated):
            return held
        ids=set();events=[]
        for path in sorted(curated):
            row=active_graph[path]
            if (type(row) is not dict or set(row)!={'id','sha256'} or not _hex(row['id'],HEX32) or
                    row['id'] in ids or not _hex(row['sha256'],HEX64) or not _hex(current[path],HEX64) or
                    not isinstance(path,str) or not path.endswith('.md') or path.startswith('/') or '..' in path.split('/')):
                return held
            ids.add(row['id'])
            if current[path]!=row['sha256']:events.append(Event(dataset,path,row['id'],row['sha256'],current[path]))
        return {'status':'changed' if events else 'no_change','events':tuple(events)}
    except (KeyError,TypeError,ValueError):return held
