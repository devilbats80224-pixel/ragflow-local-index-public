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
    generation:str|None=None
    def __post_init__(self):
        if not (_hex(self.dataset,HEX32) and _hex(self.old_id,HEX32) and
                _hex(self.old_sha,HEX64) and _hex(self.new_sha,HEX64) and
                self.old_sha!=self.new_sha and (self.generation is None or _hex(self.generation,HEX64)) and isinstance(self.path,str) and
                self.path.endswith('.md') and not self.path.startswith('/') and
                '..' not in self.path.split('/') and '\0' not in self.path):
            raise ValueError('event identity')
    @property
    def key(self):
        fields=asdict(self)
        if self.generation is None:fields.pop('generation')
        return hashlib.sha256(json.dumps(fields,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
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
class Authorization:
    event_key:str
    identity:str
    operation:str
    native_id:str|None
    authority_sha:str

@dataclass(frozen=True)
class NoEffect:
    """Must be provided by independent, actual native observer and explicit scope authorizer."""
    event_key:str
    identity:str
    prior_intent_sha:str
    native_proof_sha:str
    queue_empty:bool
    authorized_continuation:bool

@dataclass(frozen=True)
class CrossBootNotSent:
    """Independently observed never-sent old attempt and new same-principal owner."""
    event_key:str
    dataset:str
    previous_identity:str
    current_identity:str
    old_sha:str
    source_sha:str
    principal_sha:str
    previous_owner_proof_sha:str
    current_owner_proof_sha:str
    scope_sha:str
    prior_intent_sha:str
    prior_send_sha:str
    prior_not_sent_sha:str
    native_absence_sha:str
    queue_empty:bool
    absent:bool
    @property
    def digest(self):
        return hashlib.sha256(json.dumps(asdict(self),sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()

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
        if phase not in ('upload_intent','parse_intent','native_observation','citation','no_effect','complete','hold','upload_permit','parse_permit','recovery_upload_permit','upload_send_intent','parse_send_intent','recovery_upload_send_intent','upload_not_sent','parse_not_sent','recovery_upload_not_sent','upload_issued','parse_issued','recovery_upload_issued','recovery_upload_intent','upload_observation','upload_dispatch_claim','parse_dispatch_claim','recovery_upload_dispatch_claim','upload_native_dispatch','parse_native_dispatch','recovery_upload_native_dispatch','event_identity','reuse_authority','parse_retry_issued','parse_retry_permit','parse_retry_intent','parse_retry_dispatch_claim','parse_retry_send_intent','parse_retry_transport_claim','parse_retry_native_dispatch','parse_retry_not_sent','parse_retry_completed','parse_retry_quarantined','cross_boot_not_sent','terminal_repair_issued','terminal_repair_permit','terminal_repair_intent','terminal_repair_claim','terminal_repair_send','terminal_repair_transport','terminal_repair_dispatch','terminal_repair_not_sent','terminal_repair_completed','terminal_repair_promoted','terminal_repair_failed'):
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
            if type(z) is not dict or set(z)!={'event','phase','value'} or z['event']!=self.event.key or z['phase']!=phase or json.dumps(z,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()!=raw:
                raise ValueError('journal receipt mismatch')
            return {'sha':hashlib.sha256(raw).hexdigest(),'value':z['value']}
        finally:os.close(fd)
    @staticmethod
    def discover(root):
        """Read-only exact event identity inventory, never infer records from current source paths."""
        import os,stat
        from pathlib import Path
        if not isinstance(root,Path) or root.resolve()!=root:raise ValueError('journal directory')
        d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            ds=os.fstat(d);require=lambda x:None if x else (_ for _ in ()).throw(ValueError('event inventory held'))
            require(ds.st_uid==os.geteuid() and not ds.st_mode&0o077)
            with os.scandir(d) as scan:
                entries=[x.name for x in scan]
            require(len(entries)<=16384 and all(re.fullmatch(r'[a-f0-9]{64}-[a-z_]+\.json',x) for x in entries))
            found={}
            for name in sorted(n for n in entries if n.endswith('-event_identity.json')):
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=d)
                with os.fdopen(fd,'rb') as f:
                    a=os.fstat(f.fileno());require(stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and stat.S_IMODE(a.st_mode)==0o600 and a.st_nlink==1 and 0<a.st_size<=16384)
                    raw=f.read(16385);b=os.fstat(f.fileno());c=os.stat(name,dir_fd=d,follow_symlinks=False)
                    pin=lambda x:(x.st_dev,x.st_ino,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                    require(len(raw)==a.st_size and pin(a)==pin(b)==pin(c))
                x=json.loads(raw);event=Event(**x['value'])
                require(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()==raw and set(x)=={'event','phase','value'} and x['event']==event.key and x['phase']=='event_identity' and name==event.key+'-event_identity.json' and event.key not in found)
                found[event.key]=event
            require({x[:64] for x in entries}==set(found))
            for name in entries:
                key,phase=name.split('-',1)
                require(EventJournal(root,found[key])._name(phase[:-5])==name)
            return tuple(found[k] for k in sorted(found))
        finally:os.close(d)
    def maybe(self,phase):
        try:return self.read(phase)
        except FileNotFoundError:return None
    def prior(self):
        # A torn/consumed but not sent permit is never reclassified as a new event.
        if self.maybe('complete'):return 'verified'
        if any(self.maybe(k) for k in ('parse_issued','parse_permit','parse_intent','parse_send_intent')):return 'parse_intent'
        if any(self.maybe(k) for k in ('upload_issued','upload_permit','upload_intent','upload_send_intent','recovery_upload_issued','recovery_upload_permit','recovery_upload_intent','recovery_upload_send_intent')):return 'upload_intent'
        return None
    def issue(self,*,observe,authorize,now,max_seconds,no_effect=None,verify_upload=None):
        """Only this durable issuance may be consumed. Authorization binds actual event and operation."""
        prior=self.prior()
        captured={}
        def attest(event,obs,decision):
            receipt=authorize(event,obs,decision)
            if type(receipt) is not Authorization or receipt.event_key!=event.key or receipt.identity!=obs.identity or receipt.operation!=decision.action or receipt.native_id!=decision.native_id or not _hex(receipt.authority_sha,HEX64):return False
            if decision.action=='parse':
                if not self.owned_upload(obs,decision.native_id,verify_upload):return False
            captured['receipt']=receipt
            return True
        permit=issue_permit(self.event,observe=observe,authorize=attest,now=now,max_seconds=max_seconds,prior=prior,no_effect=no_effect)
        key='recovery_upload' if permit.recovered is not None else permit.operation
        identity=self.maybe('event_identity')
        if identity is None:self.record('event_identity',asdict(self.event))
        elif Event(**identity['value'])!=self.event:raise ValueError('event identity changed')
        if permit.recovered is not None:
            proof=self.maybe('no_effect')
            if not proof or proof['value']!=asdict(permit.recovered):raise ValueError('durable no-effect required')
            self._verify_recovered_owner(permit.recovered)
        self.record(key+'_issued',{'permit':asdict(permit),'authorization':asdict(captured['receipt'])})
        return permit
    def consume(self,permit,observation,now,*,verify_authority=None,verify_upload=None):
        """Unique durable issued operation consumed BEFORE native intent; never replay."""
        if type(permit) is not Permit or not permit.valid(self.event,observation,now):
            raise ValueError('expired or changed permit')
        key='recovery_upload' if permit.recovered is not None else permit.operation
        issued=self.maybe(key+'_issued')
        if not issued or issued['value']['permit']!=asdict(permit):
            raise ValueError('unissued permit')
        authority=Authorization(**issued['value']['authorization'])
        if (authority.event_key!=self.event.key or authority.identity!=observation.identity or authority.operation!=permit.operation or authority.native_id!=permit.native_id or not _hex(authority.authority_sha,HEX64) or not callable(verify_authority) or verify_authority(self.event,observation,authority)!=authority.authority_sha):
            raise ValueError('independent authority readback required')
        if permit.operation=='parse':
            if not self.owned_upload(observation,permit.native_id,verify_upload):raise ValueError('unproved upload ancestry')
        if permit.recovered is not None:
            prior=self.maybe('no_effect')
            if not prior or prior['value']!=asdict(permit.recovered):raise ValueError('recovery receipt mismatch')
            self._verify_recovered_owner(permit.recovered)
        permit_sha=self.record(key+'_permit',{'permit':asdict(permit),'issued_sha':issued['sha']})
        self.record(key+'_intent',{'permit_sha':permit_sha,'issued_sha':issued['sha']})
        return permit_sha

    def native_upload_attempt(self):
        """Structural effective upload dispatch, including independently
        proven never-sent recovery, never the consumed original attempt."""
        e=self.event;key='recovery_upload' if self.maybe('recovery_upload_native_dispatch') is not None else 'upload'
        issued=self.read(key+'_issued');permit=self.read(key+'_permit');intent=self.read(key+'_intent');sent=self.read(key+'_send_intent');claim=self.read(key+'_dispatch_claim');dispatch=self.read(key+'_native_dispatch')
        p=permit['value']['permit'];a=issued['value']['authorization']
        if self.read('event_identity')['value']!=asdict(e) or self.maybe(key+'_not_sent') is not None or issued['value']['permit']!=p or p['event_key']!=e.key or p['operation']!='upload' or p['native_id'] is not None or (a['event_key'],a['identity'],a['operation'],a['native_id'])!=(e.key,p['identity'],'upload',None) or not _hex(a['authority_sha'],HEX64):raise ValueError('effective upload identity')
        if permit['value']['issued_sha']!=issued['sha'] or intent['value']!={'permit_sha':permit['sha'],'issued_sha':issued['sha']} or claim['value']!={'permit_sha':permit['sha'],'intent_sha':intent['sha']} or sent['value']!={'permit_sha':permit['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim['sha'],'minimum_budget':sent['value']['minimum_budget']} or dispatch['value']!={'intent_sha':intent['sha'],'send_intent_sha':sent['sha'],'permit_sha':permit['sha'],'minimum_budget':sent['value']['minimum_budget']}:raise ValueError('effective upload ancestry')
        if key=='recovery_upload':
            proof=NoEffect(**p['recovered'])
            if self.read('no_effect')['value']!=asdict(proof):raise ValueError('effective recovery proof')
            self._verify_recovered_owner(proof)
        elif p['recovered'] is not None:raise ValueError('wrong upload attempt type')
        return {'key':key,'intent_sha':intent['sha'],'send_sha':sent['sha'],'native_dispatch_sha':dispatch['sha'],'identity':p['identity']}
    def owned_upload(self,obs,doc,verify):
        evidence=self.maybe('upload_observation')
        if not evidence or not callable(verify) or not _valid(self.event,obs) or len(obs.rows)!=1:return False
        x=evidence['value'];key='recovery_upload' if self.maybe('recovery_upload_send_intent') else 'upload'
        intent=self.maybe(key+'_intent');sent=self.maybe(key+'_send_intent');actual=self.maybe(key+'_native_dispatch')
        return (actual is not None and x.get('native_dispatch_sha')==actual['sha'] and intent is not None and sent is not None and x.get('intent_sha')==intent['sha'] and x.get('send_sha')==sent['sha'] and x.get('native_id')==doc==obs.rows[0][0] and x.get('source_sha')==self.event.new_sha==obs.rows[0][1] and x.get('identity')==obs.identity and _hex(x.get('native_proof_sha'),HEX64) and verify(self.event,obs,x.copy())==x['native_proof_sha'])
    def attest_upload(self,observation,*,native_proof_sha,independent):
        if not _valid(self.event,observation) or len(observation.rows)!=1 or not _hex(native_proof_sha,HEX64):
            raise ValueError('owned upload observation')
        doc,sha,status=observation.rows[0]
        if sha!=self.event.new_sha or doc==self.event.old_id:raise ValueError('owned upload identity')
        key='recovery_upload' if self.maybe('recovery_upload_send_intent') else 'upload'
        if self.maybe(key+'_not_sent'):raise ValueError('native upload was not sent')
        intent=self.read(key+'_intent');sent=self.read(key+'_send_intent');permit=self.read(key+'_permit');actual=self.maybe(key+'_native_dispatch')
        if actual is None or actual['value']['send_intent_sha']!=sent['sha'] or actual['value']['intent_sha']!=intent['sha'] or sent['value']['intent_sha']!=intent['sha'] or intent['value']['permit_sha']!=permit['sha'] or permit['value']['permit']['identity']!=observation.identity:
            raise ValueError('native upload not attributable to this attempt')
        evidence={'intent_sha':intent['sha'],'send_sha':sent['sha'],'native_id':doc,'source_sha':sha,'status':status,'identity':observation.identity,'native_proof_sha':native_proof_sha,'native_dispatch_sha':actual['sha']}
        if independent(self.event,observation,evidence.copy())!=native_proof_sha:raise ValueError('independent native upload proof')
        return self.record('upload_observation',evidence)

    def _cross_boot_value(self,proof):
        e=self.event
        if type(proof) is not CrossBootNotSent or (proof.event_key,proof.dataset,proof.old_sha,proof.source_sha)!=(e.key,e.dataset,e.old_sha,e.new_sha) or not all(_hex(x,HEX64) for x in (proof.previous_identity,proof.current_identity,proof.principal_sha,proof.previous_owner_proof_sha,proof.current_owner_proof_sha,proof.scope_sha,proof.prior_intent_sha,proof.prior_send_sha,proof.prior_not_sent_sha,proof.native_absence_sha)) or proof.previous_identity==proof.current_identity or proof.previous_owner_proof_sha==proof.current_owner_proof_sha or proof.queue_empty is not True or proof.absent is not True:raise ValueError('cross boot no-send proof')
        identity=self.read('event_identity');issued=self.read('upload_issued');permit=self.read('upload_permit');intent=self.read('upload_intent');sent=self.read('upload_send_intent');claim=self.read('upload_dispatch_claim');ns=self.read('upload_not_sent');p=permit['value']['permit'];a=issued['value']['authorization']
        if identity['value']!=asdict(e) or issued['value']['permit']!=p or (p['event_key'],p['identity'],p['operation'],p['native_id'],p['recovered'])!=(e.key,proof.previous_identity,'upload',None,None) or (a['event_key'],a['identity'],a['operation'],a['native_id'])!=(e.key,proof.previous_identity,'upload',None) or not _hex(a['authority_sha'],HEX64):raise ValueError('cross boot old authority')
        if permit['value']['issued_sha']!=issued['sha'] or intent['value']!={'permit_sha':permit['sha'],'issued_sha':issued['sha']} or claim['value']!={'permit_sha':permit['sha'],'intent_sha':intent['sha']} or sent['value']!={'permit_sha':permit['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim['sha'],'minimum_budget':sent['value']['minimum_budget']}:raise ValueError('cross boot old send lineage')
        z=ns['value']
        if set(z)!={'intent_sha','dispatch_claim','send_intent_sha','native_dispatch_sha','remaining','reason','native_send_invoked'} or (z['intent_sha'],z['dispatch_claim'],z['send_intent_sha'])!=(intent['sha'],claim['sha'],sent['sha']) or z['native_dispatch_sha'] is not None or z['native_send_invoked'] is not False or z['reason']!='binding_changed' or type(z['remaining']) is not int or type(sent['value']['minimum_budget']) is not int or z['remaining']<sent['value']['minimum_budget'] or (proof.prior_intent_sha,proof.prior_send_sha,proof.prior_not_sent_sha)!=(intent['sha'],sent['sha'],ns['sha']) or self.maybe('upload_native_dispatch') is not None:raise ValueError('cross boot old native no-send binding')
        return {'proof':asdict(proof),'proof_sha':proof.digest,'old_issued_sha':issued['sha'],'old_permit_sha':permit['sha'],'old_claim_sha':claim['sha']}
    def _verify_recovered_owner(self,proof):
        old=self.read('upload_permit')['value']['permit']['identity']
        if proof.identity==old:
            if self.maybe('cross_boot_not_sent') is not None:raise ValueError('old owner recovery forbidden')
            return
        receipt=self.read('cross_boot_not_sent');x=CrossBootNotSent(**receipt['value']['proof'])
        if receipt['value']!=self._cross_boot_value(x) or (proof.event_key,proof.identity,proof.prior_intent_sha,proof.native_proof_sha)!=(x.event_key,x.current_identity,x.prior_intent_sha,receipt['sha']) or proof.queue_empty is not True or proof.authorized_continuation is not True:raise ValueError('cross boot durable continuation mismatch')
    def attest_cross_boot_not_sent(self,proof,*,observe,independent):
        """One immutable exact never-sent continuation; no native upload here.
        Independent callback must independently bind old/new registered
        owner identities, same principal/standing scope, and actual
        current native absence/queue/source to this precise proof digest.
        """
        if self.prior()!='upload_intent' or any(self.maybe(k) is not None for k in ('upload_observation','native_observation','parse_intent','citation','complete','recovery_upload_issued','recovery_upload_intent','recovery_upload_native_dispatch')):raise ValueError('cross boot continuation already advanced')
        value=self._cross_boot_value(proof);obs=observe()
        if not _valid(self.event,obs) or obs.identity!=proof.current_identity or obs.rows or not obs.queue_empty or independent(self.event,proof)!=proof.digest or observe()!=obs:raise ValueError('independent cross boot no-effect proof required')
        prior=self.maybe('cross_boot_not_sent')
        if prior is None:self.record('cross_boot_not_sent',value)
        elif prior['value']!=value:raise ValueError('cross boot prior proof changed')
        got=self.read('cross_boot_not_sent');no=NoEffect(self.event.key,proof.current_identity,proof.prior_intent_sha,got['sha'],True,True)
        self._verify_recovered_owner(no)
        old=self.maybe('no_effect')
        if old is None:self.record('no_effect',asdict(no))
        elif old['value']!=asdict(no):raise ValueError('no-effect proof conflict')
        return no
    def attest_no_effect(self,proof,*,independent):
        if self.maybe('cross_boot_not_sent') is not None or type(proof) is not NoEffect or proof.event_key!=self.event.key or proof.queue_empty is not True or proof.authorized_continuation is not True or not all(_hex(x,HEX64) for x in (proof.identity,proof.native_proof_sha,proof.prior_intent_sha)):
            raise ValueError('no-effect proof shape')
        intent=self.read('upload_intent');sent=self.read('upload_send_intent');native=self.read('native_observation');permit=self.read('upload_permit')
        if sent['value']['intent_sha']!=intent['sha'] or intent['value']['permit_sha']!=permit['sha'] or permit['value']['permit']['identity']!=proof.identity:raise ValueError('no-effect attempt ancestry')
        if intent['sha']!=proof.prior_intent_sha or native['sha']!=proof.native_proof_sha or native['value']!={'intent_sha':intent['sha'],'send_sha':sent['sha'],'identity':proof.identity,'physical':'absent','queue_empty':True} or independent(self.event,proof)!=proof.native_proof_sha:
            raise ValueError('independent no-effect proof required')
        return self.record('no_effect',asdict(proof))

class StepCoordinator:
    """One bounded relay operation at a time, ordinary reader independently retained.
    Reader calls between steps work normally; during a native operation a caller
    receives explicit busy instead of blocking behind an unbounded multi-item batch.
    """
    def __init__(self):
        from threading import Lock
        self._lock=Lock();self._state=Lock();self._ordinary_waiters=0;self._held=False;self._held_event=None;self._held_graph=None;self._quarantined_paths=set()
    def ordinary(self,query,*,wait=0):
        if not isinstance(wait,(int,float)) or not 0<=wait<=10:raise ValueError('ordinary wait')
        with self._state:self._ordinary_waiters+=1
        try:acquired=self._lock.acquire(timeout=wait)
        finally:
            with self._state:self._ordinary_waiters-=1
        if not acquired:return {'status':'busy_owner_item'}
        try:return query()
        finally:self._lock.release()
    def item(self,attempt,*,disarm,record,phase,event=None,predecessor_graph=None):
        held_graph=None
        if type(event) is Event and type(predecessor_graph) is dict:
            try:
                if len(predecessor_graph)==22 and predecessor_graph.get(event.path)=={'id':event.old_id,'sha256':event.old_sha} and len({v['id'] for v in predecessor_graph.values()})==22 and all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and _hex(v['id'],HEX32) and _hex(v['sha256'],HEX64) for k,v in predecessor_graph.items()):
                    held_graph=json.loads(json.dumps(predecessor_graph,sort_keys=True))
            except (TypeError,KeyError):pass
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item'}
        try:
            if self._held or (type(event) is Event and event.path in self._quarantined_paths):return {'status':'hold_ambiguous','no_retry':True}
            try:result=run_isolated(attempt,disarm=disarm,record=record,phase=phase)
            except BaseException:
                self._held=True;self._held_event=event.key if type(event) is Event else None;self._held_graph=held_graph
                raise
            if isinstance(result,dict) and result.get('status','').startswith('hold'):
                self._held=True;self._held_event=event.key if type(event) is Event else None;self._held_graph=held_graph
            return result
        finally:self._lock.release()

    def terminal_repair_step(self,event,journal,*,observe_graph,verify_quarantine,start,readback,verify_promotion,verify_failure,disarm,record):
        """One exact terminal-path repair under the ordinary-priority lock.
        No generic quarantine reset; after issuance only read-only reconciliation.
        The caller independently authenticates current owner/native/graph.
        """
        hold={'status':'hold_terminal_repair','native_writes':0,'no_retry':True}
        if type(event)is not Event or type(journal)is not EventJournal or journal.event!=event or not all(callable(f) for f in (observe_graph,verify_quarantine,start,readback,verify_promotion,verify_failure,disarm,record)):return hold
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item','native_writes':0}
        starting=False
        try:
            if self._held:return hold
            from .owner_failed_parse_retry import terminal_retry_quarantine_receipt
            from .owner_terminal_repair import _graph,_issued,_dispatched,RepairPermit,_promotion,repair_failed_receipt
            q=terminal_retry_quarantine_receipt(journal)
            graph,generation=observe_graph()
            issued=journal.maybe('terminal_repair_issued')
            promoted=journal.maybe('terminal_repair_promoted')
            if promoted is not None:
                v=promoted['value']
                if v!=_promotion(journal,v['proof']) or graph!=v['graph'] or generation!=v['proof']['next_generation'] or verify_promotion(event,promoted,graph,generation)!=promoted['sha'] or journal.read('terminal_repair_promoted')!=promoted or observe_graph()!=(graph,generation):return hold
                self._quarantined_paths.discard(event.path)
                return {'status':'verified_terminal_repair','native_writes':0,'graph':v['proof']['graph_sha']}
            g=_graph(graph,event)
            if journal.maybe('terminal_repair_failed') is not None:
                failed=repair_failed_receipt(journal);v=failed['value']
                # Later distinct sources may have advanced the current graph.
                # Retain the exact failed target's old active row and require
                # independent current graph/native/log verification.
                if not _hex(generation,HEX64) or verify_failure(event,failed,g,generation)!=failed['sha'] or repair_failed_receipt(journal)!=failed or observe_graph()!=(graph,generation):return hold
                self._quarantined_paths.add(event.path)
                return {'status':'verified_terminal_repair_failed','native_writes':0,'no_retry':True}
            if issued is None:
                if event.path not in self._quarantined_paths or verify_quarantine(event,q,g,generation)!=q['sha'] or observe_graph()!=(graph,generation) or journal.maybe('terminal_repair_issued') is not None:return hold
                starting=True
                result=run_isolated(lambda:start(event,q),disarm=disarm,record=record,phase=lambda:'terminal_repair_start')
                if type(result)is dict and result.get('status')=='native_operation_completed_readback_pending' and type(result.get('native_writes'))is int and result['native_writes']==1:
                    o,prior,_,_=_dispatched(journal)
                    if prior==g and o.generation==generation and o.quarantine_sha==q['sha'] and observe_graph()==(graph,generation):
                        return {'status':'native_operation_completed_readback_pending','native_writes':1}
                # A writer callback may never claim verified completion. If
                # native dispatch was durably attempted, actual effect is
                # unknown until the independent readback path.
                return hold|{'native_writes':None if journal.maybe('terminal_repair_dispatch') is not None else 0}
            p=RepairPermit(**issued['value']['permit']);_,o,prior,_=_issued(journal,p)
            if prior!=g or o.generation!=generation or journal.maybe('terminal_repair_not_sent') is not None or journal.maybe('terminal_repair_dispatch') is None:return hold
            result=readback(event,q)
            if type(result)is dict and result.get('status')=='verified_terminal_repair_failed' and type(result.get('native_writes'))is int and result['native_writes']==0:
                failed=repair_failed_receipt(journal);v=failed['value']
                if v['predecessor_graph_sha']!=o.graph_sha or v['generation']!=generation or observe_graph()!=(graph,generation) or verify_failure(event,failed,g,generation)!=failed['sha'] or repair_failed_receipt(journal)!=failed:return hold
                self._quarantined_paths.add(event.path)
                return {'status':'verified_terminal_repair_failed','native_writes':0,'no_retry':True}
            if type(result)is not dict or type(result.get('native_writes'))is not int or result['native_writes']!=0:return hold
            if result.get('status')=='await_native_parse':return {'status':'await_native_parse','native_writes':0}
            if result.get('status')!='verified_terminal_repair':return hold
            promoted=journal.read('terminal_repair_promoted');v=promoted['value'];current,next_generation=observe_graph()
            if v!=_promotion(journal,v['proof']) or current!=v['graph'] or next_generation!=v['proof']['next_generation'] or verify_promotion(event,promoted,current,next_generation)!=promoted['sha'] or journal.read('terminal_repair_promoted')!=promoted or observe_graph()!=(current,next_generation):return hold
            self._quarantined_paths.discard(event.path)
            return {'status':'verified_terminal_repair','native_writes':0,'graph':v['proof']['graph_sha']}
        except (AssertionError,ValueError,OSError,RuntimeError,TypeError,KeyError,TimeoutError):
            if starting:
                try:attempted=journal.maybe('terminal_repair_dispatch') is not None
                except (AssertionError,ValueError,OSError,RuntimeError,TypeError,KeyError):attempted=True
                if attempted:return hold|{'native_writes':None}
            return hold
        finally:self._lock.release()

    def safe_completed_state(self):
        """Read-only terminal check; unresolved/quarantined operations are not success."""
        with self._state:return not self._held and not self._quarantined_paths and not self._lock.locked()

    def held_for(self,event):
        with self._state:return type(event) is Event and self._held and self._held_event==event.key
    def reconcile_completed(self,event,journal,*,observe,native_proof,verify_native,reconcile_readonly,verify_complete):
        """Only held exact completed parse -> independently cited active readback.

        No permit issue, consume, dispatch, upload, parse or hold-reset API.
        Any foreign/missing/inflight/ambiguous evidence keeps the original hold.
        Callers supply the dedicated read-only citation path, not the writer step.
        """
        hold={'status':'hold_ambiguous','no_retry':True,'native_writes':0}
        if type(event) is not Event or type(journal) is not EventJournal or journal.event!=event or not all(callable(f) for f in (observe,native_proof,verify_native,reconcile_readonly,verify_complete)):
            return hold
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item','native_writes':0}
        try:
            prior=journal.prior()
            if not self._held or self._held_event!=event.key or self._held_graph is None or prior not in ('parse_intent','verified'):return hold
            # A failed-parse continuation must never cite the ORIGINAL failed
            # attempt through the legacy completed-reconciliation route.
            if any(journal.maybe('parse_retry_'+phase) is not None for phase in ('issued','permit','intent','dispatch_claim','send_intent','transport_claim','native_dispatch','not_sent','completed')):return hold
            already_verified=prior=='verified'
            if already_verified:
                # Callback may have atomically completed before a later readback
                # failed. Do not invoke it again or fake a pending Observation.
                citation=journal.read('citation')['value'];complete=journal.read('complete')['value']
                native=citation['native'];doc=native['new_id'];source=native['new_sha'];status=native['status']
                current_identity=journal.read('parse_permit')['value']['permit']['identity']
                if not _hex(current_identity,HEX64):return hold
            else:
                o=observe()
                if not _valid(event,o) or o.queue_empty is not True or len(o.rows)!=1 or decide(event,o,prior='parse_intent').action!='verify_citation':return hold
                doc,source,status=o.rows[0];current_identity=o.identity
            if status!='COMPLETED' or source!=event.new_sha or doc==event.old_id:return hold
            # Known accepted upload and actual dispatched parse; no NOT_SENT or
            # inferred row. Every exact operation ancestry remains immutable.
            identity=journal.read('event_identity')
            if identity['value']!=asdict(event) or journal.maybe('parse_not_sent') is not None:return hold
            upload=journal.read('upload_observation')['value'];uintent=journal.read('upload_intent');usent=journal.read('upload_send_intent');udispatch=journal.read('upload_native_dispatch')
            if upload['identity']!=current_identity or upload['native_id']!=doc or upload['source_sha']!=source or upload['intent_sha']!=uintent['sha'] or upload['send_sha']!=usent['sha'] or upload['native_dispatch_sha']!=udispatch['sha'] or journal.maybe('upload_not_sent') is not None:return hold
            uissued=journal.read('upload_issued');upermit=journal.read('upload_permit');up=upermit['value']['permit'];ua=uissued['value']['authorization']
            if uissued['value']['permit']!=up or up['event_key']!=event.key or up['identity']!=current_identity or up['native_id'] is not None or up['operation']!='upload' or ua['event_key']!=event.key or ua['identity']!=current_identity or ua['operation']!='upload' or ua['native_id'] is not None or not _hex(ua['authority_sha'],HEX64):return hold
            if upermit['value']['issued_sha']!=uissued['sha'] or uintent['value']['issued_sha']!=uissued['sha'] or uintent['value']['permit_sha']!=upermit['sha'] or usent['value']['intent_sha']!=uintent['sha'] or usent['value']['permit_sha']!=upermit['sha'] or udispatch['value']['intent_sha']!=uintent['sha'] or udispatch['value']['send_intent_sha']!=usent['sha'] or udispatch['value']['permit_sha']!=upermit['sha']:return hold

            issued=journal.read('parse_issued');permit=journal.read('parse_permit');intent=journal.read('parse_intent');sent=journal.read('parse_send_intent');dispatch=journal.read('parse_native_dispatch');pv=permit['value']['permit'];auth=issued['value']['authorization']
            if issued['value']['permit']!=pv or pv['event_key']!=event.key or pv['identity']!=current_identity or pv['native_id']!=doc or pv['operation']!='parse' or auth['event_key']!=event.key or auth['identity']!=current_identity or auth['native_id']!=doc or auth['operation']!='parse' or not _hex(auth['authority_sha'],HEX64):return hold
            if permit['value']['issued_sha']!=issued['sha'] or intent['value']['issued_sha']!=issued['sha'] or intent['value']['permit_sha']!=permit['sha'] or sent['value']['intent_sha']!=intent['sha'] or sent['value']['permit_sha']!=permit['sha'] or dispatch['value']['intent_sha']!=intent['sha'] or dispatch['value']['send_intent_sha']!=sent['sha'] or dispatch['value']['permit_sha']!=permit['sha']:return hold
            for key,claimed,issued_permit,attempt,send,native_dispatch in (('upload',usent,upermit,uintent,usent,udispatch),('parse',sent,permit,intent,sent,dispatch)):
                claim=journal.read(key+'_dispatch_claim')
                if claimed['value']['dispatch_claim']!=claim['sha'] or native_dispatch['value']['minimum_budget']!=send['value']['minimum_budget']:return hold
            if not already_verified:
                attested=native_proof(event,o)
                if type(attested) is not dict or attested.get('native_id')!=doc or attested.get('source_sha')!=source or not _hex(attested.get('proof_sha'),HEX64):return hold
                native=attested['native_observation']
                if native!={'dataset':event.dataset,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':doc,'new_sha':source,'status':'COMPLETED','chunk_count':native['chunk_count'],'proof_sha':native['proof_sha']} or type(native['chunk_count']) is not int or native['chunk_count']<=0 or native['proof_sha']!=attested['proof_sha']:return hold
                if verify_native(event,o,attested)!=attested['proof_sha'] or observe()!=o:return hold
                result=reconcile_readonly(event,o,attested)
                if type(result) is not dict or result.get('status')!='verified_active_event' or type(result.get('native_writes')) is not int or result['native_writes']!=0 or not _hex(result.get('graph'),HEX64):return hold
                citation=journal.read('citation')['value'];complete=journal.read('complete')['value']
            else:
                result={'status':'verified_active_event','native_writes':0,'graph':citation['next_graph']}
            if native!={'dataset':event.dataset,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':doc,'new_sha':source,'status':'COMPLETED','chunk_count':native['chunk_count'],'proof_sha':native['proof_sha']} or type(native['chunk_count']) is not int or native['chunk_count']<=0 or not _hex(native['proof_sha'],HEX64):return hold
            if not already_verified and native['proof_sha']!=attested['proof_sha']:return hold
            graph=complete['graph']
            if complete['candidate']!=citation or citation['event']!=event.key or citation['mode']!='append' or citation['native']!=native or citation['parse_attempt']!=sent['sha'] or citation['next_graph']!=result['graph'] or not _hex(citation['active_citations'],HEX64) or not _hex(citation['archive'],HEX64):return hold
            expected_graph=self._held_graph.copy();expected_graph[event.path]={'id':doc,'sha256':source}
            if graph!=expected_graph or type(graph) is not dict or len(graph)!=22 or graph.get(event.path)!={'id':doc,'sha256':source} or len({x['id'] for x in graph.values()})!=22 or event.old_id in {x['id'] for x in graph.values()} or hashlib.sha256(json.dumps(graph,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()!=result['graph']:return hold
            # The caller independently verifies the resulting native archive and citation graph.
            # Once active, the former pending row is no longer in the pending observation.
            if verify_complete(event,result)!=result['graph']:return hold
            self._held=False;self._held_event=None;self._held_graph=None
            return result
        except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError):
            return hold
        finally:self._lock.release()

    def reconcile_failed_retry_completed(self,event,journal,*,observe,record_retry_completion,verify_retry,native_proof,verify_native,reconcile_readonly,verify_complete):
        """A consumed retry may complete after lost ACK; clear only after exact
        same-task new-run receipt, native source and sole graph replacement.
        No native send, new permit, flag-only reset or repeated citation callback.
        """
        from ragbridge.owner_failed_parse_retry import RetryPermit,retry_completion_receipt
        hold={'status':'hold_ambiguous','no_retry':True,'native_writes':0}
        if type(event) is not Event or type(journal) is not EventJournal or journal.event!=event or not all(callable(x) for x in (observe,record_retry_completion,verify_retry,native_proof,verify_native,reconcile_readonly,verify_complete)):
            return hold
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item','native_writes':0}
        try:
            prior=journal.prior()
            if not self._held or self._held_event!=event.key or self._held_graph is None or prior not in ('parse_intent','verified'):return hold
            p=RetryPermit(**journal.read('parse_retry_issued')['value']['permit'])
            if p.event_key!=event.key or journal.maybe('parse_retry_native_dispatch') is None or journal.maybe('parse_retry_not_sent') is not None:return hold
            already_verified=prior=='verified'
            if not already_verified:
                o=observe()
                if not _valid(event,o) or o.identity!=p.identity or o.queue_empty is not True or o.rows!=((p.document,event.new_sha,'COMPLETED'),):return hold
                # This callback can only record the independently observed
                # completed same-task run. No permit/send/retry operation.
                marker=record_retry_completion(event,o)
                receipt=retry_completion_receipt(journal)
                if marker!=receipt['value']['send_intent_sha'] or verify_retry(event,receipt)!=receipt['sha']:return hold
                attested=native_proof(event,o)
                if type(attested) is not dict or attested.get('native_id')!=p.document or attested.get('source_sha')!=event.new_sha or not _hex(attested.get('proof_sha'),HEX64):return hold
                native=attested['native_observation'];chunks=receipt['value']['chunks']
                if native!={'dataset':event.dataset,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':p.document,'new_sha':event.new_sha,'status':'COMPLETED','chunk_count':chunks,'proof_sha':attested['proof_sha']} or type(chunks) is not int or chunks<=0:return hold
                if verify_native(event,o,attested)!=attested['proof_sha'] or observe()!=o:return hold
                result=reconcile_readonly(event,o,attested)
                if type(result) is not dict or result.get('status')!='verified_active_event' or type(result.get('native_writes')) is not int or result['native_writes']!=0 or not _hex(result.get('graph'),HEX64):return hold
                citation=journal.read('citation')['value'];complete=journal.read('complete')['value']
            else:
                receipt=retry_completion_receipt(journal)
                if verify_retry(event,receipt)!=receipt['sha']:return hold
                citation=journal.read('citation')['value'];complete=journal.read('complete')['value'];native=citation['native']
                result={'status':'verified_active_event','native_writes':0,'graph':citation['next_graph']}
            x=receipt['value'];chunks=x['chunks'];graph=complete['graph']
            if native!={'dataset':event.dataset,'old_id':event.old_id,'old_sha':event.old_sha,'new_id':p.document,'new_sha':event.new_sha,'status':'COMPLETED','chunk_count':chunks,'proof_sha':native['proof_sha']} or not _hex(native['proof_sha'],HEX64):return hold
            if complete['candidate']!=citation or citation['event']!=event.key or citation['mode']!='append' or citation['native']!=native or citation['parse_attempt']!=x['send_intent_sha'] or citation['next_graph']!=result['graph'] or not _hex(citation['active_citations'],HEX64) or not _hex(citation['archive'],HEX64):return hold
            expected=self._held_graph.copy();expected[event.path]={'id':p.document,'sha256':event.new_sha}
            if graph!=expected or len(graph)!=22 or len({v['id'] for v in graph.values()})!=22 or event.old_id in {v['id'] for v in graph.values()} or hashlib.sha256(json.dumps(graph,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()!=result['graph']:return hold
            if verify_complete(event,result,receipt)!=result['graph']:return hold
            self._held=False;self._held_event=None;self._held_graph=None
            return result
        except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError):return hold
        finally:self._lock.release()

    def isolate_terminal_failed_retry(self,event,journal,*,record_terminal,verify_terminal,verify_graph):
        """Release one held event only into independently verified inactive quarantine.

        Never admits that path again in this coordinator; no native action.
        Other independent paths may proceed only through normal native gates.
        """
        hold={'status':'hold_ambiguous','native_writes':0,'no_retry':True}
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item'}
        try:
            if type(event) is not Event or type(journal) is not EventJournal or journal.event!=event or not self._held or self._held_event!=event.key or self._held_graph is None:return hold
            g=self._held_graph
            from ragbridge.owner_failed_parse_retry import terminal_retry_quarantine_receipt
            receipt=record_terminal()
            if receipt!=terminal_retry_quarantine_receipt(journal) or receipt['value']['predecessor_graph']!=g or verify_terminal(event,receipt)!=receipt['sha'] or verify_graph(event,json.loads(json.dumps(g))) is not True:return hold
            self._quarantined_paths.add(event.path);self._held=False;self._held_event=None;self._held_graph=None
            return {'status':'verified_inactive_terminal_failure','native_writes':0,'no_retry':True,'graph':receipt['value']['predecessor_graph_sha'],'quarantine_sha':receipt['sha']}
        except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError):return hold
        finally:self._lock.release()

    def adopt_verified_terminal_quarantine(self,event,journal,current_graph,*,verify_terminal,verify_graph):
        """Fresh coordinator cold adoption of the existing immutable receipt.
        Later independently completed distinct paths may change the graph;
        the quarantined source's exact old active row must remain unchanged.
        No record creation, replay, or native operation is performed.
        """
        hold={'status':'hold_ambiguous','native_writes':0,'no_retry':True}
        with self._state:
            if self._ordinary_waiters or not self._lock.acquire(blocking=False):return {'status':'busy_owner_item'}
        try:
            if self._held or type(event) is not Event or type(journal) is not EventJournal or journal.event!=event:return hold
            from ragbridge.owner_failed_parse_retry import terminal_retry_quarantine_receipt
            receipt=terminal_retry_quarantine_receipt(journal);f=receipt['value']['failure']
            if type(current_graph) is not dict or len(current_graph)!=22 or set(current_graph)!=set(receipt['value']['predecessor_graph']) or current_graph.get(event.path)!={'id':event.old_id,'sha256':event.old_sha}:return hold
            if not all(type(k) is str and type(v) is dict and set(v)=={'id','sha256'} and _hex(v['id'],HEX32) and _hex(v['sha256'],HEX64) for k,v in current_graph.items()):return hold
            ids={v['id'] for v in current_graph.values()}
            if len(ids)!=22 or f['document'] in ids:return hold
            graph=json.loads(json.dumps(current_graph,sort_keys=True))
            if verify_terminal(event,receipt)!=receipt['sha'] or verify_graph(event,json.loads(json.dumps(graph))) is not True or current_graph!=graph or terminal_retry_quarantine_receipt(journal)!=receipt:return hold
            self._quarantined_paths.add(event.path)
            return {'status':'verified_inactive_terminal_failure','native_writes':0,'no_retry':True,'graph':hashlib.sha256(json.dumps(graph,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest(),'quarantine_sha':receipt['sha']}
        except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError,AttributeError):return hold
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

def send_boundary(permit,journal,*,observe,now,min_budget,send,verify_authority,verify_upload=None):
    """Consume one dispatch slot, then revalidate all authority and TIME at send.
    A not-sent receipt is valid only when this function never invoked native send.
    Ambiguous transport failure is never converted to not-sent or automatic retry.
    """
    if type(permit) is not Permit or type(journal) is not EventJournal or not type(min_budget) is int or not 1<=min_budget<=300:
        raise ValueError('send boundary')
    key='recovery_upload' if permit.recovered is not None else permit.operation
    saved=journal.read(key+'_permit')
    if saved['value']['permit']!=asdict(permit):raise ValueError('permit receipt mismatch')
    intent=journal.read(key+'_intent')
    if intent['value']['permit_sha']!=saved['sha']:raise ValueError('native intent mismatch')
    # Claim the dispatch path exclusively before any potentially slow callback.
    # This is not evidence that anything was sent.
    claim=journal.record(key+'_dispatch_claim',{'permit_sha':saved['sha'],'intent_sha':intent['sha']})
    obs=observe()
    issued=journal.read(key+'_issued');authority=Authorization(**issued['value']['authorization'])
    if issued['sha']!=saved['value']['issued_sha'] or authority.event_key!=journal.event.key or authority.identity!=obs.identity or authority.operation!=permit.operation or authority.native_id!=permit.native_id or not _hex(authority.authority_sha,HEX64):raise ValueError('send authority ancestry')
    authorized=verify_authority(journal.event,obs,authority)==authority.authority_sha
    owned=permit.operation!='parse' or journal.owned_upload(obs,permit.native_id,verify_upload)
    # The earlier implementation sampled time BEFORE these callbacks. Real native
    # verification consumed almost the entire lease. Sample after both callbacks.
    t=now();margin=permit.expires-t
    def not_sent(reason,remaining,marker=None):
        journal.record(key+'_not_sent',{'intent_sha':intent['sha'],'dispatch_claim':claim,'send_intent_sha':marker,'remaining':remaining,'reason':reason,'native_send_invoked':False})
        return {'status':'not_sent_'+reason,'native_send_invoked':False}
    if margin<min_budget:return not_sent('insufficient_budget',margin)
    if not permit.valid(journal.event,obs,t) or not authorized or not owned:return not_sent('binding_changed',margin)
    marker=journal.record(key+'_send_intent',{'permit_sha':saved['sha'],'intent_sha':intent['sha'],'dispatch_claim':claim,'minimum_budget':min_budget})
    # Exclusive durable intent fsync itself may take time. Check once again after
    # persistence; no external callback after this time read and before send.
    t=now();margin=permit.expires-t
    if margin<min_budget:return not_sent('insufficient_budget',margin,marker)
    if not permit.valid(journal.event,obs,t):return not_sent('binding_changed',margin,marker)
    return send(permit,marker)

def final_subprocess_guard(permit,journal,*,marker,verify_live,now,min_budget,verify_operation_current=None):
    """Call from pinned transport after its host/argv check and immediately before api.run.
    Exclusive actual-dispatch ancestry. A late guard writes NOT_SENT and never dispatches.
    """
    if type(permit) is not Permit or type(journal) is not EventJournal or not _hex(marker,HEX64) or not callable(verify_live) or not type(min_budget) is int or not 1<=min_budget<=300:
        return False
    key='recovery_upload' if permit.recovered is not None else permit.operation
    sent=journal.read(key+'_send_intent');intent=journal.read(key+'_intent');consumed=journal.read(key+'_permit')
    if sent['sha']!=marker or sent['value']['intent_sha']!=intent['sha'] or sent['value']['permit_sha']!=consumed['sha'] or consumed['value']['permit']!=asdict(permit) or journal.maybe(key+'_not_sent') is not None:
        return False
    durable_min=sent['value']['minimum_budget']
    if not type(durable_min) is int or not 1<=durable_min<=300:return False
    live=verify_live() is True
    operation_live=verify_operation_current is None or verify_operation_current() is True
    t=now();remaining=permit.expires-t
    def held(reason,remaining,dispatch=None):
        journal.record(key+'_not_sent',{'intent_sha':intent['sha'],'dispatch_claim':sent['value']['dispatch_claim'],'send_intent_sha':marker,'native_dispatch_sha':dispatch,'remaining':remaining,'reason':reason,'native_send_invoked':False})
        return False
    if min_budget<durable_min:return held('budget_binding_changed',remaining)
    if not live or not operation_live:return held('binding_changed',remaining)
    if remaining<min_budget:return held('insufficient_budget',remaining)
    actual=journal.record(key+'_native_dispatch',{'intent_sha':intent['sha'],'send_intent_sha':marker,'permit_sha':consumed['sha'],'minimum_budget':min_budget})
    operation_live=verify_operation_current is None or verify_operation_current() is True
    t=now();remaining=permit.expires-t
    if not operation_live:return held('binding_changed',remaining,actual)
    if remaining<min_budget:return held('insufficient_budget',remaining,actual)
    return True

def curated_diff(dataset,active_graph,current,curated,*,generation=None):
    """Deterministic read-only schedule diff. Never grants authority to new paths or deletion."""
    held={'status':'hold_scope','events':()}
    try:
        if (not _hex(dataset,HEX32) or (generation is not None and not _hex(generation,HEX64)) or type(active_graph) is not dict or type(current) is not dict or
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
            if current[path]!=row['sha256']:events.append(Event(dataset,path,row['id'],row['sha256'],current[path],generation))
        return {'status':'changed' if events else 'no_change','events':tuple(events)}
    except (KeyError,TypeError,ValueError):return held
