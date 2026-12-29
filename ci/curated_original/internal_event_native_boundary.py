"""Source-only future same-owner per-item native boundary. No startup, credentials or default consent."""
import base64,hashlib,re,json,time
from contextlib import contextmanager
from dataclasses import asdict
from ragbridge.owner_event_lifecycle import Event,Permit,EventJournal,curated_diff
from ragbridge.owner_failed_parse_retry import RetryPermit,retry_request
from ragbridge.owner_terminal_repair import RepairPermit,_send,repair_request

def h(x):return hashlib.sha256(x).hexdigest()
def need(x):
    if not x:raise ValueError('same owner bounded event held')
def pack(x):return json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
HEX=re.compile('[0-9a-f]{64}\\Z')
ID=re.compile('[0-9a-f]{32}\\Z')
class SameOwnerEventBoundary:
    """Replaces only maintenance write guard. Reader and native relay are unchanged.
    Constructor is inert; scope authorization/verified epoch required for every bound item.
    """
    def __init__(self,*,dataset,curated,principal,identity,standing_authority,observe_identity,observe_authority,clock=time.time):
        need(ID.fullmatch(dataset) and type(curated) is frozenset and len(curated)==22 and
             type(principal) is dict and principal['dataset']==dataset and principal['owner'] is True and principal['permission']=='me' and principal['existing_only'] is True and
             HEX.fullmatch(identity) and HEX.fullmatch(standing_authority) and all(callable(f) for f in (observe_identity,observe_authority,clock)))
        self.dataset=dataset;self.curated=curated;self.principal=principal.copy();self.identity=identity;self.authorization=standing_authority
        self.observe_identity=observe_identity;self.observe_authority=observe_authority;self.clock=clock;self.active=None
    def stable(self):
        return self.observe_identity()==self.identity and self.observe_authority(self.principal.copy(),self.curated)==self.authorization
    @contextmanager
    def item(self,event,permit,marker,raw,*,journal,native_id=None):
        need(self.active is None and type(event) is Event and type(permit) is Permit and event.dataset==self.dataset and event.path in self.curated and
             type(journal) is EventJournal and journal.event==event and permit.event_key==event.key and permit.identity==self.identity and HEX.fullmatch(marker) and raw and h(raw)==event.new_sha and self.stable())
        need((permit.operation=='upload' and native_id is None and permit.native_id is None) or (permit.operation=='parse' and native_id==permit.native_id and ID.fullmatch(native_id) and native_id!=event.old_id))
        key='recovery_upload' if permit.recovered is not None else permit.operation
        sent=journal.read(key+'_send_intent');intent=journal.read(key+'_intent');consumed=journal.read(key+'_permit');issued=journal.read(key+'_issued');claim=journal.read(key+'_dispatch_claim')
        need(sent['sha']==marker and sent['value']['intent_sha']==intent['sha'] and sent['value']['permit_sha']==consumed['sha'] and sent['value']['dispatch_claim']==claim['sha'] and intent['value']['permit_sha']==consumed['sha'] and consumed['value']['issued_sha']==issued['sha'] and consumed['value']['permit']==issued['value']['permit']==asdict(permit) and journal.maybe(key+'_not_sent') is None)
        if permit.operation=='parse':need(journal.read('upload_observation')['value']['native_id']==native_id)
        token=object();self.active=(token,event,permit,marker,bytes(raw),native_id)
        try:
            def valid():
                return self.active is not None and self.active[0] is token and self.clock()<permit.expires and self.stable()
            yield valid
        finally:self.active=None
    @contextmanager
    def retry_item(self,event,p,marker,raw,*,journal):
        need(self.active is None and type(event) is Event and type(p) is RetryPermit and type(journal) is EventJournal and journal.event==event and event.dataset==self.dataset and event.path in self.curated and p.event_key==event.key and p.identity==self.identity and HEX.fullmatch(marker) and raw and h(raw)==event.new_sha and self.stable())
        issued=journal.read('parse_retry_issued');consumed=journal.read('parse_retry_permit');intent=journal.read('parse_retry_intent');sent=journal.read('parse_retry_send_intent');claim=journal.read('parse_retry_dispatch_claim')
        need(issued['value']['permit']==consumed['value']['permit']==asdict(p) and consumed['value']['issued_sha']==issued['sha']==intent['value']['issued_sha'] and intent['value']['permit_sha']==consumed['sha']==sent['value']['permit_sha'] and sent['value']['intent_sha']==intent['sha'] and sent['value']['dispatch_claim']==claim['sha'] and sent['sha']==marker and journal.maybe('parse_retry_not_sent') is None and journal.maybe('parse_retry_native_dispatch') is None and journal.read('upload_observation')['value']['native_id']==p.document)
        token=object();self.active=(token,event,p,marker,bytes(raw),p.document)
        try:
            def valid():
                return self.active is not None and self.active[0] is token and self.clock()<p.expires and self.stable()
            yield valid
        finally:self.active=None
    @contextmanager
    def repair_item(self,event,p,marker,raw,*,journal):
        need(self.active is None and type(event) is Event and type(p) is RepairPermit and type(journal) is EventJournal and journal.event==event and event.dataset==self.dataset and event.path in self.curated and p.event_key==event.key and raw and h(raw)==event.new_sha and self.stable())
        o,graph,authority,send=_send(journal,p)
        need(o.identity==self.identity and authority.policy_sha==self.authorization and send['sha']==marker and journal.maybe('terminal_repair_dispatch') is None and journal.maybe('terminal_repair_not_sent') is None and journal.read('upload_observation')['value']['native_id']==o.document and o.document!=event.old_id)
        token=object();self.active=(token,event,p,marker,bytes(raw),o.document)
        try:
            def valid():
                t=self.clock()
                return self.active is not None and self.active[0] is token and type(t)is int and p.issued_at<=t<p.expires and self.stable()
            yield valid
        finally:self.active=None
    def check(self,which,path,method,body,ctype,docs,permit):
        try:
            a=self.active;need(a is not None and callable(permit) and permit() is True and self.stable())
            _,e,p,marker,raw,doc=a
            need(method=='POST' and self.clock()<p.expires)
            if type(p) is RepairPermit:
                return which=='parse_retry' and path=='/api/v1/datasets/'+self.dataset+'/documents/parse' and body=={'document_ids':[doc]} and tuple(docs)==(doc,) and ctype=='application/json' and self.stable() and permit() is True
            if type(p) is RetryPermit:
                expected_path,expected_body=retry_request(p,e)
                return which=='parse_retry' and path==expected_path and body==expected_body and tuple(docs)==(doc,) and ctype=='application/json' and self.stable() and permit() is True
            need(which==p.operation)
            prefix='/api/v1/datasets/'+self.dataset
            if which=='upload':
                need(doc is None and not docs and path==prefix+'/documents' and isinstance(body,str))
                q=re.fullmatch('multipart/form-data; boundary=([A-Za-z0-9]{20,70})',ctype);need(q is not None);b=q[1]
                expected=(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{e.native_name}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+raw+f'\r\n--{b}--\r\n'.encode())
                need(base64.b64decode(body,validate=True)==expected)
            elif which=='parse':
                need(path==prefix+'/chunks' and tuple(docs)==(doc,) and ctype=='application/json' and body=={'document_ids':[doc]})
            else:return False
            return self.stable() and permit() is True
        except (ValueError,TypeError,AttributeError,KeyError):return False

def schedule_snapshot(dataset,graph,digests,curated,*,standing_authority,old_attempts,observe_authority,reconciled=frozenset(),generation=None):
    """A scheduled diff is read-only. Histories stay held unless a separate exact reconciliation authorizes a transition."""
    result=curated_diff(dataset,graph,digests,curated,generation=generation)
    if result['status']!='changed':return result
    if not isinstance(standing_authority,str) or not HEX.fullmatch(standing_authority) or observe_authority(curated)!=standing_authority:
        return {'status':'hold_standing_scope','events':()}
    held_paths={path for path,_ in old_attempts}
    need(type(reconciled) is frozenset and reconciled<=frozenset(old_attempts))
    held=tuple(e for e in result['events'] if e.path in held_paths and (e.path,e.new_sha) not in reconciled)
    return {'status':'changed' if not held else 'partial_history_hold','events':tuple(e for e in result['events'] if e not in held),'held':held}
