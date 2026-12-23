"""One explicit continuation of an independently proven pre-inner UTF-8 hold.
Original claim and all journals remain immutable; no native operation here.
"""
import fcntl,hashlib,json,os,re,stat
from .owner_generation_cas import read,put_receipt
from .owner_maintenance_install import canonical,unique_pairs

HASH=re.compile(r'[a-f0-9]{64}\Z')
ID=re.compile(r'[a-f0-9]{32}\Z')
DIRS={'claim','native-hold','native-readback','source-receipts','writer-journal'}
FIELDS={'dataset','runtime','relay','sources','expiry','nonce','reader','before','final','graph'}
REASON='utf8_manifest_pre_inner_claim'
MARKER='approved-eight-continuation.json'

def h(raw):return hashlib.sha256(raw).hexdigest()
def need(ok):
    if not ok:raise ValueError('unattempted continuation held')
def hash_value(x):return type(x) is str and HASH.fullmatch(x) is not None
def obj(raw):
    v=json.loads(raw,object_pairs_hook=unique_pairs);need(type(v) is dict and canonical(v)==raw);return v
def directory(p):
    s=p.lstat();need(p.resolve()==p and stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
    return s.st_dev,s.st_ino

def zero_journal(root,claim_sha,scope_sha):
    """Exact original append-only claim with no inner/native attempt or prior continuation."""
    pin=directory(root);need({p.name for p in root.iterdir()}==DIRS|{'scope.json','approved-eight-once.json'})
    scope_raw=read(root/'scope.json',scope_sha,private=True);claim_raw=read(root/'approved-eight-once.json',claim_sha,private=True)
    scope=obj(scope_raw);claim=obj(claim_raw)
    need(set(claim)=={'manifest','scope','proof'} and all(hash_value(x) for x in claim.values()) and claim['scope']==scope['scope_sha'])
    for name in DIRS:
        p=root/name;directory(p)
        need({x.name for x in p.iterdir()}==({'native-hold.lock'} if name=='native-hold' else set()))
    lock=root/'native-hold/native-hold.lock';st=lock.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and st.st_size==0 and directory(root)==pin)
    return pin,scope,claim

def compare_manifests(original_raw,fresh_raw,scope,claim,now):
    old=obj(original_raw);fresh=obj(fresh_raw)
    need(set(old)==set(fresh)==FIELDS and claim['manifest']==h(original_raw) and type(now) is int)
    # Prove this exact historical serializer mismatch, not a generic failed workflow.
    escaped=json.dumps(old,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()
    need(escaped!=original_raw and type(old['sources']) is list and len(old['sources'])==8 and any(not e['path'].isascii() for e in old['sources']))
    need(old['dataset']==fresh['dataset']==scope['dataset'] and ID.fullmatch(old['dataset']))
    expected=[{'path':e['path'],'old_id':e['old_native_id'],'old_sha':e['old_sha256'],'new_sha':e['new_reviewed_sha256']} for e in scope['events']]
    need(len(expected)==8 and old['sources']==fresh['sources']==expected and len({e['path'] for e in expected})==8)
    need(all(old[k]==fresh[k] and hash_value(old[k]) for k in ('before','final','graph')))
    need(all(hash_value(fresh[k]) for k in ('runtime','relay','reader','nonce')) and fresh['reader']!=fresh['relay'] and fresh['nonce']!=old['nonce'] and type(fresh['expiry']) is int and now<fresh['expiry']<=now+600)
    return old,fresh

def validate_evidence(evidence,scope,claim_sha,original_raw,claim):
    needed={'reason','old_claim_sha','old_manifest_sha','old_proof_sha','scope_sha','original_graph','physical','verified_old_hashes','old_ids_exact','all_parsed','native_intents','inner_claims','writer_journal','native_readback_sha','registered_proof_sha','queue'}
    need(type(evidence) is dict and set(evidence)==needed and evidence['reason']==REASON)
    need((evidence['old_claim_sha'],evidence['old_manifest_sha'],evidence['old_proof_sha'],evidence['scope_sha'],evidence['original_graph'])==(claim_sha,h(original_raw),claim['proof'],scope['scope_sha'],scope['original_graph']))
    need(all(type(evidence[k]) is int and evidence[k]==22 for k in ('physical','verified_old_hashes')) and evidence['old_ids_exact'] is True and evidence['all_parsed'] is True)
    need(all(type(evidence[k]) is int and evidence[k]==0 for k in ('native_intents','inner_claims','writer_journal')))
    need(hash_value(evidence['native_readback_sha']) and hash_value(evidence['registered_proof_sha']))
    need(evidence['queue']=={'phase':'after_app','stream':'RAGFLOW_TASKS','consumers':1,'messages':0,'tasks':[],'read_only':True} and type(evidence['queue']['consumers']) is int and type(evidence['queue']['messages']) is int)

def consume(root,*,claim_sha,scope_file_sha,original_raw,fresh_raw,evidence,user_authorization,approve,verify_evidence,verify_fresh_owner,now):
    """Claim one continuation only after exact prior zero-journal and independent live proof.
    No deletion, new native scope, or generic no-retry override.
    """
    need(all(hash_value(x) for x in (claim_sha,scope_file_sha,user_authorization)) and all(callable(x) for x in (approve,verify_evidence,verify_fresh_owner,now)))
    pin,scope,claim=zero_journal(root,claim_sha,scope_file_sha)
    old,fresh=compare_manifests(original_raw,fresh_raw,scope,claim,now())
    validate_evidence(evidence,scope,claim_sha,original_raw,claim)
    receipt={'schema':1,'reason':REASON,'old_claim_sha':claim_sha,'old_manifest_sha':h(original_raw),'old_proof_sha':claim['proof'],'scope_sha':scope['scope_sha'],'evidence_sha':h(canonical(evidence)),'fresh_manifest_sha':h(fresh_raw),'authorization':user_authorization}
    need(approve(receipt.copy()) is True)
    lock=root/'native-hold/native-hold.lock';fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);st=os.fstat(fd);q=lock.lstat()
        need((st.st_dev,st.st_ino)==(q.st_dev,q.st_ino) and st.st_uid==os.getuid() and st.st_size==0 and stat.S_IMODE(st.st_mode)==0o600)
        need(verify_evidence(evidence.copy()) is True and verify_fresh_owner(fresh.copy()) is True and approve(receipt.copy()) is True)
        need(zero_journal(root,claim_sha,scope_file_sha)==(pin,scope,claim));compare_manifests(original_raw,fresh_raw,scope,claim,now())
        data=canonical(receipt);put_receipt(root/MARKER,data);need(read(root/MARKER,h(data),private=True)==data and read(root/'approved-eight-once.json',claim_sha,private=True))
        return receipt
    finally:os.close(fd)
