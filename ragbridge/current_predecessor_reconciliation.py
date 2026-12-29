"""Verify an already-published predecessor before the existing owner review.

Historical receipts prove a completed registration, not a current identity,
credential, permission, launch lease, or activation grant. This module only
accepts caller-supplied non-secret receipt bytes, independently authenticated
pins and read-only observations. It never obtains or creates any of them,
accesses a filesystem, starts a process, opens a socket, grants a permission,
or publishes a registration. The existing authenticated owner attachment
review remains mandatory and unchanged.
"""
import hashlib
import json
from copy import deepcopy

from . import restart_registration_review as review
from . import restart_owner_attachment as attachment

ROLES=('wrapper','baseline','daily')
RECEIPTS={'native_published','registered_published','intent'}|{
    k+suffix for k in ROLES for suffix in ('_intent','_readback')}
PIN_KEYS={'prior_boot','boot_sha','registration_graph','receipt_hashes',
          'reader_identity','prior_socket','registry','scope','review_graph','journal'}
SCOPE_KEYS={'label','endpoint','dataset','owner','permission'}
NATIVE_KEYS={'active_projection','exact_changed_socket_citations','native_originals',
    'owner_only_unix','pid','published','registered_witnesses','unchanged_socket_citations',
    'write_enabled','wrong_scope_refused'}
REGISTERED_KEYS={'active_graph_sha','active_latest','old22','registered_citations','writer_enabled'}
INTENT_KEYS={'active_graph','after','before','boot_sha','old_inodes','pid','prior_receipt','socket'}
MAX_RECEIPT_BYTES=1<<20


def need(ok):
    if not ok:
        raise ValueError('current published predecessor reconciliation held')


def exact(value,keys):
    return type(value) is dict and set(value)==keys


def positive(value):
    return type(value) is int and value>0


def integer(value,n):
    return type(value) is int and value==n


def valid_witnesses(w):
    return (type(w) is list and len(w)==2 and all(
        exact(x,{'query','sha256'}) and type(x['query']) is str and
        2<=len(x['query'])<=240 and x['query'].isprintable() and review._hash(x['sha256'])
        for x in w) and len({x['query'] for x in w})==2 and len({x['sha256'] for x in w})==2)


def strict_receipt(raw,expected):
    need(type(raw) is bytes and 0<len(raw)<=MAX_RECEIPT_BYTES and
         hashlib.sha256(raw).hexdigest()==expected)
    def unique(pairs):
        result={}
        for k,v in pairs:
            need(k not in result)
            result[k]=v
        return result
    def invalid(_):
        raise ValueError('invalid receipt constant')
    return json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_constant=invalid)


def reconcile(request,owner_pin,witnesses,predecessor_pins,receipt_bytes,*,observe,authenticate_latest):
    """Review-only verification of immutable registered predecessor evidence.

    authenticate_latest must independently authenticate *latest* registration,
    source scope, prior reader identity and the causal lineage from the
    historical registration graph to the current active graph/journal. A
    self-supplied digest, historical receipt, or fixture callback is not a
    production attestation. The currently published registry may match a
    later successful transition rather than the old one-shot launch's pins.
    No historical evidence can authorize an owner attachment or publication.
    """
    try:
        return _reconcile(request,owner_pin,witnesses,predecessor_pins,receipt_bytes,
                          observe=observe,authenticate_latest=authenticate_latest)
    except Exception:
        # Never surface native/private verifier exception text.
        raise ValueError('current published predecessor reconciliation held') from None


def _reconcile(request,owner_pin,witnesses,predecessor_pins,receipt_bytes,*,observe,authenticate_latest):
    q,o,w,p,raw=map(deepcopy,(request,owner_pin,witnesses,predecessor_pins,receipt_bytes))
    need(exact(q,review.REQUEST) and exact(o,attachment.OWNER) and
         all(review._hash(v) for v in o.values()) and valid_witnesses(w) and
         exact(p,PIN_KEYS) and exact(raw,RECEIPTS) and exact(p['receipt_hashes'],RECEIPTS) and
         all(review._hash(h) for h in p['receipt_hashes'].values()) and
         all(review._hash(p[k]) for k in ('prior_boot','boot_sha','registration_graph','reader_identity',
                                           'review_graph','journal')) and
         p['prior_boot']==q['prior_boot'] and p['reader_identity']==q['prior_reader'] and
         p['prior_socket']==q['prior_socket'] and review._socket(p['prior_socket']) and
         p['review_graph']==q['graph'] and p['journal']==q['journal'] and
         p['registry']==q['registry'] and review._registry(p['registry']) and
         review._active(q['active']) and callable(observe) and callable(authenticate_latest))
    need(exact(p['scope'],SCOPE_KEYS) and p['scope']=={
        'label':q['label'],'endpoint':q['endpoint'],'dataset':q['dataset'],'owner':o,
        'permission':'existing_read_only'} and review._id(q['dataset']) and
        type(q['label']) is str and review.LABEL.fullmatch(q['label']) is not None and
        review._hash(q['endpoint']) and review._running(q['cohort'],q['pins']))
    docs={k:strict_receipt(raw[k],p['receipt_hashes'][k]) for k in RECEIPTS}
    n=docs['native_published'];g=docs['registered_published'];i=docs['intent']
    need(exact(n,NATIVE_KEYS) and n['active_projection']=='verified_readonly' and
        n['owner_only_unix'] is True and n['published'] is True and n['write_enabled'] is False and
        n['wrong_scope_refused'] is True and integer(n['native_originals'],22) and
        positive(n['pid']) and positive(n['exact_changed_socket_citations']) and
        positive(n['unchanged_socket_citations']) and valid_witnesses(n['registered_witnesses']))
    need(exact(g,REGISTERED_KEYS) and g['active_graph_sha']==p['registration_graph'] and
        integer(g['active_latest'],22) and g['old22'] is False and
        integer(g['registered_citations'],2) and g['writer_enabled'] is False)
    need(exact(i,INTENT_KEYS) and i['active_graph']==g['active_graph_sha'] and
        i['boot_sha']==p['boot_sha'] and review._hash(i['prior_receipt']) and
        integer(i['pid'],n['pid']) and i['socket']==p['prior_socket'] and review._socket(i['socket']) and
        exact(i['before'],set(ROLES)) and exact(i['after'],set(ROLES)) and exact(i['old_inodes'],set(ROLES)))
    for k in ROLES:
        step=docs[k+'_intent'];receipt=docs[k+'_readback'];reg=p['registry'][k]
        need(exact(step,{'before','after','old_inode','new_inode'}) and
             exact(receipt,{'sha'}) and review._hash(i['before'][k]) and
             review._socket(i['old_inodes'][k]) and step['before']==i['before'][k] and
             step['old_inode']==i['old_inodes'][k] and step['new_inode']==reg['inode'] and
             review._socket(step['new_inode']) and step['after']==reg['sha']==i['after'][k]==receipt['sha'])

    def check():
        s=deepcopy(observe())
        need(exact(s,review.SNAPSHOT) and review._registry(s['registry']) and
             review._running(s['cohort'],q['pins']) and all(s[k]==q[k] for k in (
                 'registry','cohort','graph','retained_graph','retained_count','journal','dataset','label','endpoint')) and
             all(integer(s[k],0) for k in ('owner_count','pending','unknown','known_not_sent')) and
             s['socket'] is None and s['writer_enabled'] is False)
        return s
    first=check()
    # The verified external owner-controller must establish current provenance
    # and journal lineage; this is review evidence, not supervisor authority.
    # Re-observe to reject changes while authentication occurs.
    for _ in range(2):
        need(authenticate_latest(deepcopy(p),deepcopy(q),deepcopy(first),
                                 deepcopy(w)) is True)
        need(check()==first)
    return {'status':'current_published_predecessor_reconciled','active_count':22,
            'activation_authorized':False,'write_enabled':False}


def review_reconciled_owner_attachment(request,owner_pin,witnesses,predecessor_pins,receipt_bytes,*,
        observe,authenticate_latest,candidate_identity,candidate_current,attest_owner,verify_owner,
        resolve_existing_readonly,verify_evidence):
    """Add historical preflight, then enforce the existing live owner boundary.

    Neither reconciliation nor this function starts a candidate or manufactures
    the supervisor, resolver, or grant. #61's existing independent attestation,
    exact scope, live current-owner checks, fresh native readback and negative
    scope test are still required without exception.
    """
    q,o,w,p,raw=map(deepcopy,(request,owner_pin,witnesses,predecessor_pins,receipt_bytes))
    reconcile(q,o,w,p,raw,observe=observe,authenticate_latest=authenticate_latest)
    return attachment.review_owner_attachment(q,o,w,observe=observe,
        candidate_identity=candidate_identity,candidate_current=candidate_current,
        attest_owner=attest_owner,verify_owner=verify_owner,
        resolve_existing_readonly=resolve_existing_readonly,verify_evidence=verify_evidence)
