"""Review-only evidence for the same reader over an already running cohort.

This module cannot open a socket, start/stop a process, change registration,
issue credentials or grant read/write access. It does not replace either the
one-shot stopped-cohort activation or degraded registration recovery. The
independent verifier is supplied by a separately authorized owner controller;
a synthetic test callback or a historical receipt is not production proof.
"""
import re
from copy import deepcopy

from .owned_cohort_recovery import ROLES, validate_cohort_pins, _rows
from .route_preflight import _hash
from .generation import _flatten, read_native_projection

ROSTER=('wrapper','baseline','daily')
DOC=re.compile(r'[a-f0-9]{32}\Z')
LABEL=re.compile(r'[a-zA-Z0-9._-]{1,160}\Z')
REQUEST={'prior_boot','review_id','label','endpoint','dataset','registry','pins',
         'cohort','graph','active','active_manifest','retained_manifest','retained_graph','retained_count','journal','expected_candidate','prior_socket','prior_reader'}
SNAPSHOT={'registry','cohort','graph','retained_graph','retained_count','journal','dataset','label','endpoint','owner_count',
          'socket','writer_enabled','pending','unknown','known_not_sent'}
CANDIDATE_IDENTITY={'review_id','code','label','endpoint','dataset','graph','active','retained_graph','retained_count','socket',
           'candidate_instance','candidate_owner_count','published','writer_enabled','native_writes',
           'query_only'}
CANDIDATE=CANDIDATE_IDENTITY|{'citations','wrong_scope'}


def _need(ok):
    if not ok:
        raise ValueError('same-owner restart review evidence held')


def _exact(v,keys):
    return type(v) is dict and set(v)==keys


def _id(v):
    return type(v) is str and DOC.fullmatch(v) is not None


def _socket(v):
    return type(v) is list and len(v)==2 and all(type(n) is int and n>0 for n in v)


def _zero(v):
    return type(v) is int and v==0


def _registry(v):
    return _exact(v,set(ROSTER)) and all(
        _exact(x,{'sha','inode'}) and _hash(x['sha']) and _socket(x['inode'])
        for x in v.values()) and len({tuple(x['inode']) for x in v.values()})==len(ROSTER)


def _active(v):
    return type(v) is dict and len(v)==22 and all(_id(k) and _hash(x) for k,x in v.items())


def _running(rows,pins):
    validate_cohort_pins(pins)
    _rows(rows,pins)
    return all(rows[k]['state']=='running' for k in ROLES) and len(
        {rows[k]['instance'] for k in ROLES})==len(ROLES)


def review_restart(request, *, observe, candidate_identity, candidate_readback, candidate_current, native_catalog, native_original, independently_admit, independently_verify):
    """Return a review summary, never a permission or executable launch plan.

    The independently pinned request comes from the currently published
    registration, not the historic predecessor whose one-time gate failed.
    Observe the existing cohort and registered endpoint (no incumbent);
    candidate_identity is metadata-only for a separately approved isolated
    read-only instance and fresh socket. The caller supplies the
    existing authenticated inventory and exact-original GET callbacks only,
    not a generic request or writer. Only independently pinned document IDs
    are read; originals are checked and discarded locally by the existing
    read_native_projection contract.  The independently_admit callback must first attest the exact already
    authorized read-only candidate and pinned source scope; it cannot issue a
    new grant. Only after admission may candidate_readback collect fresh native
    citation evidence. The caller must independently authenticate provenance,
    fresh challenge/source binding, current active and retained graph, original
    digests and complete membership. candidate_current
    must independently recheck the exact candidate socket/instance and evidence
    after the verifier returns; this function only checks exact evidence shape and
    agreement.  Production activation still needs a separate review/approval.
    """
    r=deepcopy(request)
    _need(_exact(r,REQUEST) and all(_hash(r[k]) for k in (
        'prior_boot','review_id','endpoint','graph','retained_graph','journal','expected_candidate','prior_reader'))
        and r['prior_boot']!=r['review_id'] and type(r['label']) is str
        and LABEL.fullmatch(r['label']) is not None and _id(r['dataset'])
        and _registry(r['registry']) and _active(r['active']) and _socket(r['prior_socket'])
        and type(r['retained_count']) is int and r['retained_count']>=22
        and _running(r['cohort'],r['pins'])
        and all(callable(x) for x in (observe,candidate_identity,candidate_readback,candidate_current,native_catalog,native_original,independently_admit,independently_verify)))
    active=_flatten(r['active_manifest']); retained=_flatten(r['retained_manifest'])
    _need(active==r['active'] and len(active|retained)==r['retained_count']
          and all(active[k]==retained[k] for k in active.keys()&retained.keys()))

    def check():
        s=deepcopy(observe())
        _need(_exact(s,SNAPSHOT) and _registry(s['registry']) and _running(s['cohort'],r['pins'])
              and all(s[k]==r[k] for k in ('registry','cohort','graph','retained_graph','retained_count','journal','dataset','label','endpoint'))
              and type(s['retained_count']) is int
              and _zero(s['owner_count']) and s['socket'] is None and s['writer_enabled'] is False
              and all(_zero(s[k]) for k in ('pending','unknown','known_not_sent')))
        return s

    first=check()
    identity=deepcopy(candidate_identity())
    c=identity
    _need(_exact(c,CANDIDATE_IDENTITY) and c['review_id']==r['review_id'] and c['code']==r['expected_candidate']
          and all(c[k]==r[k] for k in ('label','endpoint','dataset','graph','active','retained_graph','retained_count'))
          and type(c['retained_count']) is int
          and _active(c['active']) and _socket(c['socket']) and c['socket']!=r['prior_socket']
          and _hash(c['candidate_instance']) and c['candidate_instance']!=r['prior_reader']
          and type(c['candidate_owner_count']) is int and c['candidate_owner_count']==1
          and c['published'] is False and c['writer_enabled'] is False
          and c['query_only'] is True and _zero(c['native_writes']))
    valid=True
    def current():
        # Stock observation is an external callback too. Recheck the exact
        # candidate after it, before any native read or final review result.
        # An observed refusal poisons this review; never recapture on restore.
        nonlocal valid
        try:
            valid=(valid and candidate_current(deepcopy(identity)) is True
                   and check()==first and candidate_current(deepcopy(identity)) is True)
            _need(valid)
        except BaseException:
            valid=False
            raise
    def inventory():
        current(); rows=native_catalog(); current()
        return rows
    def original(document):
        _need(document in active or document in retained)
        current(); body=native_original(document); current()
        return body
    current()
    _need(independently_admit(deepcopy(r),deepcopy(first),deepcopy(identity)) is True)
    current()
    actual=read_native_projection(r['active_manifest'],r['retained_manifest'],inventory,original)
    _need(actual==tuple(sorted(active)))
    current()
    c=deepcopy(candidate_readback())
    current()
    _need(_exact(c,CANDIDATE) and {k:c[k] for k in CANDIDATE_IDENTITY}==identity)
    citations=c['citations'];negative=c['wrong_scope']
    _need(type(citations) is list and len(citations)==2 and all(
        _exact(x,{'document','sha','challenge'}) and _id(x['document'])
        and r['active'].get(x['document'])==x['sha'] and _hash(x['challenge']) for x in citations)
        and len({x['document'] for x in citations})==2 and len({x['sha'] for x in citations})==2
        and _exact(negative,{'challenge','refused'}) and negative['refused'] is True
        and _hash(negative['challenge']) and len({x['challenge'] for x in citations}|{negative['challenge']})==3)
    _need(independently_verify(deepcopy(r),deepcopy(first),deepcopy(c)) is True)
    current()
    # No token, socket, command, approval credential, native handler or write
    # callback leaves this module. The independent activation gate is untouched.
    return {'status':'reviewed_readonly_restart_candidate','active_count':22,
            'activation_authorized':False,'write_enabled':False,
            'registry_changed':False,'native_writes':0}
