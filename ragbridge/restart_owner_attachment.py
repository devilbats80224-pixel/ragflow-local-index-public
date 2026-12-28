"""Existing-owner supervised read-only restart candidate attachment review.

No host credential lookup, launch command, process/socket creation, registry
write, native write, or publication. A separately approved existing owner
supervisor must supply the current authenticated principal and a resolver for
its existing read-only scope. An inactive predecessor cannot supply authority.
The result remains review evidence only; it is not an activation grant.
"""
import hashlib
import json
from contextlib import ExitStack
from copy import deepcopy

from .route_preflight import _hash
from .owner_generation_guard import native_attested_citations
from .restart_registration_review import review_restart

OWNER={'principal','host','resolver','permission'}


def need(ok):
    if not ok:
        raise ValueError('existing authenticated read-only restart attachment held')


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),
                                    ensure_ascii=False).encode()).hexdigest()


def review_owner_attachment(request, owner_pin, witnesses, *, observe,
                            candidate_identity, candidate_current,
                            attest_owner, verify_owner, resolve_existing_readonly,
                            verify_evidence):
    """Attach only via an existing authenticated owner-session resolver.

    owner_pin is independently pinned current principal/host/resolver/permission
    identity, never a secret or a capability. The separately verified owner
    receipt binds both exact witness queries as well as the candidate. attest_owner supplies a current
    separately authorized receipt; verify_owner authenticates that receipt
    against the actual live owner and approved read scope. The resolver must
    reauthenticate the exact receipt at its own entry, keep authority current
    in each read, and return a context-managed existing read-only session bound to this exact
    receipt (binding/current/catalog/original/startup_query). It receives no
    caller credential, can issue no credential, and may not start anything.
    The private supervisor must keep the exclusive candidate/current-owner
    lease and authenticate the resolver; arbitrary callbacks are not real
    authority. This adapter never publishes or activates the candidate.
    """
    try:
        return _review(request,owner_pin,witnesses,observe=observe,
                       candidate_identity=candidate_identity,candidate_current=candidate_current,
                       attest_owner=attest_owner,verify_owner=verify_owner,
                       resolve_existing_readonly=resolve_existing_readonly,verify_evidence=verify_evidence)
    except Exception:
        # Native adapters and owner resolution can raise private transport
        # details; the caller receives only a closed refusal.
        raise ValueError('existing authenticated read-only restart attachment held') from None


def _review(request,owner_pin,witnesses,*,observe,candidate_identity,candidate_current,
            attest_owner,verify_owner,resolve_existing_readonly,verify_evidence):
    r=deepcopy(request);owner=deepcopy(owner_pin);w=deepcopy(witnesses)
    need(type(owner) is dict and set(owner)==OWNER and all(_hash(v) for v in owner.values())
         and type(w) is list and len(w)==2 and all(type(x) is dict and set(x)=={'query','sha256'}
             and type(x['query']) is str and 2<=len(x['query'])<=240 and x['query'].isprintable()
             and _hash(x['sha256']) for x in w)
         and len({x['query'] for x in w})==2 and len({x['sha256'] for x in w})==2
         and all(callable(x) for x in (observe,candidate_identity,candidate_current,
             attest_owner,verify_owner,resolve_existing_readonly,verify_evidence)))
    # The existing projection validates the complete manifest before any read.
    active=r.get('active')
    need(type(active) is dict and all(sum(v==x['sha256'] for v in active.values())==1 for x in w))
    witness_docs={x['query']:(next(k for k,v in active.items() if v==x['sha256']),x['sha256']) for x in w}
    session=None;binding=None;receipt=None;stock=None;identity=None;valid=True

    def owner_current():
        # Before the independent attestation there is no resolver or native
        # access. After it, owner custody is mandatory even while session is
        # absent; native context checks may themselves observe revocation.
        return receipt is None or (receipt['binding']==binding
            and verify_owner(deepcopy(binding),deepcopy(receipt)) is True)

    def live(candidate):
        nonlocal valid
        try:
            valid=(valid and owner_current() and candidate_current(deepcopy(candidate)) is True
                   and owner_current() and (session is None or
                        session.binding==binding and session.current(deepcopy(binding)) is True
                        and session.binding==binding and owner_current())
                   and candidate_current(deepcopy(candidate)) is True and owner_current())
            return valid
        except BaseException:
            valid=False
            raise

    with ExitStack() as stack:
        def admit(req,snapshot,candidate):
            nonlocal session,binding,receipt,stock,identity,valid
            need(req==r and live(candidate) and observe()==snapshot and live(candidate))
            stock=deepcopy(snapshot);identity=deepcopy(candidate)
            binding={'owner':deepcopy(owner),'review_id':r['review_id'],'request_sha':digest(r),
                     'candidate_sha':digest(candidate),'witness_sha':digest(w),'app_instance':r['cohort']['app']['instance'],
                     'dataset':r['dataset'],'endpoint':r['endpoint'],'scope':'existing_read_only',
                     'write_enabled':False,'credential_changed':False}
            receipt=deepcopy(attest_owner(deepcopy(binding)))
            need(type(receipt) is dict and set(receipt)=={'binding','attestation'}
                 and receipt['binding']==binding and _hash(receipt['attestation'])
                 and verify_owner(deepcopy(binding),deepcopy(receipt)) is True
                 and live(identity) and observe()==stock and live(identity))
            # No resolver or native read until separately authenticated attestation.
            session=stack.enter_context(resolve_existing_readonly(deepcopy(binding),deepcopy(receipt)))
            need(live(identity) and observe()==stock and live(identity))
            return True

        def current():
            nonlocal valid
            try:
                valid=(valid and session is not None and live(identity)
                       and observe()==stock and live(identity))
                need(valid)
            except BaseException:
                valid=False
                raise

        def catalog():
            current(); value=session.catalog(); current()
            return value

        def original(doc):
            current()
            # review_restart already limits this to the independently pinned
            # exact catalog membership; no unknown native document can arrive.
            value=session.original(doc);current()
            return value

        def readback():
            current()
            graph={path:{'id':row['document'],'sha256':row['digest']}
                   for path,row in r['active_manifest'].items()}
            cites=[];negative=[]
            def call(req):
                current()
                args=req['params']['arguments'];question=args['query']
                need(req.get('method')=='tools/call' and req['params']['name']=='search_curated_memory'
                     and _hash(req.get('id')))
                # The existing native verifier issues only these two pinned
                # witness queries and its exact invalid-scope negative.
                if 'source_root' in args:
                    need(args=={'query':'fixture invalid scope','limit':4,'source_root':'/invalid-scope'}
                         and len(cites)==2 and not negative)
                else:
                    need(set(args)=={'query','limit'} and args['limit']==5
                         and question in witness_docs and len(cites)<2 and not negative)
                reply=session.startup_query(deepcopy(req));current()
                need(type(reply) is dict and reply.get('id')==req['id'])
                if 'source_root' in args:
                    negative.append({'challenge':req['id'],'refused':bool(reply.get('error') or
                                     reply.get('result',{}).get('isError'))})
                else:
                    doc,sha=witness_docs[question]
                    cites.append({'document':doc,'sha':sha,'challenge':req['id']})
                return reply
            need(native_attested_citations(graph,w,call) is True and len(cites)==2 and len(negative)==1
                 and negative[0]['refused'] is True)
            current()
            return dict(deepcopy(identity),citations=cites,wrong_scope=negative[0])

        def final_verify(req,snapshot,evidence):
            current()
            ok=verify_evidence(req,snapshot,evidence,deepcopy(binding),deepcopy(receipt),deepcopy(w)) is True
            current()
            return ok

        return review_restart(r,observe=observe,candidate_identity=candidate_identity,
            candidate_current=live,native_catalog=catalog,native_original=original,
            candidate_readback=readback,independently_admit=admit,
            independently_verify=final_verify)
