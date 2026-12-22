"""Side-effect-free planning for a previously verified own-generation reader restart."""
from . import route_preflight as p, supervisor as s

ROLES=('mysql','es01','minio','kvrocks','nats')
HASHES={'container_sha256','image_sha256','mount_sha256','network_sha256'}


def plan(pins, observed, *, expected_snapshot, current_snapshot, ordinary_marker_present,
         listener_present):
    """Only exact stopped/restored or exact already-running dependency cohorts qualify.

    Bind sanitized metadata digests obtained independently from the controller.
    A listener collision, partial startup, changed mounted state or unresolved
    container ownership leaves current state untouched. An existing ordinary
    launch marker is preserved; runtime must choose a new exclusive receipt.
    """
    if (not p._hash(expected_snapshot) or current_snapshot!=expected_snapshot or
            ordinary_marker_present is not True or listener_present is not False):
        raise s.Stop('restart ownership, snapshot or exclusive socket not verified')
    def exact(rows, live):
        if type(rows) is not list or len(rows)!=len(ROLES):
            raise s.Stop('exact dependency roles required')
        result={}
        for row in rows:
            if (type(row) is not dict or set(row)!=HASHES|{'role'}|({'state'} if live else set()) or
                    type(row['role']) is not str or row['role'] not in ROLES or row['role'] in result or
                    any(not p._hash(row[k]) for k in HASHES)):
                raise s.Stop('unverified dependency metadata')
            result[row['role']]=row
        return result
    pin=exact(pins,False)
    read=exact(observed,True)
    if any({k:v for k,v in read[n].items() if k!='state'}!=pin[n] for n in ROLES):
        raise s.Stop('changed dependency identity')
    states=[read[n]['state'] for n in ROLES]
    if all(x=='stopped' for x in states):
        mode='START_EXACT_STOPPED_DEPENDENCIES'
    elif all(x=='running' for x in states):
        mode='ATTACH_EXACT_RUNNING_DEPENDENCIES'
    else:
        raise s.Stop('mixed or unhealthy dependencies; no changes authorized')
    return {'mode':mode,'roles':list(ROLES),'snapshot_sha256':expected_snapshot,
            'preserve_first_run_marker':True,'requires_new_verified_reader_rebind':True,
            'restore_or_write_allowed':False}


def _cohort(rows,state):
    roles=('app',)+ROLES
    if type(rows) is not list or len(rows)!=len(roles):
        raise s.Stop('exact app and dependency cohort required')
    by={}
    for row in rows:
        if (type(row) is not dict or set(row)!=HASHES|{'role','state','instance'} or
                type(row['role']) is not str or row['role'] not in roles or row['role'] in by or
                any(not p._hash(row[k]) for k in HASHES) or row['state']!=state or
                (not p._hash(row['instance']) if state=='running' else row['instance'] is not None)):
            raise s.Stop('cohort is mixed, preexisting, or has unknown identity')
        by[row['role']]=row
    return [by[k] for k in roles]


def _lease_bytes(x):
    import json
    return json.dumps(x,sort_keys=True,separators=(',',':')).encode()


def seal_stop_lease(before, after, *, boot_sha, just_started):
    """Seal observations from an exclusive controller and scoped successful start receipt.

    Merely observing a running cohort (including attached dependencies) never
    confers cleanup rights. The caller independently authenticates just_started
    and keeps the exclusive controller lock for the entire lifecycle.
    """
    if not p._hash(boot_sha):
        raise s.Stop('missing boot proof')
    old=_cohort(before,'stopped')
    new=_cohort(after,'running')
    if (type(just_started) is not dict or just_started!={x['role']:x['instance'] for x in new} or
            any(any(a[k]!=b[k] for k in HASHES) for a,b in zip(old,new))):
        raise s.Stop('observations do not match this start receipt')
    lease=_lease_bytes({'schema':1,'boot_sha':boot_sha,'owned':new})
    return lease,s._sha(lease)


def authorized_stops(lease, expected_lease_sha, observed, *, boot_sha):
    """List exact cleanup roles only after independently pinned lease and live match."""
    if (type(lease) is not bytes or len(lease)>8192 or not p._hash(expected_lease_sha) or
            s._sha(lease)!=expected_lease_sha or not p._hash(boot_sha)):
        raise s.Stop('cleanup lease digest or boot mismatch')
    record=s._payload(lease)
    if (set(record)!={'schema','boot_sha','owned'} or type(record['schema']) is not int or record['schema']!=1 or
            record['boot_sha']!=boot_sha or _cohort(record['owned'],'running')!=_cohort(observed,'running')):
        raise s.Stop('cleanup would stop nonowned or replaced components')
    return tuple(x['role'] for x in record['owned'])


def attach_running_reader(pins, active, retained, *, dataset, endpoint, observe,
                          owner_reader, verify_witnesses):
    """Open an owner-read attachment to exact already-running stock, never bootstrap.

    The endpoint fingerprint must describe the existing private owner's route,
    not a newly opened socket. A trusted controller supplies the authenticated
    read session, current instance metadata and independent citation witnesses.
    This does not restart containers, acquire write capability or replace a route.
    """
    from copy import deepcopy
    from secrets import token_hex

    from .append_facade import ID
    from .generation import read_native_projection
    from .sequence import digest

    expected=deepcopy(_cohort(pins,'running'))
    active,retained=deepcopy(active),deepcopy(retained)
    if type(dataset) is not str or not ID.fullmatch(dataset) or not p._hash(endpoint):
        raise s.Stop('same dataset and owner endpoint binding required')
    scope={'permission':'read_only','dataset':dataset,'endpoint':endpoint,
           'runtime':digest(expected),'active_generation':digest(active),
           'retained_generation':digest(retained)}

    def same_runtime():
        if _cohort(observe(),'running')!=expected:
            raise s.Stop('current stock instance changed')

    def read(question=None, expected_document=None, expected_ids=None):
        if question is not None and (type(question) is not str or not 2<=len(question)<=240
                                     or not question.isprintable() or question.strip()!=question):
            raise s.Stop('exact bounded read query required')
        same_runtime()
        nonce=token_hex(32)
        request=scope|{'nonce':nonce}
        try:
            with owner_reader(request.copy()) as native:
                if native.binding!=request or native.valid(request.copy()) is not True:
                    raise s.Stop('current owner read capability missing')
                # On restart, fetch and verify native old originals. A historical
                # run receipt, current editable source files, and guessed IDs are
                # not substitutes for the authenticated stored generation.
                ids=(read_native_projection(active,retained,native.list_documents,native.original)
                     if expected_ids is None else expected_ids)
                if len(ids)!=22:
                    raise s.Stop('exact 22 active original sources required')
                if question is None:
                    if native.valid(request.copy()) is not True:
                        raise s.Stop('owner read capability expired')
                    same_runtime()
                    return ids
                if expected_document is not None and expected_document not in ids:
                    raise s.Stop('witness not in old active generation')
                reply=native.retrieve(question,ids,nonce)
                if (type(reply) is not dict or set(reply)!={'request','hits'} or reply['request']!=nonce
                        or type(reply['hits']) is not list or len(reply['hits'])>20):
                    raise s.Stop('fresh native readback missing')
                seen=set()
                for citation in reply['hits']:
                    if (type(citation) is not dict or set(citation)!={'dataset','document_id','chunk_id'}
                            or citation['dataset']!=dataset or type(citation['document_id']) is not str
                            or citation['document_id'] not in ids or type(citation['chunk_id']) is not str
                            or not 1<=len(citation['chunk_id'])<=128 or citation['chunk_id'] in seen):
                        raise s.Stop('foreign native citation')
                    seen.add(citation['chunk_id'])
                if expected_document is not None and not any(
                        hit['document_id']==expected_document for hit in reply['hits']):
                    raise s.Stop('fresh exact predecessor citation missing')
                if native.valid(request.copy()) is not True:
                    raise s.Stop('owner read capability expired')
                same_runtime()
                return reply['hits']
        except (AttributeError,KeyError,OSError,RuntimeError,TypeError) as err:
            raise s.Stop('same-runtime owner read attachment failed') from err

    witnesses=verify_witnesses()
    if (type(witnesses) is not dict or len(witnesses)!=2 or
            any(type(doc) is not str or not ID.fullmatch(doc) for doc in witnesses.values()) or
            len(set(witnesses.values()))!=2):
        raise s.Stop('two distinct independently verified citations required')
    ids=read()
    for question,doc in witnesses.items():
        if type(doc) is not str or doc not in ids:
            raise s.Stop('witness not in old active generation')
        read(question,doc,ids)
    return lambda question: read(question,expected_ids=ids)


def _route_binding(value):
    from .append_facade import ID
    fields={'label','endpoint','dataset','launcher','reader','catalog','runtime'}
    if (type(value) is not dict or set(value)!=fields or type(value['label']) is not str
            or not 1<=len(value['label'])<=160 or not value['label'].isascii()
            or any(not (a.isalnum() or a in '.-_') for a in value['label'])
            or type(value['dataset']) is not str or not ID.fullmatch(value['dataset'])
            or not all(p._hash(value[k]) for k in ('endpoint','launcher','reader','catalog','runtime'))):
        raise s.Stop('unverified existing owner read route')
    return value.copy()


def same_owner_maintenance_plan(current_route, maintenance_route, rollback, *, current,verify_rollback):
    """Prepare exact same-endpoint read-only installation; no OS actions or grant.

    The actual owner supplies independent evidence that the old pinned catalog
    can be booted via rollback on already-running native stock. Merely retaining
    a prior launcher hash or archived citation is not a bootable rollback.
    """
    before,temporary=map(_route_binding,(current_route,maintenance_route))
    if type(rollback) is not dict or set(rollback)!={'proof','route'} or not p._hash(rollback['proof']):
        raise s.Stop('independently bootable rollback recipe required')
    restored=_route_binding(rollback['route'])
    stable={'label','endpoint','dataset','catalog','runtime'}
    if (temporary==before or temporary==restored or
            any(len({before[key],temporary[key],restored[key]})!=1 for key in stable)):
        raise s.Stop('maintenance must preserve label, endpoint, dataset and old catalog')
    recipe={'proof':rollback['proof'],'route':restored.copy()}
    if current()!=before or verify_rollback(recipe) is not True or current()!=before:
        raise s.Stop('incumbent or rollback not independently verified')
    return {'mode':'same_endpoint_read_only','before':before,'temporary':temporary,
            'rollback':restored,'rollback_proof':recipe['proof']}


def run_same_owner_maintenance(plan, *, seconds, clock, authorize, valid, current,
                               replace, reattach, validate, verify_restored, operation):
    """Run only in the actual owner controller with exact CAS and a read adapter.

    `replace` is the owner controller's same-label compare-and-swap boot action.
    `reattach` must run the production read-only attachment for the preserved
    catalog, including fresh #39 citations. `operation` gets only its restricted
    query function; no native write methods, ACLs, sockets or token are exposed.
    Owner supervisor still enforces stop/rollback if this process is interrupted.
    """
    from copy import deepcopy
    if (type(plan) is not dict or set(plan)!={'mode','before','temporary','rollback','rollback_proof'}
            or plan['mode']!='same_endpoint_read_only' or not p._hash(plan['rollback_proof'])
            or type(seconds) is not int or not 1<=seconds<=120):
        raise s.Stop('bounded owner maintenance plan is required')
    plan=deepcopy(plan)
    before,temporary,rollback=(_route_binding(plan[x]) for x in ('before','temporary','rollback'))
    if any(len({before[key],temporary[key],rollback[key]})!=1
           for key in ('label','endpoint','dataset','catalog','runtime')):
        raise s.Stop('maintenance changes protected deployment binding')
    if (temporary==before or temporary==rollback or current()!=before
            or authorize(deepcopy(plan)) is not True or current()!=before):
        raise s.Stop('exact live owner approval is required')
    deadline=clock()+seconds

    def still_open():
        return clock()<deadline and valid(deepcopy(plan)) is True and current()==temporary

    def require_open():
        if not still_open():
            raise s.Stop('same-endpoint maintenance expired or owner binding changed')

    if valid(deepcopy(plan)) is not True:
        raise s.Stop('owner capability revoked before activation')
    try:
        replace(before.copy(),temporary.copy())
        require_open()
        restricted=reattach()
        require_open()
        if not callable(restricted) or validate(restricted) is not True:
            raise s.Stop('fresh independently scoped native citations missing')

        def query(question):
            require_open()
            if (type(question) is not str or not 2<=len(question)<=240
                    or not question.isprintable() or question.strip()!=question):
                raise s.Stop('bounded exact maintenance query required')
            result=restricted(question)
            require_open()
            return result

        result=operation(query)
        require_open()
        return result
    finally:
        observed=current()
        if observed==temporary:
            replace(temporary.copy(),rollback.copy())
            if current()!=rollback or verify_restored(rollback.copy()) is not True or current()!=rollback:
                raise s.Stop('exact same-endpoint rollback readback failed')
        elif observed!=before:
            raise s.Stop('owner registration changed outside this transaction')
