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
