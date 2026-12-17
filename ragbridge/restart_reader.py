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
