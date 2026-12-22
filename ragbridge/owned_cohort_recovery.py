"""Restart the exact same owned cohort after a separately authorized stop.

No stop, deployment, creation, mount changes, or new target selection here.
"""
import hashlib
import json
import os
import re
import stat
from copy import deepcopy

ROLES=('mysql','es01','minio','kvrocks','nats','relay','app')
HASH=re.compile(r'[a-f0-9]{64}\Z')
FP=('id','image','mount','network','config')
PROOF={'count','graph','entry','model','selector','old_queries','query_only','writes'}


def _need(ok):
    if not ok:raise ValueError('owned recovery identity unproven')


def _hash(s):return type(s) is str and HASH.fullmatch(s) is not None


def _rows(snapshot, expected):
    _need(type(snapshot) is dict and set(snapshot)==set(ROLES))
    for role,row in snapshot.items():
        _need(type(row) is dict and set(row)==set(FP)|{'state','instance'}
              and {k:row[k] for k in FP}==expected[role]
              and ((row['state']=='stopped' and row['instance'] is None) or
                   (row['state']=='running' and _hash(row['instance']))))
    return snapshot


def _valid_check(value, expected):
    return (type(value) is dict and set(value)==PROOF and value.get('count')==22
            and all(value.get(k)==expected[k] for k in ('graph','entry','model','selector','old_queries'))
            and value.get('query_only') is True and value.get('writes')==0)


def exclusive_receipt(dirfd, name, proof):
    """Separate exact immutable receipt, no overwrite or reliance on legacy xb/x."""
    _need(type(name) is str and re.fullmatch(r'boot-[a-f0-9]{64}\.json',name))
    d=os.fstat(dirfd)
    _need(stat.S_ISDIR(d.st_mode) and d.st_uid==os.geteuid() and not d.st_mode&0o077)
    raw=json.dumps(proof,separators=(',',':'),sort_keys=True).encode()
    _need(len(raw)<=16384)
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dirfd)
    with os.fdopen(fd,'wb') as out:
        out.write(raw);out.flush();os.fsync(out.fileno())
    os.fsync(dirfd)
    return hashlib.sha256(raw).hexdigest()


def restore(*, pins, observed, stopped_receipt, trusted_lease, authenticate, runtime,
            receipt_out, witness_before, verify_queries, resume_receipt=None, authenticate_resume=None):
    """Known cohort-only start, then read-only query verification; no write activation.

    runtime has only start_exact, wait_health and bind_same_relay_model.
    The independent lease authenticates the stopped cohort and exact boot mode,
    not just Docker identity. A prepared separate teardown is intentionally absent.
    """
    expected=deepcopy(pins)
    _need(type(expected) is dict and set(expected)=={'roles','graph','entry','model','selector','old_queries','boot'})
    _need(all(_hash(expected[k]) for k in ('graph','entry','model','selector','old_queries','boot')))
    cohort=expected['roles']
    _need(set(cohort)==set(ROLES) and all(set(r)==set(FP) and all(_hash(r[k]) for k in FP) for r in cohort.values()))
    _need(len({r['id'] for r in cohort.values()})==len(ROLES))
    initial=deepcopy(_rows(stopped_receipt,cohort))
    _need(all(r['state']=='stopped' for r in initial.values())
          and authenticate(trusted_lease,expected,initial) is True
          and _valid_check(witness_before,expected))
    now=_rows(observed(),cohort)
    owned={}
    if resume_receipt is None:
        _need(now==initial)
    else:
        _need(type(resume_receipt) is dict and set(resume_receipt)=={'boot','graph','initial','started'}
              and resume_receipt['initial']==initial and resume_receipt['graph']==expected['graph']
              and resume_receipt['boot']!=expected['boot'] and _hash(resume_receipt['boot'])
              and callable(authenticate_resume) and authenticate_resume(resume_receipt,expected,now) is True)
        started=resume_receipt['started']
        _need(type(started) is dict and set(started)==set(ROLES[:len(started)])
              and all(_hash(v) for v in started.values()))
        owned=started.copy()
        _need(all((now[r]['state'],now[r]['instance'])==(('running',owned[r]) if r in owned else ('stopped',None))
                  for r in ROLES))

    journal_state={'boot':expected['boot'],'graph':expected['graph'],'initial':initial}
    # Must durably reserve the independent fresh boot name before any start.
    _need(_hash(receipt_out('intent',journal_state)))
    def check(expected_owned=None):
        safe=owned if expected_owned is None else expected_owned
        now=_rows(observed(),cohort)
        _need(authenticate(trusted_lease,expected,initial) is True and
              all((now[r]['state'],now[r]['instance'])==(('running',safe[r]) if r in safe else ('stopped',None))
                  for r in ROLES))
        return now
    try:
        for role in ROLES:
            check()
            if role=='app':
                _need(runtime.bind_same_relay_model(expected['model'],cohort['relay']['id'],owned['relay']) is True)
                check()
            if role in owned:
                _need(runtime.wait_health(cohort[role]['id'],owned[role]) is True)
                continue
            _need(_hash(receipt_out('intent-'+role,journal_state|{'role':role,'owned':owned.copy()})))
            check()
            instance=runtime.start_exact(cohort[role]['id'])
            _need(_hash(instance))
            provisional=owned|{role:instance}
            observed_start=check(provisional)
            _need(_hash(receipt_out('readback-'+role,journal_state|{'role':role,
                           'started':provisional,'observation':observed_start[role]})))
            owned[role]=instance
            check()
            _need(runtime.wait_health(cohort[role]['id'],instance) is True)
            check()
        after=verify_queries(expected['entry'],expected['graph'])
        check()
        _need(_valid_check(after,expected))
        _need(_hash(receipt_out('ready',journal_state|{'running':owned,'reader':after})))
        return {'status':'restored_readonly_same_cohort','write_enabled':False,'rollback_required':False}
    except (ValueError,KeyError,OSError,RuntimeError,TypeError):
        try:
            receipt_out('hold',journal_state|{'started':owned})
        except (ValueError,OSError,RuntimeError):pass
        return {'status':'hold_recovery_owned_subset','write_enabled':False,'rollback_required':True}
