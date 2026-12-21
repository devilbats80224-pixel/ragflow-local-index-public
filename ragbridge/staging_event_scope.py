"""Join two authenticated canonical events with the existing one-event writer.

The caller is the separate trusted owner controller, which owns native
transport, an exclusive append journal, local usage checkpoints and receipts.
No network or grant is provided here; no official selector is changed.
"""
import os

from . import transaction_step
from .sequence import digest
from .staging_broker import ID, SHA, SLOT, _valid


def advance(bound, final, active, graph, *, target, excluded, uid, instance, order,
            prior_proof, attest, run_one, native_receipt, usage_checkpoint):
    def hold(status):
        return {'status':status, 'switch':False}

    try:
        if (type(uid) is not int or uid != os.getuid() or uid != os.geteuid()
                or not _valid(ID,target) or not _valid(SHA,instance)
                or type(excluded) is not tuple or len(excluded) < 2 or target in excluded
                or not all(_valid(ID,x) for x in excluded)
                or not all(type(d) is dict and len(d) == 22 for d in (bound,final,active,graph))
                or any(set(d) != set(bound) for d in (final,active,graph))
                or not all(type(k) is str and k.endswith('.md') and _valid(SLOT,k[:-3]) for k in bound)
                or not all(_valid(SHA,v) for d in (bound,final,active) for v in d.values())
                or not all(_valid(ID,v) for v in graph.values()) or len(set(graph.values())) != 22
                or sum(bound[k] != final[k] for k in bound) != 2
                or not all(callable(fn) for fn in (order,prior_proof,attest,run_one,native_receipt,usage_checkpoint))):
            return hold('hold_event_scope')
        before_pin, final_pin = digest(bound), digest(final)
        step = transaction_step.project(bound,final,active,attest=order,verify_completion=prior_proof)
        if step is None:
            return hold('hold_sealed_order')
        before, after = step['active'], step['target']
        slot, = [k for k in before if before[k] != after[k]]
        event = {'target':target,'instance':instance,'slot':slot,'uid':uid,'old_id':graph[slot],
                 'old':before[slot],'new':after[slot],'active':digest(before),'step':digest(after),
                 'origin':before_pin,'final':final_pin,'graph':digest(graph)}
        pin = digest(event)
        def granted(phase):
            request = {'event':pin,'dataset':target,'phase':phase,'owner_uid':uid,'instance':instance}
            return attest(dict(request)) == request

        if not all(granted(phase) for phase in ('native_readback','local_model','dispatch')):
            return hold('hold_owner_role')
        if usage_checkpoint(dict(event),'before') is not True:
            return hold('hold_event_capacity')
        result = run_one(dict(event),dict(before),dict(after))
        if usage_checkpoint(dict(event),'after') is not True:
            return hold('hold_event_capacity_after')
        if (type(result) is not dict or result.get('switch') is not False
                or result.get('status') != 'verified_candidate_no_switch'):
            return hold('hold_candidate_unverified')
        if not granted('native_readback'):
            return hold('hold_owner_role')
        receipt = native_receipt(dict(event))
        if (type(receipt) is not dict or set(receipt) != {'event','dataset','source_sha256','old_id','document','exact_original','exact_citation'}
                or receipt['event'] != pin or receipt['dataset'] != target
                or receipt['source_sha256'] != event['new'] or receipt['old_id'] != event['old_id']
                or not _valid(ID,receipt['document']) or receipt['document'] in graph.values()
                or receipt['exact_original'] is not True or receipt['exact_citation'] is not True):
            return hold('hold_candidate_native_receipt')
        return {'status':'verified_single_candidate_event','switch':False,
                'remaining':step['pending_after_step'],'event':pin}
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        return hold('hold_event_binding')
