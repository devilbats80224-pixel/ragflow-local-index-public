"""Plan one append from a separately attested full canonical source generation."""
import hashlib
import json

from .increment import Hold, plan


def digest(snapshot):
    return hashlib.sha256(json.dumps(snapshot,sort_keys=True,separators=(',',':'),
                                     ensure_ascii=False).encode()).hexdigest()


def select(bound, current, attest_events, verify_generation, verify_completion):
    """Adapters independently authenticate the ordering and native completion.

    attest_events receives old/current full snapshot digests and returns an
    ordered sequence of (path, predecessor SHA, final SHA) from a trusted
    source event receipt, or None. Never order by filename, mtime, or dict order.
    """
    try:
        phases=plan(bound,current)
        if phases['disposition']!='stage_only':
            return {'state':phases['disposition']}
        changes=dict(phases['stage'])
        if not changes.keys()<=bound.keys():
            return {'state':'hold_new_source'}
        before,after=digest(bound),digest(current)
        if verify_generation(after) is not True:
            return {'state':'hold_generation_changed'}
        order=attest_events(before,after)
        if type(order) not in (tuple,list) or len(order)!=len(changes):
            return {'state':'hold_unverified_order'}
        seen=set()
        for event in order:
            if type(event) not in (tuple,list) or len(event)!=3:
                return {'state':'hold_unverified_order'}
            path,old,new=event
            if type(path) is not str or path in seen or path not in changes or old!=bound[path] or new!=changes[path]:
                return {'state':'hold_unverified_order'}
            seen.add(path)
        for i,(path,old,new) in enumerate(order):
            verdict=verify_completion(before,after,path,old,new)
            if verdict is True:
                continue
            if verdict is not False:
                return {'state':'hold_ambiguous_completion'}
            if verify_generation(after) is not True:
                return {'state':'hold_generation_changed'}
            return {'state':'eligible_single_append','path':path,'predecessor':old,'target':new,
                    'canonical_generation':after,'remaining_after_selected':len(order)-i-1}
        return {'state':'all_independently_verified','canonical_generation':after}
    except (Hold,ValueError,TypeError,KeyError,OSError,RuntimeError):
        return {'state':'hold_sequence_input'}
