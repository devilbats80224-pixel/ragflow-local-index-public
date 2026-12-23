"""Uninstalled owner orchestration; trusted callbacks supplied by local controller."""
from .sequence import digest

def run_once(gate, *, sealed, approved, claim, load_step, complete):
    """A claim must be durable, exclusive and minted independently by owner."""
    held={'status':'hold_maintenance','completed':0,'switch':False}
    try:
        final=sealed['final']; before=sealed['before']; events=tuple(sealed['events'])
        changed={p for p in before if before[p]!=final.get(p)}
        if (set(before)!=set(final) or len(events)!=8 or len(changed)!=8 or
            {p for p,_,_ in events}!=changed or
            any((before[p],final[p])!=(old,new) for p,old,new in events)):
            return held
        transaction=(digest(before),digest(final),events)
        if approved(transaction) is not True:
            return held
        with claim(transaction) as permit:
            if permit is None or permit.valid(transaction) is not True:
                return held
            for index,event in enumerate(events):
                # Existing authenticated receipt before looking up the next step.
                state=complete(transaction,index,event)
                if state is True:
                    held['completed']+=1
                    continue
                if state is not False or permit.valid(transaction) is not True:
                    return held
                args=load_step(transaction,index,event)
                if args.get('bound')!=before or args.get('final')!=final:
                    return held
                if gate.advance(**args)!={'status':'verified_candidate_no_switch','switch':False}:
                    return held
                if permit.valid(transaction) is not True or complete(transaction,index,event) is not True:
                    return held
                held['completed']+=1
        return held|{'status':'verified_candidate_no_switch'}
    except (AttributeError,TypeError,ValueError,KeyError,RuntimeError,OSError):
        return held
