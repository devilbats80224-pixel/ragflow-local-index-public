"""Read-only preparation for one independently attested owner append."""
from .append_facade import ID, SHA
from .increment import plan
from .sequence import digest

def bind(*,bound,current,graph,target,legacy,reader,relay,selected,attest):
    """Return no invocation unless the full active graph and writer lease agree.

    The owner-local attestor must bind the actual separate, local relay session
    and read-only identity, not merely echo the proposed fingerprints.
    """
    try:
        if not all(type(x) is str and ID.fullmatch(x) for x in (target,legacy)) or target==legacy:
            return None
        if not all(type(x) is str and SHA.fullmatch(x) for x in (reader,relay)) or reader==relay:
            return None
        p=plan(bound,current)
        if p['disposition']!='stage_only' or len(p['stage'])!=1:
            return None
        path,new=p['stage'][0]
        if type(graph) is not dict or graph.keys()!=bound.keys() or path not in bound:
            return None
        ids=tuple(graph.values())
        if any(type(i) is not str or not ID.fullmatch(i) for i in ids) or len(ids)!=len(set(ids)):
            return None
        after=digest(current)
        expected={'state':'eligible_single_append','path':path,'predecessor':bound[path],
                  'target':new,'canonical_generation':after,'remaining_after_selected':0}
        if type(selected) is not dict or selected!=expected:
            return None
        before=digest(bound)
        if attest(target,reader,relay,before,after,digest(graph),path,graph[path],new) is not True:
            return None
        return {'dataset':target,'path':path,'old_id':graph[path],'old_sha':bound[path],
                'new_sha':new,'generation':after,'write_relay':relay,'switch':False}
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        return None
