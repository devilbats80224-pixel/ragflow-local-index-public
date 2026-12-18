"""Read-only daily delta comparison against independently observed formal lineage."""
from .append_facade import ID,SHA
from .increment import plan

def compare(pinned,observed,current):
    """Only accepts owner, launcher SHA and native graph from an external readback.

    The caller supplies independently authenticated formal observations. This
    comparator does not load source bodies, write a baseline, or invoke a writer.
    """
    try:
        keys={'owner','command_sha','dataset','graph'}
        if (type(pinned) is not dict or type(observed) is not dict or
                set(pinned)!=keys or observed!=pinned):
            return {'state':'hold_stale_baseline'}
        if (type(pinned['owner']) is not int or pinned['owner']<1 or
                not SHA.fullmatch(pinned['command_sha']) or not ID.fullmatch(pinned['dataset'])):
            return {'state':'hold_stale_baseline'}
        graph=pinned['graph']
        if type(graph) is not dict or not graph:
            return {'state':'hold_stale_baseline'}
        ids=set(); before={}
        for name,row in graph.items():
            if type(row) is not dict or set(row)!={'id','sha256'}:
                return {'state':'hold_stale_baseline'}
            doc=row['id']
            if not ID.fullmatch(doc) or doc in ids or not SHA.fullmatch(row['sha256']):
                return {'state':'hold_stale_baseline'}
            ids.add(doc);before[name]=row['sha256']
        if type(current) is not dict or current.keys()!=before.keys():
            return {'state':'hold_source_membership'}
        delta=plan(before,current)
        count=len(delta['stage'])
        return {'state':'real_delta' if count else 'no_change','pending':count}
    except (TypeError,ValueError,KeyError):
        return {'state':'hold_stale_baseline'}
