"""Install candidate: bind the owner journal and reviewed formal model gate."""
from .owner_maintenance_install import maintain

def perform(raw, *, uid, dataset, runtime, relay, reader, claim_dir, journal,
            owner_manifest, observe_binding, read_only_receipt, scope,
            embedding_gate, issue_source_lease, run_once, verify_final, successor_catalog):
    """Only the existing trusted owner process may supply these callbacks.

    No transport/CLI is constructed here. scope returns exact sealed membership,
    authenticated event order and a read-only receipt lookup.
    """
    import hashlib,json,os
    def digest(x):return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    from contextlib import nullcontext
    if uid!=os.getuid() or uid!=os.geteuid() or reader==relay:
        return 'hold_owner'
    m=json.loads(raw)
    if (m.get('dataset'),m.get('runtime'),m.get('relay'),m.get('reader'))!=(dataset,runtime,relay,reader):
        return 'hold_wrong_target'
    def run(_,active):
        bound,final,graph,order,receipt,step_data=scope(raw)
        order=tuple(order)
        if (len(bound)!=22 or set(graph)!=set(bound) or len(set(graph.values()))!=22 or
            (digest(bound),digest(final),digest(graph))!=(m['before'],m['final'],m['graph']) or
            [dict(path=path,old_id=graph[path],old_sha=old,new_sha=new)
             for path,old,new in order]!=m['sources']):
            return 'hold_wrong_manifest'
        identity=(digest(bound),digest(final),order)
        def verify_canonical(generation):
            return generation==m['final'] and verify_final(generation) is True and active()
        if not verify_canonical(m['final']):return 'hold_wrong_manifest'
        def load(tx,i,event):
            if tx!=identity or not verify_canonical(m['final']):raise ValueError('stale generation')
            expected=dict(graph); seen=set(graph.values()); next_hashes=dict(bound)
            for j,(path,old,new) in enumerate(order[:i]):
                x=successor_catalog(tx,j,(path,old,new))
                if (type(x) is not dict or set(x)!={'old_id','old_sha','new_id','new_sha'}
                    or (x['old_id'],x['old_sha'],x['new_sha'])!=(graph[path],old,new)
                    or type(x['new_id']) is not str or len(x['new_id'])!=32 or x['new_id'] in seen
                    or any(ch not in '0123456789abcdef' for ch in x['new_id'])):
                    raise ValueError('previous native successor scope failed')
                seen.add(x['new_id']);expected[path]=x['new_id'];next_hashes[path]=new
            a=step_data(tx,i,event)
            if (a.get('graph')!=expected or a.get('active')!=next_hashes or
                    set(a)!={'graph','active','question'}):
                raise ValueError('unexpected provider controls')
            return a|dict(dataset=dataset,instance=runtime,reader=reader,relay=relay,
                account_uid=uid,directory=journal,bound=bound,final=final,
                attest_events=lambda *_:tuple(order),verify_completion=lambda _b,_f,p,o,n:receipt(tx,order.index((p,o,n)),(p,o,n)),
                capability=issue_source_lease,verify_final=verify_canonical)
        class ScopedGate:
            def advance(self,**a):
                if not active():return {'status':'hold_owner_append','switch':False}
                return embedding_gate.advance(**a)
        return run_once(ScopedGate(),sealed={'before':bound,'final':final,'events':order},
            approved=lambda tx:tx==identity and active(),claim=lambda tx:nullcontext(ScopedGatePermit(identity,active)),
            load_step=load,complete=receipt)
    return maintain(raw,authenticate=owner_manifest,live=observe_binding,directory=claim_dir,
                    gate=lambda *_:nullcontext(),handle=run,observe=read_only_receipt)

class ScopedGatePermit:
    def __init__(self,binding,live):self.binding,self.live=binding,live
    def valid(self,observed):return observed==self.binding and self.live()
