"""Read-only, caller-authenticated acceptance of an additive citation switch."""
import hashlib

from .append_facade import ID, SHA


def verify(dataset, query, old_id, new_id, old_sha, new_sha, *, load_active, retrieve, original):
    """Adapters must be independently pinned to the owner-private local dataset."""
    ids=(dataset,old_id,new_id)
    if any(type(x) is not str or not ID.fullmatch(x) for x in ids) or old_id==new_id:
        return False
    if any(type(x) is not str or not SHA.fullmatch(x) for x in (old_sha,new_sha)) or old_sha==new_sha:
        return False
    if type(query) is not str or not 2<=len(query.strip())<=400:
        return False
    try:
        def active():
            obj=load_active()
            if type(obj) is not dict or set(obj)!={'dataset','before','after'} or obj['dataset']!=dataset:
                raise ValueError('catalog binding')
            before,after=obj['before'],obj['after']
            if any(type(x) not in (tuple,list) or not 1<=len(x)<=256 or
                   any(type(i) is not str or not ID.fullmatch(i) for i in x) or len(set(x))!=len(x)
                   for x in (before,after)):
                raise ValueError('catalog identity')
            if old_id not in before or new_id in before or set(after)!=(set(before)-{old_id}|{new_id}):
                raise ValueError('not exact additive replacement')
            return tuple(before),tuple(after)
        before,after=active()
        for doc,sha in ((old_id,old_sha),(new_id,new_sha)):
            raw=original(dataset,doc)
            if type(raw) is not bytes or not 0<len(raw)<=1048576 or hashlib.sha256(raw).hexdigest()!=sha:
                return False
        for allowed,expected in ((before,old_id),(after,new_id)):
            hits=retrieve(dataset,allowed,query.strip())
            if type(hits) is not list or not 0<len(hits)<=64:
                return False
            refs=set()
            for hit in hits:
                if type(hit) is not dict or set(hit)!={'dataset','document','chunk'} or hit['dataset']!=dataset or hit['document'] not in allowed or type(hit['chunk']) is not str or not hit['chunk'] or len(hit['chunk'])>128 or hit['chunk'] in refs:
                    return False
                refs.add(hit['chunk'])
            if not any(hit['document']==expected for hit in hits):
                return False
        return active()==(before,after)
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        return False
