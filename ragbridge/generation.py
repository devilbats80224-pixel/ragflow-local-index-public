"""Validate additive generations from independently authenticated stay-local originals.

The caller must obtain observed documents with a pinned native adapter; this verifier
never issues API requests or changes the active selector. Pass its verified proof to
the separately pinned, rollback-capable host supervisor, not to a legacy writer.
"""
import hashlib
import json
import re
from pathlib import PurePosixPath

ID=re.compile('[0-9a-f]{32}')
SHA=re.compile('[0-9a-f]{64}')


class Hold(ValueError):
    pass

def _flatten(manifest):
    if type(manifest) is not dict or not 1<=len(manifest)<=256:
        raise Hold('manifest shape')
    out={}
    for path,row in manifest.items():
        if type(path) is not str:
            raise Hold('path')
        p=PurePosixPath(path)
        if p.is_absolute() or str(p)!=path or '..' in p.parts or not path.endswith('.md'):
            raise Hold('path')
        if type(row) is not dict or set(row)!={'document','digest'}:
            raise Hold('document shape')
        id,digest=row['document'],row['digest']
        if type(id) is not str or not ID.fullmatch(id) or id in out or type(digest) is not str or not SHA.fullmatch(digest):
            raise Hold('document scope')
        out[id]=digest
    return out


def reader_documents(active, retained, observed, parsed):
    """Project a same-dataset active allowlist from independently pinned inputs.

    The caller attests both manifests and fetches all actual original-byte digests
    and IDs with completed ingestion and nonempty chunks from the same local
    dataset. `retained` is the other authorized manifest (partially parsed staged
    revision before promotion, or rollback revision after promotion). It is not
    derived from whatever documents happen to be stored. Never retrieve without
    the returned nonempty allowlist. This function does not switch the selector.
    """
    current,other=_flatten(active),_flatten(retained)
    if any(current[k]!=other[k] for k in current.keys() & other.keys()):
        raise Hold('conflicting pinned original')
    expected=other|current
    if type(observed) is not dict or observed!=expected:
        raise Hold('native exact old/new original readback')
    if type(parsed) not in (set,frozenset) or not current.keys()<=parsed<=expected.keys():
        raise Hold('active documents not fully indexed')
    return tuple(sorted(current))


def verify(old, target, sources, observed):
    """Return the proposed generation fingerprint, or refuse strict preservation failures."""
    if any(type(x) is not dict for x in (old,target,sources,observed)) or not 1<=len(old)<=len(target)<=256:
        raise Hold('manifest shape')
    if not old.keys()<=target.keys() or target.keys()!=sources.keys():
        raise Hold('source membership')
    previous,current=_flatten(old),_flatten(target)
    union=previous|current
    if union!=observed or any(union[k]!=v for k,v in previous.items()):
        raise Hold('native exact old/new original readback')
    genuine=False
    for path,row in target.items():
        if row['digest']!=sources[path]:
            raise Hold('source generation changed during staging')
        prior=old.get(path)
        if prior and row['digest']==prior['digest']:
            if row!=prior:raise Hold('unchanged source replaced')
        else:
            if row['document'] in previous:raise Hold('existing native document reused')
            genuine=True
    if not genuine:raise Hold('no change to activate')
    return hashlib.sha256(json.dumps(target,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def read_native_projection(active, retained, list_documents, download_original):
    """Read one stable existing private catalog through authenticated GET adapters.

    The caller pins both manifests and binds the callbacks to the same authorized
    dataset. The adapter must return a complete catalog, not a partial API page.
    Originals never leave this process. No API calls are made for unknown IDs.
    """
    active_ids,retained_ids=_flatten(active),_flatten(retained)
    if any(active_ids[k]!=retained_ids[k] for k in active_ids.keys() & retained_ids.keys()):
        raise Hold('conflicting pinned original')
    expected=retained_ids|active_ids

    def inventory():
        rows=list_documents()
        if type(rows) is not list or len(rows)!=len(expected):
            raise Hold('native catalog membership')
        observed={}
        for row in rows:
            if type(row) is not dict:
                raise Hold('native catalog row')
            doc,status,count=row.get('id'),row.get('ingestion_status'),row.get('chunk_count')
            if (type(doc) is not str or doc not in expected or doc in observed
                    or type(status) is not str or type(count) is not int or count<0):
                raise Hold('native catalog row')
            observed[doc]=status,count
        return observed

    before=inventory()
    digests={}
    for doc in sorted(expected):
        raw=download_original(doc)
        if type(raw) is not bytes or not 0<len(raw)<=1048576:
            raise Hold('native original format')
        digests[doc]=hashlib.sha256(raw).hexdigest()
    if inventory()!=before:
        raise Hold('native catalog changed while checking originals')
    ready={doc for doc,(status,count) in before.items() if status=='COMPLETED' and count>0}
    return reader_documents(active,retained,digests,ready)
