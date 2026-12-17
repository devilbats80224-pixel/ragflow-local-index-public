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


def verify(old, target, sources, observed):
    """Return the proposed generation fingerprint, or refuse strict preservation failures."""
    if any(type(x) is not dict for x in (old,target,sources,observed)) or not 1<=len(old)<=len(target)<=256:
        raise Hold('manifest shape')
    if not old.keys()<=target.keys() or target.keys()!=sources.keys():
        raise Hold('source membership')
    def flatten(manifest):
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
    previous,current=flatten(old),flatten(target)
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
