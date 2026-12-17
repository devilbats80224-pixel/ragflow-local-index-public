"""No-write planner for scoped append/check/promotion of a new generation."""
import hashlib,re
from pathlib import PurePosixPath
HEX=re.compile('[a-f0-9]{64}')
class Hold(ValueError):pass
def plan(bound, live_inputs):
    if type(bound) is not dict or type(live_inputs) is not dict or not len(bound):raise Hold('snapshot')
    if any(type(v) is not str or not HEX.fullmatch(v) for v in [*bound.values(),*live_inputs.values()]):raise Hold('digest')
    for p in set(bound)|set(live_inputs):
        z=PurePosixPath(p)
        if z.is_absolute() or str(z)!=p or any(t in ('.','..') for t in z.parts) or not p.endswith('.md'):raise Hold('path')
    latest=set(live_inputs); original=set(bound)
    same=sorted(p for p in latest&original if bound[p]==live_inputs[p])
    changed=sorted(p for p in latest&original if bound[p]!=live_inputs[p])
    new=sorted(latest-original); missing=sorted(original-latest)
    # Missing sources are explicit holds, never interpreted as deletion authority.
    return {'unchanged':same,'stage':[(p,live_inputs[p]) for p in sorted(new+changed)],
        'hold_stale_prior':sorted(changed+missing),'missing':missing,'delete':[],
        'disposition':'hold_missing' if missing else 'stage_only' if new or changed else 'no_change'}
