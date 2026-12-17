"""Authenticate reviewed processing order for a single canonical transaction."""

import hashlib
import json
import re

from .increment import Hold, plan
from .sequence import digest

_GIT = re.compile(r'[a-f0-9]{40}|[a-f0-9]{64}')


def _unique(items):
    output = {}
    for key, value in items:
        if key in output:
            raise ValueError('duplicate receipt field')
        output[key] = value
    return output


def attest_transaction(bound, current, plan_bytes, receipt_bytes, verify_seal):
    """Return a complete order only when independently authenticated.

    verify_seal checks an owner-local trusted envelope, including exact full
    before/after digests, merged and source Git revisions, and both raw file
    hashes. Caller must not derive trust merely from these same input files.
    The resulting order is execution order, not historical event chronology.
    """
    try:
        if type(plan_bytes) is not bytes or type(receipt_bytes) is not bytes:
            return None
        changes = plan(bound, current)
        expected = dict(changes['stage'])
        if changes['disposition'] != 'stage_only' or not expected.keys() <= bound.keys():
            return None
        planned = json.loads(plan_bytes, object_pairs_hook=_unique)
        receipt = json.loads(receipt_bytes, object_pairs_hook=_unique)
        if type(planned) is not dict or type(receipt) is not dict:
            return None
        merged, head, notes = receipt['merged'], receipt['exact_head'], receipt['notes']
        if any(type(x) is not str or not _GIT.fullmatch(x) for x in (merged, head)):
            return None
        if type(notes) is not dict or tuple(planned) != tuple(notes) or planned.keys() != expected.keys():
            return None
        order = []
        for path, cols in planned.items():
            pair = {'before': bound[path], 'after': expected[path]}
            if (type(cols) is not dict or any(cols.get(k) != v for k, v in pair.items())
                    or notes[path] != pair):
                return None
            order.append((path, pair['before'], pair['after']))
        pins = (digest(bound), digest(current), merged, head,
                hashlib.sha256(plan_bytes).hexdigest(),
                hashlib.sha256(receipt_bytes).hexdigest())
        return tuple(order) if verify_seal(*pins) is True else None
    except (Hold, ValueError, TypeError, KeyError, OSError, RuntimeError, RecursionError):
        return None
