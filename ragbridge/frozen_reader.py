"""Verify an owner-local immutable reader generation, without reading live sources."""
import hashlib
import json
from pathlib import PurePosixPath

from .generation import Hold, ID, SHA, verify

_LIMIT = 1 << 20


def _manifest(value):
    if type(value) is not dict or not 1 <= len(value) <= 256:
        raise Hold('manifest shape')
    result = {}
    for path, row in value.items():
        if type(path) is not str:
            raise Hold('source path')
        rel = PurePosixPath(path)
        if rel.is_absolute() or str(rel) != path or '..' in rel.parts or rel.suffix != '.md':
            raise Hold('source path')
        if type(row) is not dict or set(row) != {'document', 'digest'}:
            raise Hold('document binding')
        doc, digest = row['document'], row['digest']
        if (type(doc) is not str or not ID.fullmatch(doc) or doc in result
                or type(digest) is not str or not SHA.fullmatch(digest)):
            raise Hold('document binding')
        result[doc] = (path, digest)
    return result


def _unique(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise Hold('duplicate manifest field')
    return obj


def bind(seal, expected_sha, *, target_dataset, read_catalog, read_original):
    """Bind an independently pinned seal to actual owner-local readback.

    read_catalog(dataset) must return the complete authenticated native mapping
    of COMPLETED, nonempty indexed documents and must reject unready entries.
    read_original(dataset, document) reads exact bytes from the same pinned
    cohort. These adapters, the supplied pin and owner transport are trusted
    caller dependencies; this component neither writes nor accepts a source root.
    """
    if (type(seal) is not bytes or not 1 <= len(seal) <= _LIMIT
            or type(expected_sha) is not str or hashlib.sha256(seal).hexdigest() != expected_sha):
        raise Hold('frozen seal digest')
    try:
        obj = json.loads(seal, object_pairs_hook=_unique)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise Hold('invalid frozen seal') from exc
    if (type(obj) is not dict or set(obj) != {'dataset', 'previous', 'active', 'sources'}
            or type(target_dataset) is not str or not ID.fullmatch(target_dataset)
            or obj['dataset'] != target_dataset):
        raise Hold('frozen dataset binding')
    previous, active, sources = obj['previous'], obj['active'], obj['sources']
    active_ids = _manifest(active)
    prev_ids = {} if previous is None else _manifest(previous)
    expected = prev_ids | active_ids
    if any(expected[doc] != entry for doc, entry in prev_ids.items()):
        raise Hold('native identity rebound')
    if sources != {p: h for p, h in active_ids.values()}:
        raise Hold('frozen source lineage')
    observed = read_catalog(target_dataset)
    expected_catalog = {doc: digest for doc, (_, digest) in expected.items()}
    if type(observed) is not dict or observed != expected_catalog:
        raise Hold('native exact catalog')
    if previous is not None:
        verify(previous, active, sources, observed)
    originals = {}
    for doc, (path, digest) in expected.items():
        b = read_original(target_dataset, doc)
        if (type(b) is not bytes or not 1 <= len(b) <= _LIMIT
                or hashlib.sha256(b).hexdigest() != digest):
            raise Hold('native original digest')
        if doc in active_ids:
            originals[doc] = (path, digest, b)
    if read_catalog(target_dataset) != expected_catalog:
        raise Hold('native catalog changed during verification')

    def snapshot():
        """Pin the exact cohort at query boundaries; no live Obsidian access."""
        current = read_catalog(target_dataset)
        if type(current) is not dict or current != expected_catalog:
            raise Hold('frozen cohort drift')
        return (expected_sha, target_dataset), {'dataset_id': target_dataset}, originals.copy()

    return snapshot
