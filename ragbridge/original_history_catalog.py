"""Expose the original registered projection's already-rebuilt catalog.

The original source stays byte-exact. The only reviewed source adaptation is
its return value, using the existing single-anchor pinned repair mechanism.
No alternative journal replay, native call, write, token or authorization.
The returned metadata continues to say native_verified=False.
"""
from pathlib import Path
import hashlib
from .frozen_incumbent import compile_pinned_repair

PROJECTION_SHA='532ddbc1ddd5fed768b50ef6654fdeb96d62f8536ccc45d8ea93a17a4fc1fb4f'
CATALOG_SOURCE_SHA='bdc9f82748a6561ecfaaeb569fd9562840a4ab6bb45027e1ff2eea69987718c9'
RETURN="    return {'quarantined':held,'active':catalog.graph(),'active_graph_sha':catalog.digest(),'generation':catalog.generation,'archive':catalog.archive.copy(),'pending_events':tuple(e.key for e in pending),'native_verified':False}"
WITH_CATALOG=RETURN[:-1]+",'_rebuilt_catalog':catalog}"


def original_structural_catalog(source,dataset,original,root):
    """Recover exact original lineage and materialized catalog, still unverified native."""
    import internal_event_catalog as original_catalog
    path=Path(original_catalog.__file__)
    if path.resolve()!=path or hashlib.sha256(path.read_bytes()).hexdigest()!=CATALOG_SOURCE_SHA:
        raise ValueError('original catalog source pin held')
    code,_,_=compile_pinned_repair(source,PROJECTION_SHA,[(RETURN,WITH_CATALOG)],'original_registered_catalog_return_only')
    namespace={'__name__':'_reviewed_original_structural_catalog'}
    exec(code,namespace)
    checked_root=namespace['journal_root'](root)
    if checked_root is None:raise ValueError('original active journal absent')
    result=namespace['structural_projection'](dataset,original,checked_root)
    catalog=result.pop('_rebuilt_catalog')
    if type(catalog) is not original_catalog.EventCatalog or catalog.dataset!=dataset or catalog.original!=original or result['native_verified'] is not False or catalog.graph()!=result['active'] or catalog.archive!=result['archive'] or catalog.generation!=result['generation'] or catalog.digest()!=result['active_graph_sha']:
        raise ValueError('original catalog projection held')
    return result,catalog
