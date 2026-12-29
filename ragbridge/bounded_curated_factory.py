"""Review and construct the exact original curated scheduler under bounded scope.

Scope review is never an authentication or live rollback receipt. The normal
live entry admits only the new native one-shot authority and an independent
actual rollback provider. The existing read-only owner remains unchanged.
The isolated native CI imports the private construction seam with its own
strictly synthetic, already-authenticated original stock transport.
"""
import hashlib
import json
import re

class ScopeHold(ValueError):
    pass

HEX32 = re.compile(r'[0-9a-f]{32}\Z')
HEX64 = re.compile(r'[0-9a-f]{64}\Z')
OPERATIONS = ['read','add_exact_revision','parse_exact_revision','activate_verified_revision']
DENIED = ['delete','overwrite','new_dataset','new_account','new_key','new_listener','new_service','outside_curated_scope']


def need(ok):
    if not ok:
        raise ScopeHold('bounded curated owner held')


def stable_sha(obj):
    return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()).hexdigest()


def valid_graph(graph):
    need(type(graph) is dict and len(graph)==22)
    ids=[]
    for path,row in graph.items():
        need(type(path) is str and path.endswith('.md') and not path.startswith('/') and '..' not in path.split('/') and '\0' not in path)
        need(type(row) is dict and set(row)=={'id','sha256'} and HEX32.fullmatch(row['id']) and HEX64.fullmatch(row['sha256']))
        ids.append(row['id'])
    need(len(set(ids))==22)


def reviewed_scope(dataset, principal, original, active, archive, historical, standing_policy):
    """Describe exact proposed scope; this does not sign, grant or persist it."""
    need(type(dataset) is str and HEX32.fullmatch(dataset) and type(principal) is dict and principal.get('dataset')==dataset)
    valid_graph(original);valid_graph(active);need(set(original)==set(active))
    need(type(archive) is dict and len(archive)>=22 and all(type(k) is str and HEX32.fullmatch(k) and type(v) is str and HEX64.fullmatch(v) for k,v in archive.items()))
    need(all(archive.get(row['id'])==row['sha256'] for graph in (original,active) for row in graph.values()))
    need(type(historical) is frozenset and len(historical)==8 and all(type(x) is tuple and len(x)==2 and x[0] in original and type(x[1]) is str and HEX64.fullmatch(x[1]) for x in historical))
    need(type(standing_policy) is str and HEX64.fullmatch(standing_policy))
    return {'schema':1,'scope':'existing_curated_22_automatic_append','writer_enabled':True,'dataset':dataset,
            'principal_sha':stable_sha(principal),'original_graph_sha':stable_sha(original),'active_graph_sha':stable_sha(active),
            'curated_paths_sha':stable_sha(sorted(original)),'archive_sha':stable_sha(archive),'physical_count':len(archive),
            'historical_hold_sha':stable_sha(sorted(historical)),'standing_policy_sha':standing_policy,'interval_seconds':600,
            'operations':OPERATIONS.copy(),'deny':DENIED.copy(),'retain_originals':True,'per_item_permit':True,
            'native_readback_required':True,'historic_automatic_replay':False}


def verify_scope(scope, inputs):
    """Require exact fresh cold projection and hold on unresolved prior native work."""
    try:
        cold=inputs['cold_result'];archive=cold['catalog'].archive;active=cold['catalog'].graph();stats=cold['stats']
        need(cold['state']=='verified_readonly' and cold['active']==active and type(stats['physical_count']) is int and
             stats['physical_count']==len(archive)==stats['verified_archive_count'] and stats['active_count']==22 and
             stats['known_pending_count']==0 and stats['unknown_count']==0 and not cold.get('pending_event'))
        expected=reviewed_scope(inputs['dataset'],inputs['principal'],inputs['original_graph'],active,archive,inputs['prior_scope_events'],inputs['standing_policy'])
        need(type(scope) is dict and set(scope)==set(expected) and all(type(scope[k]) is type(v) and scope[k]==v for k,v in expected.items()))
        return True
    except (AttributeError,KeyError,TypeError,ValueError) as exc:
        raise ScopeHold('bounded curated scope/projection mismatch') from None


def _construct(scope, inputs):
    """Internal source construction, never a substitute for native authority.

    The original stock/relay/permit callbacks must already come from a verified
    owner; this seam has no external RPC, no credential access, no start action.
    """
    verify_scope(scope,inputs)
    from internal_event_owner_wiring import ExistingOwnerWiring
    native=ExistingOwnerWiring(**inputs)
    expected=scope['archive_sha']
    need(native.view.verify_archive(inputs['cold_result']['catalog'].archive,require_parsed=True)==expected)
    need(native.projection_receipt()['active_graph_sha']==scope['active_graph_sha'])
    return native


def bind_live(authority, independent_rollback, inputs):
    """Live factory gate. No default substitute for separately verified rollback.

    A valid OS approval alone cannot construct or arm the scheduler. An actual
    active handoff/fallback provider has to implement the independent interface.
    Until that provider exists the live wiring remains held, rather than using
    a synthetic proof, status flag, prior receipt or caller boolean.
    """
    from .mac_curated_authority import MacBoundedCuratedOwner
    need(type(authority) is MacBoundedCuratedOwner and authority.current())
    from .curated_rehearsal_provider import MacStandbyRehearsal
    need(type(independent_rollback) is MacStandbyRehearsal and independent_rollback.authority is authority and independent_rollback.current())
    # Source construction performs actual native archive proof before any owner
    # scheduler may be returned. It does not publish or run that scheduler.
    native=_construct(authority.plan['curated_scope'],inputs)
    need(authority.current() and independent_rollback.current())
    return native
