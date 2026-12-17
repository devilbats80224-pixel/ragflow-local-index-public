"""Same-owner one-event coordinator: durable intent, native readback, no switch."""
from pathlib import Path
import hashlib
import os

from . import active_citation, increment, writer
from .append_facade import ID
from .owner_transport import LocalStock


def advance(directory, bound, current, *, account_uid, dataset, old_id, question,
            load_source, authorization, connect, indexed_citation, catalog,
            retrieve, original):
    """Calls trusted owner-local adapters; no configuration, token or route changes.

    catalog must independently load the approved full before/after sets after
    native append. The only writable state is the supplied private append journal.
    """
    def result(status):return {'status':status,'switch':False}
    if type(account_uid) is not int or account_uid!=os.getuid() or account_uid!=os.geteuid():
        return result('hold_owner')
    if type(dataset) is not str or not ID.fullmatch(dataset):
        return result('hold_dataset')
    try:
        changes=increment.plan(bound,current)
        if changes['disposition']!='stage_only':
            return result(changes['disposition'])
        if len(changes['stage'])!=1:
            return result('hold_one_source_only')
        path,sha=changes['stage'][0]
        if path not in bound or type(old_id) is not str or not ID.fullmatch(old_id):
            return result('hold_unverified_predecessor')
        if type(question) is not str or not 2<=len(question.strip())<=400:
            return result('hold_no_independent_query')
        if not isinstance(directory,Path) or not directory.is_absolute():
            return result('hold_journal')
        prior=original(dataset,old_id)
        if type(prior) is not bytes or not 0<len(prior)<=1048576 or hashlib.sha256(prior).hexdigest()!=bound[path]:
            return result('hold_unverified_predecessor')
        name='sealed-increment-'+hashlib.sha256(path.encode()+b'\0'+sha.encode()).hexdigest()+'.md'
        native=LocalStock(dataset,80,name,sha,authorization,connect,indexed_citation,same_container=True)
        staged=writer.advance(directory,bound,current,load_source,native,dataset=dataset)
        if staged['status']!='stage_only' or len(staged['staged'])!=1:
            return result(staged['status'])
        phase=staged['staged'][0]['status']
        if phase!='verified_stage':return result(phase)
        hits=native.find_exact(name)
        if len(hits)!=1:return result('hold_native_identity')
        new=hits[0]
        if not active_citation.verify(dataset,question,old_id,new,bound[path],sha,
                                     load_active=catalog,retrieve=retrieve,original=original):
            return result('hold_active_citation')
        return result('verified_candidate_no_switch')
    except (OSError,ValueError,TypeError,KeyError,RuntimeError):
        return result('hold_native_or_binding')
