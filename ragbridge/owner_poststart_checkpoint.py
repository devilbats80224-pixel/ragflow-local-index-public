"""Readback-only checkpoints; trusted authenticated same-owner native view required.
No CLI, no writer, selector setter or repair operation.
"""
import hashlib,json,re

HEX32=re.compile(r'[a-f0-9]{32}\Z')
HEX64=re.compile(r'[a-f0-9]{64}\Z')

def need(ok):
    if not ok:raise ValueError('exact native original/eight checkpoint held')

def h(raw):return hashlib.sha256(raw).hexdigest()

def exact_original_catalog(pointer,scope,native):
    """Actual runtime/owner API adapter supplies only read-only current native evidence."""
    need(scope['original_count']==22 and scope['pending']==8 and len(scope['events'])==8 and len(pointer['source_members'])==22
         and pointer['graph_sha256']==scope['original_active_graph_sha256'])
    old={x['id']:(x['path'],x['sha256']) for x in pointer['source_members']}
    need(len(old)==22 and len({v[0] for v in old.values()})==22)
    need(native.owner_valid() is True and native.dataset()==scope['dataset'])
    rows=native.list_documents();need(native.owner_valid() is True)
    by={x['id']:x for x in rows};need(len(by)==len(rows) and set(old)<=set(by))
    for doc,(_,sha) in old.items():
        row=by[doc];need(row['ingestion_status']=='COMPLETED' and type(row['chunk_count']) is int and row['chunk_count']>0)
        need(h(native.original(doc))==sha and native.owner_valid() is True)
    return old,by

def cold_reader_ready(pointer,scope,native,*,publication,independent_query,expected_socket):
    """Old22 true external ordinary query, not pre-publish or synthetic proof."""
    need(publication['published'] is True and publication['native_originals']==22 and publication['write_enabled'] is False
         and publication['owner_only_unix'] is True and independent_query['socket']==expected_socket and
         independent_query['same_registered_command'] is True and independent_query['exact_native_citations']==2 and
         independent_query['query_only'] is True and independent_query['writes']==0)
    old,rows=exact_original_catalog(pointer,scope,native);need(set(old)==set(rows))
    return {'state':'verified_original22_readonly','originals':22,'pending_approved':8,'writer_enabled':False,'native_writes':0}

def approved_eight_readback(pointer,scope,native,durable_receipts,*,old_selector,current_selector):
    """Eight append+parse readback. Original documents remain byte-identical; no selector cutover."""
    old,rows=exact_original_catalog(pointer,scope,native)
    events={x['path']:x for x in scope['events']};need(len(events)==8 and len(durable_receipts)==8)
    new={}
    for r in durable_receipts:
        need(set(r)=={'path','old_id','old_sha','new_id','new_sha','parsed','verified','ambiguous'})
        path=r['path'];event=events.get(path);need(event is not None and path not in new)
        need(r['old_id']==event['old_native_id'] and r['old_sha']==event['old_sha256'] and old.get(r['old_id'])==(path,r['old_sha']))
        doc=r['new_id'];need(type(doc) is str and HEX32.fullmatch(doc) and doc not in old and doc not in new.values())
        need(r['new_sha']==event['new_reviewed_sha256'] and r['parsed'] is True and r['verified'] is True and r['ambiguous'] is False)
        row=rows.get(doc);need(row is not None and row['ingestion_status']=='COMPLETED' and type(row['chunk_count']) is int and row['chunk_count']>0)
        need(h(native.original(doc))==r['new_sha'] and native.owner_valid() is True)
        new[path]=doc
    need(set(new)==set(events) and set(rows)==set(old)|set(new.values()) and len(rows)==30)
    need(current_selector==old_selector and native.owner_valid() is True)
    return {'state':'verified_approved_eight_added_parsed_original22_retained','originals':22,'new':8,'stored':30,'selector_switched':False,'native_writes_this_check':0}


def verify_active_latest_22(pointer,scope,native,durable_receipts,*,active_graph,witnesses,selector_dataset):
    """Same dataset, physical 30 retained, logical newest 22 only, per-source actual query."""
    old,rows=exact_original_catalog(pointer,scope,native)
    expected={path:(doc,sha) for doc,(path,sha) in old.items()};events={e['path']:e for e in scope['events']}
    need(len(events)==8 and len(durable_receipts)==8 and len(witnesses)==22 and selector_dataset==scope['dataset'])
    changed=set();new_ids=set()
    for r in durable_receipts:
        path=r['path'];e=events.get(path);need(e is not None and path not in changed)
        need((r['old_id'],r['old_sha'])==expected[path] and (r['old_id'],r['old_sha'],r['new_sha'])==(e['old_native_id'],e['old_sha256'],e['new_reviewed_sha256']))
        doc=r['new_id'];need(HEX32.fullmatch(doc) and doc not in old and doc not in new_ids and r['parsed'] is True and r['verified'] is True and r['ambiguous'] is False)
        row=rows.get(doc);need(row is not None and row['ingestion_status']=='COMPLETED' and row['chunk_count']>0 and h(native.original(doc))==r['new_sha'])
        changed.add(path);new_ids.add(doc);expected[path]=(doc,r['new_sha'])
    need(changed==set(events) and len(rows)==30 and set(rows)==set(old)|new_ids and active_graph==expected and set(witnesses)==set(expected))
    allowed={doc for doc,_ in expected.values()};need(len(allowed)==22 and not (set(old)-allowed)&new_ids)
    checked_new=checked_unchanged=0
    for path,(doc,sha) in sorted(expected.items()):
        q=witnesses[path];need(type(q) is str and 2<=len(q)<=240 and q.isprintable() and native.owner_valid() is True)
        response=native.query(q,sorted(allowed))
        need(type(response) is dict and response.get('dataset')==selector_dataset and response.get('active_ids')==sorted(allowed))
        hits=response.get('hits');need(type(hits) is list and all(x.get('document_id') in allowed for x in hits) and any(x.get('document_id')==doc and x.get('sha256')==sha for x in hits) and native.owner_valid() is True)
        if path in changed:checked_new+=1
        else:checked_unchanged+=1
    need(checked_new==8 and checked_unchanged==14)
    return {'state':'verified_same_dataset_latest22','native_stored':30,'active_latest':22,'new_citations':checked_new,'unchanged_citations':checked_unchanged,'writer_enabled':False,'native_writes_this_check':0}
