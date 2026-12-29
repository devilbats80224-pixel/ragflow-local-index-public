"""Pure durable registered-reader projection; not native proof or authorization.
The live owner independently verifies the native archive before publishing this graph."""
from ragbridge.owner_event_lifecycle import EventJournal
from internal_event_catalog import EventCatalog,h,pack,need

def journal_root(path):
    """Genuine absence only under an exact owner-private parent; no symlink traversal."""
    import os,stat
    from pathlib import Path
    need(isinstance(path,Path) and path.is_absolute() and path.parent.resolve()==path.parent)
    parent=path.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid() and stat.S_IMODE(parent.st_mode)==0o700)
    try:entry=path.lstat()
    except FileNotFoundError:
        need(not os.path.lexists(path))
        return None
    need(stat.S_ISDIR(entry.st_mode) and entry.st_uid==os.getuid() and stat.S_IMODE(entry.st_mode)==0o700 and path.resolve()==path)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        observed=os.fstat(fd);end=path.lstat()
        pin=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode)
        need(pin(entry)==pin(observed)==pin(end))
    finally:os.close(fd)
    return path

def structural_projection(dataset,original,root):
    catalog=EventCatalog(dataset,original);complete=[];pending=[];quarantined=[]
    events=() if root is None else EventJournal.discover(root)
    for e in events:
        need(e.dataset==dataset and e.path in original)
        j=EventJournal(root,e)
        if j.maybe('terminal_repair_promoted') is not None:
            need(j.maybe('complete') is None);complete.append((e,j))
        elif j.maybe('parse_retry_quarantined') is not None:
            from ragbridge.owner_failed_parse_retry import terminal_retry_quarantine_receipt
            quarantined.append((e,terminal_retry_quarantine_receipt(j)))
            if j.maybe('terminal_repair_failed') is not None:
                from ragbridge.owner_terminal_repair import repair_failed_receipt
                repair_failed_receipt(j)
            elif j.maybe('terminal_repair_issued') is not None:pending.append(e)
        elif j.maybe('complete') is None:pending.append(e)
        else:complete.append((e,j))
    while complete:
        def previous(j):
            return j.read('terminal_repair_promoted')['value']['proof']['generation'] if j.maybe('terminal_repair_promoted') else j.read('complete')['value']['candidate']['previous_generation']
        choices=[(e,j) for e,j in complete if previous(j)==catalog.generation]
        need(len(choices)==1)
        e,j=choices[0]
        if j.maybe('terminal_repair_promoted'):
            from ragbridge.owner_terminal_repair import reconstruct_repair
            c=j.read('terminal_repair_completed')['value']['native'];doc=c['document']
            need(doc not in catalog.archive and (e.path,e.new_sha) not in catalog.versions)
            archive=catalog.archive|{doc:e.new_sha}
            def structural(e,g,p):
                need(h(pack(archive))==p['archive_sha'] and h(pack({k:x['sha256'] for k,x in g.items()}))==p['citation_sha'] and h(pack({k:x for k,x in p.items() if k!='proof_sha'}))==p['proof_sha'])
                return p['proof_sha']
            result=reconstruct_repair(j,catalog.graph(),generation=catalog.generation,verify_native=lambda e,z:z['proof_sha'],verify_graph_citation_archive=structural)
            catalog.active=result['graph'];catalog.archive=archive;catalog.versions[(e.path,e.new_sha)]=doc;catalog.generation=result['generation'];catalog.chain.append(e.key)
        else:catalog.rebuild([(e,j)],native_verify=lambda e,z:z['proof_sha'],citation_verify=lambda graph,digest:h(pack({p:x['sha256'] for p,x in graph.items()}))==digest,archive_verify=lambda a:h(pack(a)))
        complete.remove((e,j))
    held={}
    for e,q in quarantined:
        f=q['value']['failure'];doc=f['document'];need(doc not in held and doc not in catalog.archive and catalog.graph()[e.path]=={'id':e.old_id,'sha256':e.old_sha});held[doc]=e.new_sha
    return {'quarantined':held,'active':catalog.graph(),'active_graph_sha':catalog.digest(),'generation':catalog.generation,'archive':catalog.archive.copy(),'pending_events':tuple(e.key for e in pending),'native_verified':False}

def assert_owner_response(data,projection):
    need(type(data) is dict and data.get('indexed_current_notes')==22 and data.get('active_graph_sha')==projection['active_graph_sha'])
    graph=projection['active'];known={p:x['sha256'] for p,x in graph.items()}
    need(all(type(z) is dict and z.get('sha256') in known.values() for z in data['results']))
    return True
