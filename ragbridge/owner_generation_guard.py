"""Reusable owner-local exact generation guards. No deployment, secret or local path."""
import hashlib,json,re,os,secrets,base64
from pathlib import Path
HEX=re.compile("[a-f0-9]{64}");ID=re.compile("[a-f0-9]{32}")

def raw(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def h(b):return hashlib.sha256(b).hexdigest()
def need(x):
    if not x:raise ValueError("exact approved internal scope held")

def derive(graph,current,*,dataset,expected_graph,expected_current,expected_events):
    """Hash-only source derivation from old native and current canonical proofs."""
    need(ID.fullmatch(dataset) and len(graph)==len(current)==22 and set(graph)==set(current))
    need(len({v["id"] for v in graph.values()})==22 and all(set(v)=={"id","sha256"} and ID.fullmatch(v["id"]) and HEX.fullmatch(v["sha256"]) and HEX.fullmatch(current[k]) and not k.startswith("/") and ".." not in k.split("/") for k,v in graph.items()))
    need(h(raw(graph))==expected_graph and h(raw(current))==expected_current)
    events=[{"path":p,"path_sha256":h(p.encode()),"old_native_id":graph[p]["id"],"old_sha256":graph[p]["sha256"],"new_reviewed_sha256":sha} for p,sha in sorted(current.items()) if sha!=graph[p]["sha256"]]
    need(len(events)==8 and h(raw(events))==expected_events)
    need(len({e["new_reviewed_sha256"] for e in events})==8)
    return {"dataset":dataset,"original_graph":expected_graph,"current_digest":expected_current,"events_sha":expected_events,"events":events}

def validate_owner_receipt(receipt,scope,observed,*,approved,approval,now):
    """No self-authorization: compare independently observed current owner, scope and exact approvals."""
    need(set(receipt)=={"schema","scope_sha","approvals","dataset","original_graph","current_digest","events_sha","boot","pid","socket","registered_proof","native_instance","account","tenant","expires","rollback","nonce"})
    need(receipt["schema"]==1 and type(approved) is tuple and len(approved)==3 and receipt["scope_sha"]==approved[2] and receipt["approvals"]==list(approved[:2]) and approval(*approved,scope["events_sha"]) is True)
    need(all(receipt[k]==scope[k] for k in ("dataset","original_graph","current_digest","events_sha")))
    need(all(receipt[k]==observed[k] for k in ("boot","pid","socket","registered_proof","native_instance","account","tenant","rollback")))
    need(ID.fullmatch(receipt["account"]) and ID.fullmatch(receipt["tenant"]) and all(HEX.fullmatch(receipt[k]) for k in ("boot","registered_proof","native_instance","rollback","nonce")))
    need(type(receipt["pid"]) is int and receipt["pid"]>1 and type(receipt["socket"]) is list and len(receipt["socket"])==2 and all(type(v) is int and v>0 for v in receipt["socket"]))
    need(observed["owner"] is True and observed["permission"]=="me" and observed["dataset"]==scope["dataset"] and observed["original22"] is True and observed["writer"] is False and observed["pending"]==0 and observed["existing_credential"] is True and observed["rollback_verified"] is True)
    need(type(now) is int and type(receipt["expires"]) is int and now<receipt["expires"]<=now+900)
    return h(raw(receipt))

class NativeWriteBoundary:
    """Reject every operation before existing scoped native closure sees it."""
    def __init__(self,scope,owner_live,mounted):
        need(callable(owner_live) and len(scope["events"])==8)
        self.dataset=scope["dataset"];self.events={x["path"]:x for x in scope["events"]};self.live=owner_live;self.mounted=mounted;self.provider=None
    def attach(self,provider):
        need(self.provider is None and self.live() is True and provider.dataset==self.dataset and provider.transport.dataset==self.dataset)
        self.provider=provider
    def detach(self):
        self.provider=None
    def check(self,which,path,method,body,ctype,docs,permit):
        try:
            p=self.provider;need(p is not None and self.live() is True and self.mounted.writer_permitted(permit) is True and callable(permit) and permit() is True)
            t=p.transport;b=t.binding;j=t.job
            need(type(b) is dict and type(j) is tuple and len(j)==2 and p.verify_source_lease(b) is True and b["path"] in self.events)
            e=self.events[b["path"]]
            need((b["dataset"],b["old_id"],b["old_source"],b["source"])==(self.dataset,e["old_native_id"],e["old_sha256"],e["new_reviewed_sha256"]))
            claim,doc=j;need(claim["kind"]==which and claim["source"]==b["source"] and method=="POST")
            prefix="/api/v1/datasets/"+self.dataset
            if which=="upload":
                need(doc is None and not docs and path==prefix+"/documents" and isinstance(body,str))
                match=re.fullmatch("multipart/form-data; boundary=([A-Za-z0-9]{20,70})",ctype);need(match is not None)
                boundary=match[1];source=t.source
                need(type(source) is bytes and h(source)==b["source"])
                name="sealed-increment-"+h(b["path"].encode()+b"\0"+b["source"].encode())+".md"
                expected=(f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+source+f'\r\n--{boundary}--\r\n'.encode())
                need(base64.b64decode(body,validate=True)==expected)
            elif which=="parse":
                need(re.fullmatch("[a-f0-9]{32}",doc) and doc!=e["old_native_id"] and tuple(docs)==(doc,) and path==prefix+"/chunks" and ctype=="application/json" and body=={"document_ids":[doc]})
                need(t.complete[(b["source"],"upload")][0]==doc)
            else:return False
            return self.live() is True and permit() is True and p.verify_source_lease(b) is True
        except (ValueError,KeyError,TypeError,AttributeError):return False

def native_attested_citations(graph,witnesses,call):
    """Actual published native witnesses, not possibly newer canonical content."""
    need(type(witnesses) is list and len(witnesses)==2 and all(type(x) is dict and set(x)=={"query","sha256"} for x in witnesses))
    known={z["sha256"] for z in graph.values()};need(len(known)==22 and len({x["sha256"] for x in witnesses})==2)
    for item in witnesses:
        q=item["query"];want=item["sha256"];need(type(q) is str and 2<=len(q)<=240 and q.isprintable() and want in known)
        req={"jsonrpc":"2.0","id":secrets.token_hex(32),"method":"tools/call","params":{"name":"search_curated_memory","arguments":{"query":q,"limit":5}}}
        reply=call(req);need(reply.get("id")==req["id"] and not reply["result"].get("isError"));data=json.loads(reply["result"]["content"][0]["text"])
        need(data["indexed_current_notes"]==22 and any(z["sha256"]==want for z in data["results"]) and all(z["sha256"] in known for z in data["results"]))
    bad={"jsonrpc":"2.0","id":secrets.token_hex(32),"method":"tools/call","params":{"name":"search_curated_memory","arguments":{"query":"fixture invalid scope","limit":4,"source_root":"/invalid-scope"}}}
    reply=call(bad);need(reply.get("id")==bad["id"] and (reply.get("error") or reply.get("result",{}).get("isError")))
    return True

def verify_exact_files(paths,old,pins,reader):
    """Check the complete recorded inode set; never recapture after a query."""
    need(set(paths)==set(old)==set(pins) and bool(paths) and callable(reader))
    for k,p in paths.items():
        need(reader(p)==old[k] and [p.lstat().st_dev,p.lstat().st_ino]==pins[k])
    return True

def restore_projection(original,scope,state,native_rows,read_original):
    """Original22 readable, exact approved partial physical append retained, no silent retry."""
    need(len(original)==22 and len(scope['events'])==8 and len(state['completed'])<=8)
    old={doc:(p,sha) for doc,(p,sha,b) in original.items()};rows={r['id']:r for r in native_rows};need(len(rows)==len(native_rows) and set(old)<=set(rows) and len(rows)<=30)
    for doc,(_,sha) in old.items():need(h(read_original(doc))==sha and rows[doc]['ingestion_status']=='COMPLETED' and rows[doc]['chunk_count']>0)
    events={r['path']:r for r in scope['events']};names={'sealed-increment-'+h(p.encode()+b'\0'+e['new_reviewed_sha256'].encode())+'.md':p for p,e in events.items()}
    appended={}
    for doc,row in rows.items():
        if doc in old:continue
        path=names.get(row.get('name'));need(path is not None and path not in appended and state['claimed'])
        e=events[path];need(e['new_reviewed_sha256'] in state['attempted_sources'] and h(read_original(doc))==e['new_reviewed_sha256']);appended[path]=doc
    for path,r in state['completed'].items():
        need(path in events and path in appended and r['new_id']==appended[path] and r['old_id']==events[path]['old_native_id'] and r['old_sha']==events[path]['old_sha256'] and r['new_sha']==events[path]['new_reviewed_sha256'] and r['parsed'] is True and r['verified'] is True and r['ambiguous'] is False)
        need(rows[r['new_id']]['ingestion_status']=='COMPLETED' and rows[r['new_id']]['chunk_count']>0)
    latest=None
    if state['latest'] is not None:
        need(len(state['completed'])==8 and len(appended)==8 and state['latest']['published'] is True and state['latest']['new_citations']==8 and state['latest']['unchanged_citations']==14)
        latest=dict(original)
        for path,r in state['completed'].items():
            latest.pop(r['old_id']);latest[r['new_id']]=(path,r['new_sha'],read_original(r['new_id']))
        need(len(latest)==22 and state['latest']['active_graph']=={p:{'id':d,'sha256':sha} for d,(p,sha,_) in latest.items()})
    return {'original':dict(original),'latest_candidate':latest,'physical_count':len(rows),'known_append_count':len(appended),'writer_allowed':not state['claimed'] and len(rows)==22,'durable_claimed':state['claimed'],'unknown_hold':state['claimed'] and latest is None}
