"""Concrete existing native read-only MCP service, booted under owner supervisor.

The caller supplies the immutable previous reader's original pure MCP and independent
citation witness verifier, NOT replacement citation logic or a write transport.
"""
from pathlib import Path
import hashlib,json,os,stat,secrets
from .generation import _flatten
from .native_owner_supervisor import OwnerHold, ReadOnlyOwnerSession, need
from .service import serve
from .frozen_incumbent import BootQueryGate


def source_bytes(root,path,digest):
    root=Path(root);p=root/path
    need(root.is_absolute() and root.resolve()==root and p.resolve()==p and root in p.parents)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and 0<s.st_size<=1048576)
        with os.fdopen(fd,'rb',closefd=False) as f:body=f.read(1048577)
        after=p.lstat();need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns)
            and len(body)==s.st_size and hashlib.sha256(body).hexdigest()==digest)
        return body
    finally:os.close(fd)


class NativeReaderService:
    def __init__(self, *, session, active, source_root, original_mcp, original_independent, changed, query_scope, cohort_guard):
        need(isinstance(session,ReadOnlyOwnerSession) and session._active==active and len(active)==22)
        need(callable(original_mcp) and callable(original_independent) and type(changed) in (set,frozenset) and changed)
        need(changed<=set(_flatten(active).values()))
        self.session=session;self.active=active;self.source_root=source_root;self.original_mcp=original_mcp
        self.independent=original_independent;self.changed=changed;self.query_scope=query_scope;self.cohort_guard=cohort_guard;self.published=False
        self.gate=BootQueryGate();self.historical_docs=None;self.booted=False
        self.active_graph_sha=hashlib.sha256(json.dumps({p:{'id':r['document'],'sha256':r['digest']} for p,r in active.items()},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
        self.pin=hashlib.sha256(json.dumps(active,sort_keys=True).encode()).hexdigest()

    def snapshot(self):
        need(self.session._live() is True and hashlib.sha256(json.dumps(self.active,sort_keys=True).encode()).hexdigest()==self.pin)
        docs={row['document']:(path,row['digest'],source_bytes(self.source_root,path,row['digest'])) for path,row in self.active.items()}
        return (self.pin,tuple(sorted((doc,row[1]) for doc,row in docs.items()))),{'dataset_id':self.session._principal['dataset']},docs

    def historical_snapshot(self):
        need(self.session._live() is True and self.historical_docs is not None)
        return (self.pin,tuple(sorted((doc,row[1]) for doc,row in self.historical_docs.items()))),{'dataset_id':self.session._principal['dataset']},self.historical_docs

    def _call(self,request,*,historical=False):
        need(self.session._live() is True)
        def retrieve(dataset,documents,query):
            need(self.cohort_guard() is True)
            with self.query_scope.request(query):result=self.session.retrieve(dataset,documents,query)
            need(self.cohort_guard() is True);return result
        reply=self.original_mcp(request,retrieve,self.historical_snapshot if historical else self.snapshot)
        result=reply.get('result',{}) if isinstance(reply,dict) else {}
        if request.get('method')=='tools/call' and isinstance(result,dict) and not result.get('isError') and isinstance(result.get('content'),list):
            item=result['content'][0];data=json.loads(item['text']);need(data.get('indexed_current_notes')==22)
            data['active_graph_sha']=self.active_graph_sha;item['text']=json.dumps(data,ensure_ascii=False)
        return reply

    def prepublish(self):
        need(not self.published and self.session.originals_verified()['active_originals']==22)
        self.session.ready_projection()
        self.historical_docs={row['document']:(path,row['digest'],self.session._original(row['document'])) for path,row in self.active.items()}
        _,_,docs=self.historical_snapshot()
        # The exact incumbent independently constructs two distinct citation
        # witnesses; do not substitute generated or cached citation results.
        need(self.independent(docs,self.changed,lambda req:self._call(req,historical=True)) is True)
        rid=secrets.token_hex(16)
        wrong={'jsonrpc':'2.0','id':rid,'method':'tools/call','params':{'name':'search_curated_memory','arguments':{'query':'wrong scope','dataset_id':'0'*32}}}
        answer=self._call(wrong,historical=True);need(answer.get('id')==rid and ('error' in answer or answer.get('result',{}).get('isError') is True))
        need(self.session._live() is True);self.booted=True

    def serve(self,path,cancelled,ready):
        need(self.booted and not self.published and self.session._live() is True)
        def call(request):
            try:
                need(self.session._live() is True and self.gate.admit(request))
                return self._call(request,historical=not self.published)
            except Exception:return {'jsonrpc':'2.0','id':request.get('id'),'error':{'code':-32001,'message':'Reader not attested'}}
        try:serve(path,call,cancelled=cancelled,ready=ready)
        finally:self.published=False;self.gate.revoke();self.historical_docs=None

    def finish_socket_witnesses(self,transport):
        need(self.booted and not self.published and self.session._live() is True)
        _,_,docs=self.historical_snapshot()
        need(self.independent(docs,self.changed,lambda req:self.gate.once(req,transport)) is True)
        # Remove historical access before publishing ordinary requests. During
        # this tiny interval the gate still denies all ordinary requests.
        self.published=True;self.historical_docs=None
        self.gate.publish(lambda:self.session._live() is True)
        try:self.snapshot();return True
        except (OSError,ValueError,TypeError):return False
