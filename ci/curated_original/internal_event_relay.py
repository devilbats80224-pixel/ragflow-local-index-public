"""Source-only same mounted relay per-item dispatcher.
No listener, process launch, credential lookup or default authority."""
import base64,secrets,time
from ragbridge.owner_event_lifecycle import Event,Permit,EventJournal,send_boundary,final_subprocess_guard
from internal_event_native_boundary import SameOwnerEventBoundary,h,need
from ragbridge.owner_markdown_fence_scope import augment_scope,guarded_parse_scope
from ragbridge.owner_failed_parse_retry import RetryPermit,prepare_retry,final_retry_guard,retry_request
from ragbridge.owner_terminal_repair import RepairPermit,prepare_repair,final_repair_guard,repair_request

class SameRelayEventExecutor:
    def __init__(self,*,mounted,boundary,stock_run,queue_guard,scope_factory,source_read,clock,parse_readback=None,sleep=time.sleep,record_denial=lambda _:None,retry_queue_owned=None):
        need(type(boundary) is SameOwnerEventBoundary and all(callable(x) for x in (stock_run,queue_guard,scope_factory,source_read,clock)))
        # Reuses actual current mounted relay/gate. No creation or attachment.
        need(mounted.bridge._gate is mounted.gate and mounted.relay.stdin is not None and mounted.relay.stdout is not None)
        self.mounted=mounted;self.boundary=boundary;self.stock=stock_run;self.queue=queue_guard;self.scope=scope_factory;self.source=source_read;self.clock=clock;self.parse_readback=parse_readback;self.sleep=sleep;need(callable(record_denial));self.record_denial=record_denial;self.retry_queue_owned=retry_queue_owned
    def _body(self,event,raw):
        b='bound'+secrets.token_hex(24)
        payload=(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{event.native_name}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+raw+f'\r\n--{b}--\r\n'.encode())
        return base64.b64encode(payload).decode(),'multipart/form-data; boundary='+b
    def dispatch(self,event,permit,journal,*,observe,verify_authority,verify_upload=None,question=None,min_budget,operation_current=None):
        need(type(event) is Event and type(permit) is Permit and type(journal) is EventJournal and journal.event==event)
        raw=self.source(event.path);need(type(raw) is bytes and h(raw)==event.new_sha)
        m=self.mounted;g=m.gate
        def send(p,marker):
            # This is entered only AFTER the durable final time check. No slow
            # external verification here; exact owner/native checks still occur at
            # native write guard and must consume remaining per-item budget.
            if not g._session.acquire(blocking=False):raise ValueError('ordinary relay owns gate')
            try:
                with m._lock:
                    need(not m._running and m._query is None and m.model_pending()==0)
                    m._running=True
                try:
                    with self.boundary.item(event,p,marker,raw,journal=journal,native_id=p.native_id) as valid:
                        # Queue proof is exact operation/document/source ownership;
                        # no foreign task ever enters embedding scope.
                        need(self.queue('before_'+p.operation,event,p.native_id) is True and valid())
                        prefix='/api/v1/datasets/'+event.dataset
                        with m.bridge.maintenance(mounted_gate=g,active=valid):
                            if p.operation=='upload':
                                g._set(lambda _:False);body,mime=self._body(event,raw);path=prefix+'/documents';docs=()
                            else:
                                need(type(question) is str and question and callable(self.parse_readback))
                                predicate=self.scope(raw,event.new_sha,event.native_name,question);need(callable(predicate))
                                predicate=augment_scope(raw,event.new_sha,model='qwen3-embedding:0.6b',legacy=predicate)
                                g._set(guarded_parse_scope(queue_check=lambda:self.queue('parse_owned',event,p.native_id),source_predicate=predicate,record_denial=lambda d:self.record_denial(d|{'event_key':event.key})))
                                body={'document_ids':[p.native_id]};mime='application/json';path=prefix+'/chunks';docs=(p.native_id,)
                            # Final time/budget check after entering mounted native
                            # gate and exact queue ownership; no native send if late.
                            need(self.clock()+min_budget<=p.expires and valid())
                            need(self.boundary.check(p.operation,path,'POST',body,mime,docs,valid))
                            valid.before_dispatch=lambda:final_subprocess_guard(p,journal,marker=marker,verify_live=valid,verify_operation_current=operation_current,now=self.clock,min_budget=min_budget)
                            answer=self.stock(p.operation,path,'POST',body,mime,docs,True,valid)
                            need(answer.returncode==0 and type(answer.stdout) is bytes)
                            if p.operation=='parse':
                                # Stock app creates the actual task asynchronously.
                                # Retain the owner-scoped gate through exact parser
                                # readback, never send a second parse request.
                                while True:
                                    need(valid())
                                    q=self.parse_readback(event,p.native_id)
                                    need(type(q) is dict and set(q)=={'dataset','document','source_sha','status','chunk_count'} and (q['dataset'],q['document'],q['source_sha'])==(event.dataset,p.native_id,event.new_sha))
                                    if q['status']=='COMPLETED':
                                        need(type(q['chunk_count']) is int and q['chunk_count']>0 and self.queue('after_parse',event,p.native_id) is True)
                                        break
                                    need(q['status'] in ('UNSTART','SCHEDULED','RUNNING') and self.queue('parse_owned',event,p.native_id) is True)
                                    self.sleep(.25)
                            return answer.stdout
                except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError):
                    key='recovery_upload' if p.recovered is not None else p.operation
                    if journal.maybe(key+'_native_dispatch') is None and journal.maybe(key+'_not_sent') is None:
                        final_subprocess_guard(p,journal,marker=marker,verify_live=lambda:False,now=self.clock,min_budget=min_budget)
                    raise
                finally:
                    g._set(None)
                    with m._lock:m._running=False
            finally:g._session.release()
        return send_boundary(permit,journal,observe=observe,now=self.clock,min_budget=min_budget,send=send,verify_authority=verify_authority,verify_upload=verify_upload)

    def retry_failed(self,event,p,journal,*,observe_retry,verify_native,verify_authority,question):
        need(type(event) is Event and type(p) is RetryPermit and journal.event==event and callable(self.retry_queue_owned) and callable(self.parse_readback) and type(question) is str and question)
        raw=self.source(event.path);need(type(raw) is bytes and h(raw)==event.new_sha)
        m=self.mounted;g=m.gate
        if not g._session.acquire(blocking=False):raise ValueError('ordinary relay owns gate')
        try:
            with m._lock:
                need(not m._running and m._query is None and m.model_pending()==0)
                m._running=True
            try:
                marker=prepare_retry(p,journal,observe=observe_retry,verify_native=verify_native,verify_authority=verify_authority,now=self.clock)
                with self.boundary.retry_item(event,p,marker,raw,journal=journal) as valid:
                    with m.bridge.maintenance(mounted_gate=g,active=valid):
                        predicate=self.scope(raw,event.new_sha,event.native_name,question)
                        predicate=augment_scope(raw,event.new_sha,model='qwen3-embedding:0.6b',legacy=predicate)
                        g._set(guarded_parse_scope(queue_check=lambda:self.retry_queue_owned(event,p.document,p.task),source_predicate=predicate,record_denial=lambda d:self.record_denial(d|{'event_key':event.key})))
                        path,body=retry_request(p,event);docs=(p.document,);mime='application/json'
                        need(valid() and self.boundary.check('parse_retry',path,'POST',body,mime,docs,valid))
                        valid.before_dispatch=lambda:final_retry_guard(p,journal,marker=marker,observe=observe_retry,verify_native=verify_native,verify_authority=verify_authority,now=self.clock)
                        answer=self.stock('parse_retry',path,'POST',body,mime,docs,True,valid)
                        need(answer.returncode==0 and type(answer.stdout) is bytes)
                        import json
                        response=json.loads(answer.stdout);need(response['code']==0 and response['data']=={'success_count':1})
                        while True:
                            need(valid());q=self.parse_readback(event,p.document)
                            need((q['dataset'],q['document'],q['source_sha'])==(event.dataset,p.document,event.new_sha))
                            if q['status']=='COMPLETED':
                                need(type(q['chunk_count']) is int and q['chunk_count']>0 and self.queue('after_parse',event,p.document) is True)
                                return answer.stdout
                            need(q['status'] in ('CREATED','SCHEDULED','RUNNING') and self.retry_queue_owned(event,p.document,p.task) is True)
                            self.sleep(.25)
            finally:
                g._set(None)
                with m._lock:m._running=False
        finally:g._session.release()

    def repair_terminal(self,event,p,journal,*,repair,question):
        need(type(event) is Event and type(p) is RepairPermit and journal.event==event and repair.event==event and repair.journal==journal and type(question) is str and question)
        raw=self.source(event.path);need(type(raw) is bytes and h(raw)==event.new_sha)
        m=self.mounted;g=m.gate
        if not g._session.acquire(blocking=False):raise ValueError('ordinary relay owns gate')
        try:
            with m._lock:
                need(not m._running and m._query is None and m.model_pending()==0)
                m._running=True
            try:
                callbacks={'observe':repair.observe,'verify_native':repair.verify_native,'verify_graph':repair.verify_graph,'verify_authority':repair.verify_authority,'now':self.clock}
                marker=prepare_repair(journal,p,**callbacks)
                with self.boundary.repair_item(event,p,marker,raw,journal=journal) as valid:
                    with m.bridge.maintenance(mounted_gate=g,active=valid):
                        predicate=self.scope(raw,event.new_sha,event.native_name,question)
                        predicate=augment_scope(raw,event.new_sha,model='qwen3-embedding:0.6b',legacy=predicate)
                        doc=repair.terminal.retry.spec['document'];task=repair.terminal.retry.spec['task']
                        g._set(guarded_parse_scope(queue_check=lambda:repair.queue_owned(event,doc,task),source_predicate=predicate,record_denial=lambda d:self.record_denial(d|{'event_key':event.key})))
                        path,body=repair_request(journal,p);docs=(doc,);mime='application/json'
                        need(valid() and self.boundary.check('parse_retry',path,'POST',body,mime,docs,valid))
                        valid.before_dispatch=lambda:final_repair_guard(journal,p,marker=marker,**callbacks)
                        answer=self.stock('parse_retry',path,'POST',body,mime,docs,True,valid)
                        need(answer.returncode==0 and type(answer.stdout) is bytes)
                        import json
                        response=json.loads(answer.stdout);need(response['code']==0 and response['data']=={'success_count':1})
                        while True:
                            need(valid());q=repair.parse_readback(event,doc)
                            need((q['dataset'],q['document'],q['source_sha'])==(event.dataset,doc,event.new_sha))
                            if q['status']=='COMPLETED':
                                need(type(q['chunk_count']) is int and q['chunk_count']>0 and repair.queue_owned(event,doc,task) is True)
                                return answer.stdout
                            need(q['status'] in ('CREATED','SCHEDULED','RUNNING') and repair.queue_owned(event,doc,task) is True)
                            self.sleep(.25)
            finally:
                g._set(None)
                with m._lock:m._running=False
        finally:g._session.release()
