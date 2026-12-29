"""Inert same-process curated ten-minute scheduler and per-event causal step.
No auto-start, no default standing authority, no new listener, credentials, or service."""
import time
from ragbridge.owner_event_lifecycle import Event,EventJournal,StepCoordinator,Decision,Authorization,decide
from internal_event_native_boundary import schedule_snapshot,need
from internal_event_catalog import EventCatalog
from internal_event_relay import SameRelayEventExecutor
class CuratedScheduler:
    def __init__(self,*,dataset,curated,catalog,executor,coordinator,read_digests,standing_authority,read_authority,historic_attempts,journal_for,observe,authorize,verify_authority,verify_upload,read_native_proof,native_citations,archive_proof,record_status,question,publish_active,reuse_proof=None,reconciled=frozenset(),pending_event=None,clock=time.time,interval=600,failed_retry=None,terminal_quarantine=None,adopt_quarantine=None,not_sent_recovery=None,postcommit_observe=None,terminal_repair=None,repair_publish=None):
        need(type(catalog) is EventCatalog and type(executor) is SameRelayEventExecutor and type(coordinator) is StepCoordinator and catalog.dataset==dataset and type(curated) is frozenset and set(catalog.graph())==curated and interval==600)
        f=(read_digests,read_authority,journal_for,observe,authorize,verify_authority,verify_upload,read_native_proof,native_citations,archive_proof,record_status,question,publish_active,clock);need(all(callable(x) for x in f))
        need(postcommit_observe is None or callable(postcommit_observe));self.postcommit_observe=postcommit_observe
        need(terminal_repair is None or callable(repair_publish));self.terminal_repair=terminal_repair;self.repair_publish=repair_publish
        self.dataset=dataset;self.curated=curated;self.catalog=catalog;self.executor=executor;self.coordinator=coordinator;self.read_digests=read_digests;self.authority=standing_authority;self.read_authority=read_authority;self.historic=set(historic_attempts);need(type(reconciled) is frozenset and reconciled<=frozenset(self.historic));self.reconciled=reconciled;self.journal_for=journal_for;self.observe=observe;self.authorize=authorize;self.verify_authority=verify_authority;self.verify_upload=verify_upload;self.native_proof=read_native_proof;self.citations=native_citations;self.archive=archive_proof;self.status=record_status;self.question=question;self.publish_active=publish_active;self.reuse_proof=reuse_proof;self.clock=clock;self.next_at=None;need(pending_event is None or type(pending_event) is Event);self.pending_event=pending_event;self.failed_retry=failed_retry;self.terminal_quarantine=terminal_quarantine;self.adopt_quarantine=adopt_quarantine;self.quarantine_receipt=None;need(terminal_quarantine is None or callable(adopt_quarantine));self.not_sent_recovery=not_sent_recovery;need(not_sent_recovery is None or terminal_quarantine is not None and not_sent_recovery.event.path!=terminal_quarantine.event.path)
    def _terminal_repair_tick(self):
        from ragbridge.owner_terminal_repair import issue_repair,record_repair_failed,repair_failed_receipt
        repair=self.terminal_repair;e=repair.event;j=repair.journal
        actual=self.journal_for(e);need(actual.event==j.event and actual.root==j.root and actual.identity==j.identity)
        def observe_graph():
            graph=self.catalog.graph()
            if j.maybe('terminal_repair_promoted') is not None and graph.get(e.path)=={'id':e.old_id,'sha256':e.old_sha}:
                self.catalog.repair_restore(e,j,repair,citations=self.citations)
            return self.catalog.graph(),self.catalog.generation
        def start(event,q):
            repair.reset_admission_proof()
            try:
                p=issue_repair(j,observe=repair.observe,verify_native=repair.verify_native,verify_graph=repair.verify_graph,authorize=repair.authorize,now=self.clock)
                self.executor.repair_terminal(event,p,j,repair=repair,question=self.question(event))
                return {'status':'native_operation_completed_readback_pending','native_writes':1}
            finally:repair.reset_admission_proof()
        def readback(event,q):
            state=repair.parse_readback(event,repair.terminal.retry.spec['document'])
            if state['status'] in ('CREATED','SCHEDULED','RUNNING'):
                return {'status':'await_native_parse','native_writes':0}
            if state['status']=='FAILED':
                failed=repair.failed_evidence();record_repair_failed(j,failed,verify_native=repair.verify_failed)
                return {'status':'verified_terminal_repair_failed','native_writes':0}
            need(state['status']=='COMPLETED')
            self.catalog.repair_promote(event,j,repair,citations=self.citations)
            return {'status':'verified_terminal_repair','native_writes':0}
        def verify_promotion(event,r,g,n):
            need(self.catalog.graph()==g and self.catalog.generation==n and j.read('terminal_repair_promoted')==r)
            proof=r['value']['proof'];c=j.read('terminal_repair_completed')['value']['native']
            need(repair.verify_completed(event,c)==c['proof_sha'] and repair.verify_repair_archive(self.catalog.archive.copy())==proof['archive_sha'])
            cited=self.citations(g,fresh_event=event);need(cited['proof_sha']==proof['citation_sha'] and cited['items']=={k:z['sha256'] for k,z in g.items()})
            need(self.repair_publish(repair,r,g,False) is True and self.publish_active(g)==proof['graph_sha'])
            return r['sha']
        def verify_failure(event,r,g,n):
            need(self.catalog.graph()==g and self.catalog.generation==n and repair_failed_receipt(j)==r and repair.verify_failed(event,r['value']['native'])==r['value']['native']['proof_sha'])
            need(self.repair_publish(repair,r,g,True) is True)
            return r['sha']
        out=self.coordinator.terminal_repair_step(e,j,observe_graph=observe_graph,verify_quarantine=lambda event,q,g,n:q['sha'] if repair.terminal.verify(event,q)==q['sha'] and repair.terminal.verify_graph(event,g) and self.catalog.generation==n else None,start=start,readback=readback,verify_promotion=verify_promotion,verify_failure=verify_failure,disarm=lambda:None,record=self.status)
        status=out.get('status')
        if status=='verified_terminal_repair':
            self.terminal_quarantine=None;self.quarantine_receipt=None;self.terminal_repair=None;self.pending_event=None;self.next_at=self.clock()
        elif status=='verified_terminal_repair_failed':
            self.terminal_quarantine=repair.retained_failure;self.quarantine_receipt=j.read('parse_retry_quarantined');self.terminal_repair=None;self.pending_event=None;self.next_at=self.clock()
        elif status=='await_native_parse':self.next_at=self.clock()+10
        elif status=='native_operation_completed_readback_pending':self.next_at=self.clock()
        self.status(out);return out
    def tick(self):
        now=self.clock()
        if self.next_at is not None and now<self.next_at:return {'status':'not_due'}
        self.next_at=now+600
        graph=self.catalog.graph();digests=self.read_digests(self.curated)
        held={x for x in self.historic if x not in self.catalog.versions};released=self.reconciled&frozenset(held)
        # A terminal failure can only be isolated after the exact already-
        # consumed retry chain and independent native/active graph proof.
        terminal=self.terminal_quarantine
        if self.terminal_repair is not None:
            q=self.terminal_repair.event;j=self.journal_for(q)
            if self.quarantine_receipt is not None or j.maybe('terminal_repair_issued') is not None:
                need(self.pending_event is None or self.pending_event==q)
                return self._terminal_repair_tick()
        if terminal is not None and self.quarantine_receipt is None:
            q=terminal.event;j=self.journal_for(q);existing=j.maybe('parse_retry_quarantined')
            need(graph[q.path]=={'id':q.old_id,'sha256':q.old_sha} and self.read_authority(self.curated)==self.authority)
            if existing is None:
                need(self.pending_event==q and digests[q.path]==q.new_sha)
                if not self.coordinator.held_for(q):
                    out=self.coordinator.item(lambda:{'status':'hold_ambiguous','native_writes':0,'no_retry':True},event=q,predecessor_graph=graph,disarm=lambda:None,record=self.status,phase=lambda:'terminal_quarantine')
                    if out['status']=='busy_owner_item':return out
                out=self.coordinator.isolate_terminal_failed_retry(q,j,record_terminal=terminal.record,verify_terminal=terminal.verify,verify_graph=terminal.verify_graph)
                if out['status']!='verified_inactive_terminal_failure':self.status(out);return out
                existing=j.read('parse_retry_quarantined')
                self.pending_event=None
            else:
                # A prior attempt may have fsynced the exclusive receipt then
                # lost a read-only verification. Resume the same held event
                # with the immutable receipt, NOT another record or send.
                if self.pending_event==q:
                    if not self.coordinator.held_for(q):
                        out={'status':'hold_terminal_quarantine_identity','native_writes':0,'no_retry':True};self.status(out);return out
                    out=self.coordinator.isolate_terminal_failed_retry(q,j,record_terminal=lambda:existing,verify_terminal=terminal.verify,verify_graph=terminal.verify_graph)
                    if out['status']!='verified_inactive_terminal_failure':self.status(out);return out
                    self.pending_event=None
                else:
                    need(self.pending_event is None or self.pending_event.path!=q.path)
                    out=self.coordinator.adopt_verified_terminal_quarantine(q,j,graph,verify_terminal=terminal.verify,verify_graph=terminal.verify_graph)
                    if out['status']!='verified_inactive_terminal_failure':self.status(out);return out
            try:adopted=terminal.verify(q,existing)==existing['sha'] and self.adopt_quarantine(terminal,existing) is True
            except (AssertionError,TimeoutError,OSError,ValueError,RuntimeError,TypeError,KeyError):adopted=False
            if not adopted:
                out={'status':'hold_terminal_quarantine_readback','native_writes':0,'no_retry':True};self.status(out);return out
            self.quarantine_receipt=existing
            self.status({'status':'verified_inactive_terminal_failure','native_writes':0,'no_retry':True,'graph':self.catalog.digest()})
            self.next_at=self.clock();return {'status':'verified_inactive_terminal_failure','native_writes':0,'no_retry':True}
        diff=schedule_snapshot(self.dataset,graph,digests,self.curated,standing_authority=self.authority,old_attempts=held,observe_authority=self.read_authority,reconciled=released,generation=self.catalog.generation)
        if self.pending_event is not None:
            q=self.pending_event
            completed_held=self.coordinator.held_for(q) and self.journal_for(q).prior()=='verified'
            if completed_held:
                completed=self.journal_for(q).read('complete')['value']
                candidate=completed['candidate']
                current=completed['graph']==graph and graph.get(q.path,{}).get('sha256')==q.new_sha
                predecessor=candidate['previous_graph']==self.catalog.digest() and candidate['previous_generation']==self.catalog.generation and q.generation==self.catalog.generation and graph.get(q.path)=={'id':q.old_id,'sha256':q.old_sha}
                if not (current or predecessor) or digests.get(q.path)!=q.new_sha or self.read_authority(self.curated)!=self.authority:
                    out={'status':'hold_pending_source_or_generation_changed','native_writes':0};self.status(out);return out
            elif q.generation!=self.catalog.generation or graph.get(q.path)!={'id':q.old_id,'sha256':q.old_sha} or digests.get(q.path)!=q.new_sha or q not in diff['events']:
                out={'status':'hold_pending_source_or_generation_changed','native_writes':0};self.status(out);return out
            events=(q,)
        else:
            events=diff['events']
            if terminal is not None:
                need(self.quarantine_receipt is not None)
                events=tuple(e for e in events if e.path!=terminal.event.path)
                # A failed row never means no pending source changes. Keep
                # explicit held status when every other event is current.
                if not events:out={'status':'held_terminal_path_other_sources_current','native_writes':0,'no_retry':True};self.status(out);return out
        if not events:
            out={'status':diff['status'],'native_writes':0};self.status(out);return out
        # Process one bounded causal item per tick; ordinary queries take priority.
        for e in events:
            need(e.generation==self.catalog.generation or self.coordinator.held_for(e) and self.journal_for(e).prior()=='verified')
            if self.coordinator.held_for(e):
                j=self.journal_for(e)
                # Exact completed readback only; this callback cannot call executor.dispatch.
                if j.maybe('parse_retry_issued') is not None:
                    retry=self.failed_retry;need(retry is not None and retry.event==e)
                    result=self.coordinator.reconcile_failed_retry_completed(e,j,observe=lambda:self.observe(e),record_retry_completion=retry.record_completion,verify_retry=retry.verify_retry,native_proof=self.native_proof,verify_native=lambda event,obs,proof:proof['proof_sha'] if self.native_proof(event,obs)==proof else None,reconcile_readonly=lambda event,obs,proof:self.complete_parsed(event,j,obs,proof),verify_complete=lambda event,result,receipt:self.verify_reconciled(event,j,result) if retry.verify_retry(event,receipt)==receipt['sha'] else None)
                else:
                    result=self.coordinator.reconcile_completed(e,j,observe=lambda:self.observe(e),native_proof=self.native_proof,verify_native=lambda event,obs,proof:proof['proof_sha'] if self.native_proof(event,obs)==proof else None,reconcile_readonly=lambda event,obs,proof:self.complete_parsed(event,j,obs,proof),verify_complete=lambda event,result:self.verify_reconciled(event,j,result))
            else:
                result=self.coordinator.item(lambda:self.step(e),event=e,predecessor_graph=graph,disarm=lambda:None,record=self.status,phase=lambda:'event_step')
            status=result.get('status')
            if status!='busy_owner_item':
                if status in ('native_operation_completed_readback_pending','hold_ambiguous') and (self.pending_event is None or self.pending_event==e):self.pending_event=e
                if status in ('verified_active_event','verified_reused_event'):self.pending_event=None
                if status in ('native_operation_completed_readback_pending','verified_active_event','verified_reused_event'):
                    self.next_at=self.clock() # continue remaining items immediately, not another 10-minute delay
                elif status=='await_native_parse':self.next_at=self.clock()+10 # read-only task status, no repeat POST
                self.status(result);return result
        self.next_at=self.clock()+1
        return {'status':'busy_owner_item','native_writes':0}
    def run_existing_owner(self,cancelled,ready,resource_guard):
        """May only be called by reviewed existing formal owner after publication.
        Never starts a service; the existing process supplies cancellation/ready.
        """
        need(callable(ready) and callable(resource_guard) and hasattr(cancelled,'wait'))
        while not cancelled.is_set():
            if ready() is not True or resource_guard() is not True:
                cancelled.wait(10);continue
            try:self.tick()
            except (AssertionError,TimeoutError,OSError,ValueError,TypeError,KeyError,RuntimeError):
                self.status({'status':'hold_scheduler_readback','native_writes':None,'no_retry':True})
                return
            delay=max(.1,min(10,(self.next_at or self.clock()+10)-self.clock()))
            cancelled.wait(delay)
    def step(self,event):
        need(type(event) is Event and event.path in self.curated and (event.path not in {p for p,sha in self.historic if (p,sha) not in self.catalog.versions} or (event.path,event.new_sha) in self.reconciled) and self.read_authority(self.curated)==self.authority)
        j=self.journal_for(event);need(type(j) is EventJournal and j.event==event)
        o=self.observe(event);prior=j.prior()
        if self.terminal_quarantine is not None:
            tq=self.terminal_quarantine;need(self.quarantine_receipt is not None and event.path!=tq.event.path)
            if o.queue_empty:need(tq.verify(tq.event,self.quarantine_receipt)==self.quarantine_receipt['sha'])
        archived=self.catalog.versions.get((event.path,event.new_sha))
        if archived is not None:
            need(prior is None and callable(self.reuse_proof) and o.queue_empty is True)
            a=self.authorize(event,o,Decision('reuse',archived))
            need(type(a) is Authorization and a.event_key==event.key and a.identity==o.identity and a.operation=='reuse' and a.native_id==archived and self.verify_authority(event,o,a)==a.authority_sha)
            proof=self.reuse_proof(event,archived);proposed=self.catalog.graph();proposed[event.path]={'id':archived,'sha256':event.new_sha};citations=self.citations(proposed)
            digest=self.catalog.reuse(event,j,native_observation=proof,citations=citations['items'],independent=lambda e,z:self.reuse_proof(e,archived)['proof_sha'],verify_citations=lambda graph,items:self.citations(graph)['proof_sha'],verify_archive=self.archive,authorization_sha=a.authority_sha)
            need(self.publish_active(self.catalog.graph())==digest)
            return {'status':'verified_reused_event','graph':digest,'native_writes':0}
        retry=self.failed_retry
        if retry is not None and retry.event==event and prior=='parse_intent':
            if o.rows==((retry.spec['document'],event.new_sha,'FAILED'),):
                if j.maybe('parse_retry_issued') is not None:return {'status':'hold_ambiguous','native_writes':0,'no_retry':True}
                from ragbridge.owner_failed_parse_retry import issue_retry
                p=issue_retry(j,observe=retry.observe_failed,verify_native=retry.verify_native,authorize=retry.authorization,now=lambda:int(self.clock()),max_seconds=240,min_budget=90)
                self.executor.retry_failed(event,p,j,observe_retry=retry.observe_failed,verify_native=retry.verify_native,verify_authority=retry.verify_authority,question=self.question(event))
                return {'status':'native_operation_completed_readback_pending','operation':'parse_retry','native_writes':1}
            if j.maybe('parse_retry_issued') is not None:
                if o.rows==((retry.spec['document'],event.new_sha,'COMPLETED'),):
                    retry.record_completion(event,o)
                elif o.rows in (((retry.spec['document'],event.new_sha,'RUNNING'),),((retry.spec['document'],event.new_sha,'SCHEDULED'),)):
                    return {'status':'await_native_parse','native_writes':0}
                else:return {'status':'hold_ambiguous','native_writes':0,'no_retry':True}
        no_effect=None
        recovery=self.not_sent_recovery
        if recovery is not None and recovery.event==event and prior=='upload_intent' and not o.rows:
            # Old never-sent receipt is not a send permit. Independently prove
            # current owner/source/quarantine/native absence and mint one
            # distinct recovery permit only after that read-only proof.
            if j.maybe('recovery_upload_issued') is not None:return {'status':'hold_ambiguous','native_writes':0,'no_retry':True}
            no_effect=recovery.attest();o=self.observe(event)
        d=decide(event,o,prior=prior,no_effect=lambda *_:no_effect)
        if d.action in ('hold_binding','hold_remote_identity','hold_preexisting','hold_ambiguous','hold_queue'):
            # Never reinterpret a consumed intent as fresh. Actual accepted row
            # reconciliation can occur read-only in the next tick, no re-send.
            return {'status':d.action,'native_writes':0}
        if d.action=='await_parse':return {'status':'await_native_parse','native_writes':0}
        if d.action in ('parse','verify_citation') and j.maybe('upload_observation') is None:
            # Native accepted upload with lost response: independent exact readback.
            receipt=self.native_proof(event,o)
            need(type(receipt) is dict and receipt['native_id']==d.native_id and receipt['source_sha']==event.new_sha)
            j.attest_upload(o,native_proof_sha=receipt['proof_sha'],independent=lambda e,o,z:self.verify_upload(e,o,z))
        if d.action=='verify_citation':
            return self.complete_parsed(event,j,o,self.native_proof(event,o))
        if d.action not in ('upload','parse'):return {'status':'hold_event','native_writes':0}
        # Preflight before mint; exact item lease never shared with another event.
        p=j.issue(observe=lambda:self.observe(event),authorize=self.authorize,now=lambda:int(self.clock()),max_seconds=180 if d.action=='parse' else 90,verify_upload=self.verify_upload,no_effect=lambda *_:no_effect)
        o=self.observe(event);j.consume(p,o,int(self.clock()),verify_authority=self.verify_authority,verify_upload=self.verify_upload)
        result=self.executor.dispatch(event,p,j,observe=lambda:self.observe(event),verify_authority=self.verify_authority,verify_upload=self.verify_upload,question=self.question(event),min_budget=90 if p.operation=='parse' else 60)
        if isinstance(result,dict):return result|{'native_writes':0}
        return {'status':'native_operation_completed_readback_pending','operation':p.operation,'native_writes':1}

    def complete_parsed(self,event,j,o,proof):
        # Dedicated read-only result path: no permit issuance, relay gate or dispatch.
        need(self.read_authority(self.curated)==self.authority and o.queue_empty is True and decide(event,o,prior=j.prior()).action=='verify_citation')
        doc=o.rows[0][0];need(proof['native_id']==doc and proof['source_sha']==event.new_sha)
        proposed=self.catalog.graph();proposed[event.path]={'id':doc,'sha256':event.new_sha}
        citations=self.citations(proposed)
        digest=self.catalog.accept(event,j,native_observation=proof['native_observation'],citations=citations['items'],independent=lambda e,z:self.native_proof(e,o)['native_observation']['proof_sha'],verify_citations=lambda graph,items:self.citations(graph)['proof_sha'],verify_archive=self.archive)
        need(self.publish_active(self.catalog.graph())==digest)
        return {'status':'verified_active_event','graph':digest,'native_writes':0}
    def verify_reconciled(self,event,j,result):
        # Active graph has moved; verify exact complete/citation and fresh archive,
        # not a now-invalid 'pending row' projection or caller boolean.
        need(self.read_authority(self.curated)==self.authority and result['native_writes']==0)
        complete=j.read('complete')['value'];graph=self.catalog.graph();candidate=complete['candidate']
        need(candidate['event']==event.key and candidate['next_graph']==result['graph'] and candidate['mode']=='append')
        fresh=None
        if complete['graph']!=graph:
            # Durable complete may have been committed immediately before
            # EventJournal.record raised a readback/fsync exception. Rebuild in
            # a scratch catalog only; never call accept or write a new receipt.
            need(candidate['previous_graph']==self.catalog.digest() and candidate['previous_generation']==self.catalog.generation and event.generation==self.catalog.generation and graph.get(event.path)=={'id':event.old_id,'sha256':event.old_sha})
            o=self.observe(event);native=candidate['native']
            need(o.dataset==event.dataset and o.identity==j.read('parse_retry_permit' if j.maybe('parse_retry_issued') is not None else 'parse_permit')['value']['permit']['identity'] and o.source_sha==event.new_sha and o.old_sha==event.old_sha and o.queue_empty is True and o.rows==((native['new_id'],event.new_sha,'COMPLETED'),))
            proof=self.native_proof(event,o);need(proof['native_observation']==native)
            from copy import deepcopy
            rebuilt=deepcopy(self.catalog)
            def verify_citations(next_graph,digest):
                nonlocal fresh
                fresh=self.citations(next_graph,fresh_event=event)['proof_sha']
                return fresh==digest
            need(rebuilt.rebuild([(event,j)],native_verify=lambda e,n:proof['proof_sha'] if e==event and n==native else None,citation_verify=verify_citations,archive_verify=self.archive)==result['graph'] and rebuilt.graph()==complete['graph'])
            # All exact native/archive/citation proof is accepted; coordinator
            # holds the ordinary lock while replacing the in-memory state.
            self.catalog.__dict__.update(rebuilt.__dict__);graph=self.catalog.graph()
        need(complete['graph']==graph and self.catalog.digest()==result['graph'] and self.archive(self.catalog.archive.copy())==candidate['archive'])
        if fresh is None:fresh=self.citations(graph,fresh_event=event)['proof_sha']
        need(fresh==candidate['active_citations'])
        if self.terminal_quarantine is not None:
            need(callable(self.postcommit_observe));o=self.postcommit_observe(event,j)
        else:o=self.observe(event)
        need(o.dataset==event.dataset and o.identity==j.read('parse_retry_permit' if j.maybe('parse_retry_issued') is not None else 'parse_permit')['value']['permit']['identity'] and o.source_sha==event.new_sha and o.old_sha==event.old_sha and o.queue_empty is True and o.rows==())
        need(self.publish_active(graph)==result['graph'])
        return result['graph']
