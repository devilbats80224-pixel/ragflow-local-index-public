"""Inert construction of existing owner scheduler, read view and exact write gate.
No activation entry; formal controller must supply actual independently verified policy.
"""
from internal_event_native_readview import ExistingNativeReadView
from internal_event_native_boundary import SameOwnerEventBoundary,need,h,pack
from internal_event_relay import SameRelayEventExecutor
from internal_event_catalog import EventCatalog
from internal_event_scheduler import CuratedScheduler
from ragbridge.owner_event_lifecycle import StepCoordinator,EventJournal
from ragbridge.owner_generation_guard import native_attested_citations
from internal_event_cold_runtime import witnesses_from_rows

class ExistingOwnerWiring:
    def __init__(self,*,dataset,principal,identity,original_graph,mounted,stock_run,probe_exec,task_metadata,owner_live,observe_identity,source_read,source_digests,standing_policy,read_policy,authorize_event,verify_authority,scope_factory,journal_for,prior_scope_events,citation_readback,record_status,question,clock,cold_result=None,reconciled=frozenset(),migration_gate=None,failed_retry_factory=None,terminal_quarantine_factory=None,not_sent_recovery_factory=None,terminal_repair_factory=None):
        # The previously consumed exact eight are not repurposed by a steady-state policy.
        curated=frozenset(original_graph);need(len(curated)==22 and type(prior_scope_events) is frozenset and len(prior_scope_events)==8 and all(p in curated for p,_ in prior_scope_events))
        need(type(standing_policy) is str and read_policy(principal,curated)==standing_policy and owner_live() is True and observe_identity()==identity)
        self.catalog=EventCatalog(dataset,original_graph) if cold_result is None else cold_result['catalog']
        need(type(self.catalog) is EventCatalog and self.catalog.dataset==dataset and self.catalog.original==original_graph and (cold_result is None or cold_result['active']==self.catalog.graph()))
        self.migration_gate=migration_gate;self.migration_checked=False;self.record_status=record_status
        self.cold_held=cold_result is not None and cold_result['state'] not in ('verified_readonly','verified_readonly_pending');self.cold_result=cold_result
        self.coordinator=StepCoordinator();self.owner_live=owner_live
        self.boundary=SameOwnerEventBoundary(dataset=dataset,curated=curated,principal=principal,identity=identity,standing_authority=standing_policy,observe_identity=observe_identity,observe_authority=read_policy,clock=clock)
        self.view=ExistingNativeReadView(dataset=dataset,principal=principal,identity=identity,stock_run=stock_run,probe_exec=probe_exec,task_metadata=task_metadata,owner_live=owner_live,source_read=source_read,archive=lambda:self.catalog.archive.copy())
        self._active_native=None;self.refresh_active(self.catalog.graph())
        failed_retry=None if failed_retry_factory is None else failed_retry_factory(self.view);need(failed_retry is None or failed_retry.event==cold_result['pending_event'])
        terminal=None if terminal_quarantine_factory is None else terminal_quarantine_factory(self.view,self.catalog,citation_readback)
        need(terminal is None or failed_retry is None)
        repair=None if terminal_repair_factory is None else terminal_repair_factory(self.view,self.catalog,terminal,citation_readback)
        need(repair is None or (terminal is not None and repair.terminal is terminal))
        def repair_publish(witness,receipt,graph,failed):
            need(witness is repair and self.catalog.graph()==graph and self.owner_live() is True)
            from ragbridge.owner_failed_parse_retry import terminal_retry_quarantine_receipt
            old=terminal_retry_quarantine_receipt(repair.journal)
            if failed:
                from ragbridge.owner_terminal_repair import repair_failed_receipt
                need(repair_failed_receipt(repair.journal)==receipt and repair.retained_failure.verify(repair.event,old)==old['sha'])
                self.view.terminal_quarantine=(repair.retained_failure,old)
            else:
                need(repair.journal.read('terminal_repair_promoted')==receipt and receipt['value']['graph']==graph and repair.verify_completed(repair.event,repair.journal.read('terminal_repair_completed')['value']['native'])==repair.journal.read('terminal_repair_completed')['value']['native']['proof_sha'])
                current=self.view.terminal_quarantine
                need(current is None or current==(terminal,old))
                self.view.terminal_quarantine=None
            return True
        recovery=None if not_sent_recovery_factory is None else not_sent_recovery_factory(self.view,self.catalog,terminal)
        need(recovery is None or terminal is not None)
        # Existing durable terminal outcome is never re-executed. Cold native
        # reconstruction already authenticated the complete/failure receipt;
        # a retained failure gets independently re-read on queue-empty admission.
        if repair is not None and repair.journal.maybe('terminal_repair_promoted') is not None:
            need(cold_result is not None and not self.cold_held and repair.event.path in self.catalog.graph() and self.catalog.versions[(repair.event.path,repair.event.new_sha)]==repair.terminal.retry.spec['document'])
            terminal=None;repair=None
        elif repair is not None and repair.journal.maybe('terminal_repair_failed') is not None:
            need(cold_result is not None and not self.cold_held)
            terminal=repair.retained_failure;repair=None
        def adopt_quarantine(witness,receipt):
            need(witness is terminal and witness.verify(witness.event,receipt)==receipt['sha'])
            self.view.terminal_quarantine=(witness,receipt)
            return True
        self.executor=SameRelayEventExecutor(mounted=mounted,boundary=self.boundary,stock_run=stock_run,queue_guard=self.view.queue_guard,scope_factory=scope_factory,source_read=source_read,clock=clock,parse_readback=self.view.parse_readback,record_denial=lambda d:record_status({'status':'embedding_scope_denied','native_writes':0}|d),retry_queue_owned=self.view.retry_queue_owned)
        self.scheduler=CuratedScheduler(dataset=dataset,curated=curated,catalog=self.catalog,executor=self.executor,coordinator=self.coordinator,read_digests=source_digests,standing_authority=standing_policy,read_authority=lambda paths:read_policy(principal,paths),historic_attempts=prior_scope_events,journal_for=journal_for,observe=self.view.observe,authorize=authorize_event,verify_authority=verify_authority,verify_upload=self.view.verify_upload,read_native_proof=self.view.native_proof,native_citations=citation_readback,archive_proof=lambda expected:self.view.verify_archive(expected,require_parsed=True),record_status=record_status,question=question,publish_active=self.refresh_active,reuse_proof=self.view.reuse_proof,reconciled=reconciled,pending_event=cold_result.get('pending_event') if cold_result is not None else None,clock=clock,failed_retry=failed_retry,terminal_quarantine=terminal,adopt_quarantine=adopt_quarantine,not_sent_recovery=recovery,postcommit_observe=self.view.observe_postcommit,terminal_repair=repair,repair_publish=repair_publish)
    def write_guard(self,*args):return self.boundary.check(*args)
    def ordinary(self,callback,request):
        # The historic exact-eight trigger remains disabled; no external new endpoint.
        if request.get('method')=='pokadot.owner.maintain_existing_eight':return {'jsonrpc':'2.0','id':request.get('id'),'result':{'status':'hold_historical_consumed_scope','written':False}}
        return self.coordinator.ordinary(lambda:callback(request),wait=5)
    def refresh_active(self,graph):
        # Atomic in-memory reader projection. Unchanged verified bytes stay cached;
        # only new native original bytes are fetched and SHA-checked.
        previous=self._active_native or {};rows={}
        for path,x in graph.items():
            doc=x['id'];cached=previous.get(doc)
            raw=cached[2] if cached is not None and cached[:2]==(path,x['sha256']) else self.view.original(doc)
            need(h(raw)==x['sha256'])
            rows[doc]=(path,x['sha256'],raw)
        need(len(rows)==22 and self.owner_live() is True)
        self._active_native=rows
        return h(pack(graph))
    def current_graph(self):return {path:{'id':doc,'sha256':sha} for doc,(path,sha,_) in self.current_native_rows().items()}
    def current_native_rows(self):return dict(self._active_native)
    def witnesses(self):return witnesses_from_rows(self.catalog.original,self.current_native_rows())
    def verify_current(self,call):return native_attested_citations(self.current_graph(),self.witnesses(),call)
    def projection_receipt(self):
        if self.cold_result is not None:
            stats=self.cold_result['stats'];state=self.cold_result['state']
        else:
            stats={'physical_count':len(self.catalog.archive),'active_count':22,'verified_archive_count':len(self.catalog.archive),'known_pending_count':0,'unknown_count':0}
            state='held_readonly' if self.cold_held else 'verified_readonly'
        need(state in ('verified_readonly','verified_readonly_pending','held_readonly') and self.cold_held==(state=='held_readonly'))
        return {'state':state,'physical':stats['physical_count'],'held':self.cold_held,'active_graph_sha':h(pack(self.current_graph())),'stats':stats}

    def run_on_demand(self,request,*,cancelled,registered_ready,resource_guard,approved,claim,max_seconds):
        """Dedicated explicit operation; no current provider, install or timer."""
        if self.cold_held or (self.migration_gate is not None and not self.migration_checked):
            return {'status':'hold_on_demand_cold_history','native_writes':0}
        def ready():return self.owner_live() is True and registered_ready() is True
        return self.scheduler.run_on_demand_owner(request,cancelled=cancelled,ready=ready,resource_guard=resource_guard,approved=approved,claim=claim,max_seconds=max_seconds)

    def run_existing(self,cancelled,registered_ready,resource_guard):
        # Actual scheduler is called only inside existing owner process after
        # ordinary registered route and bounded model/resource attestation.
        if self.cold_held:return {'status':'held_cold_native_catalog','native_writes':0}
        def ready():
            if self.owner_live() is not True or registered_ready() is not True:return False
            if self.migration_gate is not None and not self.migration_checked:
                if resource_guard() is not True:return False
                self.migration_checked=True
                try:self.scheduler.reconciled=self.migration_gate.activate(registered_ready)
                except (AssertionError,OSError,ValueError,RuntimeError,KeyError,TypeError):
                    self.record_status({'status':'historic_reconciliation_held','native_writes':0})
            return True
        return self.scheduler.run_existing_owner(cancelled,ready,resource_guard)
