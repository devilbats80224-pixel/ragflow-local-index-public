"""In-place owner-local model-worker integration; no lease issuer or install CLI."""
from copy import deepcopy
import hashlib
import os
from threading import Lock
from time import monotonic, sleep

from . import owner_append, transaction_step
from .append_facade import ID, SHA
from .sequence import digest


class EmbeddingGate:
    """One existing model worker, one owner-bound append or exact query at a time.

    The registered owner controller owns the capability callback and its
    independently authenticated transport. An accepted run only stages one
    event; the registration and active search generation stay unchanged.
    """

    def __init__(self):
        self._session=Lock()
        self._state=Lock()
        self._predicate=None
        self._epoch=None

    def _set(self, predicate):
        with self._state:
            self._predicate=predicate
            self._epoch=object() if predicate is not None else None

    def _allowed(self, payload):
        try:
            return self._predicate is not None and self._predicate(payload) is True
        except (OSError,ValueError,TypeError,KeyError,RuntimeError):
            return False

    def admit(self, payload):
        """At protected relay ingress, bind a request to the current scope epoch.

        Retain the returned closure in the same process, not on a socket or on
        disk. A delayed request cannot execute in a later query/parse scope,
        including when its input bytes happen to be the same.
        """
        with self._state:
            if not self._allowed(payload):
                return None
            epoch,private=self._epoch,deepcopy(payload)

        def approved(invoke):
            with self._state:
                if self._epoch is not epoch or not self._allowed(private):
                    return None
                return invoke(private)

        return approved

    def embed(self, payload, invoke):
        """Synchronous adapter; queued workers should use `admit` at ingress."""
        approval=self.admit(payload)
        return approval(invoke) if approval is not None else None

    def query(self, question, approved_query_scope, execute):
        """Run the ordinary exact-question path; do not interleave a parse."""
        if (type(question) is not str or not 2<=len(question)<=240 or not question.isprintable()
                or not callable(approved_query_scope) or not self._session.acquire(blocking=False)):
            return None
        try:
            self._set(lambda data:type(data) is dict and data.get('input')==[question]
                      and approved_query_scope(data) is True)
            return execute()
        finally:
            self._set(None)
            self._session.release()

    def advance(self, *, dataset, instance, reader, relay, account_uid, directory,
                graph, bound, final, active, question, attest_events,
                verify_completion, verify_final, capability, parse_wait_seconds=15):
        """Stage an independently authorized revision on the *same* runtime.

        `capability` opens only a live, exclusive owner lease for the supplied
        exact binding. The owner must independently verify runtime/socket identity,
        current source generation, old graph and event; echoing a dict is not
        authority. The lease supplies trusted stock adapters and the reviewed
        source/digest/document/query embedding scope factory. The callback is
        injected by the protected owner process and is not CLI input.
        """
        held={'status':'hold_owner_append','switch':False}
        if not self._session.acquire(blocking=False):
            return held
        try:
            if (type(account_uid) is not int or account_uid!=os.getuid() or account_uid!=os.geteuid()
                    or type(dataset) is not str or not ID.fullmatch(dataset)
                    or not all(type(x) is str and SHA.fullmatch(x) for x in (instance,reader,relay))
                    or reader==relay or type(parse_wait_seconds) is not int or not 1<=parse_wait_seconds<=90
                    or type(graph) is not dict or graph.keys()!=active.keys()
                    or any(type(i) is not str or not ID.fullmatch(i) for i in graph.values())
                    or len(set(graph.values()))!=len(graph)
                    or type(question) is not str or not 2<=len(question)<=240 or not question.isprintable()):
                return held
            full=digest(final)
            if verify_final(full) is not True:
                return held
            step=transaction_step.project(bound,final,active,attest=attest_events,verify_completion=verify_completion)
            if step is None or step['sealed_generation']!=full:
                return held
            target=step['target']
            changed=[p for p in active if active[p]!=target[p]]
            if len(changed)!=1:
                return held
            path=changed[0]
            binding={'dataset':dataset,'instance':instance,'reader':reader,'relay':relay,
                     'account_uid':account_uid,'graph':digest(graph),'active_generation':digest(active),
                     'full_generation':full,'path':path,'old_id':graph[path],
                     'old_source':active[path],'source':target[path],'step_generation':digest(target)}
            with capability(binding.copy()) as lease:
                if lease.binding!=binding or lease.valid(binding.copy()) is not True:
                    return held
                source=lease.load_source(path)
                if (type(source) is not bytes or not 0<len(source)<=1048576
                        or hashlib.sha256(source).hexdigest()!=binding['source']):
                    return held
                name='sealed-increment-'+hashlib.sha256(path.encode()+b'\0'+binding['source'].encode()).hexdigest()+'.md'
                predicate=lease.arm_source(source,binding['source'],name,question)
                if not callable(predicate) or verify_final(full) is not True or lease.valid(binding.copy()) is not True:
                    return held

                def still_bound():
                    return lease.valid(binding.copy()) is True and verify_final(full) is True

                def load_source(requested):
                    if requested!=path or not still_bound():
                        raise ValueError('event binding changed')
                    return source

                def checked(callback):
                    def call(*args):
                        if not still_bound():
                            raise ValueError('event binding changed')
                        return callback(*args)
                    return call

                # The model worker validates the live lease per payload. Native
                # callbacks recheck the complete source generation separately.
                self._set(lambda data:lease.valid(binding.copy()) is True and predicate(data) is True)
                try:
                    native=lease.native
                    # Native POST /chunks schedules work. Keep this exact
                    # embedding scope open while polling its durable journal.
                    # Never repeat unknown writes: only await_parse resumes.
                    deadline=monotonic()+parse_wait_seconds
                    while still_bound():
                        result=owner_append.advance(directory,active,target,account_uid=account_uid,
                            dataset=dataset,old_id=graph[path],question=question,load_source=load_source,
                            authorization=checked(native.authorization),connect=checked(native.connect),
                            indexed_citation=checked(native.indexed_citation),catalog=checked(native.catalog),
                            retrieve=checked(native.retrieve),original=checked(native.original))
                        if result['status']!='await_parse':
                            return result
                        room=deadline-monotonic()
                        if room<=0:
                            return result
                        sleep(min(0.25,room))
                        if monotonic()>=deadline:
                            return result
                    return held
                finally:
                    self._set(None)
        except (AttributeError,OSError,ValueError,TypeError,KeyError,RuntimeError):
            return held
        finally:
            self._session.release()
