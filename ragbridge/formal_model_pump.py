"""In-process adapter for incumbent model_pump. Does not register or start services."""
from contextlib import ExitStack, contextmanager
from threading import Lock
from copy import deepcopy
import re

SHA=re.compile(r'[a-f0-9]{64}\Z')

class FormalRelayEpochBridge:
    def __init__(self,*,incumbent_guard,gate,incumbent_identity,observe_identity):
        if not callable(incumbent_guard) or not callable(getattr(gate,'admit',None)):
            raise ValueError('real model relay configuration')
        if not SHA.fullmatch(incumbent_identity):
            raise ValueError('real model relay identity')
        self._guard=incumbent_guard
        self._gate=gate
        self._identity=incumbent_identity
        self._observe=observe_identity
        self._state=Lock()
        self._phase=None
        self._epoch=object()

    def _same(self):
        return self._observe()==self._identity

    def admission(self, payload):
        """Call from incumbent model_pump before native('/api/embed', ...)."""
        with self._state:
            if not self._same():return None
            epoch=self._epoch; phase=self._phase; private=deepcopy(payload)
            if phase is None:
                if self._guard(private) is not True:return None
                def invoke(callback):
                    with self._state:
                        if self._epoch is not epoch or not self._same() or self._guard(private) is not True:
                            return None
                        return callback(private)
                return invoke
            if phase() is not True:return None
            admit=self._gate.admit(private)
            if admit is None:return None
            def invoke(callback):
                with self._state:
                    if self._epoch is not epoch or not self._same() or phase() is not True:return None
                    return admit(callback)
            return invoke

    @contextmanager
    def maintenance(self,*,mounted_gate,active):
        """Actual attested attached gate check MUST precede upload/parse."""
        with self._state:
            if (mounted_gate is not self._gate or not self._same() or self._phase is not None
                    or active() is not True):
                raise ValueError('maintenance relay unbound before upload')
            self._phase=active
            self._epoch=object()
        try:
            yield
        finally:
            with self._state:
                self._phase=None
                self._epoch=object()

def owner_transaction(*, bridge, mounted_gate, active, execute_v3):
    """No callback at all until incumbent model pump uses identical attached gate."""
    with bridge.maintenance(mounted_gate=mounted_gate,active=active):
        if active() is not True:raise ValueError('maintenance lease inactive')
        return execute_v3()


def pump_row(row, *, bridge, native_embed):
    """Incumbent relay stream request -> native embedding response, or empty denial.

    Call before forwarding a line to the exact previously registered local model.
    Rejections never carry the caller's source or exception text over the relay.
    """
    import json
    import math
    try:
        if type(row) is not str or len(row.encode('utf-8'))>768000:return {}
        payload=json.loads(row)
        if type(payload) is not dict or type(payload.get('input')) is not list:return {}
        admitted=bridge.admission(payload)
        if admitted is None:return {}
        def embed(value):
            ans=native_embed(value)
            vectors=ans['embeddings']
            if (type(vectors) is not list or len(vectors)!=len(value['input'])
                    or not all(type(v) is list and len(v)==1024 and all(
                        type(x) in (int,float) and math.isfinite(x) for x in v) for v in vectors)):
                return {}
            return ans
        return admitted(embed) or {}
    except (OSError,ValueError,TypeError,KeyError,OverflowError):
        return {}


def model_pump(relay, *, bridge, native_embed):
    """Adapter for the incumbent single-owned stdout/stdin, no spawn/attach/stop."""
    import json
    for row in relay.stdout:
        answer=pump_row(row,bridge=bridge,native_embed=native_embed)
        relay.stdin.write(json.dumps(answer,separators=(',',':'))+'\n')
        relay.stdin.flush()


def authorize_handoff(*, expected, observed, quiesced, rollback):
    """Preflight only, refuses one-shot destructive lifecycle. No transition actions."""
    names={'launcher','reader','relay','provider','model','generation'}
    if (type(expected) is not dict or set(expected)!=names or not all(
            type(v) is str and SHA.fullmatch(v) for v in expected.values())
            or expected['reader']==expected['relay']
            or type(observed) is not dict or observed.get('bindings')!=expected
            or observed.get('old_launcher_owned_teardown') is not False
            or observed.get('old_launcher_restartable') is not True
            or observed.get('same_relay_single_owner') is not True
            or observed.get('same_controller_gate_attached') is not True
            or type(quiesced) is not dict or quiesced !={
                'active_uploads':0,'active_parses':0,'pending_model_requests':0,'reader_drained':True}
            or type(rollback) is not dict or rollback !={
                'launcher':expected['launcher'],'reader':expected['reader'],'relay':expected['relay'],
                'generation':expected['generation'],'independent_can_reacquire':True}):
        return False
    return True


class ExistingRelayController:
    """Maintenance ownership transfer inside the same existing owner process.

    Construct at the incumbent relay adoption point, *not* by attaching to an
    already-started foreign process. This object never signals or starts a
    process or opens another relay; any error preserves incumbent ownership.
    """
    def __init__(self,*,held_relay,bridge,gate,native_embed,observe_state,hold_latch):
        if held_relay is None or held_relay.stdin is None or held_relay.stdout is None:
            raise ValueError('existing owned pipes required')
        self._relay=held_relay
        self._pipes=(held_relay.stdin,held_relay.stdout)
        self._bridge=bridge
        self._gate=gate
        self._embed=native_embed
        self._observe=observe_state
        self._hold_latch=hold_latch
        self._lock=Lock()

    def _held(self):
        return self._relay.stdin is self._pipes[0] and self._relay.stdout is self._pipes[1] and all(
            hasattr(x,'closed') and not x.closed for x in self._pipes)

    def steady_pump(self):
        if not self._held():raise ValueError('existing pipe displaced')
        model_pump(self._relay,bridge=self._bridge,native_embed=self._embed)

    def transition(self,*,expected,active,run_v3,verify_claim=lambda _:False,record_hold=None):
        if not self._lock.acquire(blocking=False):
            return {'status':'hold_existing_maintenance','written':False}
        stack=ExitStack()
        try:
            try:
                latch=stack.enter_context(self._hold_latch.lease())
                if not latch.clear():
                    return {'status':'hold_previous_native_readback','written':None}
            except (AttributeError,ValueError,OSError,TypeError):
                return {'status':'hold_durable_native_latch_unavailable','written':False}
            r=deepcopy(self._observe())
            if (not self._held() or active() is not True or not authorize_handoff(
                    expected=expected,observed=r['observed'],quiesced=r['quiesced'],rollback=r['rollback'])):
                return {'status':'hold_relay_handoff','written':False}
            lock=Lock()
            owned_job=None
            last_native=None
            last_attempt=None
            def active_owner_scope():
                try:
                    latch.check()
                    if not self._held() or active() is not True:return False
                    sample=self._observe()
                    if sample['observed']!=r['observed'] or sample['rollback']!=r['rollback']:
                        return False
                    work=sample['quiesced']
                    fields=('active_uploads','active_parses','pending_model_requests')
                    if (set(work)!=set(fields)|{'reader_drained'} or work['reader_drained'] is not True
                            or any(type(work[k]) is not int or not 0<=work[k]<=1 for k in fields)):
                        return False
                    inputs=tuple(work[k] for k in fields)
                    with lock:
                        own=deepcopy(owned_job)
                    identified=sample.get('owned_job')
                    if inputs==(0,0,0):return identified is None or (own is not None and identified==own)
                    if own is None or identified!=own or verify_claim(own) is not True:return False
                    if own['kind']=='upload':return inputs==(1,0,0)
                    return inputs in ((0,1,0),(0,1,1),(0,0,1))
                except (ValueError,OSError,TypeError,KeyError):
                    return False

            class OwnedGate:
                def __call__(self):
                    return active_owner_scope()
                def native_attempt(self):
                    nonlocal last_native,last_attempt
                    if not active_owner_scope():
                        raise ValueError('native attempt scope lost')
                    with lock:
                        if owned_job is None:raise ValueError('native attempt scope detached')
                        candidate=owned_job.copy()
                    # Reserve and fsync the exact intent before native code may run.
                    last_attempt=latch.arm(candidate,deepcopy(expected))
                    last_native=candidate
                    return last_attempt
                def native_verified(self,attempt,receipt):
                    if not active_owner_scope() or attempt!=last_attempt:
                        raise ValueError('independent native receipt scope lost')
                    with lock:
                        if owned_job is None or owned_job!=last_native:
                            raise ValueError('native receipt scope detached')
                    latch.resolve(attempt,receipt)
            @contextmanager
            def take_owned(claim):
                nonlocal owned_job
                if (type(claim) is not dict or set(claim)!={'kind','source','lease'}
                        or claim['kind'] not in ('upload','parse') or not SHA.fullmatch(claim['source'])
                        or not SHA.fullmatch(claim['lease']) or verify_claim(claim) is not True
                        or not active_owner_scope()):
                    raise ValueError('independently bound own native I/O missing')
                with lock:
                    if owned_job is not None:raise ValueError('other own native I/O already active')
                    owned_job=claim.copy()
                try:
                    if not active_owner_scope():raise ValueError('native I/O scope changed before request')
                    yield OwnedGate()
                    if not active_owner_scope():raise ValueError('native I/O scope changed during request')
                finally:
                    with lock:
                        owned_job=None
            def gated():
                if not active_owner_scope():
                    return {'status':'hold_relay_handoff','written':False}
                # Writer/lease providers must propagate this predicate to every
                # native operation. An external grant alone is insufficient.
                def hold():
                    receipt=None
                    if last_native is not None and callable(record_hold):
                        try:
                            receipt=record_hold({'status':'hold_native_readback_required','written':None,
                                                'no_retry':True,'attempt':last_attempt,'job':last_native.copy(),
                                                'bindings':deepcopy(expected)})
                        except (ValueError,RuntimeError,OSError):pass
                    return {'status':'hold_native_readback_required','written':None,
                            'attempt':last_attempt,
                            'receipt':receipt if type(receipt) is str and SHA.fullmatch(receipt) else None}
                try:
                    outcome=run_v3(active_owner_scope,take_owned)
                except (ValueError,OSError,RuntimeError):
                    if last_native is not None:
                        return hold()
                    raise
                try:
                    resolved=latch.clear()
                except (ValueError,OSError,TypeError,KeyError):
                    resolved=False
                if not active_owner_scope() or not resolved:
                    return hold()
                return outcome
            return owner_transaction(bridge=self._bridge,mounted_gate=self._gate,
                                     active=active_owner_scope,execute_v3=gated)
        finally:
            try:stack.close()
            finally:self._lock.release()
