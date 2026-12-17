"""Owner-controlled persistent reader adapter; no independent deployment authority."""
import json
from pathlib import Path

from . import route_preflight, service, supervisor, writer


def _bytes(binding):
    return json.dumps(binding, sort_keys=True, separators=(',', ':')).encode()


def make_reader(pointer, old_binding, new_binding, *, old_reader, new_reader):
    """No automatic fallback: legacy-only mode must be selected by the controller."""
    legacy = _bytes(route_preflight._binding(old_binding))
    shadow = _bytes(route_preflight._binding(new_binding))
    if pointer is None:
        return old_reader
    if legacy == shadow:
        raise supervisor.Stop('independently pinned reader bindings required')

    def selected(request):
        current = _bytes(route_preflight._binding(supervisor._payload(supervisor._file(pointer))))
        if current == legacy:
            return old_reader(request)
        if current == shadow:
            return new_reader(request)
        raise supervisor.Stop('unapproved reader pointer')

    return selected


def serve_shadow(binding, legacy, reader, *, cancelled, ready=lambda: None):
    """Delegate to the existing owner-only socket loop; never replace incumbent paths."""
    binding = route_preflight._binding(binding)
    legacy = route_preflight._binding(legacy)
    if binding['socket'] == legacy['socket'] or binding['dataset'] == legacy['dataset']:
        raise supervisor.Stop('shadow must not share incumbent route or dataset')
    return service.serve(binding['socket'], reader, cancelled=cancelled, ready=ready)


def promote(control, candidate, old_receipt, new_receipt, *, approve, validate_active):
    """Opt-in owner controller only; callbacks must independently verify real evidence.

    No CLI arm is installed. No service or authority is provisioned here.
    """
    return _transition(control, lambda: route_preflight.prepare(control, candidate, old_receipt, new_receipt),
                       approve, validate_active, "PREFLIGHT_ONLY_NOT_SWITCHED")


def recover_degraded(control, candidate, old_refusal, old_history, new_receipt, launcher, manifest, *,
                     approve_recovery, validate_active):
    """Deliberate recovery to a separately verified reader; rollback is known degraded."""
    return _transition(control, lambda: route_preflight.prepare_degraded_recovery(
        control, candidate, old_refusal, old_history, new_receipt, launcher, manifest),
        approve_recovery, validate_active, "RECOVERY_PREFLIGHT_ONLY_NOT_SWITCHED")


def _transition(control, preflight, approve, validate_active, expected_result):
    pointer = Path(control[0])
    with writer.gate(pointer.parent):
        before = supervisor._file(pointer)
        if supervisor._sha(before) != control[1]:
            raise supervisor.Stop('selector changed before promotion')
        plan = preflight()
        if plan.get("result") != expected_result:
            raise supervisor.Stop("wrong transition purpose")
        if approve(dict(plan, candidate=dict(plan['candidate']))) is not True:
            raise supervisor.Stop('separate owner authorization required')
        if (preflight() != plan or
                supervisor._file(pointer) != before):
            raise supervisor.Stop('selector or preflight changed after approval')
        after = _bytes(plan['candidate'])
        interrupted = None
        try:
            supervisor._write(pointer, after)
            if supervisor._file(pointer) == after and validate_active() is True and supervisor._file(pointer) == after:
                return True
        except BaseException as error:
            if not isinstance(error, Exception):
                interrupted = error
        observed = supervisor._file(pointer)
        if observed != before:
            if observed != after:
                raise supervisor.Stop('selector changed externally; refusing to overwrite')
            supervisor._write(pointer, before)
            if supervisor._file(pointer) != before:
                raise supervisor.Stop('rollback readback mismatch')
        if interrupted is not None:
            raise interrupted
        return False
