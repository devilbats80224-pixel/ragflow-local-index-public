"""Existing relay input lifecycle; no production container start/stop or credential access."""
from contextlib import contextmanager
import re
import subprocess
from .native_owner_supervisor import same_label_lease

class RelayHeld(ValueError):pass


def attachment_mode(row, *, prior_client_disconnected):
    required={'state','open_stdin','stdin_once','tty','attach_stdin','attach_stdout'}
    if (type(row) is not dict or set(row)!=required or row['state']!='running' or
        any(type(row[key]) is not bool for key in required-{'state'}) or not row['open_stdin'] or
        row['tty'] or not row['attach_stdin'] or not row['attach_stdout'] or
        type(prior_client_disconnected) is not bool):
        raise RelayHeld('relay input identity or prior ownership held')
    if row['stdin_once']:
        return 'requires_original_relay_restart' if prior_client_disconnected else 'attach_fresh_approved_instance'
    return 'attach_running'


def relay_client_args(container_id):
    if type(container_id) is not str or not re.fullmatch('[a-f0-9]{64}',container_id):
        raise RelayHeld('exact existing relay id required')
    return ['attach','--sig-proxy=false',container_id]


@contextmanager
def attach_existing_relay(*, directory, label, docker_prefix, container_id, expected_instance,
                          observe, authorized, prior_client_disconnected, spawn):
    """A single local pump, authorized exact current running relay, no signals forwarded.

    A trusted independent supervisor supplies current identity and verifies that no
    previous attached pump remains. StdinOnce after disconnect cannot be recovered
    by another attach. The only child cleaned here is this attach CLI.
    """
    with same_label_lease(directory,label) as lease:
        def live():return lease() and authorized() is True and observe()['instance']==expected_instance
        if not live():raise RelayHeld('no verified exclusive relay maintenance authority')
        row=observe()
        if row['id']!=container_id or attachment_mode(row['streams'],prior_client_disconnected=prior_client_disconnected)=='requires_original_relay_restart':
            raise RelayHeld('original one-attach relay must be normally restarted under separate approval')
        if not live():raise RelayHeld('relay changed before attach')
        child=spawn(list(docker_prefix)+relay_client_args(container_id),stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        try:
            if not live() or child.poll() is not None:raise RelayHeld('relay attach held')
            yield child,live
            if not live():raise RelayHeld('relay authority changed')
        finally:
            if child.poll() is None:
                child.terminate()
                try:child.wait(timeout=3)
                except subprocess.TimeoutExpired:child.kill();child.wait(timeout=3)
            for f in (child.stdin,child.stdout):
                if f is not None:f.close()
