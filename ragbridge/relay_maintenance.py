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


def restart_exact_relay(*,docker_prefix, expected, observe_cohort, verify_host, authorized):
    """One approved restart only of the old relay; independently verify other six.

    This restricted operation is separate from the incumbent general Docker
    invocation guard. No arbitrary command, target, context, or mounts are accepted.
    """
    names={'mysql','es01','minio','kvrocks','nats','app','relay'}
    if (set(expected)!=names or any(r.get('state')!='running' for r in expected.values()) or
        len(docker_prefix)!=3 or docker_prefix[1]!='--host' or not docker_prefix[0].startswith('/') or not docker_prefix[2].startswith('unix:///') or
        not verify_host() or authorized() is not True or observe_cohort()!=expected):raise RelayHeld('original cohort authority held')
    cid=expected['relay']['id'];relay_client_args(cid)
    try:
        subprocess.run(list(docker_prefix)+['restart','--time','2',cid],check=True,timeout=25,
                       env={},stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    except (OSError,subprocess.SubprocessError):raise RelayHeld('one exact approved relay restart failed') from None
    after=observe_cohort()
    if (not verify_host() or authorized() is not True or set(after)!=names or
        any(after[r]!=expected[r] for r in names-{'relay'}) or
        any(after['relay'].get(k)!=expected['relay'].get(k) for k in ('id','image','mount','network','config','state')) or
        after['relay'].get('instance')==expected['relay']['instance']):raise RelayHeld('relay restart readback mismatch; other six must remain untouched')
    return after
