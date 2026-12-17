"""Read-only promotion planning; this module cannot register, launch or switch routes."""
import argparse
import json
import os
from pathlib import Path
import stat

from . import local_socket, supervisor


def _deny(message):
    raise supervisor.Stop(message)


def _hash(value):
    return type(value) is str and supervisor.HASH.fullmatch(value) is not None


def _pinned(pair):
    path, digest = pair
    if not _hash(digest):
        _deny('invalid independent digest')
    raw = supervisor._file(path)
    if supervisor._sha(raw) != digest:
        _deny('independently pinned input changed')
    return supervisor._payload(raw)


def _binding(obj):
    if (set(obj) != {'schema', 'dataset', 'generation', 'reader_sha256', 'socket'} or
            type(obj['schema']) is not int or obj['schema'] != 1 or
            type(obj['dataset']) is not str or not supervisor.DATASET.fullmatch(obj['dataset']) or
            not _hash(obj['generation']) or not _hash(obj['reader_sha256']) or
            type(obj['socket']) is not str or not 1 <= len(os.fsencode(obj['socket'])) <= 100 or
            '\0' in obj['socket']):
        _deny('invalid exact reader binding')
    return obj


def _identity(binding):
    path = Path(binding['socket'])
    local_socket.private_dir(path.parent)
    s = path.lstat()
    if not stat.S_ISSOCK(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        _deny('owner-only socket required')
    return [s.st_dev, s.st_ino]


def _proof(receipt, binding, identity):
    if (set(receipt) != {'binding', 'socket_identity', 'citation_sha256', 'wrong_scope_refused', 'evidence'} or
            receipt['evidence'] != 'owner_local_native_readback' or
            receipt['binding'] != binding or receipt['socket_identity'] != identity or
            any(type(i) is not int for i in receipt['socket_identity']) or
            receipt['wrong_scope_refused'] is not True):
        _deny('native route or refusal evidence mismatched')
    citations = receipt['citation_sha256']
    if (type(citations) is not list or len(citations) != 2 or
            not all(_hash(i) for i in citations) or citations[0] == citations[1]):
        _deny('two independently verified exact citations required')


def prepare(control, candidate, old_receipt, new_receipt):
    """Only trust receipt byte pins provided independently by the caller.

    Existing native readback must establish exact citations; this tool only
    binds that evidence to the immutable inputs and live filesystem identities.
    """
    previous = _binding(_pinned(control))
    target = _binding(_pinned(candidate))
    a, b = _identity(previous), _identity(target)
    if (previous['dataset'] == target['dataset'] or previous['generation'] == target['generation'] or
            previous['socket'] == target['socket'] or a == b):
        _deny('shadow reader must be independent')
    _proof(_pinned(old_receipt), previous, a)
    _proof(_pinned(new_receipt), target, b)
    if (_pinned(control) != previous or _pinned(candidate) != target or
            _identity(previous) != a or _identity(target) != b):
        _deny('route identity changed during preflight')
    return {'result':'PREFLIGHT_ONLY_NOT_SWITCHED', 'expected_control_sha256':control[1],
            'rollback_control_sha256':control[1], 'candidate':target,
            'candidate_binding_sha256':candidate[1], 'old_receipt_sha256':old_receipt[1],
            'new_receipt_sha256':new_receipt[1]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('control', 'candidate', 'old-receipt', 'new-receipt'):
        parser.add_argument('--'+name, nargs=2, required=True, metavar=('OWNER_FILE','INDEPENDENT_SHA256'))
    args = parser.parse_args(argv)
    try:
        plan = prepare(args.control,args.candidate,args.old_receipt,args.new_receipt)
    except (OSError, ValueError) as error:
        parser.exit(2, 'Preflight refused: '+(str(error) if isinstance(error, supervisor.Stop) else
                                              'unsafe or unreadable local path')+'\n')
    print(json.dumps(plan,sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
