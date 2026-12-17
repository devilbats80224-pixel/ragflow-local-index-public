"""Append-only stage coordinator for an already scoped, owner-local native adapter.

There is no network implementation, credential support, deletion or generation promotion here.
The adapter must enforce its dataset binding on each operation and check citations independently.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile

from . import increment, local_socket

IDENTITY = re.compile('[0-9a-f]{32}')
DIGEST = re.compile('[0-9a-f]{64}')
LIMIT = 1048576
RECORD_LIMIT = 32
PHASES = {'upload_intent', 'parse_intent'}


class Busy(Exception):
    pass


class InvalidJournal(ValueError):
    pass


def _private_file(fd):
    s = os.fstat(fd)
    return stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077


@contextmanager
def gate(directory):
    root = local_socket.private_dir(directory)
    fd = os.open(root / 'writer.lock', os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC |
                 os.O_NONBLOCK | os.O_RDWR, 0o600)
    try:
        if not _private_file(fd):
            raise InvalidJournal('lock identity')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Busy('writer already holds this binding') from None
        yield root
    finally:
        os.close(fd)


def _load(root, dataset):
    try:
        fd = os.open(root / 'writer.json', os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, 'rb') as stream:
        if not _private_file(stream.fileno()) or os.fstat(stream.fileno()).st_size > LIMIT:
            raise InvalidJournal('journal identity')
        envelope = json.load(stream)
    if type(envelope) is not dict or set(envelope) != {'schema', 'dataset', 'records'}:
        raise InvalidJournal('journal shape')
    records = envelope['records']
    if envelope['schema'] != 1 or envelope['dataset'] != dataset or type(records) is not dict:
        raise InvalidJournal('journal binding')
    if not all(type(k) is str and DIGEST.fullmatch(k) and type(v) is dict and
               v.get('phase') in PHASES and
               ((set(v) == {'phase'} and v['phase'] == 'upload_intent') or
                (set(v) == {'phase', 'document'} and v['phase'] == 'parse_intent' and
                 type(v['document']) is str and IDENTITY.fullmatch(v['document'])))
               for k, v in records.items()):
        raise InvalidJournal('record shape')
    return records


def _write(root, dataset, records):
    raw = json.dumps({'schema': 1, 'dataset': dataset, 'records': records},
                     sort_keys=True, separators=(',', ':')).encode()
    if len(raw) > LIMIT:
        raise InvalidJournal('journal limit')
    name = None
    try:
        with tempfile.NamedTemporaryFile(dir=root, mode='wb', delete=False) as stream:
            name = stream.name
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, root / 'writer.json')
        name = None
        dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if name is not None:
            os.unlink(name)


def _one(root, dataset, records, path, hashed, load_source, native):
    try:
        raw = load_source(path)
    except (OSError, ValueError):
        return 'hold_source_changed'
    if (type(raw) is not bytes or not 1 <= len(raw) <= LIMIT or
            hashlib.sha256(raw).hexdigest() != hashed):
        return 'hold_source_changed'
    key = hashlib.sha256(path.encode() + b'\0' + hashed.encode()).hexdigest()
    name = 'sealed-increment-' + key + '.md'
    record = records.get(key)
    try:
        hits = native.find_exact(name)
        if (type(hits) is not list or len(hits) > 1 or
                any(type(d) is not str or not IDENTITY.fullmatch(d) for d in hits)):
            return 'hold_remote_identity'
        if record is None:
            if hits:
                return 'hold_preexisting'
            record = records[key] = {'phase': 'upload_intent'}
            _write(root, dataset, records)  # Persist before any native mutation.
            try:
                native.upload(name, raw)
            except (OSError, ValueError, RuntimeError):
                return 'hold_upload_uncertain'
            hits = native.find_exact(name)
        if hits == []:
            return 'hold_upload_uncertain'
        if type(hits) is not list or len(hits) != 1 or type(hits[0]) is not str or not IDENTITY.fullmatch(hits[0]):
            return 'hold_remote_identity'
        doc = hits[0]
        if record.get('document', doc) != doc:
            return 'hold_remote_identity'
        original = native.original(doc)
        if type(original) is not bytes or original != raw:
            return 'hold_original_mismatch'
        state = native.status(doc)
        if state == 'COMPLETED':
            return 'verified_stage' if native.cited(doc, hashed) is True else 'hold_citation'
        if state in ('SCHEDULED', 'RUNNING'):
            return 'await_parse'
        if state != 'UNSTART':
            return 'hold_parse_state'
        if record['phase'] == 'parse_intent':
            return 'hold_parse_uncertain'
        records[key] = {'phase': 'parse_intent', 'document': doc}
        _write(root, dataset, records)  # Never replay a timed-out parse request.
        try:
            native.start_parse(doc)
        except (OSError, ValueError, RuntimeError):
            return 'hold_parse_uncertain'
        return 'await_parse'
    except (OSError, ValueError, RuntimeError):
        return 'hold_native_or_journal'


def advance(directory, bound, live, load_source, native, *, dataset):
    """Stage at most a bounded list; never mutate bound or delete or activate anything."""
    if (type(dataset) is not str or not IDENTITY.fullmatch(dataset) or
            getattr(native, 'dataset_id', None) != dataset):
        return {'status': 'hold_dataset_mismatch', 'staged': []}
    try:
        planned = increment.plan(bound, live)
        if planned['disposition'] != 'stage_only':
            return {'status': planned['disposition'], 'staged': []}
        if len(planned['stage']) > RECORD_LIMIT:
            return {'status': 'hold_batch_limit', 'staged': []}
        with gate(directory) as root:
            records = _load(root, dataset)
            staged = [{'path': path, 'status': _one(root, dataset, records, path, hashed, load_source, native)}
                      for path, hashed in planned['stage']]
        return {'status': 'stage_only', 'staged': staged}
    except Busy:
        return {'status': 'hold_busy', 'staged': []}
    except (OSError, ValueError, TypeError):
        return {'status': 'hold_binding_or_journal', 'staged': []}
