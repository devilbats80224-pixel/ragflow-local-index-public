"""Fail-closed staging policy for an already protected native provider.

This module has no endpoint, HTTP client, credentials, installer, or grant
issuer. A separately authenticated owner process owns the attestation and
native transport; synthetic callers cannot authorize a real provider.
"""
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from .sequence import digest

ID = re.compile(r'[a-f0-9]{32}\Z')
SHA = re.compile(r'[a-f0-9]{64}\Z')
NAME = re.compile(r'[a-z0-9][a-z0-9-]{9,63}\Z')
SLOT = re.compile(r'[a-z0-9-]{1,64}\Z')
CAP = 512_000_000
MAX_SOURCE = 1_048_576
FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK
STATE = 'local-staging.json'
LOCK = 'local-staging.lock'


class Held(RuntimeError):
    """An operator-visible hold, not a retry instruction."""


def _valid(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


class Broker:
    def __init__(self, approval, approval_pin, journal_directory, *, native, attest, usage_bytes):
        fields = {'instance', 'name', 'excluded', 'growth_cap', 'seed'}
        if (type(approval) is not dict or set(approval) != fields
                or not _valid(SHA, approval_pin) or digest(approval) != approval_pin
                or not _valid(SHA, approval['instance']) or not _valid(NAME, approval['name'])
                or type(approval['growth_cap']) is not int or not 1 <= approval['growth_cap'] <= CAP
                or type(approval['excluded']) is not list
                or not 2 <= len(approval['excluded']) <= 16
                or not all(_valid(ID, x) for x in approval['excluded'])
                or len(set(approval['excluded'])) != len(approval['excluded'])
                or type(approval['seed']) is not dict or len(approval['seed']) != 22
                or not all(_valid(SLOT, k) and _valid(SHA, v) for k, v in approval['seed'].items())
                or not isinstance(journal_directory, Path) or not journal_directory.is_absolute()
                or not all(callable(fn) for fn in (native, attest, usage_bytes))):
            raise Held('staging_approval_binding')
        self._approval = json.loads(json.dumps(approval))
        self._pin, self._directory = approval_pin, journal_directory
        self._native, self._attest, self._usage = native, attest, usage_bytes
        descriptor = self._dir_open()
        self._identity = (os.fstat(descriptor).st_dev, os.fstat(descriptor).st_ino)
        os.close(descriptor)

    def _dir_open(self):
        try:
            fd = os.open(self._directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            info = os.fstat(fd)
            if info.st_uid != os.getuid() or info.st_mode & 0o077:
                os.close(fd)
                raise Held('staging_journal_scope')
            return fd
        except OSError:
            raise Held('staging_journal_scope') from None

    def _require(self, operation, dataset=None, **bound):
        expected = {'approval': self._pin, 'instance': self._approval['instance'],
                    'dataset': dataset, 'operation': operation, **bound}
        try:
            granted = self._attest(dict(expected))
        except Exception:
            raise Held('staging_owner_attestation_missing') from None
        if granted != expected:
            raise Held('staging_owner_attestation_missing')

    def _call(self, operation, dataset=None, *, attrs=None, bound=None):
        self._require(operation, dataset, **(bound or {}))
        try:
            return self._native(operation, dict(attrs or {}))
        except Exception:
            raise Held('staging_native_result_uncertain') from None

    @contextmanager
    def _session(self):
        fd = self._dir_open()
        lfd = None
        try:
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != self._identity:
                raise Held('staging_journal_scope')
            lfd = os.open(LOCK, os.O_RDWR | os.O_CREAT | FLAGS, 0o600, dir_fd=fd)
            self._guard_file(lfd)
            try:
                fcntl.flock(lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Held('staging_single_writer_busy') from None
            yield fd
        except OSError:
            raise Held('staging_journal_io') from None
        finally:
            if lfd is not None:
                os.close(lfd)
            os.close(fd)

    @staticmethod
    def _guard_file(fd):
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise Held('staging_journal_file_scope')

    def _load(self, fd):
        try:
            raw = os.open(STATE, os.O_RDONLY | FLAGS, dir_fd=fd)
        except FileNotFoundError:
            return None
        try:
            self._guard_file(raw)
            data = os.read(raw, 65_537)
            if len(data) > 65_536:
                raise Held('staging_journal_length')
            obj = json.loads(data)
        except ValueError:
            raise Held('staging_journal_encoding') from None
        finally:
            os.close(raw)
        if (type(obj) is not dict or obj.get('approval') != self._pin
                or type(obj.get('baseline')) is not int or obj['baseline'] < 0
                or type(obj.get('last')) is not int or obj['last'] < obj['baseline']
                or type(obj.get('rows')) is not dict):
            raise Held('staging_journal_binding')
        return obj

    def _save(self, fd, obj):
        scratch = 'pending-' + secrets.token_hex(12)
        desc = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL | FLAGS, 0o600, dir_fd=fd)
        try:
            with os.fdopen(desc, 'wb') as dest:
                dest.write(json.dumps(obj, sort_keys=True, separators=(',', ':')).encode())
                dest.flush()
                os.fsync(dest.fileno())
            os.replace(scratch, STATE, src_dir_fd=fd, dst_dir_fd=fd)
            os.fsync(fd)
        finally:
            try:
                os.unlink(scratch, dir_fd=fd)
            except FileNotFoundError:
                pass

    def _size(self, dataset=None):
        self._require('usage_bytes', dataset)
        try:
            value = self._usage()
        except Exception:
            raise Held('staging_capacity_unavailable') from None
        if type(value) is not int or value < 0:
            raise Held('staging_capacity_unavailable')
        return value

    def _checkpoint(self, fd, state, dataset):
        value = self._size(dataset)
        if value < state['last'] or value - state['baseline'] > self._approval['growth_cap']:
            state['phase'] = 'capacity_hold'
            self._save(fd, state)
            raise Held('staging_capacity_hold')
        state['last'] = value
        self._save(fd, state)

    def create(self):
        name = self._approval['name']
        self._require('create_private', name=name)
        with self._session() as fd:
            if self._load(fd) is not None:
                raise Held('staging_create_already_consumed')
            if self._call('fixed_name_lookup', attrs={'name': name}, bound={'name': name}) != []:
                raise Held('staging_name_not_absent')
            base = self._size()
            state = {'approval': self._pin, 'dataset': None, 'phase': 'create_intent',
                     'baseline': base, 'last': base, 'rows': {}}
            self._save(fd, state)
            result = self._call('create_private', attrs={'name': name, 'private': True},
                                bound={'name': name})
            if (type(result) is not dict or set(result) != {'dataset', 'name', 'private'}
                    or not _valid(ID, result['dataset']) or result['dataset'] in self._approval['excluded']
                    or result['name'] != name or result['private'] is not True):
                raise Held('staging_create_identity_uncertain')
            dataset = result['dataset']
            if self._call('exact_metadata', dataset, attrs={'dataset': dataset}) != {
                    'dataset': dataset, 'name': name, 'private': True, 'documents': 0}:
                raise Held('staging_empty_readback_unverified')
            state.update(dataset=dataset, phase='seed_ready')
            self._checkpoint(fd, state, dataset)
            return dataset

    def seed(self, dataset, slot, body):
        expected = self._approval['seed'].get(slot) if _valid(SLOT, slot) else None
        if (not _valid(ID, dataset) or dataset in self._approval['excluded']
                or expected is None or type(body) is not bytes or not 0 < len(body) <= MAX_SOURCE
                or hashlib.sha256(body).hexdigest() != expected):
            raise Held('staging_seed_scope')
        binding = {'slot': slot, 'sha256': expected}
        self._require('seed_exact', dataset, **binding)
        with self._session() as fd:
            state = self._load(fd)
            if (state is None or state.get('phase') != 'seed_ready'
                    or state.get('dataset') != dataset or slot in state['rows']):
                raise Held('staging_seed_sequence')
            self._checkpoint(fd, state, dataset)
            state['phase'] = 'seed_intent'
            state['rows'][slot] = {'source_sha256': expected, 'document': None}
            self._save(fd, state)
            result = self._call('seed_exact', dataset, attrs={'dataset': dataset, 'slot': slot, 'body': body},
                                bound=binding)
            if (type(result) is not dict or set(result) != {'dataset', 'document'} or result['dataset'] != dataset
                    or not _valid(ID, result['document'])
                    or result['document'] in {r['document'] for r in state['rows'].values()}):
                raise Held('staging_seed_identity_uncertain')
            state['rows'][slot]['document'] = result['document']
            # A subsequent phase must reconcile exact native bytes and parsing.
            # Merely having a POST ack must never allow another unverified seed.
            state['phase'] = 'seed_readback_required'
            self._checkpoint(fd, state, dataset)
            return result['document']

    def verify_seed(self, dataset, slot):
        expected = self._approval['seed'].get(slot) if _valid(SLOT, slot) else None
        if expected is None or not _valid(ID, dataset) or dataset in self._approval['excluded']:
            raise Held('staging_seed_scope')
        with self._session() as fd:
            state = self._load(fd)
            if (state is None or state.get('dataset') != dataset
                    or state.get('phase') not in ('seed_readback_required', 'seed_parse_ack')
                    or type(state['rows'].get(slot)) is not dict):
                raise Held('staging_seed_sequence')
            row = state['rows'][slot]
            document = row.get('document')
            if row.get('source_sha256') != expected or not _valid(ID, document) or row.get('verified') is True:
                raise Held('staging_seed_sequence')
            attrs = {'dataset': dataset, 'document': document}
            bound = {'slot': slot, 'document': document, 'sha256': expected}
            self._require('seed_original_exact', dataset, **bound)
            self._require('seed_parse_status', dataset, **bound)
            self._checkpoint(fd, state, dataset)
            source = self._call('seed_original_exact', dataset, attrs=attrs, bound=bound)
            if (type(source) is not bytes or not 0 < len(source) <= MAX_SOURCE
                    or hashlib.sha256(source).hexdigest() != expected):
                raise Held('staging_seed_original_mismatch')
            if state['phase'] == 'seed_readback_required':
                self._require('seed_parse_exact', dataset, **bound)
                state['phase'] = 'seed_parse_intent'
                self._save(fd, state)
                result = self._call('seed_parse_exact', dataset, attrs=attrs, bound=bound)
                if result != {**attrs, 'accepted': True}:
                    raise Held('staging_seed_parse_uncertain')
                state['phase'] = 'seed_parse_ack'
                self._checkpoint(fd, state, dataset)
            parsed = self._call('seed_parse_status', dataset, attrs=attrs, bound=bound)
            if (type(parsed) is not dict or parsed.get('dataset') != dataset
                    or parsed.get('document') != document):
                raise Held('staging_seed_status_unverified')
            if parsed.get('status') in ('PENDING', 'RUNNING'):
                return {'status': 'parse_pending', 'dataset': dataset, 'document': document}
            count = parsed.get('chunks')
            if parsed.get('status') != 'COMPLETED' or type(count) is not int or count <= 0:
                raise Held('staging_seed_status_unverified')
            row['verified'] = True
            done = len(state['rows']) == len(self._approval['seed'])
            if done and not all(v.get('verified') is True for v in state['rows'].values()):
                raise Held('staging_seed_status_unverified')
            state['phase'] = 'seed_complete' if done else 'seed_ready'
            self._checkpoint(fd, state, dataset)
            return {'status': state['phase'], 'dataset': dataset, 'document': document}
