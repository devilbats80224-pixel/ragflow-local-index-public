"""Read-only first-append rollback-risk classification. Grants no permission.

A native owner must independently prove the catalog fingerprint; this module
cannot authenticate, authorize, stop, restore or write any service or record.
Even the unchanged classification only describes the observation, never a
bootable fallback or permission to replace the active descriptor.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat

from .owner_event_lifecycle import EventJournal

_SHA = re.compile(r'[0-9a-f]{64}\Z')


def _require(ok):
    if not ok:
        raise ValueError('handoff journal held')


def _file_pin(s):
    _require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and
             stat.S_IMODE(s.st_mode) == 0o600 and s.st_nlink == 1)
    return (s.st_dev, s.st_ino, s.st_uid, s.st_mode, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


@dataclass(frozen=True)
class JournalSnapshot:
    directory: tuple
    records: tuple


def snapshot(root):
    """Observe the existing append-only event journal with original record reader."""
    _require(isinstance(root, Path) and root.is_absolute() and root.resolve() == root)
    def directory():
        s = root.lstat()
        _require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.geteuid() and
                 stat.S_IMODE(s.st_mode) == 0o700)
        return (s.st_dev, s.st_ino, s.st_uid, s.st_mode)
    def inventory():
        d = directory()
        events = {e.key: e for e in EventJournal.discover(root)}
        paths = sorted(root.iterdir())
        _require(len(paths) <= 16384)
        records = []
        for p in paths:
            key, phase = p.name.split('-', 1)
            _require(key in events and phase.endswith('.json'))
            before = _file_pin(p.lstat())
            original = EventJournal(root, events[key]).read(phase[:-5])
            _require(before == _file_pin(p.lstat()))
            records.append((p.name, before, original['sha']))
        _require(d == directory() and paths == sorted(root.iterdir()))
        return JournalSnapshot(d, tuple(records))
    first = inventory()
    _require(first == inventory())
    return first


def recovery_classification(before, root, prior_catalog_sha, observed_catalog_sha):
    """Describe risk only; callers must not equate this result with authority.

    An append intent, any additional record, or any observed catalog change
    means retain and reconcile; even if the physical document count is equal.
    A missing or replaced prior record is unverified and cannot be rolled back.
    """
    try:
        _require(type(before) is JournalSnapshot and
                 all(type(x) is str and _SHA.fullmatch(x)
                     for x in (prior_catalog_sha, observed_catalog_sha)))
        now = snapshot(root)
        _require(before.directory == now.directory)
        old = {x[0]: x[1:] for x in before.records}
        current = {x[0]: x[1:] for x in now.records}
        _require(len(old) == len(before.records) and len(current) == len(now.records))
        _require(all(current.get(k) == v for k, v in old.items()))
        if now != before or observed_catalog_sha != prior_catalog_sha:
            return 'preserve_and_reconcile'
        return 'candidate_preappend_unchanged'
    except (OSError, ValueError, TypeError, KeyError):
        return 'hold_unverified'
