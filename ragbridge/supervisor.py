"""Non-active host deployment primitives. No launcher, credentials or global config writes."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import stat
import tempfile

from . import local_socket, writer

HASH=re.compile('[0-9a-f]{64}')
DATASET=re.compile('[0-9a-f]{32}')
BOUND=8192
LABEL='local.index.owner-reader'


class Stop(ValueError):
    """Safe deployment gate did not pass."""


def _sha(payload):
    return hashlib.sha256(payload).hexdigest()


def _file(path, *, cap=BOUND, executable=False):
    path=Path(path)
    try:
        local_socket.private_dir(path.parent)
        fd=os.open(path,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            if (not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or
                s.st_mode&0o077 or not 1<=s.st_size<=cap or
                (executable and not s.st_mode&stat.S_IXUSR)):
                raise Stop('file is not owner-private')
            raw=f.read(cap+1)
            after=os.fstat(f.fileno())
            if (len(raw)!=s.st_size or s.st_mtime_ns!=after.st_mtime_ns or
                    s.st_ctime_ns!=after.st_ctime_ns):
                raise Stop('file changed while reading')
            return raw
    except OSError:
        raise Stop('file unavailable or unsafe') from None


def _payload(raw):
    try:
        data=json.loads(raw)
    except (UnicodeError,ValueError,RecursionError):
        raise Stop('invalid JSON') from None
    if type(data) is not dict:
        raise Stop('invalid JSON object')
    return data


def load_candidate(path, expected_sha256):
    """Read private, separately pinned immutable intent. Excludes command, URL and secrets."""
    raw=_file(path)
    if _sha(raw)!=expected_sha256:
        raise Stop('candidate manifest digest mismatch')
    b=_payload(raw)
    hashes={'release_sha256','reader_sha256','writer_sha256','source_sha256'}
    if (set(b)!=hashes|{'schema','dataset','transport','writer_can_delete'} or
            type(b['schema']) is not int or b['schema']!=1 or
            any(type(b[k]) is not str or not HASH.fullmatch(b[k]) for k in hashes) or
            type(b['dataset']) is not str or not DATASET.fullmatch(b['dataset']) or
            b['transport']!='owner_unix' or b['writer_can_delete'] is not False):
        raise Stop('candidate manifest scope')
    return b


@dataclass(frozen=True)
class _Verified:
    dataset: str
    release: str
    source: str


def _verify(candidate, read_receipt, write_receipt):
    """Require exact real-target proofs. Callers own receipt provenance and must verify it."""
    common={'target_dataset':candidate['dataset'],'evidence':'real_private_source',
            'release_sha256':candidate['release_sha256'],'source_sha256':candidate['source_sha256']}
    for receipt in (read_receipt,write_receipt):
        if type(receipt) is not dict or any(receipt.get(k)!=v for k,v in common.items()):
            raise Stop('receipt target/snapshot mismatch')
    if (read_receipt.get('reader_sha256')!=candidate['reader_sha256'] or
            type(read_receipt.get('exact_citations')) is not int or read_receipt['exact_citations']<2):
        raise Stop('read proof missing')
    if (write_receipt.get('writer_sha256')!=candidate['writer_sha256'] or
            write_receipt.get('prior_unchanged') is not True or
            write_receipt.get('legacy_writer_isolated') is not True or
            write_receipt.get('writer_can_delete') is not False or
            write_receipt.get('exact_citation') is not True or
            type(write_receipt.get('first_uploads')) is not int or write_receipt['first_uploads']!=1 or
            type(write_receipt.get('repeat_uploads')) is not int or write_receipt['repeat_uploads']!=0):
        raise Stop('write or isolation proof missing')
    return _Verified(candidate['dataset'],candidate['release_sha256'],candidate['source_sha256'])


def load_proofs(candidate, reader_path, reader_sha, writer_path, writer_sha):
    """Accept only receipt files pinned independently by the trusted owner-local controller."""
    read_raw=_file(reader_path)
    write_raw=_file(writer_path)
    if _sha(read_raw)!=reader_sha or _sha(write_raw)!=writer_sha:
        raise Stop('separately pinned receipt byte digest mismatch')
    return _verify(candidate,_payload(read_raw),_payload(write_raw))


def _write(path, raw):
    name=None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent,mode='wb',delete=False) as f:
            name=f.name
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name,path)
        name=None
        fd=os.open(path.parent,os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if name is not None:
            os.unlink(name)


def switch(directory, expected_previous, verification, post_probe):
    """Apply only this writer-locked owner-local selector; CAS rollback on failed readback.

    Never starts or stops a service or re-enables a legacy writer. The controller must provide its
    own independently verified receipts, not promises derived from this fixture.
    """
    if type(verification) is not _Verified:
        raise Stop('exact verification required')
    root=local_socket.private_dir(directory)
    path=root/'active.json'
    with writer.gate(root):
        old=_file(path)
        if _sha(old)!=expected_previous or _payload(old).get('mode') not in ('held','approved-new'):
            raise Stop('selector changed or previous mode unsafe')
        new=json.dumps({'mode':'approved-new','dataset':verification.dataset,
                        'release_sha256':verification.release,'source_sha256':verification.source},
                       sort_keys=True,separators=(',',':')).encode()
        interrupted=None
        try:
            _write(path,new)
            if _file(path)==new and post_probe() is True and _file(path)==new:
                return True
        except BaseException as problem:
            if not isinstance(problem,Exception):
                interrupted=problem
        current=_file(path)
        if current!=old:
            if current!=new:
                raise Stop('selector changed after write; not overwriting')
            _write(path,old)
            if _file(path)!=old:
                raise Stop('rollback readback mismatch')
        if interrupted is not None:
            raise interrupted
        return False


def launch_preview(directory, executable, expected_sha256):
    """Render an explicitly disabled launchd configuration for already packaged local code."""
    directory=local_socket.private_dir(directory)
    program=Path(executable)
    if (program.parent!=directory or expected_sha256!=
            _sha(_file(program,cap=64*1024*1024,executable=True))):
        raise Stop('host executable is not the pinned local file')
    return plistlib.dumps({'Label':LABEL,'ProgramArguments':[str(program)],
                           'WorkingDirectory':str(directory),'RunAtLoad':False,'KeepAlive':False})
