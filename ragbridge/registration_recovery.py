"""Explicit recovery from a restarted source-drifted owner reader, never automatic."""
import json
import os
import re
import stat
import time
import tomllib
from pathlib import Path

from . import route_preflight as p, supervisor as s, writer

TARGET='ragflow-owner-local'


def verified_evidence(archived, current, candidate, *, old_binding, new_binding):
    """Validate separately pinned evidence; the owner supplies native receipt provenance."""
    archive, old, new = map(p._pinned,(archived,current,candidate))
    a,b=p._identity(p._binding(old_binding)),p._identity(p._binding(new_binding))
    cites=archive.get('citation_sha256')
    if (set(archive)!={'evidence','binding','citation_sha256','source_archive_sha256'} or
            archive['evidence']!='historical_citations_no_socket_continuity' or
            archive['binding']!=old_binding or not p._hash(archive['source_archive_sha256']) or
            type(cites) is not list or len(cites)!=2 or not all(p._hash(x) for x in cites) or cites[0]==cites[1] or
            a==b or old_binding['dataset']==new_binding['dataset']):
        raise s.Stop('historical exact predecessor evidence missing')
    when=old.get('observed_unix')
    if (set(old)!={'evidence','reason','binding','socket_identity','observed_unix'} or
            old['evidence']!='current_owner_local_native_refusal' or old['reason']!='source_drift' or
            old['binding']!=old_binding or old['socket_identity']!=a or
            any(type(i) is not int for i in old['socket_identity']) or
            type(when) is not int or not 0<=time.time()-when<=900):
        raise s.Stop('current typed refusal or incumbent identity missing')
    p._proof(new,new_binding,b)
    return ('REGISTRY_RECOVERY_KNOWN_DEGRADED',archived[1],current[1],candidate[1])


def _read(path):
    root=path.parent
    st=root.lstat()
    if root.resolve()!=root or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o022:
        raise s.Stop('registry directory is not owner-controlled')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise s.Stop('registry must be an owner-only regular file')
        raw=stream.read(262145)
        end=os.fstat(stream.fileno())
        if len(raw)>262144 or len(raw)!=st.st_size or st.st_mtime_ns!=end.st_mtime_ns or st.st_ctime_ns!=end.st_ctime_ns:
            raise s.Stop('registry changed while reading or exceeds bound')
        return raw,(st.st_dev,st.st_ino)


def _candidate(old,new,old_command,new_command):
    if (type(new) is not bytes or len(new)>262144 or old_command==new_command or
            any(type(cmd) is not str or not cmd.startswith('/') or not cmd.isprintable() for cmd in (old_command,new_command))):
        raise s.Stop('exact absolute commands required')
    original, proposed=(tomllib.loads(x.decode()) for x in (old,new))
    item=original['mcp_servers'][TARGET]
    if item.get('command')!=old_command or set(item)!={'command'}:
        raise s.Stop('unexpected old registration contract')
    item['command']=new_command
    if original!=proposed:
        raise s.Stop('unrelated registry change')
    body=rb'(?m)(^\[mcp_servers\.ragflow-owner-local\][ \t]*\r?\n[ \t]*command[ \t]*=[ \t]*)([^\r\n]+)'
    found=list(re.finditer(body,old))
    if len(found)!=1:
        raise s.Stop('exact owner command line not found')
    at=found[0].span(2)
    if old[:at[0]]+json.dumps(new_command,ensure_ascii=False).encode()+old[at[1]:]!=new:
        raise s.Stop('only exact target command bytes may change')


def switch(path, expected_old_sha, new, old_command, new_command, *, lock_dir=None, preflight, post_probe):
    """Owner controller only. Postfailure restores exact prior bytes, known unavailable."""
    path=Path(path)
    with writer.gate(lock_dir if lock_dir is not None else path.parent):
        old,identity=_read(path)
        if s._sha(old)!=expected_old_sha:
            raise s.Stop('registry predecessor changed')
        _candidate(old,new,old_command,new_command)
        proof=preflight()
        if (type(proof) is not tuple or len(proof)!=4 or proof[0]!='REGISTRY_RECOVERY_KNOWN_DEGRADED'
                or any(not p._hash(i) for i in proof[1:]) or _read(path)!=(old,identity)):
            raise s.Stop('independent recovery evidence or registry CAS missing')
        written=None
        interrupted=None
        try:
            s._write(path,new)
            written=_read(path)
            if written[0]==new and post_probe() is True and _read(path)==written:
                return True
        except BaseException as err:
            if not isinstance(err,Exception):
                interrupted=err
        observed=_read(path)
        if observed!=(old,identity):
            if written is None or observed!=written or written[0]!=new:
                raise s.Stop('registry changed externally; refusing overwrite')
            s._write(path,old)
            if _read(path)[0]!=old:
                raise s.Stop('byte-exact registry rollback failed')
        if interrupted is not None:
            raise interrupted
        return False
