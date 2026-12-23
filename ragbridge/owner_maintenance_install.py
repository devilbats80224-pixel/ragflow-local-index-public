"""Prospective controller entrypoint. No shell, listener, credentials, or CLI."""
import hashlib,json,os,re,stat,time
from contextlib import contextmanager
from pathlib import Path

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()

def unique_pairs(pairs):
    out={}
    for k,v in pairs:
        if k in out:raise ValueError("duplicate owner manifest field")
        out[k]=v
    return out

def maintain(raw, *, authenticate, live, directory, gate, handle, observe):
    """Trusted owner-controller callbacks only. No default authorization."""
    try:
        m=json.loads(raw,object_pairs_hook=unique_pairs)
        if canonical(m)!=raw or set(m)!={'dataset','runtime','relay','sources','expiry','nonce','reader','before','final','graph'}:
            return 'hold_manifest'
        if (not re.fullmatch('[a-f0-9]{32}',m['dataset']) or
            not all(re.fullmatch('[a-f0-9]{64}',m[k]) for k in ('runtime','relay','nonce','reader','before','final','graph')) or
            type(m['expiry']) is not int or type(m['sources']) is not list or
            len(m['sources'])!=8 or m['reader']==m['relay']):
            return 'hold_manifest'
        ids=set();paths=set()
        for x in m['sources']:
            if (type(x) is not dict or set(x)!={'path','old_id','old_sha','new_sha'}
                or type(x['path']) is not str or not x['path'].endswith('.md') or x['path'].startswith('/') or '..' in x['path'].split('/')
                or x['path'] in paths or x['old_id'] in ids
                or not re.fullmatch('[a-f0-9]{32}',x['old_id'])
                or any(not re.fullmatch('[a-f0-9]{64}',x[k]) for k in ('old_sha','new_sha'))
                or x['old_sha']==x['new_sha']):
                return 'hold_manifest'
            ids.add(x['old_id']);paths.add(x['path'])
        if m['expiry']<=int(time.time()) or authenticate(raw) is not True or live(raw) is not True:
            return 'hold_owner_or_scope'
        if type(directory) is not Path and not isinstance(directory,Path):return 'hold_directory'
        if not directory.is_absolute() or directory.resolve()!=directory:return 'hold_directory'
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            st=os.fstat(dfd)
            link=directory.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o077
                    or (st.st_dev,st.st_ino)!=(link.st_dev,link.st_ino)):
                return 'hold_directory'
            key='one-shot-'+m['nonce']+'.claim'
            content=hashlib.sha256(raw).hexdigest().encode()
            def same_directory():
                latest=directory.lstat()
                return (latest.st_dev,latest.st_ino)==(st.st_dev,st.st_ino) and latest.st_uid==st.st_uid and not latest.st_mode&0o077
            new=True
            try:
                fd=os.open(key,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=dfd)
            except FileExistsError:
                new=False
                fd=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
            try:
                fs=os.fstat(fd)
                if not stat.S_ISREG(fs.st_mode) or fs.st_uid!=os.geteuid() or fs.st_mode&0o077:
                    return 'hold_directory'
                if new:
                    os.write(fd,content);os.fsync(fd);os.fsync(dfd)
                def intact():
                    try:
                        live_claim=os.stat(key,dir_fd=dfd,follow_symlinks=False)
                        return (same_directory() and stat.S_ISREG(live_claim.st_mode)
                                and (live_claim.st_dev,live_claim.st_ino)==(fs.st_dev,fs.st_ino)
                                and live_claim.st_uid==fs.st_uid and not live_claim.st_mode&0o077
                                and os.pread(fd,len(content)+1,0)==content)
                    except OSError:return False
                def active():
                    return intact() and m['expiry']>int(time.time()) and live(raw) is True
                if not active():return 'hold_owner_or_scope'
                if not new:
                    value=observe(raw)
                    return value if active() else 'hold_owner_or_scope'
                with gate(raw,active):
                    if not active():return 'hold_owner_or_scope'
                    value=handle(raw,active)
                    return value if active() else 'hold_owner_or_scope'
            finally:os.close(fd)
        finally:os.close(dfd)
    except (TypeError,ValueError,KeyError,OSError,RuntimeError):
        return 'hold_owner_or_scope'
