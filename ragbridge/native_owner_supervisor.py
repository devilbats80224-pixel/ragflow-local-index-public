"""Bounded owner-process cold startup with existing stock read-only auth.

Only a separately authenticated local owner installer may supply current
approval, stock/host identity and the protected credential path. This module
does not mint credentials or accept browser tokens, choose a dataset/endpoint,
publish a service, change a registry, or invoke a writer. It holds one local
same-label lease while independently authenticating the original stock owner
and reading exact pinned originals. A failed startup releases only its own
lease. The caller owns installation, actual predecessor identity and rollback.
"""
from contextlib import contextmanager
from copy import deepcopy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .owner_stock_readback import StockOwnerAccess,TOKEN
from .generation import _flatten,read_native_projection

SHA=re.compile(r'[0-9a-f]{64}\Z')
ID=re.compile(r'[0-9a-f]{32}\Z')
LABEL=re.compile(r'[A-Za-z0-9._-]{1,160}\Z')
PRINCIPAL={'account','tenant','dataset','owner','permission','existing_only','runtime'}
MAX_ORIGINAL=1048576


class OwnerHold(ValueError):
    pass


def need(ok):
    if not ok:raise OwnerHold('native owner read-only cold startup held')


def private_directory(path):
    p=Path(path)
    need(p.is_absolute() and p.resolve()==p)
    s=p.stat()
    need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077)
    return p


def directory_identity(path):
    s=private_directory(path).stat()
    return (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode))


def credential_identity(path):
    p=Path(path);parent=p.parent
    need(p.is_absolute() and parent.resolve()==parent)
    d=parent.lstat();s=p.lstat()
    # The original owner-private file may live in an existing readable 0755
    # project directory, but no other user may modify that directory or file.
    need(stat.S_ISDIR(d.st_mode) and d.st_uid==os.getuid() and not d.st_mode&0o022)
    need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077 and 1<=s.st_size<=256)
    return (d.st_dev,d.st_ino,d.st_uid,stat.S_IMODE(d.st_mode),s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode),s.st_size,s.st_mtime_ns)


@contextmanager
def same_label_lease(directory,label,expected_directory=None):
    """One lock for the same label; no process stop or stale lock adoption."""
    need(type(label) is str and LABEL.fullmatch(label))
    identity=directory_identity(directory)
    need(expected_directory is None or identity==expected_directory)
    p=private_directory(directory)/(hashlib.sha256(label.encode()).hexdigest()+'.owner')
    fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    active=False
    def current():
        try:
            a=os.fstat(fd);b=p.lstat()
            return (active and directory_identity(directory)==identity and stat.S_ISREG(b.st_mode) and
                    (a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and
                    a.st_uid==os.getuid() and not a.st_mode&0o077)
        except OSError:return False
    try:
        s=os.fstat(fd);need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except OSError:raise OwnerHold('same owner label already held') from None
        active=True;need(current())
        yield current
    finally:
        active=False;os.close(fd)


@contextmanager
def _protected_credential(path,approved,expected=None):
    """Owner-internal closure; never expose a credential as a review result."""
    need(callable(approved) and approved() is True)
    p=Path(path);identity=credential_identity(p)
    need(expected is None or identity==expected)
    try:fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    except OSError:raise OwnerHold('protected owner credential held') from None
    buffer=bytearray()
    active=True
    try:
        s=os.fstat(fd)
        need(stat.S_ISREG(s.st_mode) and (s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode),s.st_size,s.st_mtime_ns)==identity[4:])
        buffer.extend(os.read(fd,257))
        t=p.lstat()
        need(len(buffer)==s.st_size and (s.st_dev,s.st_ino)==(t.st_dev,t.st_ino)
             and (s.st_size,s.st_mtime_ns)==(t.st_size,t.st_mtime_ns) and approved() is True)
        def read():
            need(active and approved() is True and credential_identity(p)==identity)
            q=p.lstat()
            need((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns)==(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns))
            token=bytes(buffer).decode('ascii').strip();need(TOKEN.fullmatch(token))
            return token
        yield read
    finally:
        active=False;buffer[:]=b'\0'*len(buffer);os.close(fd)


class ReadOnlyOwnerSession:
    """One concrete existing stock owner; no generic request or token access."""
    def __init__(self,stock,read,live,principal,manifest,retained):
        self._stock=stock;self._read=read;self._live=live
        self._principal=deepcopy(principal);self._active=deepcopy(manifest);self._retained=deepcopy(retained)
        a,b=_flatten(manifest),_flatten(retained)
        need(len(a)==22 and all(a[k]==b[k] for k in a.keys()&b.keys()))
        self._expected=b|a;self._ready_ids=None

    def _read_get(self,path,limit):
        need(self._live() is True and self._stock.principal==self._principal and self._stock.checked_stock is not None)
        token=self._read()
        # Private fixed route, always exact existing stock inside the container.
        cfg=bytearray(('url = "http://127.0.0.1'+path+'"\nheader = "Authorization: Bearer '+token+'"\n').encode())
        try:
            result=self._stock._run(["exec","-i",self._stock.app,"/usr/bin/curl","--disable","--noproxy","*","--proto","=http","--max-redirs","0","--max-time","5","--fail","--silent","--max-filesize",str(limit),"--config","-"],bytes(cfg),limit=limit,timeout=9)
            need(self._live() is True);return result
        finally:cfg[:]=b'\0'*len(cfg)

    def catalog(self):
        rows=[];prefix='/api/v1/datasets/'+self._principal['dataset']
        for page in range(1,5):
            obj=json.loads(self._read_get(prefix+f'/documents?page={page}&page_size=100',MAX_ORIGINAL))
            need(type(obj) is dict and obj.get('code')==0 and type(obj.get('data')) is dict)
            data=obj['data'];total=data['total'];items=data['docs']
            need(type(total) is int and total==len(self._expected) and type(items) is list and len(items)==min(100,total-len(rows)))
            rows.extend(items)
            if len(rows)==total:break
        need(len(rows)==len(self._expected) and {row['id'] for row in rows}==set(self._expected))
        return rows

    def _original(self,document):
        need(type(document) is str and ID.fullmatch(document) and document in self._expected)
        raw=self._read_get('/api/v1/datasets/'+self._principal['dataset']+'/documents/'+document,MAX_ORIGINAL)
        need(0<len(raw)<=MAX_ORIGINAL and hashlib.sha256(raw).hexdigest()==self._expected[document])
        return raw

    def original_digest(self,dataset,document):
        need(dataset==self._principal['dataset'] and document in self._expected)
        return hashlib.sha256(self._original(document)).hexdigest()

    def originals_verified(self):
        before=self.catalog()
        for doc in sorted(self._expected):self._original(doc)
        need(self.catalog()==before)
        return {'active_originals':len(self._active),'total_originals':len(self._expected),'write_enabled':False}

    def retrieve(self,dataset,documents,query):
        """Stock semantic retrieval is POST but does not create/edit an index.

        Fixed path, existing scoped active IDs only, no other request fields.
        Used exclusively by the pinned original read-only MCP citation adapter.
        """
        ids=sorted(_flatten(self._active))
        need(self._ready_ids==tuple(ids) and dataset==self._principal['dataset'] and type(documents) is list and documents==ids
             and type(query) is str and 2<=len(query.strip())<=240 and all(c.isprintable() for c in query)
             and self._live() is True and self._stock.principal==self._principal and self._stock.checked_stock is not None)
        token=self._read();need(TOKEN.fullmatch(token))
        body=json.dumps({'question':query.strip(),'dataset_ids':[dataset],'document_ids':ids,
                         'page_size':16,'use_kg':False,'include_knowledge_compilation':False},separators=(',',':'))
        cfg=bytearray(('url = "http://127.0.0.1/api/v1/retrieval"\nrequest = "POST"\nheader = "Content-Type: application/json"\nheader = "Authorization: Bearer '+token+'"\ndata-binary = '+json.dumps(body)+'\n').encode())
        try:
            need(len(cfg)<=4096)
            raw=self._stock._run(["exec","-i",self._stock.app,"/usr/bin/curl","--disable","--noproxy","*","--proto","=http","--max-redirs","0","--max-time","30","--fail","--silent","--max-filesize","500000","--config","-"],bytes(cfg),limit=500000,timeout=32)
            obj=json.loads(raw);need(self._live() is True and obj.get('code')==0)
            chunks=obj['data']['chunks']
            need(type(chunks) is list and len(chunks)<=20 and all(type(row) is dict and row.get('document_id') in ids and row.get('dataset_id',dataset)==dataset for row in chunks))
            return chunks
        finally:cfg[:]=b'\0'*len(cfg)

    def ready_projection(self):
        """The existing strict COMPLETED/nonempty-chunk gate remains mandatory."""
        self._ready_ids=None
        result=read_native_projection(self._active,self._retained,self.catalog,self._original)
        self._ready_ids=result
        return result


@contextmanager
def cold_owner_readonly(*,directory,directory_pin,label,credential_path,credential_pin,expected_stock,principal,
                       active,retained,approve,current,stock_factory):
    """Actual owner-process auth and exact originals, not an activation grant.

    approve/current are the independent *live* installer authority and scope
    observations, never inferred from historical receipts or UI login alone.
    stock_factory constructs the existing authenticated stock access with this
    lease predicate; it must be the independently pinned host/container adapter.
    No stock request occurs before independent approval and exclusive label.
    """
    try:
        need(type(principal) is dict and set(principal)==PRINCIPAL and principal['owner'] is True
             and principal['existing_only'] is True and principal['permission']=='me'
             and all(type(principal[k]) is str and ID.fullmatch(principal[k]) for k in ('account','tenant','dataset'))
             and SHA.fullmatch(principal['runtime']) and SHA.fullmatch(expected_stock))
        a,b=_flatten(active),_flatten(retained)
        need(len(a)==22 and all(a[k]==b[k] for k in a.keys()&b.keys()))
        binding={'label':label,'principal':deepcopy(principal),'stock':expected_stock,
                 'manifest':hashlib.sha256(json.dumps({'active':active,'retained':retained},sort_keys=True).encode()).hexdigest(),
                 'scope':'existing_read_only','write_enabled':False,
                 'directory_pin':directory_pin,'credential_pin':credential_pin}
        need(all(callable(x) for x in (approve,current,stock_factory)))
        # Pins are from this independently approved maintenance attempt, not
        # permanent timestamps that prevent a later normal revalidation.
        need(directory_identity(directory)==directory_pin and credential_identity(credential_path)==credential_pin)
        with same_label_lease(directory,label,directory_pin) as lease:
            def live():return lease() and approve(deepcopy(binding)) is True and current(deepcopy(binding)) is True
            need(live())
            with _protected_credential(credential_path,live,credential_pin) as read:
                stock=stock_factory(live)
                need(isinstance(stock,StockOwnerAccess) and stock.dataset==principal['dataset'] and stock.instance==principal['runtime'])
                need(live() and stock.authenticate(read(),expected_stock)==principal and live())
                session=ReadOnlyOwnerSession(stock,read,live,principal,active,retained)
                yield session
                need(live())
    except Exception:
        raise OwnerHold('native owner read-only cold startup held') from None
