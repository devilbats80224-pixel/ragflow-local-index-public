"""Owner-side Docker exec framing for the already approved local transport.

Only deploy in the authenticated owner process, with separately supplied
inspection, owner receipt, scoped capability resolver and process executor.
No credential lookup, socket, endpoint listener, or standalone launch here.
"""
import hashlib
import json
import os
import re
from urllib.parse import quote

from .sequence import digest
from .staging_broker import Held, ID, SHA, NAME, MAX_SOURCE, _valid

ROOT = '/api/v1/datasets'
SUBPATH = re.compile(r'/api/v1/datasets/([a-f0-9]{32})/(documents\?page=1&page_size=(?:2|24)|documents(?:/[a-f0-9]{32})?|chunks)\Z')
AUTH = re.compile(r'Bearer [a-zA-Z0-9_.-]{12,200}\Z')
MIME = re.compile(r'(?:application/json|multipart/form-data; boundary=bound[a-f0-9]{48})\Z')


def _escape(raw):
    if not isinstance(raw, bytes) or b'\0' in raw or any(x < 32 and x not in (9, 10, 13) for x in raw):
        raise Held('owner_exec_non_text_transport')
    for first, second in ((b'\\',b'\\\\'), (b'"',b'\\"'), (b'\t',b'\\t'),
                          (b'\r',b'\\r'), (b'\n',b'\\n')):
        raw = raw.replace(first, second)
    return raw


class OwnerExec:
    def __init__(self, *, runtime_pin, owner_uid, creator_name, attest, inspect,
                 capability, execute, attest_created=None):
        if (type(owner_uid) is not int or owner_uid != os.getuid() or owner_uid != os.geteuid()
                or not _valid(SHA,runtime_pin) or not _valid(NAME,creator_name)
                or not all(callable(f) for f in (attest, inspect, capability, execute))
                or (attest_created is not None and not callable(attest_created))):
            raise Held('owner_exec_identity')
        self._pin,self._uid,self._name = runtime_pin,owner_uid,creator_name
        self._attest,self._inspect,self._capability,self._execute = attest,inspect,capability,execute
        self._attest_created = attest_created

    def _role(self, method, path, body, mime):
        name_lookup = ROOT + '?name=' + quote(self._name,safe='') + '&page_size=2'
        if method == 'GET' and path == name_lookup and body is None and mime is None:
            return 'reader', None
        if method == 'POST' and path == ROOT and mime == 'application/json':
            if json.loads(body) != {'name':self._name,'permission':'me'}:
                raise Held('owner_exec_fixed_create')
            return 'creator', None
        m=SUBPATH.fullmatch(path)
        if m is None or self._attest_created is None:
            raise Held('owner_exec_destination')
        target,tail=m.groups()
        expected={'runtime':self._pin,'owner_uid':self._uid,'created_dataset':target,'name':self._name}
        if self._attest_created(dict(expected)) != expected:
            raise Held('owner_exec_returned_private_identity')
        if method == 'GET' and body is None and mime is None and (
                tail.startswith('documents?') or tail.startswith('documents/')):
            return 'reader',target
        if method == 'POST' and tail == 'documents' and mime != 'application/json':
            return 'writer',target
        if method == 'POST' and tail == 'chunks' and mime == 'application/json':
            j=json.loads(body)
            if (type(j) is dict and set(j)=={'document_ids'} and type(j['document_ids']) is list
                    and len(j['document_ids'])==1 and _valid(ID,j['document_ids'][0])):
                return 'local_model',target
        raise Held('owner_exec_method')

    def __call__(self, runtime_pin, method, path, body, mime):
        try:
            if (runtime_pin != self._pin or self._uid != os.getuid() or self._uid != os.geteuid()
                    or type(path) is not str or len(path)>512 or type(method) is not str):
                raise Held('owner_exec_identity')
            if body is not None and (type(body) is not bytes or not 0<len(body)<=MAX_SOURCE+4096
                                     or not _valid(MIME,mime)):
                raise Held('owner_exec_content')
            runtime=self._inspect()
            if (type(runtime) is not dict or set(runtime) != {'id','started_at','network','published','running'}
                    or not _valid(SHA,runtime['id']) or type(runtime['started_at']) is not str
                    or type(runtime['network']) is not str or runtime['running'] is not True
                    or runtime['published'] is not False or digest(runtime)!=self._pin):
                raise Held('owner_exec_runtime_changed')
            role,target=self._role(method,path,body,mime)
            note={'runtime':self._pin,'owner_uid':self._uid,'role':role,'target':target,
                  'method':method,'path':path,'sha256':hashlib.sha256(body or b'').hexdigest()}
            if self._attest(dict(note)) != note:
                raise Held('owner_exec_capability_binding')
            credential=self._capability(dict(note))
            if not _valid(AUTH,credential):
                raise Held('owner_exec_capability_binding')
            options = b'url = "http://127.0.0.1:80'+path.encode()+b'"\n'
            options += b'header = "Authorization: '+credential.encode()+b'"\n'
            if body is not None:
                options += b'header = "Content-Type: '+mime.encode()+b'"\n'
                options += b'data-binary = "'+_escape(body)+b'"\n'
            command=('exec','-i',runtime['id'],'/usr/bin/curl','--disable','--noproxy','*','--proto','=http',
                     '--max-redirs','0','--max-time','8','--max-filesize',str(2*MAX_SOURCE),
                     '--silent','--request',method,'--write-out','\n%{http_code}','--config','-')
            packet=self._execute(command,options)
            if (type(packet) is not bytes or len(packet)>2*MAX_SOURCE+4 or not packet.endswith(b'\n200')):
                raise Held('owner_exec_status_held')
            return 200,packet[:-4]
        except Exception:
            # Never surface exception messages from an owner credential/transport.
            raise Held('owner_exec_held') from None
