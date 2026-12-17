"""Local stock HTTP adapter for the durable single-source writer. Never starts/listens."""
import hashlib
import json
import re
import secrets

from .append_facade import ID, NAME, SHA

LIMIT=1048576

class Refused(ValueError):
    pass


class LocalStock:
    def __init__(self,dataset,port,name,digest,authorization,connect,citation,*,same_container=False):
        # Unprivileged loopback is normal. Native stock :80 requires an explicit,
        # separately verified same-container invocation; the flag is not an auth grant.
        port_allowed=(type(port) is int and (1024<=port<=65535 or port==80 and same_container is True))
        if not ID.fullmatch(dataset) or not NAME.fullmatch(name) or not SHA.fullmatch(digest) or not port_allowed:
            raise Refused('binding')
        self.dataset_id=dataset
        self.prefix='/api/v1/datasets/'+dataset
        self.name,self.digest,self.port=name,digest,port
        self._auth,self._connect,self._cite=authorization,connect,citation
        self._verified=set()

    def _request(self,method,path,body=None,content=None):
        headers=self._auth()
        if type(headers) is not dict or set(headers)-{'Authorization'}:
            raise Refused('credential binding')
        if content:headers=headers|{'Content-Type':content}
        connection=self._connect('127.0.0.1',self.port,10)
        try:
            connection.request(method,path,body,headers)
            reply=connection.getresponse()
            if reply.status!=200:raise Refused('native refused or redirected')
            data=reply.read(LIMIT+1)
            if type(data) is not bytes or len(data)>LIMIT:raise Refused('native response bound')
            return data
        finally:connection.close()

    def _json(self,data):
        packet=json.loads(data)
        if type(packet) is not dict or packet.get('code')!=0: raise Refused('native response')
        return packet['data']

    def _read(self,path):
        listing=re.escape(self.prefix)+r'/documents\?page=[1-4]&page_size=100'
        original=self.prefix+'/documents/'
        if not re.fullmatch(listing,path) and not (path.startswith(original) and ID.fullmatch(path[len(original):])):
            raise Refused('GET scope')
        return self._request('GET',path)

    def _snapshot(self):
        rows=[]
        seen=set()
        total=None
        for page in range(1,5):
            data=self._json(self._read(f'{self.prefix}/documents?page={page}&page_size=100'))
            if type(data) is not dict or type(data.get('total')) is not int or not 0<=data['total']<=400:
                raise Refused('listing total cap')
            if total is None:total=data['total']
            items=data.get('docs')
            if data['total']!=total or type(items) is not list or len(items)!=min(100,total-len(rows)):
                raise Refused('incomplete listing')
            for item in items:
                if type(item) is not dict or type(item.get('id')) is not str or not ID.fullmatch(item['id']) or item['id'] in seen or type(item.get('name')) is not str:
                    raise Refused('listing document identity')
                seen.add(item['id'])
                rows.append(item)
            if len(rows)==total:return rows
        raise Refused('incomplete listing cap')

    def _rows(self):
        return [r for r in self._snapshot() if r['name']==self.name]

    def find_exact(self,name):
        if name!=self.name:raise Refused('exact name')
        rows=self._snapshot()
        matches=[row['id'] for row in rows if row['name']==name]
        if matches:return matches
        # Until a second bounded census confirms the same complete ID/name set,
        # an empty result is uncertainty, not permission to append.
        seal=lambda records:{(row['id'],row['name']) for row in records}
        if seal(self._snapshot())!=seal(rows):
            raise Refused('listing changed before absence proof')
        return []

    def upload(self,name,raw):
        if name!=self.name or type(raw) is not bytes or not 1<=len(raw)<=LIMIT or hashlib.sha256(raw).hexdigest()!=self.digest:
            raise Refused('source digest')
        bound='sealed'+secrets.token_hex(16)
        body=(f'--{bound}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: text/markdown\r\n\r\n'.encode()+raw+f'\r\n--{bound}--\r\n'.encode())
        return self._json(self._request('POST',self.prefix+'/documents',body,'multipart/form-data; boundary='+bound))

    def original(self,doc):
        if not ID.fullmatch(doc) or self.find_exact(self.name)!=[doc]:raise Refused('original scope')
        raw=self._read(self.prefix+'/documents/'+doc)
        if hashlib.sha256(raw).hexdigest()!=self.digest:raise Refused('source digest')
        self._verified.add(doc)
        return raw

    def status(self,doc):
        rows=self._rows()
        if len(rows)!=1 or rows[0]['id']!=doc:raise Refused('status scope')
        row=rows[0]; state=row['ingestion_status']
        count=row.get('chunk_count')
        if state=='COMPLETED' and (type(count) is not int or count<=0):
            raise Refused('invalid positive chunk count')
        return state

    def start_parse(self,doc):
        if doc not in self._verified or self.find_exact(self.name)!=[doc]:
            raise Refused('parse scope')
        body=json.dumps({'document_ids':[doc]}).encode()
        return self._json(self._request('POST',self.prefix+'/chunks',body,'application/json'))

    def cited(self,doc,digest):
        if digest!=self.digest or doc not in self._verified or self.find_exact(self.name)!=[doc]:raise Refused('citation scope')
        return self._cite(doc,digest) is True
