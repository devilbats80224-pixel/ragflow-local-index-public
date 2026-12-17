"""Single in-flight native append request facade; no credential or generic HTTP exposure.

The owner-local controller must pin dataset/source, hold the durable writer lease
and persist the journal intent before injecting a separately audited stock adapter.
An injected adapter normalizes an uploaded document ID and returns exact GET bytes.
"""
import hashlib
import re

ID=re.compile('[a-f0-9]{32}')
SHA=re.compile('[a-f0-9]{64}')
NAME=re.compile('sealed-increment-[a-f0-9]{64}\\.md')

class Held(ValueError):
    pass

class Facade:
    def __init__(self,dataset,name,source_digest,prior_documents,native):
        if not ID.fullmatch(dataset) or not NAME.fullmatch(name) or not SHA.fullmatch(source_digest) or not all(ID.fullmatch(x) for x in prior_documents):
            raise Held('target')
        self.prefix='/api/v1/datasets/'+dataset
        self.name=name
        self.digest=source_digest
        self.prior=frozenset(prior_documents)
        self._native=native
        self._uploaded=None
        self._verified=False
        self._upload_attempted=False
        self._parse_attempted=False

    def upload(self,name,raw):
        if self._upload_attempted or name!=self.name or type(raw) is not bytes or not 1<=len(raw)<=1048576 or hashlib.sha256(raw).hexdigest()!=self.digest:
            raise Held('source')
        self._upload_attempted=True
        reply=self._native('POST',self.prefix+'/documents',{'filename':name,'content_bytes':raw})
        doc=reply.get('document') if type(reply) is dict else None
        if type(doc) is not str or not ID.fullmatch(doc) or doc in self.prior:
            raise Held('native document identity')
        self._uploaded=doc
        return doc

    def verify_original(self,doc):
        if not self._uploaded or doc!=self._uploaded:
            raise Held('read scope')
        payload=self._native('GET',self.prefix+'/documents/'+doc,None)
        if type(payload) is not bytes or hashlib.sha256(payload).hexdigest()!=self.digest:
            raise Held('native original mismatch')
        self._verified=True
        return self.digest

    def parse(self,doc):
        if not self._verified or doc!=self._uploaded or self._parse_attempted:
            raise Held('parse scope')
        self._parse_attempted=True
        return self._native('POST',self.prefix+'/chunks',{'document_ids':[doc]})
