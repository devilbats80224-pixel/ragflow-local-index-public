"""Typed v1 native provider adapter. No listener, key access or network client.

Run only behind the separately authenticated owner process. The injected
transport owns the authenticated same-container dispatch and verifies the
pinned instance identity (including runtime generation) on every request.
"""
import hashlib
import json
import os
import secrets
from urllib.parse import quote

from .staging_broker import Held, ID, SHA, NAME, SLOT, MAX_SOURCE, _valid

ROOT = '/api/v1/datasets'
LIMIT = 2 * MAX_SOURCE


class Provider:
    def __init__(self, *, instance, owner_uid, fixed_name, excluded, transport, attest):
        if (type(owner_uid) is not int or owner_uid != os.getuid() or owner_uid != os.geteuid()
                or not _valid(SHA, instance) or not _valid(NAME, fixed_name)
                or type(excluded) is not tuple or not 2 <= len(excluded) <= 16
                or len(set(excluded)) != len(excluded) or not all(_valid(ID, x) for x in excluded)
                or not callable(transport) or not callable(attest)):
            raise Held('provider_instance_scope')
        self._uid, self._instance, self._name = owner_uid, instance, fixed_name
        self._exclude, self._send, self._attest = excluded, transport, attest
        self._target, self._spent = None, False
        self._rows = {}

    def _request(self, role, op, method, path, data=None, mime=None, *, subject=None):
        if self._uid != os.getuid() or self._uid != os.geteuid():
            raise Held('provider_owner_changed')
        expected = {'role': role, 'operation': op, 'instance': self._instance, 'uid': self._uid,
                    'dataset': self._target, 'private_name': self._name, 'subject': subject}
        try:
            if self._attest(dict(expected)) != expected:
                raise Held('provider_operation_not_attested')
            reply = self._send(self._instance, method, path, data, mime)
        except Exception:
            raise Held('provider_operation_held') from None
        if (type(reply) is not tuple or len(reply) != 2 or type(reply[0]) is not int or reply[0] != 200
                or type(reply[1]) is not bytes or len(reply[1]) > LIMIT):
            raise Held('provider_native_response')
        return reply[1]

    @staticmethod
    def _data(raw):
        try:
            x = json.loads(raw)
            if type(x) is dict and type(x.get('code')) is int and x['code'] == 0 and 'data' in x:
                return x['data']
        except ValueError:
            pass
        raise Held('provider_native_envelope')

    def _lookup(self, op):
        path = ROOT + '?name=' + quote(self._name, safe='') + '&page_size=2'
        value = self._data(self._request('reader', op, 'GET', path))
        rows = value if type(value) is list else value.get('datasets') if type(value) is dict else None
        if type(rows) is not list or len(rows) > 1:
            raise Held('provider_name_not_unique')
        if rows:
            row = rows[0]
            if (type(row) is not dict or row.get('name') != self._name
                    or not _valid(ID, row.get('id')) or row.get('permission') != 'me'):
                raise Held('provider_name_mismatch')
        return rows

    def _listing(self, op, page_size, *, subject=None):
        path = ROOT + '/' + self._target + '/documents?page=1&page_size=' + str(page_size)
        value = self._data(self._request('reader', op, 'GET', path, subject=subject))
        if type(value) is not dict or type(value.get('total')) is not int or type(value.get('docs')) is not list:
            raise Held('provider_listing_envelope')
        docs = value['docs']
        if not len(docs) == value['total'] <= page_size:
            raise Held('provider_listing_incomplete')
        ids = [x.get('id') if type(x) is dict else None for x in docs]
        if not all(_valid(ID, x) for x in ids) or len(set(ids)) != len(ids):
            raise Held('provider_listing_identity')
        return docs

    def __call__(self, op, args):
        specs = {'fixed_name_lookup': {'name'}, 'create_private': {'name','private'},
                 'exact_metadata': {'dataset'}, 'seed_exact': {'dataset','slot','body'},
                 'seed_original_exact': {'dataset','document'}, 'seed_parse_exact': {'dataset','document'},
                 'seed_parse_status': {'dataset','document'}}
        if type(op) is not str or op not in specs or type(args) is not dict or set(args) != specs[op]:
            raise Held('provider_typed_operation_only')
        if op == 'fixed_name_lookup':
            if args['name'] != self._name or self._spent:
                raise Held('provider_fixed_name')
            return self._lookup(op)
        if op == 'create_private':
            if self._spent or args != {'name': self._name, 'private': True}:
                raise Held('provider_create_consumed')
            self._spent = True
            body = json.dumps({'name':self._name,'permission':'me'}).encode()
            native = self._data(self._request('creator', op, 'POST', ROOT, body, 'application/json'))
            if (type(native) is not dict or native.get('name') != self._name or native.get('permission') != 'me'
                    or not _valid(ID, native.get('id')) or native['id'] in self._exclude):
                raise Held('provider_create_native_identity')
            self._target = native['id']
            return {'dataset':self._target,'name':self._name,'private':True}
        if self._target is None or args.get('dataset') != self._target or self._target in self._exclude:
            raise Held('provider_exact_dataset_only')
        if op == 'exact_metadata':
            rows = self._lookup(op)
            if len(rows) != 1 or rows[0]['id'] != self._target:
                raise Held('provider_metadata_identity')
            return {'dataset':self._target, 'name':self._name, 'private':True,
                    'documents':len(self._listing(op,2))}
        root = ROOT + '/' + self._target
        if op == 'seed_exact':
            slot, body = args['slot'], args['body']
            if not _valid(SLOT, slot) or type(body) is not bytes or not 0 < len(body) <= MAX_SOURCE:
                raise Held('provider_seed_bytes')
            sha = hashlib.sha256(body).hexdigest()
            if any(item['slot'] == slot for item in self._rows.values()) or len(self._rows) >= 22:
                raise Held('provider_seed_slot_consumed')
            boundary = 'bound' + secrets.token_hex(24)
            name = 'sealed-seed-' + slot + '-' + sha + '.md'
            form = (f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                    f'Content-Type: text/markdown\r\n\r\n').encode() + body + f'\r\n--{boundary}--\r\n'.encode()
            value = self._data(self._request('writer', op, 'POST', root+'/documents', form,
                                            'multipart/form-data; boundary='+boundary, subject=(slot,sha)))
            if (type(value) is not list or len(value) != 1 or type(value[0]) is not dict
                    or not _valid(ID, value[0].get('id')) or value[0]['id'] in self._rows):
                raise Held('provider_seed_response')
            doc = value[0]['id']
            self._rows[doc] = {'slot':slot,'sha256':sha,'original_verified':False}
            return {'dataset':self._target,'document':doc}
        doc = args['document']
        if not _valid(ID, doc) or doc not in self._rows:
            raise Held('provider_exact_document_only')
        row = self._rows[doc]
        subject = (doc,row['sha256'])
        if op == 'seed_original_exact':
            raw = self._request('reader',op,'GET',root+'/documents/'+doc,subject=subject)
            if not 0 < len(raw) <= MAX_SOURCE or hashlib.sha256(raw).hexdigest() != row['sha256']:
                raise Held('provider_original_mismatch')
            row['original_verified'] = True
            return raw
        if not row['original_verified']:
            raise Held('provider_original_not_proven')
        if op == 'seed_parse_exact':
            body = json.dumps({'document_ids':[doc]}).encode()
            self._data(self._request('local_model',op,'POST',root+'/chunks',body,'application/json',subject=subject))
            return {'dataset':self._target,'document':doc,'accepted':True}
        rows = [item for item in self._listing(op,24,subject=subject) if item['id'] == doc]
        if len(rows) != 1:
            raise Held('provider_parsed_scope')
        status, count = rows[0].get('ingestion_status'), rows[0].get('chunk_count')
        return {'dataset':self._target,'document':doc,'status':status,'chunks':count}
