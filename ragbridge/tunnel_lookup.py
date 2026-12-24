"""Narrow owner-selected RAG overlap adapter. No launcher, sockets, or install."""
import json
import re
from pathlib import PurePosixPath

from .dispatch import RAG

_SHA=re.compile(r'[0-9a-f]{64}',re.ASCII)
_ROW={'excerpt','heading','sha256','source_path','title'}
_META_BYTES=2048

def _path(path):
    return (type(path) is str and 1<=len(path)<=512 and path.isprintable() and '\\' not in path and
            not path.startswith('/') and PurePosixPath(path).as_posix()==path and
            all(part not in ('','.','..') for part in path.split('/')) and path.endswith('.md'))

def _object(pairs):
    output={}
    for k,v in pairs:
        if k in output:
            raise ValueError('ambiguous native payload')
        output[k]=v
    return output

def _bounded(label,value,*,limit,empty=False,newlines=False):
    if (type(value) is not str or not (0 if empty else 1)<=len(value)<=limit or
        any(not (c.isprintable() or (newlines and c in '\n\t\r')) for c in value)):
        raise ValueError('invalid '+label)
    return value

def make_tunnel_lookup(legacy_paths, load_inventory, native_lookup):
    """Only trusted local controller supplies allowlist, live seals, and pinned transport.

    `load_inventory` must revalidate the exact locally approved native source
    plan/identity and canonical file hashes each time. `native_lookup` is the
    separately pinned native reader; neither callback is selected by a caller.
    No authorization/rebind is added to the existing MCP session lifecycle.
    """
    return _make_lookup(legacy_paths,load_inventory,native_lookup,registered=False)


def make_registered_tunnel_lookup(approved_paths, load_registered, native_lookup):
    """Opt-in read-only route for a separately authenticated registered owner.

    The trusted local controller (never the request) must verify its current
    owner, wrapper and fixed approved source scope, and return a detached
    snapshot containing source_hashes and the authoritative active_graph_sha.
    Revalidate the same snapshot before and after the native call.  The graph
    digest in a native response proves nothing without this independent seal.
    """
    return _make_lookup(approved_paths,load_registered,native_lookup,registered=True)


def _make_lookup(legacy_paths,load_inventory,native_lookup,*,registered):
    old=frozenset(legacy_paths)
    if not 1<=len(old)<=256 or not all(map(_path,old)):
        raise ValueError('invalid old allowlist')

    def inventory():
        native=load_inventory()
        graph=None
        if registered:
            if (type(native) is not dict or set(native)!={'source_hashes','active_graph_sha'} or
                    type(native['active_graph_sha']) is not str or not _SHA.fullmatch(native['active_graph_sha'])):
                raise ValueError('invalid registered graph seal')
            graph=native['active_graph_sha']
            native=native['source_hashes']
        if type(native) is not dict or not 1<=len(native)<=256 or any(
                not _path(p) or type(h) is not str or not _SHA.fullmatch(h) for p,h in native.items()):
            raise ValueError('invalid verified source inventory')
        approved={p:h for p,h in native.items() if p in old}
        # The native tool does not accept per-call scopes. Do not send a
        # connector query against a larger inventory and filter only on return.
        if not approved or approved.keys()!=native.keys() or registered and native.keys()!=old:
            raise ValueError('unapproved native query scope')
        return dict(native),approved,graph

    def lookup(message):
        if (type(message) is not dict or set(message)!={'jsonrpc','id','method','params'} or
            message['jsonrpc']!='2.0' or message['method']!='tools/call' or
            type(message['id']) not in (int,str) or
            (type(message['id']) is str and not 1<=len(message['id'])<=128)):
            raise ValueError('invalid request envelope')
        params=message['params']
        # MCP transport metadata is not a tool argument or permission grant.
        # Accept only its protocol slot, then rebuild the narrow native request.
        if (type(params) is not dict or set(params) not in ({'name','arguments'},{'name','arguments','_meta'}) or
            params['name']!=RAG or ('_meta' in params and type(params['_meta']) is not dict)):
            raise ValueError('invalid tool invocation')
        if '_meta' in params and len(json.dumps(params['_meta'],ensure_ascii=False,
                separators=(',',':'),allow_nan=False).encode('utf-8'))>_META_BYTES:
            raise ValueError('tool metadata exceeds bound')
        args=params['arguments']
        if type(args) is not dict or set(args) not in ({'query'},{'query','limit'}):
            raise ValueError('invalid lookup arguments')
        source_query=_bounded('query',args['query'],limit=800)
        limit=args.get('limit',4)
        q=source_query.strip()
        if not 2<=len(q)<=240 or type(limit) is not int or not 1<=limit<=5:
            raise ValueError('invalid lookup bounds')
        native,allowed,graph=inventory()
        request={'jsonrpc':'2.0','id':message['id'],'method':'tools/call',
                 'params':{'name':RAG,'arguments':{'query':q,'limit':limit}}}
        reply=native_lookup(request)
        if (type(reply) is not dict or set(reply)!={'jsonrpc','id','result'} or reply['jsonrpc']!='2.0' or
            type(reply['id']) is not type(request['id']) or reply['id']!=request['id']):
            raise ValueError('invalid native reply envelope')
        result=reply['result']
        if type(result) is not dict or set(result)!={'content'} or type(result['content']) is not list or len(result['content'])!=1:
            raise ValueError('invalid native result')
        item=result['content'][0]
        if type(item) is not dict or set(item)!={'type','text'} or item['type']!='text' or type(item['text']) is not str or len(item['text'])>35_000:
            raise ValueError('invalid native result content')
        payload=json.loads(item['text'],object_pairs_hook=_object)
        expected={'indexed_current_notes','results','source_notes','status'}
        if registered: expected.add('active_graph_sha')
        if (type(payload) is not dict or set(payload)!=expected or
            registered and payload['active_graph_sha']!=graph or
            payload['status'] not in ('ok','no_verified_match') or type(payload['indexed_current_notes']) is not int or
            payload['indexed_current_notes']!=len(native) or type(payload['source_notes']) is not int or
            payload['source_notes']!=len(native)):
            raise ValueError('native index scope mismatch')
        rows=payload['results']
        if (type(rows) is not list or len(rows)>limit or
            (payload['status']=='ok')!=bool(rows)):
            raise ValueError('native result size')
        clean=[]
        for row in rows:
            if (type(row) is not dict or set(row)!=_ROW or not _path(row['source_path']) or
                row['source_path'] not in allowed or row['sha256']!=allowed[row['source_path']]):
                raise ValueError('unapproved native reference')
            accepted={**row,'excerpt':_bounded('excerpt',row['excerpt'],limit=4000,newlines=True),
                      'heading':_bounded('heading',row['heading'],limit=500,empty=True),
                      'title':_bounded('title',row['title'],limit=500,empty=True)}
            if accepted in clean:
                raise ValueError('duplicate native reference')
            clean.append(accepted)
        if inventory()!=(native,allowed,graph):
            raise ValueError('source inventory changed during lookup')
        return {'jsonrpc':'2.0','id':request['id'],'result':{'content':[{'type':'text','text':json.dumps(
               {'indexed_current_notes':len(allowed),'source_notes':len(allowed),'status':payload['status'],'results':clean},ensure_ascii=False)}]}}
    return lookup
