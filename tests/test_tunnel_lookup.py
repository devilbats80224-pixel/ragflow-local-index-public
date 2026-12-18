import json
import unittest

from ragbridge.dispatch import dispatch
from ragbridge.tunnel_lookup import make_tunnel_lookup

A,B='a'*64,'b'*64
ALLOWED='topics/allowed.md'
OUTSIDE='topics/new-native-only.md'

def request(query='probe phrase',**kw):
    return dict(jsonrpc='2.0',id=2,method='tools/call',
                params={'name':'search_curated_memory','arguments':dict(query=query,**kw)})

def payload(path=ALLOWED,digest=A):
    return dict(indexed_current_notes=1,source_notes=1,status='ok',results=[dict(excerpt='Sample sentence',heading='Sample',
        sha256=digest,source_path=path,title='Note')])

def wrap(p,id=2):
    return dict(jsonrpc='2.0',id=id,result={'content':[dict(type='text',text=json.dumps(p))]})

class TunnelLookupTests(unittest.TestCase):
    def route(self, reply=None, inventory=None):
        sent=[]
        adapter=make_tunnel_lookup({ALLOWED,'topics/old-only.md'},inventory or (lambda:{ALLOWED:A}),
            lambda req:(sent.append(req),reply or wrap(payload()))[1])
        return sent,lambda req:dispatch(req,lambda x:('legacy',x),adapter,'approved-new')

    def test_only_exact_route_changes(self):
        sent,run=self.route()
        for req in [{'jsonrpc':'2.0','id':2,'method':method} for method in ('initialize','tools/list','ping','notifications/initialized')]:
            self.assertEqual(run(req),('legacy',req))
        req=request();req['params']['name']='openwiki_search'
        self.assertEqual(run(req),('legacy',req))
        req=request(' probe phrase ',limit=1)
        self.assertEqual(json.loads(run(req)["result"]["content"][0]["text"]),{**payload(),"indexed_current_notes":1,"source_notes":1})
        self.assertEqual(sent,[request(limit=1)])

    def test_malformed_args_never_forward(self):
        sent,run=self.route()
        for req in (request(limit=True),request(limit=6),request(query='a\nb'),request(owner=True),request('x')):
            self.assertTrue(run(req)['result']['isError'])
        self.assertEqual(sent,[])

    def test_foreign_stale_and_changed_binding_rejected_as_whole(self):
        duplicate=payload()
        duplicate['results']*=2
        extra=payload()
        extra['results'][0]['private_extra']='do not expose'
        for reply in [wrap(payload(OUTSIDE,B)),wrap(payload(ALLOWED,B)),wrap(payload('../allowed.md')),
                      wrap(duplicate),wrap(extra),wrap(payload(),id=9),wrap({**payload(),'source_notes':3}),wrap({**payload(),'status':'not_ready'})]:
            sent,run=self.route(reply)
            out=run(request())
            self.assertTrue(out['result']['isError'])
            self.assertNotIn('Sample',json.dumps(out))
            self.assertEqual(len(sent),1)
        seq=iter([{ALLOWED:A},{ALLOWED:B}])
        _,run=self.route(inventory=lambda:next(seq))
        self.assertTrue(run(request())['result']['isError'])


    def test_broader_native_binding_stops_before_forwarding(self):
        sent,run=self.route(inventory=lambda:{ALLOWED:A,OUTSIDE:B})
        self.assertTrue(run(request())['result']['isError'])
        self.assertEqual(sent,[])

    def test_explicit_verified_no_hit_is_not_transport_refusal(self):
        empty={**payload(),'status':'no_verified_match','results':[]}
        _,run=self.route(wrap(empty))
        self.assertEqual(json.loads(run(request())['result']['content'][0]['text']),empty)
        for invalid in ({**empty,'status':'ok'},{**payload(),'status':'no_verified_match'}):
            _,run=self.route(wrap(invalid))
            self.assertTrue(run(request())['result']['isError'])
