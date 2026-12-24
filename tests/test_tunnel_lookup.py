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

    def test_mcp_tool_metadata_is_ignored_and_never_sent_to_native(self):
        sent,run=self.route()
        request_with_meta=request(limit=2)
        request_with_meta['params']['_meta']={'progressToken':17,'route':'unapproved','scope':['foreign.md']}
        result=run(request_with_meta)
        self.assertNotIn('isError',result['result'])
        self.assertEqual(sent,[request(limit=2)])

    def test_metadata_does_not_allow_arbitrary_params_or_lookup_arguments(self):
        sent,run=self.route()
        cases=[]
        for k,v in [('scope',['foreign.md']),('_meta',None),('_meta',['string']),('_meta',{'x':'x'*2048}),('_meta',{'x':float('nan')})]:
            q=request()
            q['params'][k]=v
            cases.append(q)
        for name in ('scope','_meta','dataset'):
            q=request()
            q['params']['_meta']={'progressToken':12}
            q['params']['arguments'][name]='cannot alter scope'
            cases.append(q)
        for case in cases:
            self.assertTrue(run(case)['result']['isError'])
        self.assertEqual(sent,[])

class RegisteredTunnelLookupTests(unittest.TestCase):
    def setUp(self):
        self.paths={f'topics/{n:02}.md' for n in range(22)}
        self.current={p:A for p in self.paths}
        self.current['topics/00.md']=B
        self.current['topics/01.md']=B
        self.graph='c'*64
        self.sent=[]

    def snapshot(self):
        return {'source_hashes':dict(self.current),'active_graph_sha':self.graph}

    def native(self, p=None):
        if p is None:
            p={'indexed_current_notes':22,'source_notes':22,'status':'ok','active_graph_sha':self.graph,
               'results':[payload('topics/00.md',B)['results'][0],payload('topics/01.md',B)['results'][0]]}
        return lambda q:(self.sent.append(q),wrap(p))[1]

    def route(self, snapshot=None, response=None):
        from ragbridge.tunnel_lookup import make_registered_tunnel_lookup
        adapter=make_registered_tunnel_lookup(self.paths,snapshot or self.snapshot,response or self.native())
        return lambda q:dispatch(q,lambda x:('legacy',x),adapter,'approved-new')

    def test_registered_changed_two_exact_current_graph(self):
        run=self.route()
        p=json.loads(run(request())['result']['content'][0]['text'])
        self.assertEqual(p['indexed_current_notes'],22)
        self.assertEqual({r['source_path']:r['sha256'] for r in p['results']},
                         {'topics/00.md':B,'topics/01.md':B})
        self.assertEqual(self.sent,[request(limit=4)])

    def test_legacy_api_still_rejects_extra_graph_field(self):
        old=make_tunnel_lookup(self.paths,lambda:self.current,self.native())
        self.assertTrue(dispatch(request(),lambda x:x,old,'approved-new')['result']['isError'])

    def test_registered_scope_or_untrusted_snapshot_never_forwards(self):
        invalid=[{'source_hashes':self.current,'active_graph_sha':'not-a-digest'},
                 {'source_hashes':{**self.current,'foreign.md':A},'active_graph_sha':self.graph},
                 {'source_hashes':{p:h for p,h in self.current.items() if p!='topics/01.md'},'active_graph_sha':self.graph},
                 {**self.snapshot(),'owner':'caller'},
                 {'source_hashes':{**self.current,'topics/00.md':None},'active_graph_sha':self.graph}]
        for snapshot in invalid:
            self.assertTrue(self.route(snapshot=lambda:snapshot)(request())['result']['isError'])
        self.assertEqual(self.sent,[])

    def test_registered_wrong_native_graph_scope_stale_source_and_drift_fail_closed(self):
        valid={'indexed_current_notes':22,'source_notes':22,'status':'ok','active_graph_sha':self.graph,
               'results':[payload('topics/00.md',B)['results'][0]]}
        for response in ({**valid,'active_graph_sha':A},
                         {k:v for k,v in valid.items() if k!='active_graph_sha'},
                         {**valid,'results':[payload('topics/00.md',A)['results'][0]]},
                         {**valid,'results':[payload('foreign.md',B)['results'][0]]},
                         {**valid,'source_notes':21}):
            out=self.route(response=self.native(response))(request())
            self.assertTrue(out['result']['isError'])
            self.assertNotIn('Sample sentence',json.dumps(out))
        for after in ({**self.snapshot(),'active_graph_sha':A},
                      {**self.snapshot(),'source_hashes':{**self.current,'topics/01.md':A}}):
            seq=iter([self.snapshot(),after])
            self.assertTrue(self.route(snapshot=lambda:next(seq))(request())['result']['isError'])

    def test_registered_request_cannot_supply_owner_graph_or_scope(self):
        run=self.route()
        for field in ('active_graph_sha','owner','dataset','path','socket','pid'):
            q=request();q['params']['arguments'][field]='external'
            self.assertTrue(run(q)['result']['isError'])
        self.assertEqual(self.sent,[])
