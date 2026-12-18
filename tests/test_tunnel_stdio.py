import io
import json
import unittest

from ragbridge.tunnel_stdio import serve_stdio

def line(obj):
    return json.dumps(obj,ensure_ascii=False).encode()+b'\n'

def rpc(method,pk,params=None):
    return {'jsonrpc':'2.0','id':pk,'method':method,**({'params':params} if params is not None else {})}

def rag(pk):
    return rpc('tools/call',pk,{'name':'search_curated_memory','arguments':{'query':'test'}})

class StdioTests(unittest.TestCase):
    def exchange(self,data,legacy,factory,mode='approved-new',limit=8192):
        output=io.BytesIO()
        serve_stdio(io.BytesIO(data),output,legacy,factory,selection=mode,line_limit=limit)
        return [json.loads(raw) for raw in output.getvalue().splitlines()]

    def test_lifecycle_untouched_and_owner_adapter_lazy(self):
        events=[]
        def legacy(o):
            events.append(('legacy',o))
            if 'id' in o:return {'legacy':o['id']}
        def create():
            events.append(('construct',None))
            def lookup(o):
                events.append(('native',o))
                return {'native':o['id']}
            return lookup
        opening=[rpc('initialize',1),{'jsonrpc':'2.0','method':'notifications/initialized'},
                 rpc('tools/list',2),rpc('ping',3),rpc('tools/call',4,{'name':'openwiki_search'})]
        self.assertEqual(self.exchange(b''.join(map(line,opening)),legacy,create),[{'legacy':i} for i in range(1,5)])
        self.assertEqual(events,[('legacy',o) for o in opening])
        events.clear()
        asks=opening+[rag(5),rpc('tools/call',6,{'name':'openwiki_read'}),rag(7)]
        self.assertEqual(self.exchange(b''.join(map(line,asks)),legacy,create),
            [{'legacy':i} for i in range(1,5)]+[{'native':5},{'legacy':6},{'native':7}])
        self.assertEqual(events,[('legacy',o) for o in opening]+[('construct',None),('native',asks[5]),('legacy',asks[6]),('native',asks[7])])

    def test_failed_factory_does_not_fall_back_or_stop_openwiki(self):
        def fail():raise RuntimeError('unshareable diagnostics')
        p=rpc('ping',6);ask=rag(5)
        reply=self.exchange(line(ask)+line(p),lambda o:{'legacy':o['id']},fail)
        self.assertEqual(reply[0]['id'],5)
        self.assertTrue(reply[0]['result']['isError'])
        self.assertNotIn('unshareable',str(reply))
        self.assertEqual(reply[1],{'legacy':6})
        self.assertEqual(self.exchange(line(ask),lambda o:{'legacy':o['id']},fail,mode='legacy'),[{'legacy':5}])

    def test_frame_limits_and_legacy_parse_error(self):
        def never(*_):self.fail('must not dispatch')
        malformed=b'{oops\n'
        over=b'x'*65+b'\n'
        expected={'jsonrpc':'2.0','id':None,'error':{'code':-32700,'message':'Parse error'}}
        self.assertEqual(self.exchange(malformed+over+line(rag(1)),never,never,limit=64),[expected])
        self.assertEqual(self.exchange(b'{}',never,never),[])
