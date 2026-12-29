"""Hosted-only test adapter for the exact former scoped stdin transport.
No real owner, host, network, credential or source is available here.
"""
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
from ragbridge.frozen_incumbent import PinnedDockerInvocation

_ORIGINAL=Path(__file__).resolve().parents[1]/'curated_original'
_SHA={
 'new-private-index-stdin-envelope.py':'d014a1047fe204aadfaa0b7db4ff695554b3ce3ff42b1837765ed59f1d7d88c3',
 'new-private-index-route-candidate-paged.py':'71b4a5efd20c359620e5fb3f2d8e25d41368258e53080819a3202209a3eac992'}

def require(ok,stage):
    if not ok:raise RuntimeError('isolated original scoped transport held: '+stage)


def source_code():
    raw={n:(_ORIGINAL/n).read_bytes() for n in _SHA}
    require(all(hashlib.sha256(v).hexdigest()==_SHA[n] for n,v in raw.items()),'exact original source pins')
    envelope=raw['new-private-index-stdin-envelope.py'];gate=raw['new-private-index-route-candidate-paged.py']
    before=b"SCOPE=run_path(str(Path(__file__).with_name('new-private-index-route-candidate.py')))"
    policy=b"SCOPE={}\nexec(compile("+repr(gate).encode()+b",'route_gate','exec'),SCOPE)"
    require(envelope.count(before)==1,'exact former composition anchor')
    composed=envelope.replace(before,policy).decode()
    compile(composed,'isolated-original-scoped-transport','exec')
    return composed


def fixture_transport(*,docker,app,probe,owned,network,fixture_name,netinfo,observe_app,expected,auth,dataset):
    require(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('RUNNER_OS')=='Linux' and os.getenv('RUNNER_ARCH')=='ARM64','hosted ARM only')
    require(fixture_name.startswith('ragflow-arm-empty-') and network==fixture_name+'_internal','isolated fixture identity')
    require(type(auth) is str and auth.startswith('Bearer ') and re.fullmatch(r'ragflow-[A-Za-z0-9_-]{12,175}',auth[7:]),'synthetic test-only credential shape')
    require(owned(app) and netinfo()['Internal'] is True and observe_app()==expected,'exact app before transport')
    executable=Path(shutil.which('docker')).resolve();sock=Path('/var/run/docker.sock').resolve()
    def pin(p):
        s=p.lstat();return (s.st_dev,s.st_ino,s.st_mode,s.st_uid)
    pins=(pin(executable),pin(sock));require(stat.S_ISSOCK(sock.lstat().st_mode),'exact local fixture socket')
    data=json.loads(docker('fixture exact scoped transport app','inspect','--format','{{json .NetworkSettings.Networks}}',app))
    networks=data;require(set(networks)=={network},'exact original fixture app network')
    require(owned(probe),'existing fixture Python probe image owner')
    image,probe_network=json.loads(docker('fixture existing pinned Python image','inspect','--format','[{{json .Image}},{{json .NetworkSettings.Networks}}]',probe))
    require(re.fullmatch(r'sha256:[a-f0-9]{64}',image) and set(probe_network)=={network},'pinned existing fixture Python image and network')
    arch,digests=json.loads(docker('fixture pinned Python probe proof','image','inspect','--format','[{{json .Architecture}},{{json .RepoDigests}}]',image))
    require(arch=='arm64' and any(x.endswith('@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64') for x in digests),'existing public Python fixture image digest')
    ipam=json.loads(docker('fixture exact scoped transport network','network','inspect','--format','{{json .IPAM.Config}}',network))
    require(type(ipam) is list and len(ipam)==1,'single private subnet')
    host=ipaddress.IPv4Address(networks[network]['IPAddress']);subnet=ipaddress.IPv4Network(ipam[0]['Subnet'])
    require(host in subnet and subnet.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')) and subnet.prefixlen==28,'synthetic original private destination')
    prefix=[str(executable),'--host','unix://'+str(sock)]
    def verify():
        return pins==(pin(executable),pin(sock)) and owned(app) and owned(probe) and netinfo()['Internal'] is True and observe_app()==expected
    invocation=PinnedDockerInvocation(prefix,verify)
    # Reuse the already pulled and running pinned Python fixture image, not
    # the app image whose Python is unavailable to uid 65534. The original
    # Python command runs directly. A fixture-owned transient probe is --rm, never
    # a persistent service, never publishes a port or joins another network.
    cmd=prefix+['run','--rm','-i','--pull','never','--network',network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534','--label','fixture.original.scoped.transport='+fixture_name,'--label','org.ragflow.synthetic-run='+fixture_name,'--label','com.docker.compose.project='+fixture_name,image,'python','-I','-B','-c',source_code(),str(host),str(subnet)]
    def diagnose_read(packet, response):
        # The original envelope intentionally emits only a generic refusal.
        # A second GET of the same synthetic fixture may identify a fixed stage;
        # never print response bodies, arguments, headers, keys or exceptions.
        if response.returncode in (125,126,127):
            return 'probe-launch-exit-'+str(response.returncode)
        before="if __name__=='__main__':raise SystemExit(main())"
        diagnostic="""if __name__=='__main__':
 try:
  packet=json.loads(sys.stdin.buffer.read(LIMIT+1))
  prepare(packet,sys.argv[1],sys.argv[2])
 except Exception as e:
  reasons={'fixed_private_destination','request_envelope','token_format','doc_scope','writer_flag','upload_envelope','json_bounds','content_type','operation_tag','identity','path','params','duplicate_param','pagination','operation'}
  reason=str(e) if str(e) in reasons else 'other'
  print('prepare_'+reason);raise SystemExit(1)
 try:
  request(packet,sys.argv[1],sys.argv[2]);print('native_read_ok')
 except Exception as e:
  reasons={'unaccepted_http_status','response_bounds','app_rejected'}
  reason=str(e) if str(e) in reasons else type(e).__name__ if type(e).__name__ in {'ConnectionRefusedError','TimeoutError','OSError','HTTPException','RemoteDisconnected','JSONDecodeError'} else 'other'
  print('native_'+reason);raise SystemExit(1)
"""
        source=source_code();require(source.count(before)==1,'diagnostic fixture anchor')
        diag=list(cmd);diag[-3]=source.replace(before,diagnostic)
        result=invocation.run(diag,input=bytes(packet),capture_output=True,timeout=32)
        label=result.stdout.decode('ascii','ignore').strip()
        allowed={'prepare_'+x for x in ('fixed_private_destination','request_envelope','token_format','doc_scope','writer_flag','upload_envelope','json_bounds','content_type','operation_tag','identity','path','params','duplicate_param','pagination','operation','other')}|{'native_'+x for x in ('unaccepted_http_status','response_bounds','app_rejected','ConnectionRefusedError','TimeoutError','OSError','HTTPException','RemoteDisconnected','JSONDecodeError','other','read_ok')}
        return label if label in allowed else 'probe-diagnostic-unclassified'
    def run(which,path,method,body,mime,docs,write,valid):
        require(path.startswith('/api/v1/datasets/'+dataset+'/') and which in ('list','original','upload','parse'),'exact curated operation')
        require((write is True and which in ('upload','parse') and method=='POST' and callable(valid) and valid() is True and callable(getattr(valid,'before_dispatch',None))) or (write is False and which in ('list','original') and method=='GET' and valid is None),'exact final permit interface')
        packet=bytearray(json.dumps({'operation':which,'method':method,'path':path,'dataset':dataset,'docs':list(docs),'token':auth[7:],'writer':write,'payload':body,'content_type':mime},ensure_ascii=False,separators=(',',':')).encode())
        try:
            if write:
                response=invocation.run_guarded(cmd,before_dispatch=valid.before_dispatch,input=bytes(packet),capture_output=True,timeout=32)
            else:response=invocation.run(cmd,input=bytes(packet),capture_output=True,timeout=32)
            if response.returncode!=0 or type(response.stdout) is not bytes:
                # A write refusal is never retried. Only synthetic original GET gets diagnostic.
                reason=diagnose_read(packet,response) if not write else 'write-not-retried'
                raise RuntimeError('isolated original scoped transport held: '+reason)
            return response
        finally:packet[:]=b'\0'*len(packet)
    return run
