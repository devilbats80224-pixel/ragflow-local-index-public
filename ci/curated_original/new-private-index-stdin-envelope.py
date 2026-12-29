"""Review candidate for one HTTP request via framed stdin only, no listeners."""
from base64 import b64decode
import http.client, ipaddress, json, re, sys
from pathlib import Path
from runpy import run_path
SCOPE=run_path(str(Path(__file__).with_name('new-private-index-route-candidate.py')))
ID=re.compile(r'[a-f0-9]{32}')
LIMIT=1500000
def fail(reason):
    raise ValueError(reason)

def prepare(packet, host, subnet):
    ip=ipaddress.IPv4Address(host); net=ipaddress.IPv4Network(subnet)
    if not (ip in net and net.subnet_of(ipaddress.IPv4Network('10.0.0.0/8')) and net.prefixlen>=28 and ip not in (net.network_address,net.broadcast_address)):
        fail('fixed_private_destination')
    if not isinstance(packet,dict) or set(packet)!={'operation','method','path','dataset','docs','token','writer','payload','content_type'}:fail('request_envelope')
    token=packet['token']
    if not isinstance(token,str) or not re.fullmatch(r'ragflow-[A-Za-z0-9_-]{12,175}',token):fail('token_format')
    docs=packet['docs']
    if type(docs) is not list or len(docs)>22 or any(type(x) is not str or not ID.fullmatch(x) for x in docs) or len(set(docs))!=len(docs):fail('doc_scope')
    content=packet['content_type']; b=None; inp=packet['payload']
    if type(packet['writer']) is not bool:fail('writer_flag')
    if isinstance(content,str) and re.fullmatch(r'multipart/form-data; boundary=[A-Za-z0-9]{20,70}',content):
        if not isinstance(inp,str) or len(inp)>1400000:fail('upload_envelope')
        b=b64decode(inp,validate=True); inp=b
    elif content=='application/json' and isinstance(inp,dict):
        b=json.dumps(inp,ensure_ascii=False,allow_nan=False).encode(); 
        if len(b)>8192:fail('json_bounds')
    elif not (content is None and inp is None):fail('content_type')
    op=SCOPE['plan'](packet['method'],packet['path'],packet['dataset'],set(docs),inp,writer=packet['writer'])
    if op!=packet['operation']:fail('operation_tag')
    return op,b,token,content

def request(packet,host,subnet, connection=http.client.HTTPConnection):
    op,b,token,content=prepare(packet,host,subnet)
    hdr={'Authorization':'Bearer '+token,'Accept':'application/json' if op!='original' else 'application/octet-stream','Connection':'close'}
    if content:hdr['Content-Type']=content
    c=connection(host,80,timeout=25)
    try:
        c.request(packet['method'],packet['path'],body=b,headers=hdr)
        r=c.getresponse()
        if r.status!=200 or r.getheader('Location'):fail('unaccepted_http_status')
        out=r.read(4*1048576+1)
        if len(out)>4*1048576:fail('response_bounds')
        if op!='original':
            j=json.loads(out)
            if not isinstance(j,dict) or j.get('code')!=0:fail('app_rejected')
        return out
    finally:c.close()
def main():
    try:
        if len(sys.argv)!=3:fail('fixed_launch_args')
        x=sys.stdin.buffer.read(LIMIT+1)
        if len(x)>LIMIT:fail('request_bounds')
        sys.stdout.buffer.write(request(json.loads(x),sys.argv[1],sys.argv[2]))
    except (ValueError,TypeError,KeyError,AttributeError,OSError,http.client.HTTPException):
        sys.stderr.write('RAGFLOW_PRIVATE_REQUEST_REFUSED\n')
        return 1
    return 0

if __name__=='__main__':raise SystemExit(main())
