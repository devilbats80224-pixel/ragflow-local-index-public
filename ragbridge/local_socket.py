"""One framed JSON-RPC request per owner-only local socket. No TCP, no registration."""
import json,os,socket,stat,struct
from pathlib import Path
CAP=8192
RESPONSE=512000
def private_dir(path):
    p=Path(path)
    s=p.lstat()
    if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:raise PermissionError('private runtime directory required')
    if p.resolve()!=p:raise PermissionError('noncanonical runtime directory')
    return p
def recv_exact(s,k):
    b=bytearray()
    while len(b)<k:
        a=s.recv(k-len(b))
        if not a:raise ValueError('incomplete local frame')
        b.extend(a)
    return bytes(b)
def packet(s,n):
    length=struct.unpack('>I',recv_exact(s,4))[0]
    if not 1<=length<=n:raise ValueError('invalid frame length')
    return json.loads(recv_exact(s,length))
def send(s,obj,n):
    b=json.dumps(obj,ensure_ascii=False).encode()
    if not 1<=len(b)<=n:raise ValueError('response bound')
    s.sendall(struct.pack('>I',len(b))+b)
def create(path):
    p=Path(path);private_dir(p.parent)
    if len(os.fsencode(p))>100 or os.path.lexists(p):raise PermissionError('unsafe local socket path')
    s=socket.socket(socket.AF_UNIX)
    mask=os.umask(0o177)
    try:s.bind(str(p))
    finally:os.umask(mask)
    a=p.lstat()
    if not stat.S_ISSOCK(a.st_mode) or a.st_uid!=os.getuid() or a.st_mode&0o077:
        s.close();raise PermissionError('owner socket required')
    s.listen(3)
    return s
def accept_one(server,callback):
    client,_=server.accept()
    with client:
        client.settimeout(20)
        o=packet(client,CAP)
        if type(o) is not dict or o.get('jsonrpc')!='2.0' or type(o.get('method')) is not str:raise ValueError('invalid JSON-RPC')
        send(client,callback(o),RESPONSE)
def call(path,obj):
    p=Path(path);private_dir(p.parent);a=p.lstat()
    if not stat.S_ISSOCK(a.st_mode) or a.st_uid!=os.getuid() or a.st_mode&0o077:raise PermissionError('owner socket required')
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30);s.connect(str(p));send(s,obj,CAP);return packet(s,RESPONSE)
