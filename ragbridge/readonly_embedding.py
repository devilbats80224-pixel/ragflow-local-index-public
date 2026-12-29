"""Original single-query embedding contract, pinned existing local model only."""
from contextlib import contextmanager
from pathlib import Path
from threading import Lock
import hashlib,json,math,os,socket,subprocess,time,urllib.request
from .native_owner_supervisor import need

MODEL='qwen3-embedding:0.6b'
PORT=28795


class QueryScope:
    def __init__(self):self.serial=Lock();self.state=Lock();self.query=None
    @contextmanager
    def request(self,query):
        need(type(query) is str and 2<=len(query.strip())<=240 and all(c.isprintable() for c in query))
        with self.serial:
            with self.state:self.query=query.strip()
            try:yield
            finally:
                with self.state:self.query=None
    def allowed(self,body):
        with self.state:
            return (self.query is not None and type(body) is dict and set(body)<={'model','input','dimensions'}
                    and body.get('model')==MODEL and body.get('dimensions',1024)==1024 and body.get('input')==[self.query])


@contextmanager
def existing_model(binary,expected_sha,model_dir,existing_home,owner_live):
    b=Path(binary);root=Path(model_dir);home=Path(existing_home)
    need(b.is_absolute() and b.resolve()==b and root.is_absolute() and root.resolve()==root and root.is_dir()
         and home.is_absolute() and home.resolve()==home and owner_live() is True)
    def pin():
        st=b.stat();return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns
    before=pin();need(hashlib.sha256(b.read_bytes()).hexdigest()==expected_sha and pin()==before)
    # Do not stop/commandeer a listener from another project.
    with socket.socket() as probe:
        probe.bind(('127.0.0.1',PORT))
    env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin','HOME':str(home),'USER':home.name,'OLLAMA_HOST':f'127.0.0.1:{PORT}',
         'OLLAMA_MODELS':str(root),'OLLAMA_NO_CLOUD':'1','OLLAMA_NOPRUNE':'1','OLLAMA_KEEP_ALIVE':'0',
         'OLLAMA_MAX_LOADED_MODELS':'1','OLLAMA_NUM_PARALLEL':'1','NO_PROXY':'*'}
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    proc=subprocess.Popen([str(b),'serve'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=root.parent)
    def request(path,body=None):
        need(owner_live() is True and proc.poll() is None and pin()==before and path in ('/api/version','/api/embed'))
        req=urllib.request.Request(f'http://127.0.0.1:{PORT}'+path,data=json.dumps(body).encode() if body is not None else None,headers={'Content-Type':'application/json'})
        with op.open(req,timeout=35 if body else 1) as r:
            raw=r.read(500001);need(len(raw)<=500000);return json.loads(raw)
    try:
        for _ in range(20):
            try:
                if request('/api/version').get('version')=='0.40.17':break
            except OSError:time.sleep(.25)
        else:raise ValueError('pinned existing local model unavailable')
        def embed(body):
            result=request('/api/embed',{'model':MODEL,'input':body['input'],'keep_alive':0,'truncate':False})
            vectors=result['embeddings'];need(type(vectors) is list and len(vectors)==1 and type(vectors[0]) is list and len(vectors[0])==1024 and all(type(x) in (int,float) and math.isfinite(x) for x in vectors[0]))
            return {'model':MODEL,'embeddings':vectors}
        yield embed
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=3)


def relay_pump(child,scope,embed,owner_live):
    """Exactly the original single-query payload, no uploads or parse requests."""
    while True:
        row=child.stdout.readline(768001)
        if not row or len(row)>768000 or owner_live() is not True:return
        answer={}
        try:
            if len(row)<=768000:
                body=json.loads(row)
                if scope.allowed(body) and owner_live() is True:answer=embed(body)
        except (ValueError,OSError,KeyError,TypeError):pass
        try:child.stdin.write((json.dumps(answer,separators=(',',':'))+'\n').encode());child.stdin.flush()
        except OSError:return
