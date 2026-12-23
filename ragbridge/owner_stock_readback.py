"""Existing formal owner identity/stock task GET; no default operation."""
import hashlib,io,json,os,re,selectors,stat,subprocess,tarfile,time
from types import SimpleNamespace
from .owner_generation_guard import need
ID=re.compile("[a-f0-9]{32}");H=re.compile("[a-f0-9]{64}")
TOKEN=re.compile("ragflow-[A-Za-z0-9_-]{12,175}")

def h(b):return hashlib.sha256(b).hexdigest()

def bounded(argv,stdin,limit,timeout):
    """Fixed command constructed only by StockOwnerAccess, bounded output and no stderr."""
    need(type(stdin) is bytes and len(stdin)<=4096 and 0<limit<=8*1024*1024)
    with subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={},close_fds=True) as proc:
        deadline=time.monotonic()+timeout;result=bytearray()
        try:
            proc.stdin.write(stdin);proc.stdin.close()
            os.set_blocking(proc.stdout.fileno(),False)
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout,selectors.EVENT_READ)
                while True:
                    remain=deadline-time.monotonic();need(remain>0 and bool(sel.select(remain)))
                    block=os.read(proc.stdout.fileno(),min(65536,limit+1-len(result)))
                    if not block:break
                    result.extend(block);need(len(result)<=limit)
            need(proc.wait(timeout=max(.01,deadline-time.monotonic()))==0)
            return bytes(result)
        finally:
            if proc.poll() is None:proc.kill()
            proc.wait()
            result[:]=b"\0"*len(result)

class StockOwnerAccess:
    def __init__(self,*,prefix,app,instance,dataset,owner_live,observe_app,prior,verify_host,launch=bounded):
        need(len(prefix)==3 and prefix[0].startswith("/") and prefix[1]=="--host" and prefix[2].startswith("unix:///") and callable(verify_host) and H.fullmatch(app) and H.fullmatch(instance) and ID.fullmatch(dataset))
        need(all(callable(x) for x in (owner_live,observe_app,launch)) and ID.fullmatch(prior["dataset_id"]) and prior["dataset_id"]!=dataset)
        self.prefix=list(prefix);self.verify_host=verify_host;self.app=app;self.instance=instance;self.dataset=dataset;self.live=owner_live;self.observe=observe_app;self.prior=dict(prior);self.launch=launch;self.principal=None;self.checked_stock=None
    def _bound(self):
        need(self.live() is True and self.verify_host(tuple(self.prefix)) is True);m=self.observe()
        need(m["id"]==self.app and m["instance"]==self.instance and m["state"]=="running" and m["owner_user"]=="root" and m["portless"] is True and m["isolated"] is True)
        return m
    def _run(self,args,stdin=b"",limit=262144,timeout=8):
        before=self._bound();out=self.launch(self.prefix+args,stdin,limit,timeout);need(type(out) is bytes and len(out)<=limit and self._bound()==before);return out
    def stock_identity(self):
        raw=self._run(["cp",self.app+":/usr/bin/curl","-"],limit=8*1024*1024)
        with tarfile.open(fileobj=io.BytesIO(raw),mode="r:") as t:
            info=t.next();need(info is not None and info.name=="curl" and info.type in (tarfile.REGTYPE,tarfile.AREGTYPE) and not info.linkname and 0<info.size<=4*1024*1024 and info.mode&0o111 and not info.mode&0o7022)
            with t.extractfile(info) as f:binary=f.read(info.size+1)
            need(t.next() is None and len(binary)==info.size and binary[:4]==b"\x7fELF")
        watched=(b"/usr/bin/curl",b"/lib",b"/lib64",b"/usr/lib",b"/usr/lib64",b"/etc/ld.so.conf",b"/etc/ld.so.cache",b"/etc/ld.so.preload",b"/etc/ssl",b"/usr/local/lib",b"/root/.curlrc")
        for row in self._run(["diff",self.app],limit=512*1024).splitlines():
            kind,sep,path=row.partition(b" ");need(sep and kind in (b"A",b"C",b"D") and path.startswith(b"/") and not any(path==w or path.startswith(w+b"/") or path.startswith(w+b".") for w in watched))
        self.checked_stock=h(binary);return self.checked_stock
    def _get(self,path,token,body=None):
        need(TOKEN.fullmatch(token) and self.checked_stock is not None)
        routes=("/api/v1/users/me","/api/v1/tenants","/api/v1/datasets/"+self.dataset,"/api/v1/datasets/"+self.prior["dataset_id"])
        if body is None:need(path in routes)
        else:need(path=="/api/v1/datasets/ingestion/tasks" and body=={"dataset_id":self.dataset})
        config=bytearray(('url = "http://127.0.0.1'+path+'"\nheader = "Authorization: Bearer '+token+'"\n').encode())
        if body is not None:
            encoded=json.dumps(body,separators=(",",":")).replace(chr(34),chr(92)+chr(34))
            config.extend(('request = "GET"\nheader = "Content-Type: application/json"\ndata = "'+encoded+'"\n').encode())
        try:
            raw=self._run(["exec","-i",self.app,"/usr/bin/curl","--disable","--noproxy","*","--proto","=http","--max-redirs","0","--max-time","5","--fail","--silent","--max-filesize","262144","--config","-"],bytes(config),timeout=9)
            out=json.loads(raw);need(out["code"]==0);return out["data"]
        finally:config[:]=b"\0"*len(config)
    def authenticate(self,token,expected_stock):
        need(H.fullmatch(expected_stock) and self.stock_identity()==expected_stock)
        me=self._get("/api/v1/users/me",token);tenants=self._get("/api/v1/tenants",token)
        current=self._get("/api/v1/datasets/"+self.dataset,token);old=self._get("/api/v1/datasets/"+self.prior["dataset_id"],token)
        uid=me["id"];tenant=current["tenant_id"]
        need(ID.fullmatch(uid) and ID.fullmatch(tenant) and me["is_active"]=="1" and me["is_superuser"] is False and (current["id"],current["created_by"],current["permission"])==(self.dataset,uid,"me") and type(current["operator_permission"]) is int and 8<=current["operator_permission"]<=15)
        memberships=[t for t in tenants if t["tenant_id"]==tenant];need(len(memberships)==1 and memberships[0]["role"]=="owner" and memberships[0]["status"]=="1")
        need((old["id"],old["name"],old["tenant_id"],old["permission"])==(self.prior["dataset_id"],self.prior["dataset_name"],tenant,"me"))
        self.principal={"account":uid,"tenant":tenant,"dataset":self.dataset,"owner":True,"permission":"me","existing_only":True,"runtime":self.instance}
        return dict(self.principal)
    def task_metadata(self,token,task_ids):
        need(self.principal is not None and 0<len(task_ids)<=32 and all(ID.fullmatch(t) for t in task_ids))
        rows=self._get("/api/v1/datasets/ingestion/tasks",token,{"dataset_id":self.dataset});need(type(rows) is list and len(rows)<=64)
        selected=[]
        for row in rows:
            need(row["dataset_id"]==self.dataset and row["user_id"]==self.principal["account"])
            if row["id"] in task_ids:selected.append({k:row[k] for k in ("id","dataset_id","user_id","document_id","status")})
        need({x["id"] for x in selected}==set(task_ids) and len(selected)==len(set(task_ids)));return selected
