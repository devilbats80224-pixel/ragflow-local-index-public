"""Concrete macOS live owner authority from the native-approved LaunchAgent parent."""
import ctypes,hashlib,json,os,plistlib,re,stat,subprocess,sys
from pathlib import Path
from .native_owner_supervisor import need

LABEL='tw.pokadot.ragflow.g254-reader'


def registered_pid(text,descriptor,pid):
    return (type(text) is str and re.findall(r'^\s*pid = ([0-9]+)\s*$',text,re.M)==[str(pid)]
        and re.findall(r'^\s*path = (.+?)\s*$',text,re.M)==[descriptor]
        and re.search(r'^\s*state = running\s*$',text,re.M) is not None)


def private_bytes(path,cap=131072):
    p=Path(path);need(p.is_absolute() and p.resolve()==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077 and 0<st.st_size<=cap)
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(cap+1)
        q=p.lstat();need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==(q.st_dev,q.st_ino,q.st_size,q.st_mtime_ns) and len(raw)==st.st_size)
        return raw
    finally:os.close(fd)


def parent_executable(pid):
    need(sys.platform=='darwin' and type(pid) is int and pid>1)
    lib=ctypes.CDLL('/usr/lib/libproc.dylib');fn=lib.proc_pidpath
    fn.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_uint32];fn.restype=ctypes.c_int
    buf=ctypes.create_string_buffer(4096);need(fn(pid,buf,len(buf))>0)
    return os.fsdecode(buf.value)


class MacLiveOwner:
    def __init__(self,plan,plan_path,plan_sha):
        self.plan=plan;self.path=Path(plan_path);self.sha=plan_sha;self.parent=os.getppid()
        self.helper=self.path.parent/'owner-approval';self.descriptor=Path.home()/'Library/LaunchAgents'/f'{LABEL}.plist'
        need(plan['label']==LABEL and plan['scope']=='existing_read_only' and plan['writer_enabled'] is False and self.current())
    def current(self):
        try:
            need(sys.platform=='darwin' and os.getppid()==self.parent and parent_executable(self.parent)==str(self.helper))
            need(hashlib.sha256(private_bytes(self.helper,8*1024*1024)).hexdigest()==self.plan['helper_sha256'])
            need(hashlib.sha256(private_bytes(self.path)).hexdigest()==self.sha)
            cfg=plistlib.loads(private_bytes(self.descriptor));need(cfg['Label']==LABEL and cfg['ProgramArguments']==[str(self.helper),str(self.path),self.sha] and cfg.get('RunAtLoad') is False and cfg.get('KeepAlive') is False)
            info=subprocess.check_output(['/bin/launchctl','print',f'gui/{os.getuid()}/{LABEL}'],timeout=4,stderr=subprocess.DEVNULL,text=True)
            return registered_pid(info,str(self.descriptor),self.parent)
        except Exception:return False
    def approve(self,binding):
        expected=self.plan['owner_binding'];return self.current() and json.dumps(binding,sort_keys=True)==json.dumps(expected,sort_keys=True)


class JournalPin:
    """Current exact immutable event journal, not historic authority."""
    def __init__(self,root,expected_sha):
        from .owner_event_lifecycle import EventJournal
        self.root=Path(root);need(self.root.is_absolute() and self.root.resolve()==self.root)
        st=self.root.lstat();need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
        self.inode=(st.st_dev,st.st_ino);before=self._pins();events=EventJournal.discover(self.root)
        records={p.name:hashlib.sha256(private_bytes(p,1048576)).hexdigest() for p in sorted(self.root.iterdir())}
        # Same canonical format as the original formal owner journal fingerprint.
        encoded=json.dumps({'inode':list(self.inode),'records':records},sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
        need(hashlib.sha256(encoded).hexdigest()==expected_sha and EventJournal.discover(self.root)==events and self._pins()==before)
        self.pins=before
    def _pins(self):
        st=self.root.lstat();need((st.st_dev,st.st_ino)==self.inode and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
        out={}
        for p in self.root.iterdir():
            z=p.lstat();need(stat.S_ISREG(z.st_mode) and z.st_uid==os.getuid() and not z.st_mode&0o077)
            out[p.name]=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_mode)
        return out
    def current(self):
        try:return self._pins()==self.pins
        except Exception:return False
