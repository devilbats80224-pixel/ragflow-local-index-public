"""One-shot live scoped authority observer for the future curated owner.

Independent of MacLiveOwner. No credential access, registration or service
configuration. This is deliberately not a durable approval mechanism.
"""
import hashlib,json,os,plistlib,subprocess,sys
from pathlib import Path
from .mac_owner_authority import LABEL,private_bytes,parent_executable,registered_pid


class MacBoundedCuratedOwner:
    def __init__(self,plan_path,plan_sha):
        self.path=Path(plan_path);self.sha=plan_sha;self.parent=os.getppid()
        self.bundle=self.path.parent;self.helper=self.bundle/'curated-owner-approval'
        self.descriptor=Path.home()/'Library/LaunchAgents'/f'{LABEL}.plist'
        self.plan=json.loads(private_bytes(self.path))
        if not self.current():raise ValueError('curated one-shot native owner held')
    def current(self):
        try:
            root=Path.home()/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery'
            if sys.platform!='darwin' or self.bundle.parent!=root or self.bundle.resolve()!=self.bundle or not self.bundle.name.startswith('normal-curated-maintenance-'):
                return False
            if os.getppid()!=self.parent or parent_executable(self.parent)!=str(self.helper):return False
            if hashlib.sha256(private_bytes(self.helper,8*1024*1024)).hexdigest()!=self.plan['helper_sha256']:return False
            if hashlib.sha256(private_bytes(self.path)).hexdigest()!=self.sha:return False
            worker=self.bundle/'curated_owner_worker.py'
            if Path(sys.argv[0]).resolve()!=worker or hashlib.sha256(private_bytes(worker,8*1024*1024)).hexdigest()!=self.plan['worker_sha256']:return False
            if self.plan['label']!=LABEL or self.plan['scope']!='existing_curated_22_automatic_append' or self.plan['writer_enabled'] is not True:return False
            scope=self.plan['curated_scope'];from .bounded_curated_factory import OPERATIONS,DENIED,stable_sha
            if scope['scope']!=self.plan['scope'] or scope['writer_enabled'] is not True or scope['interval_seconds']!=600 or scope['operations']!=OPERATIONS or scope['deny']!=DENIED or self.plan['curated_scope_sha']!=stable_sha(scope):return False
            cfg=plistlib.loads(private_bytes(self.descriptor))
            if cfg['Label']!=LABEL or cfg['ProgramArguments']!=[str(self.helper),str(self.path),self.sha] or cfg.get('RunAtLoad') is not False or cfg.get('KeepAlive') is not False:return False
            text=subprocess.check_output(['/bin/launchctl','print',f'gui/{os.getuid()}/{LABEL}'],timeout=4,stderr=subprocess.DEVNULL,text=True)
            return registered_pid(text,str(self.descriptor),self.parent)
        except Exception:return False
