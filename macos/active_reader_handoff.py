"""Existing same-label read-only standby handoff; no data or credential access.

Preview is read-only. Execution is a separately approved maintenance action.
The only stop is a graceful SIGTERM to the independently pinned prior worker.
The reviewed standby installer performs its original native OS prompt, relay
restart and descriptor/registered-file CAS. Never claim active rollback by
restoring files alone, never blindly retry, and never create a second owner.
"""
import hashlib,json,os,plistlib,re,runpy,signal,stat,subprocess,sys,time
from pathlib import Path
LABEL='tw.pokadot.ragflow.g254-reader'
MAX_WINDOW=420


def need(ok):
    if not ok:raise ValueError('active readonly standby handoff held')


def sha(raw):return hashlib.sha256(raw).hexdigest()
def stable(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()


PYTHON_FRAMEWORK=Path('/Library/Frameworks/Python.framework/Versions/3.12')
PYTHON_APP=PYTHON_FRAMEWORK/'Resources/Python.app/Contents/MacOS/Python'
PYTHON_LAUNCHER=PYTHON_FRAMEWORK/'bin/python3.12'
PYTHON_APP_REQUIREMENT='identifier "org.python.python" and anchor apple generic and certificate leaf[subject.OU] = "BMM5U3QVKW" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'


def verified_python_app_sha(path):
    """One signed official framework app executable, not arbitrary Python."""
    need(path==PYTHON_APP and path.resolve()==path)
    def pin(s):
        need(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_gid==80 and stat.S_IMODE(s.st_mode)==0o775)
        return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_size,s.st_mtime_ns)
    before=pin(path.lstat())
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd,'rb') as f:
        need(pin(os.fstat(f.fileno()))==before)
        value=hashlib.file_digest(f,'sha256').hexdigest()
        need(pin(os.fstat(f.fileno()))==before)
    subprocess.run(['/usr/bin/codesign','--verify','--strict','-R='+PYTHON_APP_REQUIREMENT,str(path)],check=True,timeout=10,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={})
    need(pin(path.lstat())==before)
    return value


def exact_worker_executable(actual,launcher,app_pin):
    need(launcher==PYTHON_LAUNCHER and type(app_pin) is dict and set(app_pin)=={'schema','framework','sha256'} and app_pin['schema']==1 and app_pin['framework']=='3.12' and re.fullmatch('[0-9a-f]{64}',app_pin['sha256']))
    # Existing exact launcher remains allowed; no other path is accepted.
    if actual==launcher:return True
    need(actual==PYTHON_APP and verified_python_app_sha(actual)==app_pin['sha256'])
    return True


def controlled_handoff(preflight,stop,inactive,activate,verify,*,clock=time.monotonic):
    """No operation before preflight, one exact stop, no retry or false rollback."""
    proof=preflight();need(proof is not None and proof is not False)
    deadline=clock()+MAX_WINDOW
    stop(proof)
    need(inactive(proof,deadline) is True and clock()<deadline)
    need(activate(deadline) is True and clock()<=deadline)
    need(verify() is True)
    return True


def observe_cohort(plan):
    """Independent exact local Docker metadata only; no start/stop/credentials."""
    home=Path.home();exe=Path('/Applications/Docker.app/Contents/Resources/bin/docker');sock=home/'.docker/run/docker.sock'
    need(exe.resolve()==exe and sock.resolve()==sock and stat.S_ISSOCK(sock.lstat().st_mode) and sock.lstat().st_uid==os.getuid())
    def pin(p):s=p.lstat();return(s.st_dev,s.st_ino,s.st_uid,s.st_mode)
    pins=pin(exe),pin(sock);prefix=[str(exe),'--host','unix://'+str(sock)]
    zone=plan['cohort_plan']['network'];need(type(zone) is str and re.fullmatch('[a-zA-Z0-9_.-]{1,100}',zone) and zone not in ('host','bridge','none'))
    expected=plan['cohort_before'];need(set(expected)=={'mysql','es01','minio','kvrocks','nats','relay','app'})
    def query(a):
        need(pins==(pin(exe),pin(sock)));out=subprocess.check_output(prefix+a,env={},stderr=subprocess.DEVNULL,timeout=8);need(pins==(pin(exe),pin(sock)) and len(out)<=512*1024);return json.loads(out)
    fields=('Id','Image','State','HostConfig.Privileged','HostConfig.PortBindings','HostConfig.NetworkMode','HostConfig.ReadonlyRootfs','HostConfig.RestartPolicy','Mounts','Config.User','Config.Labels','NetworkSettings.Networks')
    fmt='['+','.join('{{json .'+x+'}}' for x in fields)+']';result={}
    for role,row in expected.items():
        cid,image,state,privileged,ports,z,readonly,restart,mounts,uid,labels,nets=query(['inspect','--format',fmt,row['id']]);network,isolated=query(['network','inspect','--format','[{{json .Id}},{{json .Internal}}]',zone])
        need(cid==row['id'] and image.startswith('sha256:') and not privileged and not ports and z==zone and set(nets)=={zone} and nets[zone]['NetworkID']==network and isolated is True and state['Status']=='running')
        result[role]={'id':cid,'image':image[7:],'mount':sha(stable(mounts)),'network':network,'config':sha(stable([z,readonly,restart,uid,labels])),'state':'running','instance':sha(stable([cid,state['StartedAt'],state['Pid']]))}
    return result


class ActiveStandby:
    def __init__(self,path,digest,coordinator_sha,app_pin_sha):
        need(sys.platform=='darwin' and re.fullmatch('[0-9a-f]{64}',digest) and re.fullmatch('[0-9a-f]{64}',coordinator_sha) and re.fullmatch('[0-9a-f]{64}',app_pin_sha))
        self.path=Path(path);self.digest=digest;self.bundle=self.path.parent
        root=Path.home()/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery'
        need(self.path==self.bundle/'plan.json' and self.bundle.parent==root and self.bundle.name.startswith('normal-reader-maintenance-standby-') and self.bundle.resolve()==self.bundle)
        for x in (root,self.bundle):s=x.lstat();need(stat.S_ISDIR(s.st_mode) and s.st_uid==os.getuid() and stat.S_IMODE(s.st_mode)==0o700)
        self.coordinator_sha=coordinator_sha;need(Path(__file__).resolve()==self.bundle/'active_reader_handoff.py' and sha(Path(__file__).read_bytes())==coordinator_sha)
        self.plan=json.loads(self.path.read_bytes());need(sha(self.path.read_bytes())==digest and self.plan['scope']=='existing_read_only' and self.plan['writer_enabled'] is False and self.plan['label']==LABEL)
        self.installer=self.bundle/'install_same_reader.py';need(sha(self.installer.read_bytes())==self.plan['installer_sha256'])
        self.i=runpy.run_path(str(self.installer),run_name='_approved_readonly_installer_definitions');need(self.i['read'](self.path)==self.path.read_bytes())
        self.app_pin_sha=app_pin_sha;app_raw=self.i['read'](self.bundle/'python-app-identity.json');need(sha(app_raw)==app_pin_sha);self.app_pin=json.loads(app_raw);need(exact_worker_executable(PYTHON_APP,PYTHON_LAUNCHER,self.app_pin))
        sys.path.insert(0,str(self.bundle))
        self.desc=Path.home()/'Library/LaunchAgents'/f'{LABEL}.plist';self.socket=Path.home()/'.local-ragflow-reader-v1/g254-reader.sock';self.target=f'gui/{os.getuid()}/{LABEL}'
        self.base=Path(self.plan['registered_base']);self.python=self.plan['python'];need(Path(sys.executable).resolve()==Path(self.python).resolve())
        from ragbridge.registered_peer_rebind import NAMES,pin,read,digest,change_peer
        self.names=NAMES;self.reg_pin=pin;self.reg_read=read;self.reg_digest=digest;self.change_peer=change_peer
        self.candidate_sha=sha(self.i['candidate_descriptor'](self.i['read'](self.desc),self.bundle/'owner-approval',self.path,self.digest))

    def registered(self):
        return subprocess.check_output(['/bin/launchctl','print',self.target],timeout=4,stderr=subprocess.DEVNULL,text=True)
    def same_descriptor(self):return self.i['same'](self.desc,self.plan['old_descriptor_sha256'],self.plan['old_descriptor_pin'])
    def registered_current(self):return {k:{'sha':self.reg_digest(self.reg_read(self.base/n)),'pin':self.reg_pin(self.base/n)} for k,n in self.names.items()}
    def static(self):
        check=runpy.run_path(str(self.bundle/'native_owner_worker.py'),run_name='_approved_standby_worker_definitions')
        need(check['verify_existing_python'](self.plan) and check['verify_package'](self.bundle,self.plan) and check['verify_local_inputs'](self.plan))
        tx=self.i['registered_rebind_transaction'](self.bundle,self.digest)
        need(not tx.exists() and all(not os.path.lexists(self.base/('.'+n+s+tx.name)) for n in self.names.values() for s in ('.prior-','.candidate-')))
        need(not any(os.path.lexists(self.bundle/n) for n in ('install-transition.json','install-committed.json','install-rolled-back.json','boot-stage.jsonl','active-readonly-rehearsal.json')) and not os.path.lexists(self.plan['receipt_path']))

    def active_snapshot(self):
        from ragbridge.mac_owner_authority import parent_executable,registered_pid
        need(self.same_descriptor() and self.registered_current()==self.plan['registered_expected'])
        old=plistlib.loads(self.i['read'](self.desc));a=old['ProgramArguments'];need(old['Label']==LABEL and old['RunAtLoad'] is False and old['KeepAlive'] is False and len(a)==3)
        old_path=Path(a[1]);old_bundle=old_path.parent;need(old_bundle.parent==self.bundle.parent and old_bundle!=self.bundle and old_bundle.name.startswith('normal-reader-maintenance-'))
        old_raw=self.i['read'](old_path);need(sha(old_raw)==a[2]);prior=json.loads(old_raw);need(prior['scope']=='existing_read_only' and prior['writer_enabled'] is False and a[0]==str(old_bundle/'owner-approval') and sha(self.i['read'](Path(a[0]),8*1024*1024))==prior['helper_sha256'])
        equal_fields=('initial_graph','active','retained','journal_root','journal_sha256','witness_source','witness_source_sha256','source_root','physical_count','owner_binding','cohort_plan')
        need(all(prior[k]==self.plan[k] for k in equal_fields))
        raw=self.i['read'](Path(prior['receipt_path']));native=json.loads(raw);commit=json.loads(self.i['read'](old_bundle/'install-committed.json'))
        need(commit['plan']==a[2] and commit['receipt_sha256']==sha(raw) and commit['candidate_pin']==self.plan['old_descriptor_pin'])
        need(native['writer_enabled'] is False and native['stock_originals']==22 and native['physical_originals']==self.plan['physical_count'] and native['native_citations']==2)
        s=self.socket.lstat();peer=[s.st_dev,s.st_ino,native['pid']];need(stat.S_ISSOCK(s.st_mode) and s.st_uid==os.getuid() and peer[:2]==native['socket'] and peer==self.plan['registered_previous_peer'])
        helper,worker=native['helper_pid'],native['pid'];need(type(helper) is int and type(worker) is int and helper>1 and worker>1 and helper!=worker)
        need(registered_pid(self.registered(),str(self.desc),helper) and parent_executable(helper)==a[0] and exact_worker_executable(Path(parent_executable(worker)).resolve(),Path(self.python).resolve(),self.app_pin))
        ppid=subprocess.check_output(['/bin/ps','-p',str(worker),'-o','ppid='],timeout=4,text=True).strip();need(ppid==str(helper))
        oldfiles={k:self.reg_read(self.base/n) for k,n in self.names.items()};need(self.change_peer(oldfiles,peer,*peer)==oldfiles)
        return {'worker':worker,'helper':helper,'peer':peer,'native_sha':sha(raw),'prior_plan':a[2]}

    def preview(self):
        self.static();proof=self.active_snapshot();need(observe_cohort(self.plan)==self.plan['cohort_before'])
        return sha(stable({'plan':self.digest,'candidate_descriptor':self.candidate_sha,'active':proof,'coordinator':self.coordinator_sha,'python_app_pin':self.app_pin_sha,'window_seconds':MAX_WINDOW}))

    def stopped(self,prior,deadline):
        from ragbridge.native_owner_supervisor import same_label_lease,directory_identity
        end=min(deadline,time.monotonic()+20)
        def exists(pid):
            try:os.kill(pid,0);return True
            except ProcessLookupError:return False
        while time.monotonic()<end:
            need(self.same_descriptor())
            if not exists(prior['worker']) and not exists(prior['helper']) and not os.path.lexists(self.socket):
                text=self.registered();need(str(self.desc) in re.findall(r'^\s*path = (.+?)\s*$',text,re.M) and not re.search(r'^\s*pid = [0-9]+\s*$',text,re.M))
                directory=self.plan['owner_directory'];pin=tuple(self.plan['owner_binding']['directory_pin'])
                need(directory_identity(directory)==pin and (Path(directory)/(sha(LABEL.encode())+'.owner')).is_file())
                with same_label_lease(directory,LABEL,pin) as current:need(current())
                need(self.registered_current()==self.plan['registered_expected'] and observe_cohort(self.plan)==self.plan['cohort_before'])
                return True
            time.sleep(.25)
        return False

    def invoke(self,mode,deadline):
        need(mode in ('--preview','--install'))
        args=[self.python,'-I','-B',str(self.installer),mode,str(self.path),self.digest]
        if mode=='--install':args.append(self.candidate_sha)
        remain=deadline-time.monotonic();need(remain>0)
        return subprocess.run(args,timeout=remain,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,text=True,env={})

    def new_ready(self):
        from ragbridge.mac_owner_authority import registered_pid
        r=self.i['read'](Path(self.plan['receipt_path']));ready=json.loads(r);commit_raw=self.i['read'](self.bundle/'install-committed.json');commit=json.loads(commit_raw)
        need(commit['plan']==self.digest and commit['receipt_sha256']==sha(r) and ready['writer_enabled'] is False and ready['stock_originals']==22 and ready['physical_originals']==self.plan['physical_count'] and ready['native_citations']==2)
        need(self.i['same'](self.desc,self.candidate_sha,commit['candidate_pin']) and registered_pid(self.registered(),str(self.desc),ready['helper_pid']))
        z=self.socket.lstat();peer=[z.st_dev,z.st_ino,ready['pid']];need(stat.S_ISSOCK(z.st_mode) and peer[:2]==ready['socket'])
        tx=self.i['registered_rebind_transaction'](self.bundle,self.digest);records=json.loads(self.reg_read(tx/'intent.json'));need(set(records)==set(self.names) and all(records[k]['before']==self.plan['registered_expected'][k] for k in self.names));need(self.registered_current()=={k:records[k]['after'] for k in self.names})
        currentfiles={k:self.reg_read(self.base/n) for k,n in self.names.items()};need(self.change_peer(currentfiles,peer,*peer)==currentfiles)
        observed=observe_cohort(self.plan);before=self.plan['cohort_before'];need(all(observed[k]==before[k] for k in before if k!='relay') and observed['relay']==before['relay']|{'instance':ready['relay']} and observed['relay']['instance']!=before['relay']['instance'])
        # This is evidence of the actual read-only rehearsal, never write authority.
        self._rehearsal={'plan':self.digest,'coordinator':self.coordinator_sha,'python_app_pin':self.app_pin_sha,'native_receipt_sha':sha(r),'install_commit_sha':sha(commit_raw),'descriptor_sha':self.candidate_sha,'descriptor_pin':commit['candidate_pin'],'registered_sha':sha(stable({k:records[k]['after'] for k in self.names})),'peer':peer,'helper_pid':ready['helper_pid'],'cohort_sha':sha(stable(observed)),'archive_sha':sha(stable(self.plan['retained'])),'journal_sha':self.plan['journal_sha256'],'stock_originals':22,'physical_originals':self.plan['physical_count'],'native_citations':2,'writer_enabled':False,'six_roles_unchanged':True,'same_relay_id':True,'observed_at':int(time.time())}
        return True

    def handoff(self,approval_fingerprint):
        # Only an explicitly approved invocation may call this method. Never
        # regard its fingerprint as authorizing the native worker; the exact
        # original standby installer presents its normal OS approval separately.
        need(self.preview()==approval_fingerprint);prior=self.active_snapshot()
        def preflight():
            need(self.preview()==approval_fingerprint and self.active_snapshot()==prior)
            return prior
        def stop(p):
            need(p==prior and self.active_snapshot()==prior)
            os.kill(p['worker'],signal.SIGTERM)
        def activate(deadline):
            result=self.invoke('--preview',deadline);d=json.loads(result.stdout);need(d['candidate_sha256']==self.candidate_sha and d['prior_inactive'] is True and d['writer_enabled'] is False)
            self.invoke('--install',deadline);return True
        need(controlled_handoff(preflight,stop,self.stopped,activate,self.new_ready))
        # Only the actually successful native branch can persist this single
        # immutable read-only fact. Re-check the published peer before writing;
        # a missing record can never be inferred or fabricated in another run.
        from ragbridge.mac_owner_authority import registered_pid
        proof=self._rehearsal;z=self.socket.lstat()
        need(proof['writer_enabled'] is False and [z.st_dev,z.st_ino]==proof['peer'][:2] and registered_pid(self.registered(),str(self.desc),proof['helper_pid']) and self.i['same'](self.desc,proof['descriptor_sha'],proof['descriptor_pin']))
        self.i['write_new'](self.bundle/'active-readonly-rehearsal.json',stable(proof|{'prior_live_sha':sha(stable(prior))}))
        return True


def main(argv):
    need(len(argv) in (5,6) and argv[0] in ('--preview-active','--handoff-active'))
    mode,path,digest,coordinator,app_pin=argv[:5];x=ActiveStandby(path,digest,coordinator,app_pin)
    if mode=='--preview-active':
        need(len(argv)==5);print(json.dumps({'status':'active_readonly_preview_only','fingerprint':x.preview(),'candidate_descriptor_sha256':x.candidate_sha,'max_attempt_seconds':MAX_WINDOW,'writer_enabled':False}));return
    need(len(argv)==6 and re.fullmatch('[0-9a-f]{64}',argv[5]))
    need(x.handoff(argv[5]));print('Same-label standby native readonly restored; six roles unchanged; exact current registered peer.')

if __name__=='__main__':
    try:main(sys.argv[1:])
    except BaseException:
        # A timeout or failure never promises that a restored descriptor is an
        # active reader. An independent operator must verify live status; a
        # fresh valid standby transaction and OS approval may still be needed.
        print('Read-only standby handoff held; inspect actual reader and rollback state; no blind retry.')
        raise SystemExit(1) from None
