"""Mac owner-local CAS install. No cloud registry, credentials, or Docker commands.
Do not invoke --install without separately approved same-label local maintenance.
The old inactive descriptor remains an exact inode rollback, not a claim it boots.
"""
import hashlib,json,os,plistlib,re,socket,stat,struct,subprocess,sys,time
from pathlib import Path
LABEL='tw.pokadot.ragflow.g254-reader'


def need(ok):
    if not ok:raise ValueError('same reader install held')


def sha(b):return hashlib.sha256(b).hexdigest()

def pin(path):
    s=path.lstat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.getuid() and not s.st_mode&0o077)
    return [s.st_dev,s.st_ino,s.st_uid,stat.S_IMODE(s.st_mode),s.st_size,s.st_mtime_ns]


def read(path,cap=131072):
    before=pin(path);need(path.resolve()==path and before[4]<=cap)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        s=os.fstat(fd);need((s.st_dev,s.st_ino)==tuple(before[:2]))
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(cap+1)
        need(len(raw)==before[4] and pin(path)==before);return raw
    finally:os.close(fd)


def write_new(path,raw):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())


def same(path,expected_sha,expected_pin):
    return path.exists() and sha(read(path))==expected_sha and pin(path)==expected_pin


def candidate_descriptor(old,helper,plan_path,plan_sha):
    d=plistlib.loads(old);need(d['Label']==LABEL and d.get('RunAtLoad') is False and d.get('KeepAlive') is False)
    need(str(helper)==str(plan_path.parent/'owner-approval') and len(plan_sha)==64)
    d['ProgramArguments']=[str(helper),str(plan_path),plan_sha]
    d.pop('Program',None);d['WorkingDirectory']=str(plan_path.parent)
    return plistlib.dumps(d)


def registered_rebind_transaction(bundle, plan_sha):
    # Preserve every earlier exact rollback inode; a subsequent approved plan
    # must use its own transaction suffix, never remove an earlier backup.
    need(isinstance(bundle,Path) and bundle.is_absolute() and bundle.resolve()==bundle
         and isinstance(plan_sha,str) and re.fullmatch(r'[0-9a-f]{64}',plan_sha))
    return bundle/('registered-rebind-'+plan_sha)


def main(mode,path,digest,candidate_sha=None):
    need(sys.platform=='darwin' and mode in ('--preview','--install','--rollback','--watchdog'))
    path=Path(path);raw=read(path);need(sha(raw)==digest);plan=json.loads(raw)
    bundle=path.parent;helper=bundle/'owner-approval';worker=bundle/'native_owner_worker.py'
    base=Path.home()/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery'
    need(bundle.parent==base and bundle.name.startswith('normal-reader-maintenance-') and base.resolve()==base and bundle.resolve()==bundle)
    for directory in (base,bundle):
        z=directory.lstat();need(stat.S_ISDIR(z.st_mode) and z.st_uid==os.getuid() and not z.st_mode&0o077)
    need(plan['label']==LABEL and plan['scope']=='existing_read_only' and plan['writer_enabled'] is False and plan['relay_restart_allowed'] is True)
    need(sha(read(helper,8388608))==plan['helper_sha256'] and sha(read(worker,8388608))==plan['worker_sha256'] and sha(read(Path(__file__).resolve(),8388608))==plan['installer_sha256'])
    # Exact reviewed package, never import mutable or unlisted local modules.
    modules=plan['modules'];need(set(modules)=={str(p.relative_to(bundle)) for p in (bundle/'ragbridge').glob('*.py')})
    for name,expected in modules.items():need(sha(read(bundle/name,8388608))==expected)
    sys.path.insert(0,str(bundle))
    from ragbridge.registered_peer_rebind import apply as rebind,rollback as rebind_rollback,NAMES,pin as rebind_pin,read as rebind_read
    rebind_base=Path(plan['registered_base']);rebind_tx=registered_rebind_transaction(bundle,digest)
    need(rebind_base.is_absolute() and rebind_base.resolve()==rebind_base and set(plan['registered_expected'])==set(NAMES))
    descriptor=Path.home()/'Library/LaunchAgents'/f'{LABEL}.plist'
    socket_path=Path.home()/'.local-ragflow-reader-v1/g254-reader.sock'
    backup=descriptor.parent/('.'+LABEL+'.rollback-'+digest)
    stage=descriptor.parent/('.'+LABEL+'.candidate-'+digest)
    transaction=bundle/'install-transition.json';committed=bundle/'install-committed.json';rolled=bundle/'install-rolled-back.json'
    domain='gui/'+str(os.getuid());target=domain+'/'+LABEL
    def launch(*args):return subprocess.run(['/bin/launchctl',*args],check=True,timeout=12,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def registered():
        try:return subprocess.check_output(['/bin/launchctl','print',target],timeout=4,stderr=subprocess.DEVNULL,text=True)
        except subprocess.CalledProcessError:return ''
    def no_pid(info):return not re.search(r'^\s*pid = [0-9]+\s*$',info,re.M)
    def path_matches(info):return str(descriptor) in re.findall(r'^\s*path = (.+?)\s*$',info,re.M)
    def registered_preflight():
        return all({'sha':sha(rebind_read(rebind_base/name)),'pin':rebind_pin(rebind_base/name)}==plan['registered_expected'][k] for k,name in NAMES.items())
    def restore(record):
        if rebind_tx.exists():need(rebind_rollback(rebind_base,rebind_tx,plan['registered_expected']))
        need(record['plan']==digest and record['prior_sha']==plan['old_descriptor_sha256'] and record['prior_pin']==plan['old_descriptor_pin'])
        if same(descriptor,record['candidate_sha'],record['candidate_pin']):
            info=registered();need(not info or path_matches(info))
            # Only this same-label candidate, not an arbitrary process.
            if info:launch('bootout',target)
            until=time.monotonic()+12
            while os.path.lexists(socket_path) and time.monotonic()<until:time.sleep(.25)
            need(not os.path.lexists(socket_path) and not registered() and same(backup,record['prior_sha'],record['prior_pin']))
            # The original inode is restored, not a newly authored lookalike.
            os.replace(backup,descriptor)
            need(same(descriptor,record['prior_sha'],record['prior_pin']))
        else:
            need(same(descriptor,record['prior_sha'],record['prior_pin']) and no_pid(registered()))
        if not registered():launch('bootstrap',domain,str(descriptor))
        need(path_matches(registered()) and no_pid(registered()) and same(descriptor,record['prior_sha'],record['prior_pin']))
        if os.path.lexists(stage) and same(stage,record['candidate_sha'],record['candidate_pin']):stage.unlink()
        if os.path.lexists(backup) and same(backup,record['prior_sha'],record['prior_pin']):backup.unlink()
        if not rolled.exists():write_new(rolled,json.dumps({'plan':digest,'restored_prior':True}).encode())
        # The prior entry was inactive and known not bootable; do not kickstart it.
        print('Exact prior inactive descriptor restored; no data or other service changed.')
    if mode=='--watchdog':
        # Inherited read pipe closes even if approved installer is abruptly killed.
        # The child has no access to credentials or Docker; exact descriptor backout only.
        sys.stdin.buffer.read()
        if not committed.exists() and not rolled.exists():restore(json.loads(read(transaction)))
        return
    if mode=='--rollback':
        need(transaction.exists());restore(json.loads(read(transaction)));return
    need(same(descriptor,plan['old_descriptor_sha256'],plan['old_descriptor_pin']) and not os.path.lexists(socket_path))
    need(registered_preflight())
    old=read(descriptor);candidate=candidate_descriptor(old,helper,path,digest);cs=sha(candidate)
    # Run the actual approved worker's static gate before any OS prompt or service mutation.
    # Loading definitions under a non-main name cannot call the worker's entrypoint.
    import runpy
    checked=runpy.run_path(str(worker),run_name='_pinned_worker_preflight')
    need(checked['verify_existing_python'](plan) is True and checked['verify_package'](bundle,plan) is True and checked['verify_local_inputs'](plan) is True)
    if mode=='--preview':
        need(no_pid(registered()) and path_matches(registered()))
        print(json.dumps({'status':'preview_only','label':LABEL,'candidate_sha256':cs,'prior_inactive':True,'relay_restart_allowed':True,'writer_enabled':False}));return
    need(candidate_sha==cs and not any(os.path.lexists(x) for x in (backup,stage,transaction,committed,rolled,bundle/'boot-stage.jsonl',Path(plan['receipt_path']))))
    info=registered();need(path_matches(info) and no_pid(info))
    # Install is the only path that writes the existing launch descriptor. The
    # worker separately requires explicit OS owner authentication before any API.
    os.link(descriptor,backup,follow_symlinks=False);need(same(backup,plan['old_descriptor_sha256'],plan['old_descriptor_pin']))
    write_new(stage,candidate);record={'plan':digest,'prior_sha':plan['old_descriptor_sha256'],'prior_pin':plan['old_descriptor_pin'],'candidate_sha':cs,'candidate_pin':pin(stage)}
    write_new(transaction,json.dumps(record,sort_keys=True).encode())
    watchdog=subprocess.Popen([sys.executable,'-I','-B',str(Path(__file__).resolve()),'--watchdog',str(path),digest],stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        need(same(descriptor,record['prior_sha'],record['prior_pin']) and no_pid(registered()))
        launch('bootout',target);need(not registered() and same(descriptor,record['prior_sha'],record['prior_pin']))
        os.replace(stage,descriptor);need(same(descriptor,cs,record['candidate_pin']))
        launch('bootstrap',domain,str(descriptor));need(path_matches(registered()) and no_pid(registered()))
        launch('kickstart',target)
        deadline=time.monotonic()+420
        receipt=Path(plan['receipt_path'])
        while time.monotonic()<deadline:
            info=registered();need(path_matches(info) and same(descriptor,cs,record['candidate_pin']))
            if receipt.exists():
                value=json.loads(read(receipt));need(value['status'] in ('ready_current','historical_ready_current_held') and value['stock_originals']==22 and value['physical_originals']==plan['physical_count'] and value['native_citations']==2 and value['writer_enabled'] is False)
                st=socket_path.lstat();need(stat.S_ISSOCK(st.st_mode) and [st.st_dev,st.st_ino]==value['socket'] and re.search(r'^\s*pid = '+str(value['helper_pid'])+r'\s*$',info,re.M))
                # Independent current peer readback using the original strict macOS UID/PID checks.
                with socket.socket(socket.AF_UNIX) as peer:
                    peer.settimeout(3);peer.connect(str(socket_path))
                    credentials=peer.getsockopt(0,1,256);remote=peer.getsockopt(0,2,4)
                    need(len(credentials)>=8 and struct.unpack_from('=I',credentials,4)[0]==os.getuid() and len(remote)==4 and struct.unpack('=i',remote)[0]==value['pid'])
                def rebind_authority():
                    try:return same(descriptor,cs,record['candidate_pin']) and re.search(r'^\s*pid = '+str(value['helper_pid'])+r'\s*$',registered(),re.M) is not None and [socket_path.lstat().st_dev,socket_path.lstat().st_ino]==value['socket']
                    except Exception:return False
                need(rebind_authority() and registered_preflight())
                rebind(rebind_base,rebind_tx,plan['registered_expected'],plan['registered_previous_peer'],[value['socket'][0],value['socket'][1],value['pid']],rebind_authority)
                # Actual existing stdio wrapper must still expose its original one read tool.
                req={'jsonrpc':'2.0','id':'local-rebind-proof','method':'tools/list','params':{}}
                reply=subprocess.run([str(rebind_base/NAMES['wrapper'])],input=(json.dumps(req)+'\n').encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env={},check=True,timeout=12).stdout
                data=json.loads(reply);need(data['id']==req['id'] and len(data['result']['tools'])==1 and data['result']['tools'][0]['name']=='search_curated_memory' and rebind_authority())
                write_new(committed,json.dumps({'plan':digest,'receipt_sha256':sha(read(receipt)),'candidate_pin':record['candidate_pin']}).encode())
                print('Original same-label reader native witnesses ready; current-source status: '+value['status']);return
            if no_pid(info):raise ValueError('approved helper exited before native readiness')
            time.sleep(2)
        raise ValueError('owner approval/native readiness wait timed out')
    except BaseException:
        restore(record);raise
    finally:
        watchdog.stdin.close()
        try:watchdog.wait(timeout=20)
        except subprocess.TimeoutExpired:pass # independent exact rollback keeps running

if __name__=='__main__':
    try:main(*sys.argv[1:])
    except Exception:raise SystemExit(1) from None
