"""Fixed same-label owner worker, invoked only by reviewed OS-approved helper.
No command is invoked here unless the live helper and original scope are verified.
The private plan is supplied during separately authorized local installation.
"""
import hashlib,importlib.util,json,os,signal,stat,subprocess,sys,threading,time
from pathlib import Path


def need(ok):
    if not ok:raise ValueError('normal owner recovery held')


def pinned(path,expected,limit=8388608,system=False):
    p=Path(path);need(p.is_absolute() and p.resolve()==p)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(fd);need(stat.S_ISREG(st.st_mode) and st.st_uid in ({0,os.getuid()} if system else {os.getuid()}) and not st.st_mode&0o022 and 0<st.st_size<=limit)
        with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(limit+1)
        after=p.lstat();need((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns) and len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==expected)
        return raw
    finally:os.close(fd)


def internal_bundle(bundle,home=None):
    home=Path.home() if home is None else Path(home)
    base=home/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery';bundle=Path(bundle)
    need(base.resolve()==base and bundle.resolve()==bundle and bundle.parent==base and bundle.name.startswith('normal-reader-maintenance-'))
    for d in (base,bundle):
        z=d.lstat();need(stat.S_ISDIR(z.st_mode) and z.st_uid==os.getuid() and not z.st_mode&0o077)
    return True


def exact_original_python_contract(module,python,wanted):
    # This is the one independently approved existing Python Framework, not
    # a generic permission-mode exception or a different interpreter.
    root=Path('/Library/Frameworks/Python.framework/Versions/3.12');p=root/'bin/python3.12'
    need(module.ROOT==root and module.PYTHON==str(p) and python==str(p) and type(module.PINS) is dict
         and set(module.PINS)=={p,root/'Python'} and module.PINS[p]==wanted and module.verify_independent_python(running=True) is True)
    return True


def verify_existing_python(plan):
    original=Path(plan['original_release']).parent/'independent_python.py'
    raw=pinned(original,plan['independent_python_verifier_sha256'])
    module=importlib.util.module_from_spec(importlib.util.spec_from_loader('_approved_independent_python',loader=None))
    module.__file__=str(original);exec(compile(raw,str(original),'exec'),module.__dict__)
    need(Path(sys.executable).resolve()==Path(plan['python']).resolve())
    return exact_original_python_contract(module,plan['python'],plan['python_sha256'])


def verify_package(bundle,plan):
    """The exact same local package gate used by preview and the approved worker."""
    need(Path(__file__).resolve()==bundle/'native_owner_worker.py');pinned(Path(__file__).resolve(),plan['worker_sha256'])
    modules=plan['modules'];actual={str(p.relative_to(bundle)) for p in (bundle/'ragbridge').glob('*.py')}
    need(type(modules) is dict and set(modules)==actual)
    for name,sha in modules.items():pinned(bundle/name,sha)
    return True


def verify_local_inputs(plan):
    """Only pinned local files and credential metadata; never acquire a lease or authenticate."""
    from ragbridge.mac_owner_authority import JournalPin
    from ragbridge.native_owner_supervisor import directory_identity,credential_identity
    original=Path(plan['original_release']);raw=pinned(original,plan['original_release_sha256'])
    spec=importlib.util.spec_from_file_location('_reviewed_original_static',original);need(spec is not None)
    r=importlib.util.module_from_spec(spec);exec(compile(raw,str(original),'exec'),r.__dict__)
    need(r.LABEL==plan['label'] and r.SOCKET==Path.home()/'.local-ragflow-reader-v1/g254-reader.sock')
    witness=pinned(Path(plan['witness_source']),plan['witness_source_sha256'])
    need(callable(r.subset_program(witness,plan['witness_source_sha256'],{'witnesses_from_rows'},{'need':r.need})['witnesses_from_rows']))
    need(callable(r.pure_reader()['mcp']))
    binding=plan['owner_binding']
    need(directory_identity(plan['owner_directory'])==tuple(binding['directory_pin']))
    need(credential_identity(plan['credential_path'])==tuple(binding['credential_pin']))
    need(JournalPin(Path(plan['journal_root']),plan['journal_sha256']).current())
    model=Path(plan['model_binary']);root=Path(plan['model_dir'])
    need(model.is_absolute() and model.resolve()==model and root.is_absolute() and root.resolve()==root and root.is_dir())
    a=model.stat();need(stat.S_ISREG(a.st_mode))
    with model.open('rb') as f:actual=hashlib.file_digest(f,'sha256').hexdigest()
    b=model.stat();need(actual==plan['model_sha256'] and (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns)==(b.st_dev,b.st_ino,b.st_size,b.st_mtime_ns))
    return True


CURRENT_STAGE='worker_entered'
STAGES={'worker_entered','plan_verified','original_python_verified','package_verified','live_owner_verified','original_witness_verifier_verified','journal_cohort_verified','stock_identity_verified','physical_archive_verified','model_ready','relay_restart_verified','private_native_witnesses_verified','socket_witnesses_verified'}

def stage(bundle,name,held=False):
    global CURRENT_STAGE
    need(name in STAGES and internal_bundle(bundle))
    p=Path(bundle)/'boot-stage.jsonl';fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
    try:
        z=os.fstat(fd);need(stat.S_ISREG(z.st_mode) and z.st_uid==os.getuid() and not z.st_mode&0o077)
        line=json.dumps({'phase':name,'held':bool(held),'time':int(time.time())},separators=(',',':')).encode()+b'\n'
        need(os.write(fd,line)==len(line));os.fsync(fd)
    finally:os.close(fd)
    CURRENT_STAGE=name


def main(path,digest):
    path=Path(path);bundle=path.parent;need(internal_bundle(bundle));stage(bundle,'worker_entered');raw=pinned(path,digest,131072);plan=json.loads(raw)
    required={'label','scope','writer_enabled','python','python_sha256','helper_sha256','worker_sha256','modules','original_release','original_release_sha256','owner_binding','cohort_plan','cohort_before','relay_restart_allowed','prior','active','retained','source_root','changed','credential_path','owner_directory','model_binary','model_sha256','model_dir','receipt_path','old_descriptor_sha256','old_descriptor_pin','installer_sha256','initial_graph','witness_source','witness_source_sha256','witness_paths','journal_root','journal_sha256','physical_count','registered_base','registered_expected','registered_previous_peer','independent_python_verifier_sha256'}
    need(set(plan)==required and plan['writer_enabled'] is False and plan['relay_restart_allowed'] is True and plan['scope']=='existing_read_only')
    stage(bundle,'plan_verified');need(verify_existing_python(plan));stage(bundle,'original_python_verified')
    verify_package(bundle,plan)
    stage(bundle,'package_verified');sys.path.insert(0,str(bundle))
    from ragbridge.mac_owner_authority import MacLiveOwner,LABEL,JournalPin
    from ragbridge.native_owner_supervisor import cold_owner_readonly
    from ragbridge.owner_stock_readback import StockOwnerAccess
    from ragbridge.relay_maintenance import restart_exact_relay,attach_existing_relay
    from ragbridge.readonly_embedding import QueryScope,existing_model,relay_pump
    from ragbridge.native_reader_service import NativeReaderService
    from ragbridge.local_socket import call
    from ragbridge.owned_cohort_recovery import ROLES
    from ragbridge.owner_generation_guard import native_attested_citations
    authority=MacLiveOwner(plan,path,digest);stage(bundle,'live_owner_verified')
    original=Path(plan['original_release']);pinned(original,plan['original_release_sha256'])
    spec=importlib.util.spec_from_file_location('_reviewed_original_reader_release',original);need(spec is not None)
    r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)
    need(r.LABEL==LABEL and r.SOCKET==Path.home()/'.local-ragflow-reader-v1/g254-reader.sock' and not os.path.lexists(r.SOCKET))
    witness_code=pinned(Path(plan['witness_source']),plan['witness_source_sha256'])
    witness_fn=r.subset_program(witness_code,plan['witness_source_sha256'],{'witnesses_from_rows'},{'need':r.need})['witnesses_from_rows']
    def original_independent(docs,changed,call):
        graph={p:{'id':d,'sha256':sha} for d,(p,sha,_) in docs.items()}
        witnesses=witness_fn(plan['initial_graph'],docs)
        expected=[graph[p]['sha256'] for p in plan['witness_paths']]
        need([x['sha256'] for x in witnesses]==expected)
        return native_attested_citations(graph,witnesses,call)
    journal=JournalPin(Path(plan['journal_root']),plan['journal_sha256'])
    stage(bundle,'original_witness_verifier_verified')
    cohort=r.InternalCohort(plan['cohort_plan'],authority.current)
    expected=plan['cohort_before'];need(set(expected)==set(ROLES) and cohort.observe()==expected)
    current_expected=[expected];stage(bundle,'journal_cohort_verified')
    def current():
        try:return authority.current() and journal.current() and cohort.local_host()
        except Exception:return False
    def full_current():
        try:return current() and cohort.observe()==current_expected[0]
        except Exception:return False
    def role_read(role):
        target=current_expected[0][role];m,network=cohort.metadata(target['id']);state=m['state'];running=state['Status']=='running'
        a={'id':m['id'],'image':m['image'],'mount':cohort.digest(m['mounts']),'network':network,'config':cohort.digest([m['zone'],m['readonly'],m['restart'],m['uid'],m['labels']]),'state':'running' if running else 'stopped','instance':cohort.digest([m['id'],state['StartedAt'],state['Pid']]) if running else None}
        need(a==target);return a
    def app():
        a=role_read('app');return {'id':a['id'],'instance':a['instance'],'state':a['state'],'owner_user':'root','portless':True,'isolated':True}
    binding=plan['owner_binding'];principal=binding['principal']
    need(principal['runtime']==expected['app']['instance'])
    def stock_factory(live):return StockOwnerAccess(prefix=r.PREFIX,app=expected['app']['id'],instance=principal['runtime'],dataset=principal['dataset'],owner_live=live,observe_app=app,prior=plan['prior'],verify_host=lambda prefix:tuple(prefix)==tuple(r.PREFIX) and cohort.local_host())
    def observe_relay():
        m=role_read('relay');cid=m['id'];need(cohort.local_host())
        fmt='{"state":{{json .State.Status}},"open_stdin":{{json .Config.OpenStdin}},"stdin_once":{{json .Config.StdinOnce}},"tty":{{json .Config.Tty}},"attach_stdin":{{json .Config.AttachStdin}},"attach_stdout":{{json .Config.AttachStdout}}}'
        streams=json.loads(subprocess.check_output(r.PREFIX+['inspect','-f',fmt,cid],env={},stderr=subprocess.DEVNULL,timeout=5))
        need(cohort.local_host());return {'id':cid,'instance':m['instance'],'streams':streams}
    def ready_receipt(current_sources):
        p=Path(plan['receipt_path']);need(p.parent==bundle and not os.path.lexists(p))
        st=r.SOCKET.lstat();need(stat.S_ISSOCK(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode&0o077)
        data={'status':'ready_current' if current_sources else 'historical_ready_current_held','pid':os.getpid(),'helper_pid':os.getppid(),'socket':[st.st_dev,st.st_ino],'stock_originals':22,'physical_originals':plan['physical_count'],'native_citations':2,'writer_enabled':False,'relay':current_expected[0]['relay']['instance']}
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(json.dumps(data,sort_keys=True).encode());f.flush();os.fsync(f.fileno())
    cancelled=threading.Event()
    for sig in (signal.SIGTERM,signal.SIGINT):signal.signal(sig,lambda *_:cancelled.set())
    with cold_owner_readonly(directory=plan['owner_directory'],directory_pin=tuple(binding['directory_pin']),label=LABEL,
             credential_path=plan['credential_path'],credential_pin=tuple(binding['credential_pin']),expected_stock=binding['stock'],principal=principal,
             active=plan['active'],retained=plan['retained'],approve=authority.approve,current=lambda _:current(),stock_factory=stock_factory) as session:
        # No relay perturbation before exact 22 originals and native index readiness.
        stage(bundle,'stock_identity_verified');check=session.originals_verified();need(check['active_originals']==22 and check['total_originals']==plan['physical_count'])
        rows=session.catalog();need(len(rows)==plan['physical_count'] and all(row.get('ingestion_status')=='COMPLETED' and type(row.get('chunk_count')) is int and row['chunk_count']>0 for row in rows))
        session.ready_projection();need(full_current());stage(bundle,'physical_archive_verified')
        with existing_model(plan['model_binary'],plan['model_sha256'],plan['model_dir'],str(Path.home()),current) as embed:
            stage(bundle,'model_ready')
            # Refuse an independently active Docker CLI pump or maintenance task.
            names=subprocess.check_output(['/bin/ps','-axo','comm='],timeout=4,text=True).splitlines()
            need(not any(Path(name.strip()).name=='docker' for name in names))
            current_expected[0]=restart_exact_relay(docker_prefix=r.PREFIX,expected=expected,observe_cohort=cohort.observe,verify_host=cohort.local_host,authorized=authority.current)
            stage(bundle,'relay_restart_verified');relay=current_expected[0]['relay'];need(observe_relay()['streams']['stdin_once'] is True)
            def spawn(args,**kw):need(cohort.local_host() and current());return subprocess.Popen(args,env={},**kw)
            with attach_existing_relay(directory=plan['owner_directory'],label=LABEL+'.pump',docker_prefix=r.PREFIX,container_id=relay['id'],expected_instance=relay['instance'],observe=observe_relay,authorized=current,prior_client_disconnected=False,spawn=spawn) as (pump,live):
                scope=QueryScope();thread=threading.Thread(target=relay_pump,args=(pump,scope,embed,live),daemon=True);thread.start()
                reader=NativeReaderService(session=session,active=plan['active'],source_root=plan['source_root'],original_mcp=r.pure_reader()['mcp'],original_independent=original_independent,changed=frozenset(plan['changed']),query_scope=scope,cohort_guard=full_current)
                reader.prepublish();stage(bundle,'private_native_witnesses_verified')
                def monitor():
                    while not cancelled.wait(10):
                        if not full_current() or pump.poll() is not None or not thread.is_alive():cancelled.set();return
                threading.Thread(target=monitor,daemon=True).start()
                def verify_socket():
                    try:
                        ready_current=reader.finish_socket_witnesses(lambda req:call(r.SOCKET,req));need(full_current());stage(bundle,'socket_witnesses_verified');ready_receipt(ready_current)
                    except Exception:cancelled.set()
                reader.serve(r.SOCKET,cancelled,lambda:threading.Thread(target=verify_socket,daemon=True).start())
                need(not os.path.lexists(r.SOCKET))

if __name__=='__main__':
    try:main(sys.argv[1],sys.argv[2])
    except Exception:
        try:stage(Path(sys.argv[1]).parent,CURRENT_STAGE,held=True)
        except Exception:pass
        raise SystemExit(1) from None
