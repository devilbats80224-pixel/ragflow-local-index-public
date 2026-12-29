"""Hosted macOS isolated legacy boot/rollback; no launchd or real settings mutation."""
import hashlib,json,os,pathlib,subprocess,sys,select
from contextlib import contextmanager

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from ragbridge.native_owner_supervisor import same_label_lease,OwnerHold
LABEL='org.ragflow.fixture.legacy-owner'

def need(ok,msg):
    if not ok:raise ValueError(msg)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def gate(exe,plan,status,owner,policy):
    return subprocess.run([str(exe),'--fixture-select',str(plan),sha(plan),status,owner,policy],text=True,capture_output=True,timeout=5)

def child(exe,plan,status,policy):
    try:
        with same_label_lease(plan.parent,LABEL) as live:
            need(live(),'synthetic exclusive owner lease')
            result=gate(exe,plan,status,'current-owner-and-exclusive-lease',policy)
            if result.returncode or result.stdout.strip() not in ('synthetic curatedReady','synthetic readonlyFallback'):return 3
            print(result.stdout.strip(),flush=True)
            # Hold the real file lease across this synthetic child lifetime.
            sys.stdin.buffer.read()
            return 0
    except (OwnerHold,ValueError,OSError):return 2

def main(exe,root):
    need(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('RUNNER_OS')=='macOS','isolated macOS only')
    root.mkdir(mode=0o700)
    desc=root/'current.plist';desc.write_text('synthetic legacy owner descriptor');desc.chmod(0o600)
    old=root/'prior.plist';os.link(desc,old);before=(desc.stat().st_dev,desc.stat().st_ino,sha(desc))
    plan=root/'plan.json';policy='a'*64
    def plan_for():
        plan.write_text(json.dumps({'approval':'synthetic-fixture-only','label':LABEL,'scope':'existing_curated22_and_readonly_fallback','interval_seconds':600,'descriptor_sha':sha(desc),'helper_sha':sha(exe),'standing_policy':policy},sort_keys=True));plan.chmod(0o600)
    plan_for()
    def spawn(status,p):
        return subprocess.Popen([sys.executable,'-B',__file__,'--child',str(exe),str(plan),status,p],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    def ready(proc,wanted):
        readable, _, _ = select.select([proc.stdout], [], [], 8)
        actual = proc.stdout.readline().strip() if readable else 'timeout'
        need(actual == wanted, f'synthetic actual boot readiness: expected {wanted}; actual {actual}')
    def stop(proc):
        proc.stdin.close();need(proc.wait(timeout=8)==0,'synthetic prior owner graceful release')
    incumbent=spawn('enabled','b'*64)
    try:
        ready(incumbent,'synthetic readonlyFallback')
        duplicate=spawn('enabled',policy)
        try:need(duplicate.wait(timeout=8)==2,'second same-label process admitted')
        finally:
            if duplicate.poll() is None:duplicate.kill();duplicate.wait()
        stop(incumbent)
        next_file=root/'candidate.plist';next_file.write_text('synthetic failed managed legacy candidate');next_file.chmod(0o600);os.replace(next_file,desc);plan_for()
        failed=spawn('requiresApproval',policy);need(failed.wait(timeout=8)==3,'withdrawn synthetic policy admitted')
        os.replace(old,desc);need((desc.stat().st_dev,desc.stat().st_ino,sha(desc))==before,'exact prior descriptor rollback inode/sha')
        plan_for()
        fallback=spawn('enabled','b'*64);ready(fallback,'synthetic readonlyFallback');stop(fallback)
        successor=spawn('enabled',policy);ready(successor,'synthetic curatedReady');stop(successor)
    finally:
        if incumbent.poll() is None:incumbent.kill();incumbent.wait()
    result=gate(exe,plan,'enabled','wrong-owner',policy);need(result.stdout.strip().startswith('synthetic held'),'wrong owner held')
    desc.write_text('synthetic tamper');result=gate(exe,plan,'enabled','current-owner-and-exclusive-lease',policy);need(result.returncode!=0,'wrong descriptor accepted')
    print('PASS: exact legacy signed fixture boot, one process lease, policy fallback/withdrawn hold, actual process restart and exact inode rollback.')
    print('No real legacy item registered or changed; no real app, credential, policy or owner authorization used.')

if __name__=='__main__':
    if len(sys.argv)==6 and sys.argv[1]=='--child':
        raise SystemExit(child(pathlib.Path(sys.argv[2]),pathlib.Path(sys.argv[3]),sys.argv[4],sys.argv[5]))
    if len(sys.argv)!=3:raise SystemExit(1)
    main(pathlib.Path(sys.argv[1]).resolve(),pathlib.Path(sys.argv[2]).resolve())
