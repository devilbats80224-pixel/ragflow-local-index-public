"""Opt-in native RAGFlow startup with synthetic empty backends only."""
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import selectors
import shutil
import signal
import subprocess
import tempfile
import time

HERE = Path(__file__).parent
GIB = 1 << 30
ROLES = {'ragflow-cpu':896, 'mysql':640, 'es01':1152, 'minio':256, 'kvrocks':256, 'nats':128}
# Stock NATS reserves 1 GiB for each file stream at bootstrap. tmpfs size is
# a sparse maximum, not allocation; the 128 MiB cgroup remains unchanged.
# Eight GiB capacity admits stock reservations without persistent volumes.
DATA = {'mysql':('/var/lib/mysql',384), 'es01':('/usr/share/elasticsearch/data',640),
        'minio':('/data',128), 'kvrocks':('/var/lib/kvrocks',128), 'nats':('/data',8192)}
HEALTH = {'db','redis','doc_engine','storage','message_queue','status'}
PIN = re.compile(r'sha256:[a-f0-9]{64}\Z')
OWNER = 'org.ragflow.synthetic-run'
STOCK_REV = 'db1cd5929a7885a3074547791f5ecc4d2f891739'
STOCK_FILES = {'entrypoint.sh':'c3f50b90a437f20fa1fec8b44d589de69e52eb0d72172d952ad04050a6b92864',
               'service_conf.yaml.template':'c69c418841103a12a4e25a8e19ac5119b6043e071ec1f75581b40b44263c8cf8'}


class Hold(RuntimeError):
    pass


def ready(value):
    return type(value) is dict and set(value) == HEALTH and all(value[k] == 'ok' for k in HEALTH)


def health_summary(out):
    if len(out)>8192:
        return False,'bounded response exceeded'
    try:
        body,code=out.rsplit(b'\n',1)
    except ValueError:
        return False,'invalid HTTP status framing'
    if not re.fullmatch(rb'[1-5][0-9]{2}',code):
        return False,'invalid HTTP status framing'
    status='HTTP '+code.decode('ascii')
    try:
        result=json.loads(body)
    except (ValueError,UnicodeError):
        return False,status+'; response not native JSON'
    if code==b'200' and ready(result):
        return True,'all five healthy'
    if type(result) is dict and HEALTH<=set(result):
        unmet=','.join(sorted(k for k in HEALTH-{'status'} if result.get(k)!='ok'))
        if unmet:
            return False,'not healthy: '+unmet
    return False,status+'; unexpected native JSON shape'


def safe_state(row):
    state = row.get('Status')
    if state not in {'created','running','paused','restarting','removing','exited','dead'}:
        return 'unknown'
    if state in {'exited','dead'}:
        code=row.get('ExitCode')
        suffix=f' code={code}' if type(code) is int and 0<=code<=255 else ' code=unknown'
        return state+suffix+(' oom' if row.get('OOMKilled') is True else '')
    health=row.get('Health')
    v=health.get('Status') if type(health) is dict else None
    return state+(f' health={v}' if v in {'starting','healthy','unhealthy'} else '')


def probe_boundary(code):
    return {7:'connection refused',28:'HTTP probe timed out',
            127:'curl or exec command unavailable'}.get(code,'exec unavailable or probe failed')



def start_ordered(start_dependencies, database_probe, start_app, *, expired, pause):
    """Gate the pre-nginx migrations on the fixture app account's SQL query."""
    start_dependencies()
    while True:
        if database_probe():
            start_app()
            return
        if expired():
            raise Hold('synthetic MySQL app account/schema not ready for startup migration')
        pause()



# Literal messages in stock v1.0.0 docker/entrypoint.sh and
# cmd/ragflow_server.go / internal/server/api/server.go. Never print payloads
# or select an event by text found inside structured error/detail fields.
SHELL_STAGES = {
    b'Running model provider table migrations...':'migration_starting',
    b'Starting nginx...':'nginx_starting',
    b'Starting RAGFlow go server...':'native_api_starting',
    b'Attempt to start RAGFlow go server...':'native_api_attempt',
}
NATIVE_FATAL = {
    b'Failed to initialize configuration':'config_init_failed',
    b'no in-process DeepDoc backend serving: provide the local ORT runtime + models and build with -tags cgo':'deepdoc_not_serving',
    b'invalid deepdoc inference concurrency':'deepdoc_concurrency_failed',
    b'invalid deepdoc inference cpu cores':'deepdoc_cpu_cores_failed',
    b'invalid deepdoc inference configuration':'deepdoc_config_failed',
    b'Failed to initialize database':'database_init_failed',
    b'Database has a newer version':'database_version_failed',
    b'Failed to initialize doc engine':'doc_engine_init_failed',
    b'Failed to initialize Kvrocks':'kvrocks_init_failed',
    b'Failed to initialize message queue engine':'message_queue_init_failed',
    b'Failed to initialize billing':'billing_init_failed',
    b'Failed to start billing':'billing_start_failed',
    b'Failed to initialize tokenizer':'tokenizer_init_failed',
    b'Failed to initialize cl100k_base tokenizer':'bpe_init_failed',
    b'Failed to initialize query builder':'query_builder_init_failed',
}
NATIVE_ERROR_PREFIX = {
    b'Failed to initialize configuration':'config_init_failed',
    b'Failed to initialize audit logger':'audit_init_failed',
    b'Failed to register in-process DeepDoc backend':'deepdoc_register_failed',
    b'Failed to start EE server':'api_bootstrap_failed',
}
NATIVE_LOGGERS = {b'api_server',b'api_server_9380'}

NATIVE_CODES = {1,2,126,127,130,137,139,143}


def safe_native_stages(lines):
    events=[]
    for i,line in enumerate(lines):
        if i>=192:
            break
        if len(line)>8192:
            continue
        tag=SHELL_STAGES.get(line)
        fields=line.split(b'\t',4)
        if tag is None and len(fields)>=4 and re.fullmatch(
                rb'\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?',fields[0]):
            level,logger,message = fields[1:4]
            named=logger in NATIVE_LOGGERS
            # Upstream uses .Named with no zap.AddCaller; permit known caller
            # field on exact fatal text only (older display configurations).
            caller=bool(re.fullmatch(rb'(cmd/ragflow_server|api/server)\.go:[0-9]+',logger))
            if level==b'fatal' and (named or caller):
                tag=NATIVE_FATAL.get(message)
            elif level==b'error' and named:
                # common.Error emits message + comma-space + detail. Match the
                # first field only; never consider or reveal the detail.
                prefix, sep, _ = message.partition(b', ')
                if sep:
                    tag=NATIVE_ERROR_PREFIX.get(prefix)
            elif (level==b'warn' and named and
                    message==b'in-process DeepDoc backend unavailable'):
                tag='deepdoc_ort_init_failed'
        if tag is None:
            m=re.fullmatch(rb'RAGFlow go server exited with code ([0-9]{1,3})\. Restarting in 1 second\.\.\.',line)
            if m:
                code=int(m[1])
                tag=f'native_api_exit_{code}' if code in NATIVE_CODES else 'native_api_exit_unclassified'
        if tag is None and line.startswith(b'Failed to resolve log level: '):
            tag='log_level_config_failed'
        if tag is None and line.startswith(b'Failed to parse arguments: '):
            tag='arguments_config_failed'
        if tag is None and line.startswith(b'Failed to start api server: '):
            tag='early_local_variables_failed'
        if tag is None and line.startswith(b'Failed to start API server: '):
            tag='native_api_start_failed'
        if tag is None and re.fullmatch(rb'Failed to resolve API server port: [0-9]{1,5}',line):
            tag='api_port_config_failed'
        if tag is not None and (not events or events[-1]!=tag):
            events.append(tag)
    return tuple(events[-12:])


def bounded_owned_stage_probe(args, cwd, env, timeout=6):
    # Solely newly verified synthetic container, no credential lookup. Process
    # a bounded log stream in memory and return static labels only. No artifacts.
    with subprocess.Popen(args,cwd=cwd,env=env,stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT) as child:
        buf=bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(child.stdout, selectors.EVENT_READ)
            end=time.monotonic()+timeout
            while len(buf)<128*1024 and time.monotonic()<end:
                if not sel.select(max(0,end-time.monotonic())):
                    break
                chunk=os.read(child.stdout.fileno(),min(4096,128*1024-len(buf)))
                if not chunk:
                    break
                buf.extend(chunk)
        if child.poll() is None:
            child.kill() # docker logs client only; never the container
        child.wait(timeout=2)
        # Ignore final fragments on cutoff; keep no contents outside this call.
        end=buf.rfind(b'\n')
        try:
            return safe_native_stages(bytes(buf[:end]).split(b'\n')) if end>=0 else ()
        finally:
            buf[:] = b'\0'*len(buf)


def admit(arch, cores, docker_major, memory_mib, disk, floor):
    if arch not in {'arm64','aarch64'} or cores < 4 or docker_major < 28:
        raise Hold('host ARM64, four cores and Docker Engine 28 required')
    # Preserve all prior scratch reserve; NATS tmpfs capacity is capped by its
    # cgroup's independently enforced actual allocation limit (128 MiB).
    scratch = sum((min(x[1],ROLES[role]) if role=='nats' else x[1]) for role,x in DATA.items())
    if memory_mib < sum(ROLES.values()) + 1536 + scratch:
        raise Hold('insufficient memory for role limits, bounded scratch and reserve')
    if disk < floor * GIB:
        raise Hold('insufficient free disk on Docker filesystem')


def image_ok(row, pin):
    name = pin['ref'].split('@',1)[0]
    refs = {name+'@'+i for i in (pin['manifest'],pin['ref'].split('@')[1])}
    return (row.get('Os') == 'linux' and row.get('Architecture') == 'arm64'
            and bool(refs & set(row.get('RepoDigests') or ()))
            and row.get('Id') in {pin['config'],pin['manifest'],pin['ref'].split('@')[1]})


def container_ok(row, role, name, expected_image, allowed_bind):
    host = row['HostConfig']
    if (row['Config']['Labels'].get(OWNER) != name or row['Image'] != expected_image
            or host.get('Privileged') or host.get('PortBindings') or host.get('ExtraHosts')
            or set(host.get('Tmpfs') or ()) != ({'/tmp'} if role=='es01' else set()) |
                ({DATA[role][0]} if role in DATA else set())
            or set(row['NetworkSettings']['Networks']) != {name+'_internal'}):
        return False
    mounts = [m for m in row['Mounts'] if m['Type'] != 'tmpfs']
    expected = set(allowed_bind) if isinstance(allowed_bind,list) else ({allowed_bind} if allowed_bind else set())
    return (len(mounts) == len(expected)
            and all(m['Type'] == 'bind' and not m['RW'] for m in mounts)
            and {(m['Source'],m['Destination']) for m in mounts} == expected)


def official_stock_files(sterile, td):
    result = {}
    for name, sha in STOCK_FILES.items():
        url = f'https://raw.githubusercontent.com/infiniflow/ragflow/{STOCK_REV}/docker/{name}'
        try:
            raw = subprocess.run(['curl','--fail','--silent','--show-error','--proto','=https',
                                  '--max-redirs','0','--max-time','20',url],
                                 env=sterile,cwd=td,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                                 check=True,timeout=25).stdout
            if len(raw)>100000 or hashlib.sha256(raw).hexdigest()!=sha:
                raise Hold('official stock source digest mismatch: '+name)
            result[name]=raw.decode('utf-8')
        except (OSError,subprocess.SubprocessError,UnicodeError):
            raise Hold('official stock source fetch failed: '+name) from None
    return result


def build(name, pins, file, *, owner_fixture=False, stock_files=None):
    cred = {k:secrets.token_hex(24) for k in ('db','root','object','es','kv')}
    def env(role, vals):
        return file(role+'.env',''.join(f'{k}={v}\n' for k,v in vals.items()))
    s = {r:{'image':pins[r]['ref'], 'pull_policy':'never','networks':['fixture'],
             'restart':'no','mem_limit':cap*2**20,'cpus':0.65 if r in {'es01','ragflow-cpu'} else 0.35,
             'pids_limit':192 if r in {'es01','ragflow-cpu'} else 96,
             'security_opt':['no-new-privileges:true'], 'labels':{OWNER:name},
             'logging':{'driver':'json-file','options':{'max-size':'5m','max-file':'2'}},
             'tmpfs':([f'{DATA[r][0]}:size={DATA[r][1]}m,nosuid,nodev'] if r in DATA else [])}
             for r,cap in ROLES.items()}
    s['mysql'].update(env_file=[env('mysql',{'MYSQL_ROOT_PASSWORD':cred['root'],'MYSQL_DATABASE':'ragflow',
                  'MYSQL_USER':'fixture','MYSQL_PASSWORD':cred['db']})],
                  command=['--innodb-buffer-pool-size=128M','--max-connections=50'])
    s['es01']['tmpfs'].append('/tmp:mode=1777,size=64m,nosuid,nodev')
    s['es01'].update(env_file=[env('es',{'ELASTIC_PASSWORD':cred['es']})],
        environment={'discovery.type':'single-node','xpack.security.enabled':'true',
         'xpack.security.http.ssl.enabled':'false','xpack.security.transport.ssl.enabled':'false',
         'ES_JAVA_OPTS':'-Xms384m -Xmx384m'})
    s['minio'].update(env_file=[env('minio',{'MINIO_ROOT_USER':'fixtureonly','MINIO_ROOT_PASSWORD':cred['object']})],
                     command=['server','/data'])
    kv=file('kvrocks-entrypoint.sh',(HERE/'kvrocks-entrypoint.sh').read_text())
    if owner_fixture and (not stock_files or set(stock_files)!=set(STOCK_FILES)):
        raise Hold('owner fixture requires pinned complete official stock startup files')
    cfg=file('service_conf.yaml.template',stock_files['service_conf.yaml.template'] if owner_fixture else (HERE/'service_conf.yaml.template').read_text())
    mounts={'kvrocks':(kv,'/etc/kvrocks/entrypoint.sh'),
            'ragflow-cpu':(cfg,'/ragflow/conf/service_conf.yaml.template')}
    if owner_fixture:
        entry=file('stock-entrypoint.sh',stock_files['entrypoint.sh'])
        mounts['ragflow-cpu']=[(entry,'/ragflow/entrypoint.sh'), mounts['ragflow-cpu']]
    s['kvrocks'].update(env_file=[env('kv',{'REDIS_PASSWORD':cred['kv']})],user='0:0',
                       entrypoint=['/bin/sh','/etc/kvrocks/entrypoint.sh'],
                       healthcheck={'test':['CMD-SHELL',
                         'REDISCLI_AUTH="$$REDIS_PASSWORD" redis-cli -h 127.0.0.1 -p 6379 --raw ping 2>/dev/null | grep -Fxq PONG'],
                         'interval':'5s','timeout':'3s','retries':12,'start_period':'20s'})
    s['nats']['command']=['-js','-sd','/data','--http_port','8222']
    s['ragflow-cpu'].update(command=(['--disable-syncer'] if owner_fixture else ['--disable-ingestor','--disable-syncer']),
          depends_on=['mysql','minio','es01','kvrocks','nats'],
          env_file=[env('ragflow',{'MYSQL_PASSWORD':cred['db'],'MINIO_PASSWORD':cred['object'],
                                  'ELASTIC_PASSWORD':cred['es'],'REDIS_PASSWORD':cred['kv']})],
          environment={'DB_TYPE':'mysql','DOC_ENGINE':'elasticsearch','STORAGE_IMPL':'MINIO',
              'ES_HOST':'es01','ES_USER':'elastic','MYSQL_HOST':'mysql','MYSQL_USER':'fixture',
              'MYSQL_DBNAME':'ragflow','MINIO_HOST':'minio','MINIO_USER':'fixtureonly',
              'MINIO_BUCKET':'' if owner_fixture else 'ragflow','KVROCKS_HOST':'kvrocks','NATS_HOST':'nats',
              'NATS_PORT':'4222','KVROCKS_PORT':'6379','REGISTER_ENABLED':'1' if owner_fixture else '0',
              'ENABLE_REGISTER':'1' if owner_fixture else '0'})
    for role,bindings in mounts.items():
        s[role]['volumes']=[f'{src}:{dst}:ro' for src,dst in (bindings if isinstance(bindings,list) else [bindings])]
    return {'name':name,'services':s,
       'networks':{'fixture':{'name':name+'_internal','driver':'bridge','internal':True,
              'enable_ipv6':False,'labels':{OWNER:name},
              'driver_opts':{'com.docker.network.bridge.gateway_mode_ipv4':'isolated'},
              **({'ipam':{'config':[{'subnet':'10.203.%d.%d/28'%(hashlib.sha256(name.encode()).digest()[0],16*(hashlib.sha256(name.encode()).digest()[1] % 16))}]}} if owner_fixture else {})}}},mounts


def main():
    owner_fixture=os.getenv('RAGFLOW_TEST_NATIVE_OWNER')=='1'
    expected_event='pull_request' if owner_fixture else 'workflow_dispatch'
    if not (os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted'
            and os.getenv('RUNNER_OS')=='Linux' and os.getenv('RUNNER_ARCH')=='ARM64'
            and os.getenv('GITHUB_EVENT_NAME')==expected_event):
        raise Hold('explicit GitHub-hosted Linux ARM64 synthetic dispatch required')
    event=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_bytes())
    if event['repository']['private'] is not False:
        raise Hold('public repository required for free runner')
    pins=json.loads((HERE/'pins.json').read_text())
    if set(pins)!=set(ROLES) or any(not PIN.fullmatch(r[k]) for r in pins.values() for k in ('config','manifest')):
        raise Hold('six exact public image pins required')
    with tempfile.TemporaryDirectory(prefix='ragflow-arm-empty-') as td:
        td=Path(td).resolve()
        def file(n, value):
            p=td/n
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(fd,'w') as f: f.write(value)
            return str(p)
        config=td/'docker-cli'
        config.mkdir(mode=0o700)
        sterile={'HOME':str(td),'DOCKER_CONFIG':str(config),'PATH':'/usr/local/bin:/usr/bin:/bin'}
        def docker(stage, *args, limit=25, stdin=None):
            try:
                return subprocess.run(['docker','--host','unix:///var/run/docker.sock',*args],
                     cwd=td,env=sterile,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                     timeout=limit,check=True,input=stdin).stdout
            except (subprocess.SubprocessError,OSError):
                raise Hold(f'{stage}: Docker operation failed or timed out') from None
        docker_version=int(docker('host tooling','version','-f','{{.Server.Version}}').split(b'.')[0])
        diskroot=Path(docker('Docker storage','info','-f','{{.DockerRootDir}}').decode().strip())
        def disk():
            return shutil.disk_usage(diskroot if diskroot.is_dir() else Path('/')).free
        def memory():
            line=next(x for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:'))
            return int(line.split()[1])//1024
        admit(platform.machine(),os.cpu_count() or 0,docker_version,memory(),disk(),8)
        ids={}
        for role,pin in pins.items():
            if disk()<4*GIB:
                raise Hold('before '+role+': Docker filesystem under 4 GiB reserve')
            docker('public pull '+role,'pull','--platform','linux/arm64',pin['ref'],limit=180)
            raw=docker('image pin '+role,'image','inspect','-f',
                 '{"Os":{{json .Os}},"Architecture":{{json .Architecture}},"RepoDigests":{{json .RepoDigests}},"Id":{{json .Id}}}',
                 pin['ref'])
            row=json.loads(raw)
            if not image_ok(row,pin):
                raise Hold('image pin '+role+': exact linux/arm64 public digest mismatch')
            ids[role]=row['Id']
        admit(platform.machine(),os.cpu_count() or 0,docker_version,memory(),disk(),4)
        print('Public pins verified and ARM64 resources admitted.',flush=True)
        name='ragflow-arm-empty-'+secrets.token_hex(12)
        network=name+'_internal'
        stock_files=official_stock_files(sterile,td) if owner_fixture else None
        spec,mounts=build(name,pins,file,owner_fixture=owner_fixture,stock_files=stock_files)
        if owner_fixture:
            os.chmod(td/'stock-entrypoint.sh',0o700)
        cf=file('compose.json',json.dumps(spec))
        ef=file('compose-empty.env','')
        cli=('compose','--project-directory',str(td),'--env-file',ef,'-f',cf,'-p',name)
        def members():
            return docker('owned cohort enumeration','ps','-aq','--no-trunc','--filter',
                          'label=com.docker.compose.project='+name).decode().split()
        def nets():
            return docker('owned network enumeration','network','ls','--format','{{.Name}}').decode().split()
        def owned(i):
            return docker('ownership verification','inspect','-f','{{index .Config.Labels "'+OWNER+'"}}',i).decode().strip()==name
        def netinfo():
            return json.loads(docker('private network verification','network','inspect','-f',
                '{"Internal":{{json .Internal}},"Labels":{{json .Labels}},"Options":{{json .Options}}}',network))
        if members() or network in nets():
            raise Hold('fixture name collision')
        docker('compose syntax',*cli,'config','--quiet')
        try:
            docker('create empty native cohort',*cli,'create','--pull','never',limit=60)
            cohort=members()
            if len(cohort)!=6 or not all(owned(i) for i in cohort):
                raise Hold('create: expected six owned containers')
            n=netinfo()
            if n['Labels'].get(OWNER)!=name or n['Internal'] is not True or \
                    n['Options'].get('com.docker.network.bridge.gateway_mode_ipv4')!='isolated':
                raise Hold('create: candidate network not owned/internal/isolated')
            by_role={}
            for i in cohort:
                fmt='{"Config":{"Labels":{{json .Config.Labels}}},"Image":{{json .Image}},"HostConfig":{"Privileged":{{json .HostConfig.Privileged}},"PortBindings":{{json .HostConfig.PortBindings}},"ExtraHosts":{{json .HostConfig.ExtraHosts}},"Tmpfs":{{json .HostConfig.Tmpfs}}},"NetworkSettings":{"Networks":{{json .NetworkSettings.Networks}}},"Mounts":{{json .Mounts}}}'
                row=json.loads(docker('verify empty container', 'inspect','-f',fmt,i))
                role=row['Config']['Labels']['com.docker.compose.service']
                if role not in ids or not container_ok(row,role,name,ids[role],mounts.get(role)):
                    raise Hold('create: role mount/image/network safety check refused')
                if role in by_role:
                    raise Hold('create: duplicate role assignment')
                by_role[role]=i
            if set(by_role)!=set(ROLES):
                raise Hold('create: incomplete native role mapping')

            def states():
                return {r:safe_state(json.loads(docker('inspect '+r,'inspect','-f',
                        '{"Status":{{json .State.Status}},"ExitCode":{{json .State.ExitCode}},'
                        '"OOMKilled":{{json .State.OOMKilled}},"Health":'
                        '{{if .State.Health}}{"Status":{{json .State.Health.Status}}}'
                        '{{else}}null{{end}}}', i, limit=4))) for r,i in by_role.items()}

            def report_states():
                return '; '.join(f'{r}={o}' for r,o in sorted(states().items()))

            def stage_summary():
                app=by_role['ragflow-cpu']
                if not owned(app):
                    return 'withheld because fixture ownership changed'
                try:
                    tags=bounded_owned_stage_probe(['docker','--host','unix:///var/run/docker.sock',
                         'logs','--tail','120',app],td,sterile)
                except (OSError,subprocess.SubprocessError):
                    return 'stage probe unavailable'
                return ','.join(tags) if tags else 'no allowlisted native event'

            print('Six containers created; ownership and confinement verified.',flush=True)
            until_sql=time.monotonic()+120

            def probe_database():
                observed=states()
                if observed['mysql'].startswith(('exited','dead')):
                    raise Hold('synthetic MySQL exited before app start: '+observed['mysql'])
                # Named bridge host and TCP deliberately exclude the MySQL
                # entrypoint's bootstrap-only Unix-socket server. MYSQL_PWD
                # remains inside this synthetic container and is never printed.
                command=('export MYSQL_PWD="$MYSQL_PASSWORD"; exec mysql --protocol=TCP '
                         '--host=mysql --connect-timeout=4 --batch --skip-column-names '
                         '--user="$MYSQL_USER" --database="$MYSQL_DATABASE" --execute="SELECT 1"')
                try:
                    out=docker('synthetic database readiness','exec',by_role['mysql'],
                               'sh','-ec',command,limit=7)
                except Hold:
                    return False
                return out.strip()==b'1'

            try:
                start_ordered(
                    lambda:docker('start five isolated dependencies','start',
                                  *(by_role[r] for r in DATA),limit=60),
                    probe_database,
                    lambda:docker('start native application','start',by_role['ragflow-cpu'],limit=45),
                    expired=lambda:time.monotonic()>=until_sql,
                    pause=lambda:time.sleep(3))
            except Hold as exc:
                raise Hold('startup prerequisite: '+str(exc)+'; '+report_states()) from None
            print('Synthetic MySQL app user/schema accepted a private TCP query before native app start.',flush=True)
            print('Native role state after start: '+report_states(),flush=True)
            until=time.monotonic()+240
            def health_probe(port):
                try:
                    probe=subprocess.run(['docker','--host','unix:///var/run/docker.sock','exec',
                        by_role['ragflow-cpu'],'curl','--max-time','4','--silent','--write-out',
                        '\n%{http_code}',f'http://127.0.0.1:{port}/api/v1/system/healthz'],
                        cwd=td,env=sterile,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                        timeout=8,check=False)
                    return ((False,probe_boundary(probe.returncode)) if probe.returncode
                            else health_summary(probe.stdout))
                except subprocess.TimeoutExpired:
                    return False,'Docker exec timed out'

            summary='no HTTP response'
            next_role_check=0.0
            while time.monotonic()<until:
                if disk()<3*GIB:
                    raise Hold('runtime Docker filesystem under 3 GiB reserve')
                if time.monotonic()>=next_role_check:
                    observed=states()
                    terminal=[r for r,o in observed.items() if o.startswith(('exited','dead'))]
                    if terminal:
                        observations='; '.join(f'{r}={o}' for r,o in sorted(observed.items()))
                        raise Hold('first terminal native role(s): '+','.join(sorted(terminal))+'; '+observations+'; native stages: '+stage_summary())
                    # Permanent stock configuration/model failures cannot become healthy
                    # by waiting for dependencies. Only fixed repeated labels are terminal.
                    if owner_fixture:
                        tags=stage_summary().split(',')
                        permanent={'deepdoc_not_serving','deepdoc_concurrency_failed','deepdoc_cpu_cores_failed',
                                   'deepdoc_config_failed','log_level_config_failed','arguments_config_failed'}
                        confirmed=next((tag for tag in tags if tag in permanent and tags.count(tag)>=2),None)
                        if confirmed:
                            raise Hold('repeat permanent stock startup failure: '+confirmed+'; native stages: '+','.join(tags))
                    next_role_check=time.monotonic()+12
                ok,summary=health_probe(80)
                if ok:
                    if states()['kvrocks']=='running health=healthy':
                        print('PASS: empty ARM64 cohort; native healthz confirmed DB, cache, search, storage, queue.',flush=True)
                        break
                    summary='native healthz passed; authenticated Kvrocks readiness unconfirmed'
                time.sleep(4)
            else:
                _,backend_summary=health_probe(9380)
                raise Hold('native healthz: expected all five OK within 240 seconds; '
                           'nginx localhost:80: '+summary+'; native localhost:9380: '
                           +backend_summary+'; native roles: '+report_states()+'; native stages: '+stage_summary())
            if owner_fixture:
                from owner_trial import run,FixtureHeld
                try:
                    run(docker=docker,owned=owned,by_role=by_role,network=network,
                        fixture_name=name,temp=td,file=file,sterile=sterile,netinfo=netinfo)
                except FixtureHeld as e:
                    raise Hold(str(e)) from None
                except Exception:
                    raise Hold('synthetic official owner stage held: bounded private response or verification error') from None
        finally:
            actual=members()
            if not all(owned(i) for i in actual) or (network in nets() and netinfo()['Labels'].get(OWNER)!=name):
                raise Hold('cleanup refused: independently owned fixture resources not proven')
            if actual:
                docker('cleanup exact owned containers','rm','-fv',*actual,limit=30)
            if network in nets():
                docker('cleanup exact owned network','network','rm',network,limit=30)


if __name__=='__main__':
    def interrupt(_signal, _frame):
        raise Hold('synthetic fixture interrupted')
    for signum in (signal.SIGTERM,signal.SIGINT):
        signal.signal(signum,interrupt)
    try:
        main()
    except (Hold,KeyError,ValueError,OSError) as error:
        print('FAIL: '+(str(error) if isinstance(error,Hold) else 'fixture configuration or receipt shape invalid'),flush=True)
        raise SystemExit(1)
