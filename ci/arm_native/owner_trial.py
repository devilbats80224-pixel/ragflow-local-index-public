"""Opt-in official stock authentication with a new empty synthetic cohort.

This test runs only inside the existing GitHub-hosted ARM fixture. Its normal
registration, login and test key creation target only the independently owned
internal fixture container. No production paths, credentials, datasets, host
ports or external model calls are used. Responses are never logged.
"""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import time

# Public RSA key published in RAGFlow's normal CLI and frontend; not a secret.
PUBLIC_RSA='''-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEArq9XTUSeYr2+N1h3Afl/
z8Dse/2yD0ZGrKwx+EEEcdsBLca9Ynmx3nIB5obmLlSfmskLpBo0UACBmB5rEjBp
2Q2f3AG3Hjd4B+gNCG6BDaawuDlgANIhGnaTLrIqWrrcm4EMzJOnAOI1fgzJRsOO
UEfaS318Eq9OVO3apEyCCt0lOQK6PuksduOjVxtltDav+guVAA068NrPYmRNabVK
RNLJpL8w4D44sfth5RvZ3q9t+6RTArpEtc5sh5ChzvqPOzKGMXW83C95TxmXqpbK
6olN4RevSfVjEAgCydH6HN6OhtOQEcnrU97r9H0iZOWwbw3pVrZiUkuRD1R56Wzs
2wIDAQAB
-----END PUBLIC KEY-----
'''
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from ragbridge.native_owner_supervisor import cold_owner_readonly,OwnerHold,directory_identity,credential_identity
from ragbridge.owner_stock_readback import StockOwnerAccess
from ragbridge.generation import Hold as ProjectionHold

ID=re.compile(r'[a-f0-9]{32}\Z')
TOKEN=re.compile(r'ragflow-[A-Za-z0-9_-]{12,175}\Z')


class FixtureHeld(RuntimeError):
    pass


def require(ok,stage):
    if not ok:raise FixtureHeld('synthetic official owner stage held: '+stage)


def sha(body):
    return hashlib.sha256(body).hexdigest()


def run(*,docker,owned,by_role,network,fixture_name,temp,file,sterile,netinfo):
    require(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted'
            and os.getenv('RUNNER_OS')=='Linux' and os.getenv('RUNNER_ARCH')=='ARM64'
            and fixture_name.startswith('ragflow-arm-empty-'),'runner');
    app=by_role['ragflow-cpu'];require(owned(app),'fixture app label')
    def api(stage,method,path,auth=None,body=None,ctype=None):
        require(owned(app) and netinfo()['Internal'] is True,'fixture confinement')
        require(path.startswith('/api/v1/') and not any(c in path for c in '\r\n"'),'native only route')
        cfg=['url = '+json.dumps('http://127.0.0.1'+path),'request = '+json.dumps(method),'include','silent']
        if auth is not None:cfg.append('header = '+json.dumps('Authorization: '+auth))
        if ctype:cfg.append('header = '+json.dumps('Content-Type: '+ctype))
        if body is not None:cfg.append('data-binary = '+json.dumps(body.decode('ascii')))
        buf=bytearray(('\n'.join(cfg)+'\n').encode())
        try:
            raw=docker(stage,'exec','-i',app,'/usr/bin/curl','--disable','--noproxy','*',
                       '--proto','=http','--max-redirs','0','--max-time','20','--max-filesize','1048576',
                       '--config','-',limit=25,stdin=bytes(buf))
        finally:buf[:]=b'\0'*len(buf)
        header,sep,response=raw.partition(b'\r\n\r\n')
        require(bool(sep) and re.fullmatch(rb'HTTP/1\.[01] 200(?: .*)?',header.splitlines()[0]) is not None,stage+' HTTP')
        fields={line.partition(b':')[0].lower():line.partition(b':')[2].strip()
                for line in header.splitlines()[1:] if b':' in line}
        return response,fields

    def js(stage,method,path,auth=None,body=None,*,allow_empty=False):
        raw,headers=api(stage,method,path,auth,
                        json.dumps(body,separators=(',',':')).encode('ascii') if body is not None else None,
                        'application/json' if body is not None else None)
        try:obj=json.loads(raw)
        except (ValueError,TypeError):raise FixtureHeld(stage+' stock JSON missing') from None
        require(type(obj) is dict and obj.get('code')==0,stage+' stock code')
        require(allow_empty or 'data' in obj,stage+' stock data missing')
        return obj.get('data'),headers

    pub=file('fixture-public-encryption.pem',PUBLIC_RSA)
    password=secrets.token_urlsafe(24)
    def encrypted():
        raw=subprocess.run(['openssl','pkeyutl','-encrypt','-pubin','-inkey',pub,'-pkeyopt','rsa_padding_mode:pkcs1'],
          input=base64.b64encode(password.encode()),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=sterile,timeout=10,check=True).stdout
        return base64.b64encode(raw).decode()
    email='fixture-'+secrets.token_hex(6)+'@example.invalid'
    js('official synthetic register','POST','/api/v1/users',body={'email':email,'password':encrypted(),'nickname':'Fixture Owner'})
    _,headers=js('official synthetic login','POST','/api/v1/auth/login',body={'email':email,'password':encrypted()})
    login=headers.get(b'authorization',b'').decode()
    require(0<len(login)<8192 and '\r' not in login and '\n' not in login,'official test login')
    key,_=js('official synthetic key','POST','/api/v1/system/keys',login,{})
    token=key['token'];require(type(token) is str and TOKEN.fullmatch(token),'fixture test key format')
    auth='Bearer '+token
    me,_=js('fixture owner identity','GET','/api/v1/users/me',auth)
    require(ID.fullmatch(me['id']) and me['is_superuser'] is False,'fixture nonadmin identity')
    print('PASS: official synthetic registration, normal login, test-only API authentication.',flush=True)
    # Existing pinned Python relay test image, but only a synthetic test model
    # and exclusively the isolated private network. Never use the host's model.
    image='python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64'
    def model_docker(stage,*args,**kwargs):
        try:return docker(stage,*args,**kwargs)
        except Exception:raise FixtureHeld(stage+' failed') from None
    model_docker('public fixture embedding image','pull','--platform','linux/arm64',image,limit=120)
    print('PASS: public fixture embedding image pulled.',flush=True)
    program=(Path(__file__).parent/'fixture_embedding.py').read_text()
    model=model_docker('create private fixture embedding','create','--name',fixture_name+'-embed',
                 '--network',network,'--network-alias','fixture-embed','--label','com.docker.compose.project='+fixture_name,
                 '--label','org.ragflow.synthetic-run='+fixture_name,
                 '--log-driver','none','--memory','64m','--pids-limit','32','--security-opt','no-new-privileges:true',
                 image,'python','-u','-c',program).decode().strip()
    require(owned(model),'fixture embedding labeled scope')
    print('PASS: private fixture embedding container exact ownership.',flush=True)
    model_docker('start private fixture embedding','start',model)
    row=json.loads(model_docker('verify fixture embedding confinement','inspect','-f',
          '{"ports":{{json .HostConfig.PortBindings}},"mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}}}',model))
    print('PASS: private fixture embedding started and inspected.',flush=True)
    require(not row['ports'] and not row['mounts'] and set(row['networks'])=={network} and netinfo()['Internal'] is True,'fixture embedding containment')
    js('fixture Ollama provider','PUT','/api/v1/providers',login,{'provider_name':'Ollama'},allow_empty=True)
    print('PASS: native provider creation response accepted.',flush=True)
    js('fixture Ollama instance','POST','/api/v1/providers/Ollama/instances',login,
       {'instance_name':'fixture','base_url':'http://fixture-embed:11434','model_info':[{'model_name':'fixture-embedding','model_type':['embedding'],'max_tokens':8192}]},allow_empty=True)
    print('PASS: isolated model provider admitted through official owner API; synthetic vectors only.',flush=True)


    def new_dataset(name):
        data,_=js('fixture private dataset','POST','/api/v1/datasets',auth,
                  {'name':name,'language':'English','permission':'me','parser_id':'general','parse_type':1,'embedding_model':'fixture-embedding@fixture@Ollama'})
        require(ID.fullmatch(data['id']) is not None,'fixture dataset identity')
        return data
    prior=new_dataset('Fixture retained dataset');active=new_dataset('Fixture current dataset')
    did=active['id'];require(prior['id']!=did,'fixture distinct datasets')
    require(ID.fullmatch(active['tenant_id']) and active['created_by']==me['id'],'fixture dataset owner')

    def upload(documents):
        boundary='fixture'+secrets.token_hex(18)
        parts=[]
        for name,body in documents.items():
            parts.append((f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: text/markdown\r\n\r\n').encode()+body+b'\r\n')
        raw,_=api('fixture upload originals','POST',f'/api/v1/datasets/{did}/documents',auth,
                  b''.join(parts)+f'--{boundary}--\r\n'.encode(), 'multipart/form-data; boundary='+boundary)
        obj=json.loads(raw)
        if obj.get('code')!=0 or type(obj.get('data')) is not list:
            # Only fixed stock error categories, never emit response message or payload.
            msg=obj.get('message','')
            category='unknown'
            if isinstance(msg,str):
                if msg=='No file part!': category='multipart_missing'
                elif 'bucket does not exist' in msg.lower(): category='bucket_absent'
                elif 'storage not initialized' in msg.lower(): category='storage_uninitialized'
                elif 'This type of file has not been supported yet!' in msg: category='file_type'
                elif 'permission' in msg.lower(): category='permission'
                elif 'quota' in msg.lower(): category='quota'
            raise FixtureHeld('fixture source upload rejected: '+category)
        result={}
        for row in obj['data']:
            require(row['name'] in documents and row['name'] not in result and ID.fullmatch(row['id']),'fixture source id')
            result[row['name']]={'document':row['id'],'digest':sha(documents[row['name']])}
        require(set(result)==set(documents),'fixture exact upload membership');return result
    docs={f'fixture-note-{n:02d}.md':f'# Invented fixture {n}\nThis is isolated synthetic source number {n}.\n'.encode() for n in range(1,23)}
    first_name=next(iter(docs));first=upload({first_name:docs[first_name]})
    first_id=first[first_name]['document']
    body,_=api('first native original readback','GET',f'/api/v1/datasets/{did}/documents/{first_id}',auth)
    require(body==docs[first_name],'first native original bytes')
    print('PASS: one actual stock original downloaded and SHA verified.',flush=True)
    manifest=first|upload({k:v for k,v in docs.items() if k!=first_name});require(len(manifest)==22,'fixture 22 manifest')

    # Independently pin the exact fixture host and running app instance.
    docker_bin=shutil.which('docker',path=sterile['PATH']);require(docker_bin is not None,'fixture docker')
    prefix=[docker_bin,'--host','unix:///var/run/docker.sock']
    def observe_app():
        require(owned(app) and netinfo()['Internal'] is True,'independent fixture ownership')
        fmt='{"Id":{{json .Id}},"State":{{json .State.Status}},"Started":{{json .State.StartedAt}},"User":{{json .Config.User}},"Ports":{{json .HostConfig.PortBindings}},"Networks":{{json .NetworkSettings.Networks}}}'
        row=json.loads(docker('owner current stock identity','inspect','-f',fmt,app))
        return {'id':row['Id'],'instance':sha(row['Started'].encode()),'state':row['State'],
          'owner_user':'root' if row['User'] in ('','0','root','0:0') else 'other',
          'portless':not row['Ports'],'isolated':set(row['Networks'])=={network}}
    stock_before=observe_app();require(stock_before['state']=='running' and stock_before['portless'] and stock_before['isolated'],'fixture stock ports')
    raw=docker('pin stock executable','cp',app+':/usr/bin/curl','-')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:') as tar:
        item=tar.next();require(item is not None and item.name=='curl' and item.isfile(),'stock executable archive')
        stock_sha=sha(tar.extractfile(item).read());require(tar.next() is None,'stock archive cardinality')
    principal={'account':me['id'],'tenant':active['tenant_id'],'dataset':did,'owner':True,'permission':'me','existing_only':True,'runtime':stock_before['instance']}
    secret_path=Path(file('fixture-owner-protected',token))
    del login,key,token,password
    def stock_factory(live):
        return StockOwnerAccess(prefix=prefix,app=app,instance=stock_before['instance'],dataset=did,
            owner_live=live,observe_app=observe_app,prior={'dataset_id':prior['id'],'dataset_name':prior['name']},
            verify_host=lambda candidate:tuple(candidate)==tuple(prefix))
    label='fixture.native.readonly'
    dir_pin=directory_identity(temp);cred_pin=credential_identity(secret_path)
    def approve(binding):
        # Test-only approval: actual production approval is intentionally absent.
        return (binding['label']==label and binding['scope']=='existing_read_only' and binding['write_enabled'] is False
                and binding['directory_pin']==dir_pin and binding['credential_pin']==cred_pin)
    def current(binding):
        return observe_app()==stock_before
    kwargs={'directory':str(temp),'directory_pin':dir_pin,'label':label,'credential_path':secret_path,'credential_pin':cred_pin,'expected_stock':stock_sha,
            'principal':principal,'active':manifest,'retained':manifest,'approve':approve,'current':current,'stock_factory':stock_factory}
    try:
        # Wrong expected identity cannot start a review using a real stock key.
        entered=False
        try:
            with cold_owner_readonly(**(kwargs|{'principal':principal|{'account':'0'*32}})):
                entered=True
        except OwnerHold:pass
        require(not entered,'mismatched native identity did not enter owner')
        with cold_owner_readonly(**kwargs) as owner:
            verified=owner.originals_verified()
            require(verified=={'active_originals':22,'total_originals':22,'write_enabled':False},'stock exact originals')
            require(owner.original_digest(did,first_id)==sha(docs[first_name]),'scoped native original')
            try:owner.original_digest(prior['id'],first_id)
            except OwnerHold:pass
            else:raise FixtureHeld('foreign dataset scope accepted')
            entered=False
            try:
                with cold_owner_readonly(**kwargs):entered=True
            except OwnerHold:pass
            require(not entered,'duplicate same-label owner did not enter')
            # Fixture intentionally has no embedding model or parsing service.
            # It proves exact readback, NOT that unindexed documents can activate.
            try:owner.ready_projection()
            except (ProjectionHold,OwnerHold):pass
            else:raise FixtureHeld('unparsed stock was accepted as ready')
            try:owner.retrieve(did,sorted(x['document'] for x in manifest.values()),'synthetic query')
            except OwnerHold:pass
            else:raise FixtureHeld('unparsed stock was accepted for retrieval')
        # Successful restart/lease release after scope and duplicate refusals.
        with cold_owner_readonly(**kwargs) as owner:
            require(owner.original_digest(did,first_id)==sha(docs[first_name]),'exact same stock reopen')
        require(observe_app()==stock_before,'stock unchanged after owner context')
        print('PASS: actual stock owner identity + exact 22 original SHA, foreign scope refused, duplicate owner refused, unparsed readiness held, same-label reopen; no native writer.',flush=True)
        # The existing scheduler plans only the six changed members of its
        # original 22-path scope. This isolated official stock fixture proves
        # the native append/retention contract without enabling a live writer.
        from ragbridge.owner_event_lifecycle import curated_diff
        retained=manifest|upload({f'fixture-retained-{n:02d}.md':f'# Retained synthetic original {n}\n'.encode() for n in range(1,31)})
        require(len(retained)==52,'fixture exact archived baseline')
        updates={name:docs[name]+b'New synthetic revision.\n' for name in sorted(docs)[:6]}
        graph={name:{'id':row['document'],'sha256':row['digest']} for name,row in manifest.items()}
        current={name:sha(updates.get(name,raw)) for name,raw in docs.items()}
        delta=curated_diff(did,graph,current,frozenset(docs))
        require(delta['status']=='changed' and len(delta['events'])==6 and {e.path for e in delta['events']}==set(updates),'fixture exact curated changes')
        require(curated_diff(did,graph,current|{'unapproved.md':sha(b'unapproved')},frozenset(docs))['status']=='hold_scope','fixture reject extra source')
        appended=upload({e.native_name:updates[e.path] for e in delta['events']})
        require(len(appended)==6 and set(appended).isdisjoint(retained),'fixture append name isolation')
        after=retained|appended
        require(len(after)==58 and len({v['document'] for v in after.values()})==58,'fixture retained archive and six new native identities')
        with cold_owner_readonly(**(kwargs|{'retained':after})) as owner:
            require(owner.originals_verified()=={'active_originals':22,'total_originals':58,'write_enabled':False},'fixture all originals preserved')
            for e in delta['events']:
                require(owner.original_digest(did,e.old_id)==e.old_sha and owner.original_digest(did,appended[e.native_name]['document'])==e.new_sha,'fixture old and new native exact bytes')
            try:owner.ready_projection()
            except (ProjectionHold,OwnerHold):pass
            else:raise FixtureHeld('unparsed additions accepted before native verification')
        require(observe_app()==stock_before,'fixture same stock after append')
        print('PASS: actual stock append of six scoped synthetic revisions; all 52 retained originals plus six verified, existing active 22 retained and unparsed projection withheld.',flush=True)
        # Original stock v1.0.0 ingestion route used by the formal scheduler.
        # Verify actual native metadata and chunk citations; no fake parse status.
        def parse(ids):
            js('fixture native parse request','POST',f'/api/v1/datasets/{did}/documents/parse',auth,{'document_ids':ids})
            expected=set(ids);deadline=time.monotonic()+240
            while time.monotonic()<deadline:
                rows,_=js('fixture native readback','GET',f'/api/v1/datasets/{did}/documents?page=1&page_size=100',auth)
                selected=[r for r in rows['docs'] if r['id'] in expected]
                require(len(selected)==len(expected),'fixture parse exact list')
                require(not any(r.get('ingestion_status') in ('FAILED','CANCELLED') for r in selected),'fixture native parser terminal error')
                if all(r.get('ingestion_status')=='COMPLETED' and type(r.get('chunk_count')) is int and r['chunk_count']>0 for r in selected):return
                time.sleep(3)
            raise FixtureHeld('fixture actual native parse timed out')
        parse([first_id])
        print('PASS: first actual native parse and nonempty indexed chunk.',flush=True)
        parse(sorted(v['document'] for v in after.values() if v['document']!=first_id))
        next_manifest=manifest.copy()
        for e in delta['events']:next_manifest[e.path]=appended[e.native_name]
        require(len(next_manifest)==22 and len({v['document'] for v in next_manifest.values()}&{v['document'] for v in manifest.values()})==16,'fixture precisely six projected active originals')
        with cold_owner_readonly(**(kwargs|{'active':next_manifest,'retained':after})) as owner:
            require(owner.originals_verified()=={'active_originals':22,'total_originals':58,'write_enabled':False},'fixture archive after parse')
            ids=owner.ready_projection()
            require(set(ids)=={v['document'] for v in next_manifest.values()},'fixture actual parsed active projection')
            for query in ('Invented fixture 1','New synthetic revision'):
                chunks=owner.retrieve(did,sorted(ids),query)
                require(bool(chunks) and all(r['document_id'] in ids for r in chunks),'fixture native returned scoped citations')
        require(observe_app()==stock_before,'fixture same stock after native parse and readback')
        print('PASS: actual stock parse + 58 original bytes + 22 exact projected active originals + two scoped retrievals using the isolated synthetic embedding peer.',flush=True)


    finally:
        # Only our isolated, short-lived synthetic credential is removed.
        secret_path.unlink()
