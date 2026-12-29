"""Hosted ARM isolated test: recreate only the *stdin lifecycle*, no real relay/data."""
import hashlib, json, os, pathlib, secrets, selectors, signal, subprocess, tempfile, time
from ragbridge.relay_maintenance import attachment_mode, attach_existing_relay, RelayHeld

IMAGE='python@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64'
PROGRAM='''from http.server import BaseHTTPRequestHandler,HTTPServer
import select,sys
class H(BaseHTTPRequestHandler):
 def log_message(self,*args):pass
 def do_GET(self):
  print('fixture-request',flush=True)
  value=sys.stdin.readline() if select.select([sys.stdin],[],[],3)[0] else ''
  self.send_response(200 if value=='fixture-reply\\n' else 502);self.end_headers()
HTTPServer(('127.0.0.1',28793),H).serve_forever()
'''
QUERY='import http.client; c=http.client.HTTPConnection("127.0.0.1",28793,timeout=5);c.request("GET","/");print(c.getresponse().status)'
LABEL='org.ragflow.relay-fixture'

def need(c,stage):
    if not c:raise RuntimeError(stage)

def line(child,timeout=6):
    with selectors.DefaultSelector() as s:
        s.register(child.stdout,selectors.EVENT_READ)
        need(bool(s.select(timeout)),'fixture stdout response missing')
    return child.stdout.readline()

def main():
    need(os.getenv('GITHUB_ACTIONS')=='true' and os.getenv('RUNNER_ENVIRONMENT')=='github-hosted' and os.getenv('RUNNER_ARCH')=='ARM64','hosted ARM only')
    name='ragflow-relay-test-'+secrets.token_hex(8)
    with tempfile.TemporaryDirectory() as td:
        os.chmod(td,0o700)
        base=['docker','--host','unix:///var/run/docker.sock']
        def call(*args):return subprocess.run(base+list(args),check=True,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=35).stdout
        call('pull','--platform','linux/arm64',IMAGE)
        ident=call('create','--name',name,'--network','none','--label',LABEL+'='+name,'--log-driver','none','--memory','64m','--pids-limit','32','--attach','stdin','--attach','stdout','-i',IMAGE,'python','-u','-c',PROGRAM).decode().strip()
        def observe():
            f='{"id":{{json .Id}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}},"pid":{{json .State.Pid}},"label":{{json (index .Config.Labels "'+LABEL+'")}},"streams":{"state":{{json .State.Status}},"open_stdin":{{json .Config.OpenStdin}},"stdin_once":{{json .Config.StdinOnce}},"tty":{{json .Config.Tty}},"attach_stdin":{{json .Config.AttachStdin}},"attach_stdout":{{json .Config.AttachStdout}}},"network":{{json .HostConfig.NetworkMode}},"mounts":{{json .Mounts}},"ports":{{json .HostConfig.PortBindings}}}'
            row=json.loads(call('inspect','-f',f,ident));need(row['id']==ident and row['label']==name and row['network']=='none' and not row['mounts'] and not row['ports'],'fixture confinement')
            row['instance']=hashlib.sha256((row['started']+str(row['pid'])).encode()).hexdigest();return row
        def start():
            call('start',ident);r=observe();need(r['streams']['stdin_once'] is True,'exact stock one-stdin config');time.sleep(.7);return r
        def query():return subprocess.Popen(base+['exec',ident,'python','-c',QUERY],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
        def attach(r):return attach_existing_relay(directory=td,label='fixture.pump',docker_prefix=base,container_id=ident,expected_instance=r['instance'],observe=observe,authorized=lambda:observe()['id']==ident,prior_client_disconnected=False,spawn=lambda *a,**k:subprocess.Popen(*a,**k))
        try:
            r=start()
            with attach(r) as (pump,live):
                try:
                    with attach(r):raise RuntimeError('duplicate fixture pump accepted')
                except (RelayHeld,ValueError):pass
                q=query();need(line(pump)==b'fixture-request\n','first stock-shaped relay request');pump.stdin.write(b'fixture-reply\n');pump.stdin.flush();need(q.communicate(timeout=8)[0].strip()==b'200','first relay reply')
            need(observe()['instance']==r['instance'],'detach changed relay instance')
            need(attachment_mode(observe()['streams'],prior_client_disconnected=True)=='requires_original_relay_restart','guard refused closed stdin')
            # A second untrusted attach is used ONLY here on the throwaway fixture
            # to prove observed EOF instead of relying on documentation alone.
            p=subprocess.Popen(base+['attach','--sig-proxy=false',ident],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                q=query();answer=q.communicate(timeout=8)[0].strip();need(answer==b'502','expected closed input after disconnect')
            finally:
                p.terminate()
                try:p.wait(timeout=3)
                except subprocess.TimeoutExpired:p.kill();p.wait(timeout=3)
            need(observe()['instance']==r['instance'],'failed attach changed instance')
            print('PASS: one-stdin relay first query 200, duplicate guard refused; after client disconnect same running instance returns 502.',flush=True)
            # Only our fixture; never operate on any real relay.
            call('stop','-t','1',ident);r2=start();need(r2['id']==r['id'] and r2['instance']!=r['instance'],'same exact relay restart identity')
            with attach(r2) as (pump,live):
                q=query();need(line(pump)==b'fixture-request\n','restarted relay request');pump.stdin.write(b'fixture-reply\n');pump.stdin.flush();need(q.communicate(timeout=8)[0].strip()==b'200','restarted relay reply')
            print('PASS: exact isolated relay restart restored working single pump; original id retained.',flush=True)
        finally:
            observe();call('rm','-f',ident)
            need(not call('ps','-aq','--filter','label='+LABEL+'='+name).strip(),'fixture cleanup')
if __name__=='__main__':main()
