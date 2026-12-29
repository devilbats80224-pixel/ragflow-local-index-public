import copy
import importlib.util
import json
import os
import sys
from pathlib import Path
import unittest

ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('arm_empty',ROOT/'ci/arm_native/run.py')
arm=importlib.util.module_from_spec(spec)
spec.loader.exec_module(arm)


class EmptyNative(unittest.TestCase):
    def test_admission(self):
        for args in [('x86_64',4,8192,8*arm.GIB,8),('aarch64',3,8192,8*arm.GIB,8),
                     ('aarch64',4,4096,8*arm.GIB,8),('aarch64',4,8192,7*arm.GIB,8)]:
            with self.assertRaises(arm.Hold):
                arm.admit(args[0],args[1],28,*args[2:])
        arm.admit('aarch64',4,28,8192,8*arm.GIB,8)

    def test_health_exact_and_redaction(self):
        ok={n:'ok' for n in arm.HEALTH}
        self.assertTrue(arm.health_summary(json.dumps(ok).encode()+b'\n200')[0])
        for dependency in arm.HEALTH-{'status'}:
            fail=ok|{dependency:'nok','_meta':{'private':'VALUE MUST NEVER LEAK'}}
            self.assertEqual(arm.health_summary(json.dumps(fail).encode()+b'\n500'),
                             (False,'not healthy: '+dependency))
        self.assertFalse(arm.health_summary(json.dumps(ok).encode()+b'\n503')[0])
        self.assertFalse(arm.health_summary(b'garbage')[0])

    def test_registration_enabled_only_for_explicit_isolated_fixture(self):
        pins=json.loads((arm.HERE/'pins.json').read_text())
        default,_=arm.build('fixture',pins,lambda n,b:'/scratch/'+n)
        auth,mounts=arm.build('fixture',pins,lambda n,b:'/scratch/'+n,owner_fixture=True, stock_files={'entrypoint.sh':'synthetic entrypoint','service_conf.yaml.template':'synthetic template'})
        self.assertEqual(default['services']['ragflow-cpu']['environment']['ENABLE_REGISTER'],'0')
        self.assertEqual(auth['services']['ragflow-cpu']['environment']['ENABLE_REGISTER'],'1')
        self.assertEqual(set(mounts['ragflow-cpu']),{('/scratch/stock-entrypoint.sh','/ragflow/entrypoint.sh'),('/scratch/service_conf.yaml.template','/ragflow/conf/service_conf.yaml.template')})
        self.assertEqual(default['services']['ragflow-cpu']['environment']['REGISTER_ENABLED'],'0')
        self.assertEqual(auth['services']['ragflow-cpu']['environment']['REGISTER_ENABLED'],'1')
        self.assertEqual(auth['services']['ragflow-cpu']['environment']['MINIO_BUCKET'],'')
        self.assertNotIn('ports',auth['services']['ragflow-cpu'])
        self.assertTrue(auth['networks']['fixture']['internal'])

    def test_public_pins_and_empty_build(self):
        pins=json.loads((arm.HERE/'pins.json').read_text())
        files={}
        def save(n,b):
            files[n]=b
            return '/scratch/'+n
        built,mounts=arm.build('fixture',pins,save)
        self.assertEqual(set(built['services']),set(arm.ROLES))
        self.assertEqual(set(mounts),{'ragflow-cpu','kvrocks'})
        self.assertNotIn('volumes',built)
        n=built['networks']['fixture']
        self.assertTrue(n['internal'])
        self.assertEqual(n['driver_opts'],{'com.docker.network.bridge.gateway_mode_ipv4':'isolated'})
        for role,svc in built['services'].items():
            self.assertFalse(set(svc)&{'ports','extra_hosts','privileged','network_mode'})
            self.assertEqual(svc['pull_policy'],'never')
            self.assertEqual(svc['networks'],['fixture'])
            p=pins[role]
            row={'Id':p['config'],'Os':'linux','Architecture':'arm64','RepoDigests':[p['ref']]}
            self.assertTrue(arm.image_ok(row,p))
            self.assertFalse(arm.image_ok(row|{'Architecture':'amd64'},p))
            self.assertFalse(arm.image_ok(row|{'Id':'sha256:'+'0'*64},p))
        self.assertEqual(files['mysql.env'].split('MYSQL_PASSWORD=')[1].strip(),
                         files['ragflow.env'].split('MYSQL_PASSWORD=')[1].splitlines()[0])

    def test_ownership_and_confinement(self):
        name='fixture'
        mount=('/scratch/kv.sh','/etc/kvrocks/entrypoint.sh')
        row={'Config':{'Labels':{arm.OWNER:name}},'Image':'expected',
             'HostConfig':{'Tmpfs':{'/var/lib/kvrocks':'size=128m'}},
             'NetworkSettings':{'Networks':{name+'_internal':{}}},
             'Mounts':[{'Type':'bind','RW':False,'Source':mount[0],'Destination':mount[1]}]}
        self.assertTrue(arm.container_ok(row,'kvrocks',name,'expected',mount))
        for change in ({'ExtraHosts':['host:1.2.3.4']},{'Privileged':True},{'PortBindings':{'80/tcp':[]}},
                       {'Tmpfs':{'/not-real':'size=256m'}}):
            variant=copy.deepcopy(row)
            variant['HostConfig'].update(change)
            self.assertFalse(arm.container_ok(variant,'kvrocks',name,'expected',mount))
        self.assertFalse(arm.container_ok(row,'kvrocks','other','expected',mount))
        self.assertFalse(arm.container_ok(row|{'Mounts':row['Mounts']+[{'Type':'volume'}]},
                                          'kvrocks',name,'expected',mount))

    def test_native_startup_diagnostics_redact_and_classify(self):
        running={'Status':'running','ExitCode':0,'OOMKilled':False,'Health':{'Status':'starting'},
                 'Error':'do not leak this','arbitrary':{'secret':'must not be printed'}}
        self.assertEqual(arm.safe_state(running),'running health=starting')
        self.assertEqual(arm.safe_state(running|{'Status':'exited','ExitCode':1,'OOMKilled':False}),
                         'exited code=1')
        self.assertEqual(arm.safe_state(running|{'Status':'exited','ExitCode':137,'OOMKilled':True}),
                         'exited code=137 oom')
        self.assertEqual(arm.safe_state(running|{'Status':'unknown leaked detail'}),'unknown')
        self.assertNotIn('secret',arm.safe_state(running))
        self.assertEqual(arm.probe_boundary(7),'connection refused')
        self.assertEqual(arm.probe_boundary(28),'HTTP probe timed out')
        self.assertEqual(arm.probe_boundary(127),'curl or exec command unavailable')
        self.assertEqual(arm.probe_boundary(255),'exec unavailable or probe failed')

    def test_application_waits_for_authenticated_backend(self):
        events=[]
        answers=iter((False,False,True))
        arm.start_ordered(lambda:events.append('dependencies'),
                          lambda:(events.append('database probe'),next(answers))[1],
                          lambda:events.append('app'), expired=lambda:False,
                          pause=lambda:events.append('pause'))
        self.assertEqual(events,['dependencies','database probe','pause',
                                 'database probe','pause','database probe','app'])
        events.clear()
        with self.assertRaisesRegex(arm.Hold,'MySQL.*not ready'):
            arm.start_ordered(lambda:events.append('dependencies'),lambda:False,
                              lambda:events.append('app'),expired=lambda:True,pause=lambda:None)
        self.assertEqual(events,['dependencies'])

    def test_kvrocks_probe_matches_local_password_and_port(self):
        pins=json.loads((arm.HERE/'pins.json').read_text())
        built,_=arm.build('fixture',pins,lambda n,_:'/scratch/'+n)
        probe=built['services']['kvrocks']['healthcheck']['test']
        self.assertEqual(probe[0],'CMD-SHELL')
        self.assertIn('REDISCLI_AUTH="$$REDIS_PASSWORD"',probe[1])
        self.assertIn('-p 6379',probe[1])
        self.assertIn('grep -Fxq PONG',probe[1])
        self.assertNotIn('NOAUTH',probe[1])

    def test_health_boundary_keeps_only_public_http_class(self):
        self.assertEqual(arm.health_summary(b'<html>private payload</html>\n502'),
                         (False,'HTTP 502; response not native JSON'))
        self.assertEqual(arm.health_summary(b'{"private_field":"secret"}\n200'),
                         (False,'HTTP 200; unexpected native JSON shape'))
        self.assertEqual(arm.health_summary(b'{"private_field":"secret"}\nABC'),
                         (False,'invalid HTTP status framing'))

    def test_synthetic_native_stages_are_fixed_and_redacted(self):
        lines=[
            b'Starting nginx...',
            b'Starting RAGFlow go server...',
            b'2026-12-20T01:00:00.000Z\tfatal\tcmd/ragflow_server.go:530\tFailed to initialize doc engine\t{"error":"SECRET-NATIVE"}',
            b'RAGFlow go server exited with code 1. Restarting in 1 second...',
            b'2026-12-20T01:00:01.000Z\twarn\tcmd/ragflow_server.go:123\tnoise\t{"error":"Failed to initialize Kvrocks"}',
            b'unknown raw string SECRET-FIXTURE',
            b'Attempt to start RAGFlow go server...',
            b'2026-12-20T01:00:02.000Z\tfatal\tapi/server.go:77\tFailed to initialize tokenizer\t{"error":"SECRET-AGAIN"}',
        ]
        self.assertEqual(arm.safe_native_stages(lines), ('nginx_starting','native_api_starting',
             'doc_engine_init_failed','native_api_exit_1','native_api_attempt','tokenizer_init_failed'))

    def test_bounded_private_stage_stream_discards_unknown_and_fragments(self):
        command=('import sys; '
                 'sys.stdout.buffer.write(b"starting fake SECRET\\n" + b"x"*8200 + b"\\n" + '
                 'b"Starting nginx...\\n" + b"Starting RAGFlow go server...")')
        self.assertEqual(arm.bounded_owned_stage_probe([sys.executable,'-c',command],
                            ROOT,{'PATH':os.defpath}),('nginx_starting',))
        self.assertEqual(len(arm.safe_native_stages([b'Starting nginx...',b'Starting RAGFlow go server...']*200)),12)

    def test_stock_nats_reserves_capacity_for_official_file_streams(self):
        pins=json.loads((arm.HERE/'pins.json').read_text())
        built,_=arm.build('fixture',pins,lambda n,b:'/scratch/'+n)
        svc=built['services']['nats']
        self.assertGreaterEqual(arm.DATA['nats'][1],8192)
        self.assertEqual(svc['mem_limit'],128*2**20)
        self.assertEqual(svc['tmpfs'],['/data:size=8192m,nosuid,nodev'])
        self.assertNotIn('volumes',svc)

    def test_current_exact_official_console_timestamp_and_safe_error_classification(self):
        head=b'2026-12-29 10:28:23.829+00:00\t'
        lines=[head+b'fatal\tapi_server_9380\tFailed to initialize database\t{"error":"PRIVATE"}',
               head+b'error\tapi_server\tFailed to initialize configuration, private detail',
               head+b'info\tapi_server\tnoise\t{"error":"Failed to initialize database"}',
               b'Failed to resolve log level: private detail']
        self.assertEqual(arm.safe_native_stages(lines),('database_init_failed','config_init_failed','log_level_config_failed'))

    def test_exact_named_zap_error_prefix_and_deepdoc_fatal(self):
        head=b'2026-12-20T04:21:31.166Z\t'
        failed=b'Failed to register in-process DeepDoc backend'
        lines=[
            head+b'error\tapi_server\t'+failed+b', private runtime detail',
            head+b'warn\tapi_server\tin-process DeepDoc backend unavailable\t{"reason":"private"}',
            head+b'fatal\tapi_server\tno in-process DeepDoc backend serving: provide the local ORT runtime + models and build with -tags cgo\t{"model_dir":"private"}',
            head+b'error\tapi_server_9380\tFailed to initialize audit logger, private detail',
            head+b'error\tunrelated\t'+failed+b', false positive from unknown logger',
            head+b'error\tapi_server\t'+failed+b': lookalike',
            head+b'info\tapi_server\tunrelated\t{"error":"'+failed+b', lookalike"}',
            b'Failed to resolve API server port: 0',
        ]
        self.assertEqual(arm.safe_native_stages(lines),
                         ('deepdoc_register_failed','deepdoc_ort_init_failed','deepdoc_not_serving',
                          'audit_init_failed','api_port_config_failed'))
