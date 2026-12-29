import importlib.util,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
p=Path(__file__).resolve().parents[1]/'macos/native_owner_worker.py';spec=importlib.util.spec_from_file_location('new_worker',p);w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
class ExactRuntime(unittest.TestCase):
 def test_exact_existing_dual_binary_verifier_not_generic_file_mode(self):
  root=Path('/Library/Frameworks/Python.framework/Versions/3.12');python=root/'bin/python3.12';pins={python:'a'*64,root/'Python':'b'*64}
  mod=SimpleNamespace(ROOT=root,PYTHON=str(python),PINS=pins,verify_independent_python=lambda *,running:running is True)
  self.assertTrue(w.exact_original_python_contract(mod,str(python),'a'*64))
  for altered in ({'PINS':{python:'a'*64}}, {'ROOT':Path('/other')}, {'verify_independent_python':lambda **kw:False}):
   bad=SimpleNamespace(**(mod.__dict__|altered))
   with self.assertRaises(ValueError):w.exact_original_python_contract(bad,str(python),'a'*64)
  with self.assertRaises(ValueError):w.exact_original_python_contract(mod,str(python),'0'*64)
 def test_runtime_bundle_is_internal_existing_recovery_directory(self):
  with tempfile.TemporaryDirectory() as td:
   h=Path(td).resolve();private=h/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery';private.mkdir(parents=True,mode=0o700);good=private/'normal-reader-maintenance-fixture';good.mkdir(mode=0o700)
   self.assertTrue(w.internal_bundle(good,home=h))
   ext=h/'external';ext.mkdir(mode=0o700)
   with self.assertRaises(ValueError):w.internal_bundle(ext,home=h)
 def test_fixed_stage_log_and_no_arbitrary_diagnostic_payload(self):
  import json
  from unittest.mock import patch
  with tempfile.TemporaryDirectory() as td:
   h=Path(td).resolve();private=h/'MemoryHub/Obsidian/Qwen-RAGFlow-Pilot/recovery';private.mkdir(parents=True,mode=0o700);bundle=private/'normal-reader-maintenance-fixture';bundle.mkdir(mode=0o700)
   with patch.object(Path,'home',return_value=h):
    w.stage(bundle,'worker_entered');w.stage(bundle,'original_python_verified');w.stage(bundle,'original_python_verified',held=True)
    with self.assertRaises(ValueError):w.stage(bundle,'PRIVATE_SECRET_MUST_NOT_BE_LOGGED')
   rows=[json.loads(x) for x in (bundle/'boot-stage.jsonl').read_text().splitlines()];self.assertEqual([x['phase'] for x in rows],['worker_entered','original_python_verified','original_python_verified']);self.assertTrue(rows[-1]['held']);self.assertTrue(all(set(x)=={'phase','held','time'} for x in rows))
 def test_every_real_package_module_passes_worker_pin(self):
  import hashlib
  package=p.parents[1]/'ragbridge'
  with tempfile.TemporaryDirectory() as td:
   dest=Path(td).resolve()/'ragbridge';dest.mkdir()
   for source in sorted(package.glob('*.py')):
    raw=source.read_bytes();target=dest/source.name;target.write_bytes(raw);target.chmod(0o600)
    with self.subTest(module=source.name):
     self.assertEqual(w.pinned(target,hashlib.sha256(raw).hexdigest()),raw)
   empty=dest/'unexpected-empty.py';empty.touch(mode=0o600)
   with self.assertRaises(ValueError):w.pinned(empty,hashlib.sha256(b'').hexdigest())
