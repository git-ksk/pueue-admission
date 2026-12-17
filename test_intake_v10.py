import importlib.machinery,importlib.util,unittest,pathlib,contextlib,shlex,io,subprocess
from unittest.mock import patch
import resource_park as p,resource_admission as a,resource_runtime as r,resource_dispatch as d
loader=importlib.machinery.SourceFileLoader('submit_v10',str(pathlib.Path(__file__).with_name('resource-submit')));spec=importlib.util.spec_from_loader(loader.name,loader);m=importlib.util.module_from_spec(spec);loader.exec_module(m)
class V10(unittest.TestCase):
 def state(self):return {'tasks':{},'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()}}
 def cli(self,kind,key=None,parked=None):
  argv=['resource-submit',kind,'--label','fixture']+(['--request-id',key] if key else [])+['--','true'];out=io.StringIO()
  with patch.object(m.sys,'argv',argv),patch.object(r,'Gate',return_value=contextlib.nullcontext()),patch.object(p,'tick_budget',return_value=contextlib.nullcontext()),patch.object(m,'state',return_value=self.state()),patch.object(p,'auto_intake',return_value=parked) as intake,patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout="123\n",stderr="")) as run,contextlib.redirect_stdout(out):
   self.assertEqual(m.main(),0);self.assertEqual(intake.call_args.kwargs['request_id'],key)
   if parked:run.assert_not_called();self.assertEqual(out.getvalue(),'123\n')
   else:self.assertEqual(run.call_args.kwargs['timeout'],3)
 def test_ordinary_cli(self):
  for kind in ('review','unit'):self.cli(kind)
 def test_keyed_cli(self):self.cli('review','request-1','123')
 def test_keyed_retry_returns_original_even_frozen(self):
  s=self.state();t={'created_at':'birth','group':'unit','path':'/x','command':'true','status':{'Done':{'result':'Success'}}};s['tasks']['123']=t
  rec={'request_id':'req','request_hash':p.request_hash('unit','label',64,10,['true'],pathlib.Path('/x')),'fingerprint':d.fingerprint(t)}
  with patch.object(r,'exists_strict',return_value=False),patch.object(p,'read',return_value={'123':rec}),patch.object(p,'intake_enabled',return_value=False),patch.object(p,'register_locked') as add:
   self.assertEqual(p.auto_intake('unit','label',64,10,['true'],pathlib.Path('/x'),s,request_id='req'),'123');add.assert_not_called()
   with self.assertRaises(r.Deferred):p.auto_intake('unit','different',64,10,['true'],pathlib.Path('/x'),s,request_id='req')
 def test_unkeyed_legacy_no_extra_reads(self):
  with patch.object(r,'exists_strict',return_value=False),patch.object(p,'read') as read:self.assertIsNone(p.auto_intake('unit','label',64,10,['true'],pathlib.Path('/x'),self.state()));read.assert_not_called()
 def test_unresolved_registration_blocks_even_unkeyed(self):
  with patch.object(r,'exists_strict',return_value=True),patch.object(p,'intake_enabled',return_value=False):
   with self.assertRaises(r.Deferred):p.auto_intake('unit','label',64,10,['true'],pathlib.Path('/x'),self.state())
 def test_new_key_frozen_is_not_direct(self):
  with patch.object(r,'exists_strict',return_value=False),patch.object(p,'read',return_value={}),patch.object(p,'intake_enabled',return_value=False):
   with self.assertRaises(r.Deferred):p.auto_intake('unit','label',64,10,['true'],pathlib.Path('/x'),self.state(),request_id='req')
