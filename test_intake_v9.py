import json,pathlib,tempfile,unittest,shlex,subprocess
from unittest.mock import patch
import resource_runtime as r,resource_park as p,resource_admission as a,resource_dispatch as d
class V9(unittest.TestCase):
 def state(self):return {'tasks':{},'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()}}
 def task(self,kind,token='a'*32,group=None,status='Running'):
  return {'group':group or a.GROUP[kind],'status':{status:{}},'created_at':'birth','path':'/x','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class',kind,'--token',token,'--disk-mib','64','--min-free-gib','10','--','true'])}
 def test_pending_unit_does_not_reserve_review(self):
  s=self.state();s['tasks']['1']=self.task('unit')
  with patch.object(r,'exists_strict',return_value=False):self.assertEqual(p.pending_groups(s),{'unit'})
 def test_exclusive_pending_reserves_all(self):
  s=self.state();s['tasks']['1']=self.task('simulator')
  with patch.object(r,'exists_strict',return_value=False):self.assertEqual(p.pending_groups(s),set(a.CAP))
 def test_dispatch_skips_pending_group(self):
  s=self.state();s['tasks']={'1':self.task('unit',status='Stashed'),'2':self.task('review',token='b'*32,status='Stashed')}
  with patch.object(d,'eligible_record',return_value=True),patch.object(a,'evaluate') as ev:
   self.assertEqual(d.choose(s,{'1':{'created':1},'2':{'created':2}},[],(40,1,(1,1)),{'unit'}),'2');ev.assert_called_once()
 def test_registration_failure_retains_intent(self):
  with tempfile.TemporaryDirectory() as tmp,patch.object(r,'S',pathlib.Path(tmp)),patch.object(p,'REGISTRATION',pathlib.Path(tmp)/'intent.json'),patch.object(p.subprocess,'check_output',side_effect=subprocess.TimeoutExpired('add',3)) as add:
   with self.assertRaisesRegex(r.Deferred,'do not retry'):p.register_locked('unit','test',64,10,['true'],pathlib.Path('/x'),self.state(),{})
   self.assertTrue(p.REGISTRATION.exists())
   with self.assertRaises(r.Deferred):p.register_locked('unit','test',64,10,['true'],pathlib.Path('/x'),self.state(),{})
   add.assert_called_once()
 def test_registration_post_add_failure_retains_intent(self):
  with tempfile.TemporaryDirectory() as tmp,patch.object(r,'S',pathlib.Path(tmp)),patch.object(p,'REGISTRATION',pathlib.Path(tmp)/'intent.json'),patch.object(p.subprocess,'check_output',return_value='123'),patch.object(r,'state',side_effect=OSError('status failed')):
   with self.assertRaisesRegex(r.Deferred,'do not retry'):p.register_locked('unit','test',64,10,['true'],pathlib.Path('/x'),self.state(),{})
   self.assertTrue(p.REGISTRATION.exists())
 def test_uncertain_registration_stops_tick(self):
  with patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p.markers,'present',return_value=False),patch.object(r,'exists_strict',return_value=True),patch.object(r,'state') as state:
   with self.assertRaises(r.Deferred):p.tick()
   state.assert_not_called()
