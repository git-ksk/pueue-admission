import json,pathlib,tempfile,unittest,shlex,subprocess
from unittest.mock import patch
import resource_runtime as r,resource_park as p,resource_admission as a,resource_dispatch as d
class V9(unittest.TestCase):
 def test_unprotected_idle_tick_does_not_load_protected_custody(self):
  import sys
  with patch.dict(sys.modules,{'resource_intake':None}),patch.object(r,'SOURCE_DELIVERY',None), \
       patch.object(p.markers,'present',return_value=False),patch.object(p,'journal_exists',return_value=False), \
       patch.object(r,'exists_strict',return_value=False),patch.object(p,'read',return_value={}), \
       patch.object(r,'lease_names',return_value=[]):
   reasons=[]
   self.assertIsNone(p._tick_locked(None,0,reasons.append,None))
   self.assertEqual(reasons,['idle'])
 def state(self):return {'tasks':{},'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()}}
 def task(self,kind,token='a'*32,group=None,status='Running'):
  return {'group':group or a.GROUP[kind],'status':{status:{}},'created_at':'birth','path':'/x','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class',kind,'--token',token,'--disk-mib','64','--min-free-gib','10','--','true'])}
 def test_pending_unit_does_not_reserve_review(self):
  s=self.state();s['tasks']['1']=self.task('unit')
  with patch.object(r,'exists_strict',return_value=False):self.assertEqual(p.pending_groups(s),{'unit'})
 def test_exclusive_pending_reserves_all(self):
  s=self.state();s['tasks']['1']=self.task('simulator')
  with patch.object(r,'exists_strict',return_value=False):self.assertEqual(p.pending_groups(s),set(a.CAP))
 def test_pending_groups_skips_inactive_history(self):
  stamp='2026-12-30T00:00:00Z'
  for count in (1000,10000):
   with self.subTest(count=count):
    s=self.state()
    for i in range(count):
     t=self.task('unit',token=format(i,'032x'))
     t['status']=({'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':'Success'}}
                  if i%2 else {'Stashed':{'enqueue_at':None}})
     s['tasks'][str(i)]=t
    queued=self.task('unit',status='Queued')
    running=self.task('review',status='Running')
    leased=self.task('build',token='b'*32,status='Running')
    s['tasks'].update(queued=queued,running=running,leased=leased)
    with patch.object(r,'exists_strict',side_effect=lambda path:path==r.lease_path('v2-'+'b'*32)),patch.object(a,'task_info',wraps=a.task_info) as info:
     self.assertEqual(p.pending_groups(s),{'unit',a.GROUP['review']})
     self.assertEqual([call.args[0] for call in info.call_args_list],[queued,running,leased])
 def test_pending_groups_inactive_filter_preserves_other_shapes(self):
  # Mixed status must not hide active entries. Unknown/malformed entries
  # still take the original parsing path (including its existing errors).
  for status,kind,command,expected in (
      ({'Done':{},'Queued':{}},'unit',None,{'unit'}),
      ({'Stashed':{},'Running':{}},'review',None,{a.GROUP['review']}),
      ({'Future':{}},'unit',None,set()),
      ({'Done':None},'unit',None,set()),
      ({'Stashed':[]},'unit',None,set()),
      ('Queued','unit',None,{'unit'}),
      ({'Paused':{}},'unit',None,set(a.CAP)),
      ({'Running':{}},'simulator',None,set(a.CAP)),
      ({'Queued':{}},'unit','true',set(a.CAP)),
      ({'Done':{},'Paused':{}},'unit',None,set(a.CAP)),
  ):
   with self.subTest(status=status,kind=kind,command=command):
    t=self.task(kind);t['status']=status
    if command is not None:t['command']=command
    s=self.state();s['tasks']['1']=t
    with patch.object(r,'exists_strict',return_value=False),patch.object(a,'task_info',wraps=a.task_info) as info:
     self.assertEqual(p.pending_groups(s),expected)
     info.assert_called_once_with(t)
  for status,command,exc in ((None,'true',TypeError),({'Done':{}},42,AttributeError)):
   t=self.task('unit');t.update(status=status,command=command)
   s=self.state();s['tasks']['1']=t
   with patch.object(a,'task_info',wraps=a.task_info) as info:
    with self.assertRaises(exc):p.pending_groups(s)
    info.assert_called_once_with(t)
 def test_pending_groups_parked_still_reserves_all(self):
  t=self.task('unit',status='Queued')
  t['command']=t['command'].replace(' -- true',' --parked yes -- true')
  s=self.state();s['tasks']['1']=t
  with patch.object(r,'exists_strict',return_value=False):
   self.assertEqual(p.pending_groups(s),set(a.CAP))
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
