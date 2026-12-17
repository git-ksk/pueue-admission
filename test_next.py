import unittest,contextlib,datetime,pathlib
from unittest.mock import patch
import resource_admission as a,resource_runtime as r
from test_wait import s,rt,ad
class Extra(unittest.TestCase):
 def eval(self,k,n,stable=True,pressure=1,free=42,extra=()):
  with patch.object(r,'compatible',return_value=True),patch.object(a,'stable_swap',return_value=stable):a.evaluate(k,512,10,'/new',[(k,512,'/'+str(i)) for i in range(n)]+list(extra),(free,pressure,(4,4)))
 def test_review_four(self):self.eval('review',3);self.eval('review',3,pressure=2)
 def test_review_five(self):
  with self.assertRaises(a.RetryAdmission):self.eval('review',4)
 def test_unit_four(self):self.eval('unit',2);self.eval('unit',3)
 def test_extra_denial(self):
  for k,n in [('review',3),('unit',2)]:
   with self.assertRaises(a.RetryAdmission):self.eval(k,n,stable=False)
  with self.assertRaises(a.RetryAdmission):self.eval('unit',2,pressure=2)
  with self.assertRaises(a.RetryAdmission):self.eval('unit',2,extra=[('build',3072,'/build')])
  with self.assertRaises(a.RetryAdmission):self.eval('unit',4)
 def test_telemetry_gap(self):
  self.assertFalse(a.swap_window_ok([(t,1,400) for t in range(0,301,60)],400,310))
  self.assertTrue(a.swap_window_ok([(t,1,400) for t in range(0,301,30)],400,310))
 def test_compat_caps(self):
  for cap in (a.BASE_CAP,a.CAP):self.assertTrue(a.group_ok({'groups':{g:{'parallel_tasks':n} for g,n in cap.items()}}))
  self.assertFalse(a.group_ok({'groups':{g:{'parallel_tasks':n if g!='heavy' else 2} for g,n in a.CAP.items()}}))
 def test_launch_fence(self):
  def row(t):return {'status':{'Running':{'start':datetime.datetime.fromtimestamp(t,datetime.timezone.utc).isoformat()}}}
  with patch.object(a,'CUTOVER_AT',100),patch.object(a.time,'time',return_value=200):
   self.assertFalse(a.build_route_ready({'tasks':{'1':row(99),'2':row(120)}},'2'))
   self.assertTrue(a.build_route_ready({'tasks':{'1':row(120),'2':row(120)}},'2'))
   self.assertFalse(a.build_route_ready({'tasks':{'1':{'status':{'Paused':{}}}}},'2'))
 def test_gate_busy_retry(self):
  # Patch only the context acquisition; never catch supervise errors.
  token='a'*32; task={'path':str(pathlib.Path.cwd()),'created_at':'x'}; now=[0]
  def sleep(n):now[0]+=n
  with patch.object(s.sys,'argv',['resource-submit','v2-run','--class','unit','--token',token,'--disk-mib','64','--min-free-gib','10','--','true']),patch.object(rt,'lock',return_value=contextlib.nullcontext(1)),patch.object(rt,'Gate',side_effect=[rt.LockBusy('slot or start gate busy'),contextlib.nullcontext(object())]),patch.object(rt,'state',return_value={}),patch.object(ad,'own',return_value=('1',task)),patch.object(ad,'task_info',return_value=('unit',token,64,10)),patch.object(s.recovery,'recover_locked'),patch.object(s.waiting,'previous',return_value=False),patch('resource_park.registered',return_value=False),patch.object(s.waiting,'mark'),patch.object(ad,'active_jobs',return_value=[]),patch.object(ad,'snapshot',return_value=(20,1,(1,1))),patch.object(ad,'evaluate'),patch.object(s.time,'monotonic',side_effect=lambda:now[0]),patch.object(s.time,'sleep',side_effect=sleep),patch.object(rt,'supervise',return_value=0) as sup:
   self.assertEqual(s.main(),0);self.assertEqual(now[0],30);sup.assert_called_once()
