import unittest,pathlib,contextlib
from unittest.mock import patch
import resource_park as p,resource_runtime as r,resource_admission as a
class Intake(unittest.TestCase):
 def setUp(self):self.s={'tasks':{},'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()}}
 def decide(self,records=None):return p.should_park('review',128,5,pathlib.Path('/x'),self.s,records or {})
 def test_idle_direct(self):
  with patch.object(p,'pending_groups',return_value=set()),patch.object(a,'active_jobs',return_value=[]),patch.object(a,'snapshot',return_value=(40,1,(1,1))):self.assertFalse(self.decide())
 def test_exclusive_park(self):
  with patch.object(p,'pending_groups',return_value=set()),patch.object(a,'active_jobs',return_value=[('simulator',1024,'/other')]),patch.object(a,'snapshot',return_value=(40,1,(1,1))):self.assertTrue(self.decide())
 def test_older_parked_priority(self):
  with patch.object(a,'active_jobs') as active:self.assertTrue(self.decide({'1':{'phase':'parked'}}));active.assert_not_called()
 def test_pending_priority(self):
  with patch.object(p,'pending_groups',return_value={'cloud-review'}):self.assertTrue(self.decide())
 def test_group_full(self):
  self.s['tasks']={str(i):{'group':'cloud-review','status':{'Running':{}}} for i in range(4)}
  with patch.object(p,'pending_groups',return_value=set()):self.assertTrue(self.decide())
 def test_freeze_and_disabled(self):
  for side in ([False],[True,True]):
   with patch.object(p.markers,'present',side_effect=side):self.assertFalse(p.intake_enabled())
 def test_unknown_storage_not_fallback(self):
  with patch.object(p.markers,'present',side_effect=OSError('I/O')):
   with self.assertRaises(OSError):p.intake_enabled()
 def test_full_registry_never_adds(self):
  records={str(i):{'phase':'parked'} for i in range(p.MAX_PARKED)}
  with patch.object(p.subprocess,'check_output') as add:
   with self.assertRaises(r.Deferred):p.register_locked('review','label',128,5,['true'],pathlib.Path('/x'),self.s,records)
   add.assert_not_called()
 def test_auto_returns_numeric_id_once(self):
  with patch.object(p,'intake_enabled',return_value=True),patch.object(r,'exists_strict',return_value=False),patch.object(p,'journal_exists',return_value=False),patch.object(p,'read',return_value={}),patch.object(p,'should_park',return_value=True),patch.object(p,'register_locked',return_value='123') as reg:
   self.assertEqual(p.auto_intake('review','label',128,5,['true'],pathlib.Path('/x'),self.s,request_id='fixture-1'),'123');reg.assert_called_once()
 def test_interrupted_journal_rejects_intake(self):
  with patch.object(p,'intake_enabled',return_value=True),patch.object(r,'exists_strict',return_value=False),patch.object(p,'journal_exists',return_value=True),patch.object(p,'read',return_value={}),patch.object(p,'register_locked') as reg:
   with self.assertRaises(r.Deferred):p.auto_intake('review','label',128,5,['true'],pathlib.Path('/x'),self.s,request_id='fixture-1')
   reg.assert_not_called()
