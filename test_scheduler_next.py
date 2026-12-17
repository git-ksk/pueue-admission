import unittest,os,subprocess
from unittest.mock import patch
import resource_admission as a,resource_runtime as r
class Next(unittest.TestCase):
 def test_reserve_arrival_order(self):
  with patch.object(r,'compatible',return_value=True),patch.object(a,'stable_swap',return_value=True):
   for k,d,active,free in [('review',128,[('build',3072,'/a'),('build',3072,'/b')],26),('review',128,[('unit',512,'/a'),('unit',512,'/b'),('unit',512,'/c')],16.5)]:
    with self.assertRaises(a.RetryAdmission):a.evaluate(k,d,5,'/new',active,(free,1,(1,1)))
 def test_process_snapshot_fail_closed(self):
  for raw in ('','garbage','12 1 12 R date\n12 1 12 R date'):
   with patch.object(r.subprocess,'check_output',return_value=raw):
    with self.assertRaises(r.Deferred):r.proc_table()
  with patch.object(r.subprocess,'check_output',return_value=f'{os.getpid()} 1 12 R valid birth'):
   self.assertIn(os.getpid(),r.proc_table())
 def test_observed_group(self):
  self.assertEqual(r.tracked({12:(1,99,'birth','R')},1,{},[99]),{12:'birth'})
