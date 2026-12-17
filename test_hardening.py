import unittest,tempfile,pathlib
from unittest.mock import patch
import resource_admission as a,resource_runtime as r,resource_waiting as w
class Hardening(unittest.TestCase):
 def test_build_unit_invariant(self):
  with patch.object(r,'compatible',return_value=True),patch.object(a,'stable_swap',return_value=True):
   for n in (3,4):
    with self.assertRaises(a.RetryAdmission):a.evaluate('build',512,15,'/build',[('unit',512,'/'+str(i)) for i in range(n)],(43,1,(1,1)))
   a.evaluate('build',512,15,'/build',[('unit',512,'/unit')],(43,1,(1,1)))
   with self.assertRaises(a.RetryAdmission):a.evaluate('unit',512,10,'/unit',[('build',512,'/build'),('unit',512,'/u1'),('unit',512,'/u2')],(43,1,(1,1)))
 def test_receipt(self):
  import json
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
   x=w.identity('42',{'created_at':'identity'},'unit','a'*32);w.mark(x,'waiting','busy');w.mark(x,'waiting','again');self.assertTrue(w.previous(x));w.mark(x,'launch-boundary',None)
   with self.assertRaises(r.Deferred):w.previous(x)
   with self.assertRaises(r.Deferred):w.mark(x,'waiting','retry')
   w.mark(x,'terminal',None,result=75);v=json.loads((pathlib.Path(d)/'resource-waiting'/('a'*32+'.json')).read_text());self.assertFalse(v['auto_replay']);self.assertEqual(v['result'],75)
 def test_lock_type(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d)/'lock'
   with r.lock(p):
    with self.assertRaises(r.LockBusy):
     with r.lock(p):pass
