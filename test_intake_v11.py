import unittest,pathlib,contextlib,io,subprocess
from unittest.mock import patch
import test_intake_v10 as v,resource_park as p,resource_runtime as r
class V11(unittest.TestCase):
 def test_normalized_numeric_hash(self):
  self.assertEqual(p.request_hash('unit','x',64,10,['true'],pathlib.Path('/x')),p.request_hash('unit','x',64,10.0,['true'],pathlib.Path('/x')))
 def test_credential_shaped_id_rejected(self):
  with self.assertRaises(ValueError):p.request_outcome('sk-not-a-real-key','review','x',64,5,['true'],pathlib.Path('/x'),{}, {})
 def test_ack_after_gate_exit(self):
  inside=[False]
  @contextlib.contextmanager
  def gate():
   inside[0]=True
   try:yield
   finally:inside[0]=False
  class Sink(io.StringIO):
   def write(self,x):
    if inside[0]:raise AssertionError('ack inside gate')
    return super().write(x)
  m=v.m
  for key in (None,'fixture'):
   argv=['resource-submit','unit','--label','fixture']+(['--request-id',key] if key else [])+['--','true'];out=Sink()
   with patch.object(m.sys,'argv',argv),patch.object(r,'Gate',side_effect=lambda **kw:gate()),patch.object(p,'tick_budget',return_value=contextlib.nullcontext()),patch.object(m,'state',return_value=v.V10().state()),patch.object(p,'auto_intake',return_value='123' if key else None),patch.object(m.subprocess,'run',return_value=subprocess.CompletedProcess([],0,stdout='123\n',stderr='')),contextlib.redirect_stdout(out):
    self.assertEqual(m.main(),0);self.assertEqual(out.getvalue(),'123\n')
