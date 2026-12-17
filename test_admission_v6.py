import pathlib,tempfile,unittest
from unittest.mock import patch
import resource_runtime as r,resource_admission as a
class Strict(unittest.TestCase):
 def test_initial_scan_failure_does_not_return_empty(self):
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'state_names',side_effect=[[],PermissionError('lease scan failed')]),patch.object(r,'proc_table',return_value={}):
   with self.assertRaises(PermissionError):a.active_jobs({'tasks':{}},'1',admitted_leases=set())
