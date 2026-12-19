import errno,pathlib,tempfile,unittest,os,contextlib,json,shlex
from unittest.mock import patch
import resource_runtime as r,resource_waiting as w,resource_admission as a,resource_park as p
class StrictStorage(unittest.TestCase):
 def errors(self):return [PermissionError(errno.EACCES,'access denied'),OSError(errno.EIO,'I/O error')]
 def test_only_enoent_is_absent(self):
  with tempfile.TemporaryDirectory() as d:
   path=pathlib.Path(d)/'entry';self.assertFalse(r.exists_strict(path));path.symlink_to('missing');self.assertTrue(r.exists_strict(path))
   for error in self.errors():
    with patch.object(pathlib.Path,'lstat',side_effect=error):
     with self.assertRaises(OSError):r.exists_strict(path)
 def test_freeze_first_and_second_lookup_fail_closed(self):
  for error in self.errors():
   for side in ([error],[False,error]):
    with patch.object(r,'lock'),patch.object(r,'Gate'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'read',return_value={'1':{'phase':'parked'}}),patch.object(r,'exists_strict',return_value=False),patch.object(p.markers,'present',side_effect=side),patch.object(p.dispatch,'dispatch_once') as dispatch,patch.object(p.subprocess,'run') as enqueue:
     with self.assertRaises(OSError):p.tick()
     dispatch.assert_not_called();enqueue.assert_not_called()
 def test_build_freeze_lookup_errors(self):
  for error in self.errors():
   with patch.object(a,'build_route_ready',return_value=True),patch.object(a.markers,'present',side_effect=error):
    with self.assertRaises(OSError):a.submit_group('build',{})
 def test_receipts_not_overwritten_on_lookup_failure(self):
  for phase in ('terminal','launch-boundary'):
   for error in self.errors():
    with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
     root=r.S/'resource-waiting';root.mkdir(mode=0o700);rec=w.identity('1',{'created_at':'original'},'unit','a'*32);path=root/(rec['token']+'.json');path.write_text(json.dumps({**rec,'phase':phase}));path.chmod(0o600);original=path.read_bytes()
     original_lstat=pathlib.Path.lstat
     def fail_receipt(q):
      if q==path:raise error
      return original_lstat(q)
     with patch.object(pathlib.Path,'lstat',fail_receipt),patch.object(r,'write_lease') as write,patch.object(r.subprocess,'Popen') as popen:
      with self.assertRaises(OSError):w.previous(rec)
      with self.assertRaises(OSError):w.mark(rec,'launch-boundary',None)
      write.assert_not_called();popen.assert_not_called()
     self.assertEqual(path.read_bytes(),original)
 def test_reconcile_prior_execution_error(self):
  token='a'*32
  for error in self.errors():
   for config_args,wanted in (([],'eligible'),(['--config-digest','b'*64],'stale')):
    argv=[str(r.B/'resource-submit'),'v2-run','--class','unit','--token',token,
          '--disk-mib','64','--min-free-gib','10','--parked','v2',*config_args,'--','true']
    task={'status':{'Stashed':{}},'command':shlex.join(argv),'group':'unit',
          'created_at':'original','path':'/fixture'}
    rec={'phase':'parked','version':2,'token':token,'authorized':True,
         'fingerprint':p.dispatch.fingerprint(task)}
    self.assertEqual(p.dispatch.record_state(rec,task),wanted)
    with patch.object(r,'exists_strict',side_effect=error),patch.object(p,'save') as save:
     with self.assertRaises(OSError):p.reconcile({'tasks':{'1':task}},{'1':rec})
     save.assert_not_called()
 def test_legacy_lease_lookup_errors(self):
  for error in self.errors():
   with patch.object(r,'exists_strict',side_effect=error):
    with self.assertRaises(OSError):r.check_lease('heavy')
