import os,signal,subprocess,sys,time,unittest
from unittest.mock import patch
import resource_runtime as r
class Cleanup(unittest.TestCase):
 def test_gate_independent_direct_child(self):
  p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True)
  try:
   with patch.object(r,'Gate',side_effect=AssertionError('cleanup must not acquire gate')):
    self.assertTrue(r.cleanup_owned(p,{},set()))
   self.assertIsNotNone(p.poll())
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
 def test_snapshot_failure_still_terminates_child(self):
  p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True)
  try:
   with patch.object(r,'proc_table',side_effect=r.Deferred('bad snapshot')),patch.object(r.time,'sleep',side_effect=lambda n:None),patch.object(r.time,'monotonic',side_effect=iter(range(100))):
    self.assertFalse(r.cleanup_owned(p,{},set()))
   self.assertIsNotNone(p.poll())
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
 def test_term_resistant_direct_child(self):
  p=subprocess.Popen([sys.executable,'-u','-c','import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print("ready",flush=True);time.sleep(60)'],stdout=subprocess.PIPE,start_new_session=True)
  try:
   self.assertEqual(p.stdout.readline().strip(),b'ready')
   with patch.object(r,'Gate',side_effect=AssertionError('cleanup must not acquire gate')):
    self.assertTrue(r.cleanup_owned(p,{},set()))
   self.assertEqual(p.poll(),-signal.SIGKILL)
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=3)
   p.stdout.close()
 def test_reused_group_not_owned(self):
  known={};groups={123};rows={999:(1,123,'unrelated','R')}
  self.assertEqual(r.owned_snapshot(rows,123,known,groups,'old-birth'),{999:'unrelated'})
  self.assertEqual(known,{})
 def test_detached_descendant_retained(self):
  known={};groups=set();rows={123:(1,123,'leader','R'),124:(123,124,'detached','R')}
  self.assertIn(124,r.owned_snapshot(rows,123,known,groups,'leader'));self.assertEqual(known[124],'detached');self.assertIn(124,groups)
  self.assertIn(124,r.owned_snapshot({124:(1,124,'detached','R')},123,known,groups,'leader'))
 def test_emergency_fence_blocks_launch(self):
  import tempfile,pathlib
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
   r.emergency_fence('v2-fixture',{'phase':'unresolved'})
   with self.assertRaises(r.Deferred):r.check_emergency()
 def test_failed_publication_health_release_blocks_spawn(self):
  import tempfile,pathlib,json
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
   slot='v2-fixture';fd=r.health_open(slot);own=r.lease_path('own');lease=r.lease_path(slot)
   lease.write_text(json.dumps({'phase':'running','supervisor':42,'supervisor_birth':'birth','health_protocol':1}))
   try:
    with patch.object(r,'proc_table',return_value={42:(1,42,'birth','R')}):
     r.final_admission(own)
     os.close(fd);fd=None
     with patch.object(r,'write_lease',side_effect=OSError('disk failed')):
      with self.assertRaises(OSError):r.emergency_fence(slot,{})
      with self.assertRaises(r.Deferred):r.final_admission(own)
   finally:
    if fd is not None:os.close(fd)
 def test_unresolved_lease_rejected_at_spawn(self):
  import tempfile,pathlib,json
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
   r.lease_path('v2-fixture').write_text(json.dumps({'phase':'unresolved'}))
   with patch.object(r,'proc_table',return_value={}):
    with self.assertRaises(r.Deferred):r.final_admission(r.lease_path('own'))
 def test_storage_enumeration_failure_blocks(self):
  with patch.object(r.os,'listdir',side_effect=PermissionError('no scan')):
   with self.assertRaises(PermissionError):r.check_emergency()
 def test_final_scan_rejects_omitted_healthy_lease(self):
  import tempfile,pathlib,json
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
   slot='v2-fixture';fd=r.health_open(slot)
   try:
    lease=r.lease_path(slot);lease.write_text(json.dumps({'phase':'running','supervisor':42,'supervisor_birth':'birth','health_protocol':1}))
    with patch.object(r,'proc_table',return_value={42:(1,42,'birth','R')}):
     r.final_admission(r.lease_path('own'),{lease.name})
     with self.assertRaisesRegex(r.Deferred,'lease set changed'):r.final_admission(r.lease_path('own'),set())
   finally:os.close(fd)
 def test_legacy_scan_error_fails_closed(self):
  import tempfile,pathlib
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'state_names',side_effect=PermissionError('scan failed')):
   with self.assertRaises(PermissionError):r.check_lease('heavy')
