import json, pathlib, shlex, tempfile, unittest
from unittest.mock import patch
import resource_runtime as r
import resource_admission as a
import resource_recovery as rec
class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.token='a'*32
        self.path=self.root/('resource-v2-'+self.token+'-lease.json')
        self.task={'created_at':'generation','group':'unit','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class','unit','--token',self.token,'--disk-mib','64','--min-free-gib','10','--','true']),'status':{'Done':{'end':'finished','result':'Killed'}}}
        self.lease={'task':'42','created_at':'generation','phase':'running','supervisor':100,'pgid':101,'supervisor_birth':'birth','leader_birth':'birth','observed':{'102':'birth'},'known':{'103':'birth'}}
        self.rows={999:(1,999,'other','S')}
        self.s={'tasks':{'42':self.task}}
        self.path.write_text(json.dumps(self.lease))
    def check(self):return rec.check(self.path,json.dumps(self.lease),self.s,self.rows)
    def test_terminal_orphan(self):self.assertEqual(self.check()['ids_checked'],[100,101,102,103])
    def test_running(self):
        self.task['status']={'Running':{}};self.assertIsNone(self.check())
    def test_generation_mismatch(self):
        self.task['created_at']='other';self.assertIsNone(self.check())
    def test_starting(self):
        self.lease['phase']='starting';self.assertIsNone(self.check())
    def test_live_and_reused_pid(self):
        for pid in (100,101,102,103):
            self.rows[pid]=(1,999,'different','S');self.assertIsNone(self.check());self.rows.pop(pid)
    def test_group_and_child(self):
        for row in ((1,101,'birth','S'),(103,999,'birth','S')):
            self.rows[888]=row;self.assertIsNone(self.check())
    def test_reparented_group_of_exited_descendant(self):
        self.rows[888]=(1,103,'birth','S');self.assertIsNone(self.check())
    def test_reparented_previously_observed_group(self):
        self.lease['known_groups']=[777]
        self.rows[888]=(1,777,'birth','S');self.assertIsNone(self.check())
    def test_malformed_known_groups(self):
        self.lease['known_groups']=['777'];self.assertIsNone(self.check())
    def test_unknown_active(self):
        self.s['tasks']['1']={'status':{'Running':{}},'command':'unknown'};self.assertIsNone(self.check())
    def test_unknown_queued(self):
        self.s['tasks']['1']={'status':{'Queued':{}},'command':'unknown'};self.assertIsNone(self.check())
    def test_empty_snapshot(self):
        self.rows={};self.assertIsNone(self.check())
    def test_archive_and_idempotence(self):
        with patch.object(r,'S',self.root),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows):
            self.assertEqual(rec.recover_locked(),['42']);self.assertFalse(self.path.exists())
            self.assertEqual(rec.recover_locked(),[])
            self.assertEqual(len(list(self.root.glob('*recovered*'))),2)
    def test_second_snapshot_live(self):
        with patch.object(r,'S',self.root),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',side_effect=[self.rows,{**self.rows,103:(1,999,'birth','S')}]):
            self.assertEqual(rec.recover_locked(),[]);self.assertTrue(self.path.exists())
    def test_slot_locked(self):
        with patch.object(r,'S',self.root),r.lock(self.root/('resource-v2-'+self.token+'.lock')),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows):
            self.assertEqual(rec.recover_locked(),[]);self.assertTrue(self.path.exists())
    def test_malformed(self):
        self.path.write_text('{bad')
        with patch.object(r,'S',self.root),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows):
            self.assertEqual(rec.recover_locked(),[]);self.assertTrue(self.path.exists())
    def test_symlink(self):
        other=self.root/'other';self.path.rename(other);self.path.symlink_to(other)
        with patch.object(r,'S',self.root),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows):
            self.assertEqual(rec.recover_locked(),[]);self.assertTrue(self.path.is_symlink())
    def test_incomplete_process_sample(self):
        with patch.object(rec.subprocess,'check_output',return_value='broken line'):
            with self.assertRaises(ValueError):rec.snapshot()
    def test_missing_own_process(self):
        with patch.object(rec.subprocess,'check_output',return_value='999 1 999 S Tue Dec 15 00:00:00 2026'):
            with self.assertRaises(ValueError):rec.snapshot()
    def test_retry_class(self):
        with self.assertRaises(a.RetryAdmission):a.evaluate('unit',512,10,'/a',[],(8,1,(1,1)))
        with self.assertRaises(r.Deferred) as ctx:a.evaluate('unit',512,10,'/a',[],(18,9,(1,1)))
        self.assertNotIsInstance(ctx.exception,a.RetryAdmission)
if __name__=='__main__':unittest.main()
