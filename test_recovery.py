import contextlib, json, pathlib, shlex, tempfile, unittest
from unittest.mock import patch
import resource_runtime as r
import resource_admission as a
import resource_recovery as rec
from resource_platform import MacOSPlatform
TIME='2026-12-19T13:03:34.987654321Z'
class Recovery(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=pathlib.Path(self.tmp.name);self.token='a'*32
        self.path=self.root/('resource-v2-'+self.token+'-lease.json')
        self.task={'id':42,'created_at':TIME,'group':'unit','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class','unit','--token',self.token,'--disk-mib','64','--min-free-gib','10','--','true']),'status':{'Done':{'enqueued_at':TIME,'start':TIME,'end':TIME,'result':'Killed'}}}
        self.lease={'task':'42','created_at':TIME,'phase':'running','supervisor':100,'pgid':101,'supervisor_birth':'birth','leader_birth':'birth','observed':{'102':'birth'},'known':{'103':'birth'}}
        self.rows={999:(1,999,'other','S')}
        self.s={'tasks':{'42':self.task}}
        self.path.write_text(json.dumps(self.lease))
        self.path.chmod(0o600)
    def check(self):return rec.check(self.path,json.dumps(self.lease),self.s,self.rows)
    def test_terminal_orphan(self):self.assertEqual(self.check()['ids_checked'],[100,101,102,103])
    def test_legacy_receipt_must_identify_the_launched_worker(self):
        directory=self.root/'resource-waiting'
        directory.mkdir(mode=0o700)
        path=directory/(self.token+'.json')
        receipt=dict(task='42',created_at=TIME,token=self.token,kind='unit',
                     generation=rec.waiting.GEN,owner_pid=100,first_wait=1,updated=2,
                     phase='launch-boundary',reason=None,result=None,auto_replay=False)
        for bad in ({},[],dict(receipt,owner_pid=100.0),dict(receipt,task='43'),
                    dict(receipt,token='b'*32),dict(receipt,kind='build'),
                    dict(receipt,phase='waiting'),dict(receipt,native_start=TIME),
                    dict(receipt,generation='unknown'),dict(receipt,auto_replay=True)):
            with self.subTest(bad=bad):
                r.write_lease(path,bad)
                self.assertIsNone(self.check())
        for valid in (receipt,dict(receipt,phase='terminal',result=75)):
            r.write_lease(path,valid)
            self.assertIsNotNone(self.check())
    def test_pinned_terminal_result_contract(self):
        valid=self.task['status']['Done'].copy()
        for result in ('Success','Killed','Errored',{'Failed':75},{'Failed':-(2**31)}):
            with self.subTest(result=result):
                self.task['status']={'Done':{**valid,'result':result}}
                self.assertIsNotNone(self.check())
        for result in ('Unknown','DependencyFailed',{'FailedToSpawn':'not launched'}, {'Failed':True},
                       {'Failed':0},{'Failed':2**31},{'Failed':1,'Other':0}):
            with self.subTest(result=result):
                self.task['status']={'Done':{**valid,'result':result}}
                self.assertIsNone(self.check())
        for status in ({'Done':valid,'Running':{}},{'Done':valid,'Queued':{}},
                       {'Done':{**valid,'end':True}},{'Done':{**valid,'end':'2026-02-30T00:00:00Z'}},
                       {'Done':{**valid,'start':'2026-12-19T13:00:00'}},{'Done':{**valid,'unexpected':1}}):
            with self.subTest(status=status):
                self.task['status']=status
                self.assertIsNone(self.check())
    def test_managed_token_must_be_unique_but_unrelated_stashes_stay_unchanged(self):
        other={**self.task,'id':43,'status':{'Stashed':{'enqueue_at':None}}}
        self.s['tasks']['43']=other
        self.assertIsNone(self.check())
        other['command']=other['command'].replace(self.token,'b'*32)
        self.s['tasks']['44']={'id':44,'command':'/usr/bin/true','status':{'Stashed':{'enqueue_at':None}}}
        self.assertIsNotNone(self.check())
        self.assertEqual(self.s['tasks']['43']['status'],{'Stashed':{'enqueue_at':None}})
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
    def test_protected_gate_and_sample_lifetimes(self):
        events=[];scopes=[]
        class Transport:
            active=None
            @contextlib.contextmanager
            def dispatch_read_scope(self,gate):
                self_gate=gate
                if self.active is not None or self_gate.fd is None:raise AssertionError('invalid scope')
                view=object();self.active=view;scopes.append(view);events.append('enter')
                try:yield
                finally:self.active=None;events.append('close')
        t=Transport()
        def state():
            self.assertIsNotNone(t.active);events.append('state');return self.s
        def rows():
            self.assertIsNone(t.active);events.append('process');return self.rows
        archive=rec._archive_locked
        def write(*args):
            self.assertIsNone(t.active);events.append('archive');return archive(*args)
        with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'), \
             patch.object(r,'SOURCE_DELIVERY',t),patch.object(r,'state',side_effect=state) as read, \
             patch.object(rec,'snapshot',side_effect=rows),patch.object(rec,'_archive_locked',side_effect=write):
            self.assertEqual(rec.recover_locked(),[])
            with r.Gate() as closed:pass
            self.assertEqual(rec.recover_locked(closed),[])
            read.assert_not_called()
            with r.Gate() as gate:
                self.assertEqual(rec.recover_locked(gate),['42'])
            self.assertEqual(events,['enter','state','close','process','enter','state','close','process','archive'])
            self.assertEqual(len(scopes),2);self.assertIsNot(scopes[0],scopes[1])
            self.assertIsNone(t.active)

    def test_protected_scope_entry_and_exit_fail_closed(self):
        # Scope failures must normalize just like rt.state() failures, not
        # escape recovery or accidentally authorize a process sample.
        for phase in ('entry','exit'):
            with self.subTest(phase=phase):
                events=[]
                class Transport:
                    active=False
                    @contextlib.contextmanager
                    def dispatch_read_scope(self,gate):
                        self.active=True;events.append('enter')
                        try:
                            if phase=='entry':raise RuntimeError('fixture entry')
                            yield
                            raise RuntimeError('fixture exit')
                        finally:self.active=False;events.append('close')
                t=Transport();before=self.path.read_bytes()
                with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'), \
                     patch.object(r,'SOURCE_DELIVERY',t),patch.object(r,'state',return_value=self.s) as read, \
                     patch.object(rec,'snapshot') as processes,r.Gate() as gate:
                    self.assertEqual(rec.recover_locked(gate),[])
                    self.assertFalse(rec._journal_exists(self.token))
                    self.assertEqual(read.call_count,int(phase=='exit'))
                    processes.assert_not_called()
                self.assertEqual(events,['enter','close']);self.assertFalse(t.active)
                self.assertEqual(self.path.read_bytes(),before)
                self.assertFalse(list(self.root.glob('*recovered*')))

    def test_protected_tick_expiry_drops_view_without_archive(self):
        import resource_park as park
        events=[]
        class Transport:
            @contextlib.contextmanager
            def dispatch_read_scope(self,gate):
                events.append('enter')
                try:yield
                finally:events.append('close')
        before=self.path.read_bytes()
        with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'), \
             patch.object(r,'SOURCE_DELIVERY',Transport()), \
             patch.object(r,'state',side_effect=[self.s,park.TickExpired('fixture')]), \
             patch.object(rec,'snapshot',return_value=self.rows),r.Gate() as gate:
            with self.assertRaises(park.TickExpired):rec.recover_locked(gate)
            self.assertFalse(rec._journal_exists(self.token))
        self.assertEqual(events,['enter','close','enter','close'])
        self.assertEqual(self.path.read_bytes(),before)
        self.assertFalse(list(self.root.glob('*recovered*')))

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
    def test_incomplete_birth_on_unrelated_row_holds_without_archiving(self):
        valid="999 1 999 S Fri Jan  9 07:04:05 2026\n"
        runner=lambda *a, **kw: valid
        host=MacOSPlatform(check_output=runner,getpid=lambda:999)
        with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'),patch.object(r,'state',return_value=self.s),patch.object(rec,'HOST',host):
            # Historical lease identities are not re-parsed by the new probe.
            self.assertEqual(rec.inspect(self.token),{'status':'observed','reason':'needs_two_locked_samples','task':'42'})
        before=self.path.read_bytes()
        host=MacOSPlatform(check_output=lambda *a, **kw:valid+"998 1 998 S Fri Jan 9\n",getpid=lambda:999)
        with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'),patch.object(r,'state',return_value=self.s),patch.object(rec,'HOST',host),r.Gate():
            self.assertEqual(rec.inspect(self.token),{'status':'held','reason':'evidence_unavailable'})
            self.assertEqual(rec.recover_locked(),[])
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(list(self.root.glob('*recovered*')),[])
    def test_missing_own_process(self):
        with patch.object(rec.subprocess,'check_output',return_value='999 1 999 S Tue Dec 15 00:00:00 2026'):
            with self.assertRaises(ValueError):rec.snapshot()
    def recover_or_inspect(self, operation):
        with patch.object(r,'S',self.root),patch.object(r,'START',self.root/'start.lock'),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows),r.Gate():
            return operation()
    def test_readonly_classifies_detached_reused_and_relative_without_writes(self):
        self.rows.update({100:(1,100,'reused','S'),103:(1,103,'birth','S'),888:(1,103,'unknown','S')})
        with patch.object(r,'S',self.root),patch.object(r,'state',return_value=self.s),patch.object(rec,'snapshot',return_value=self.rows),patch.object(r.os,'kill',side_effect=AssertionError('inspection must never signal')):
            before={p.name:p.read_bytes() for p in self.root.iterdir()}
            self.assertEqual(rec.inspect(self.token),{'status':'held','reason':'residual_process_evidence',
                'task':'42','reused_pids':[100],'observed_detached_pids':[103],'residual_pids':[100,103,888]})
            del self.rows[100],self.rows[103],self.rows[888]
            self.assertEqual(rec.inspect(self.token),{'status':'observed','reason':'needs_two_locked_samples','task':'42'})
            self.assertEqual(before,{p.name:p.read_bytes() for p in self.root.iterdir()})
    def test_wrong_lease_mode_stays_held(self):
        self.path.chmod(0o644)
        self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertTrue(self.path.is_file())
    def test_conflicting_birth_stays_held(self):
        self.lease['known']['101']='different'
        self.assertIsNone(self.check())
    def test_recovery_intent_creation_failure_preserves_original_lease(self):
        original=self.path.read_bytes()
        with patch.object(r,'sync_directory',side_effect=OSError('intent fsync failed')):
            self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertEqual(original,self.path.read_bytes())
        with patch.object(r,'S',self.root):
            self.assertTrue(rec._recovery_journal(self.token).is_file())
            with self.assertRaisesRegex(r.Deferred,'emergency'):
                r.check_emergency()
    def test_archive_fsync_and_failed_recheck_hold_even_when_original_path_gone(self):
        original=self.path.read_bytes();real_sync=r.sync_directory
        def fail_after_rename(path):
            if not self.path.exists():raise OSError('archive directory fsync failed')
            return real_sync(path)
        with patch.object(r,'sync_directory',side_effect=fail_after_rename):
            self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertFalse(self.path.exists())
        archives=[p for p in self.root.glob('*recovered*.json') if not p.name.endswith('-evidence.json')]
        self.assertEqual([p.read_bytes() for p in archives],[original])
        with patch.object(r,'S',self.root),patch.object(r,'state',side_effect=OSError('queue unavailable')):
            self.assertEqual(rec.inspect(self.token),{'status':'held','reason':'emergency_or_recovery_journal_present'})
            with self.assertRaisesRegex(r.Deferred,'emergency'):
                r.final_admission(r.lease_path('another'))
        self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertTrue(list(self.root.glob('*recovery-emergency.json')))
    def test_audit_write_failure_never_removes_source(self):
        with patch.object(r,'write_lease',side_effect=OSError('audit failing')),patch.object(rec.os,'rename',side_effect=AssertionError('must not rename without audit')):
            self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertTrue(self.path.is_file())
        self.assertTrue(list(self.root.glob('*recovery-emergency.json')))
    def test_rename_failure_preserves_audit_and_fence(self):
        with patch.object(rec.os,'rename',side_effect=OSError('archive rename failed')):
            self.assertEqual(self.recover_or_inspect(rec.recover_locked),[])
        self.assertTrue(self.path.is_file())
        self.assertTrue(list(self.root.glob('*recovery-emergency.json')))
        self.assertEqual(len(list(self.root.glob('*-evidence.json'))),1)
    def test_retry_class(self):
        with self.assertRaises(a.RetryAdmission):a.evaluate('unit',512,10,'/a',[],(8,1,(1,1)))
        with self.assertRaises(r.Deferred) as ctx:a.evaluate('unit',512,10,'/a',[],(18,9,(1,1)))
        self.assertNotIsInstance(ctx.exception,a.RetryAdmission)
if __name__=='__main__':unittest.main()
