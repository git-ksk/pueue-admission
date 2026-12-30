"""Separate output lock witness: actual file locks, no live manager."""
import fcntl
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import test_compatible_upgrade as upgrade_fixture

import resource_compatible_upgrade as upgrade


class OutputMigrationFenceAuthority(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.home=Path(self.temp.name).resolve()/'home';self.home.mkdir(mode=0o700)
        self.state=self.home/'.local'/'state';self.state.mkdir(mode=0o700,parents=True)
        self.endpoint=self.state/'resource-protected-v1';self.endpoint.mkdir(mode=0o700)
        for name in ('diagnostics','output-control','output-exports'):(self.endpoint/name).mkdir(mode=0o700)
        for name in ('resource-start.lock','resource-park-controller.lock'):
            p=self.state/name;p.touch(mode=0o600)
        self.lock=self.endpoint/'output-control/access.lock'

    def child(self,proof,expected):
        code='''import json,sys
from pathlib import Path
import resource_compatible_upgrade as u
try:u.borrowed_output_fence(json.loads(sys.argv[2]),Path(sys.argv[1]))()
except (ValueError,OSError):raise SystemExit(75)
'''
        fds=() if proof['fd'] is None else (proof['fd'],)
        result=subprocess.run([sys.executable,'-B','-c',code,str(self.endpoint),json.dumps(proof)],
                              cwd=Path(upgrade.__file__).resolve().parent,pass_fds=fds,capture_output=True,timeout=5)
        self.assertEqual(result.returncode,expected);self.assertEqual(result.stdout+result.stderr,b'')

    def test_parent_manager_fence_holds_actual_output_lock_over_child_and_publication_window(self):
        self.lock.touch(mode=0o600)
        with upgrade.manager_fence(self.home,history=True) as (check,_,_):
            proof=check.output_proof;self.assertIn('digest',proof);self.assertIsNotNone(proof['fd'])
            self.child(proof,0)
            for altered in ({**proof,'parent':proof['parent']+1},{**proof,'digest':'0'*64},{**proof,'root':str(self.state)}):
                self.child(altered,75)
            # Independent descriptor still cannot acquire even SH after child exits.
            fd=os.open(self.lock,os.O_RDONLY)
            try:
                with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
                check() # same check called before/after ACTIVE publication
            finally:os.close(fd)
        fd=os.open(self.lock,os.O_RDWR)
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        finally:os.close(fd)

    def test_empty_output_lock_absence_no_creation_and_drift_fails(self):
        with upgrade.manager_fence(self.home,history=True) as (check,_,_):
            self.assertIsNone(check.output_proof['fd']);self.child(check.output_proof,0);check()
        self.assertFalse(self.lock.exists())
        with self.assertRaises(ValueError):
            with upgrade.manager_fence(self.home,history=True) as (check,_,_):
                self.lock.touch(mode=0o600);check()

    def test_missing_expected_directory_or_symlink_cannot_be_used(self):
        exports=self.endpoint/'output-exports';exports.rmdir()
        with self.assertRaises(ValueError):
            with upgrade.manager_fence(self.home,history=True):self.fail('fence acquired')
        exports.symlink_to(self.endpoint/'diagnostics',target_is_directory=True)
        with self.assertRaises(ValueError):
            with upgrade.manager_fence(self.home,history=True):self.fail('fence acquired')


class Schema2FinalizationOutputRace(unittest.TestCase):
    def setUp(self):
        # Existing real filesystem/selector/actor-pin fixture; only native
        # parity and package bytes use its established synthetic seams.
        f=upgrade_fixture.UpgradeTests('test_idle_switch_requires_actor_rebootstrap');f.setUp()
        self.addCleanup(f.doCleanups);f.configure(pending=False);self.f=f
        f.plan.update(schema=2,history_migration={'kind':'authenticated-history-index-v1','source_version':'0.1.5','target_version':'0.1.6'})
        f.put(f.plan_path,f.plan);f.plan_sha=upgrade.sha(f.plan_path.read_bytes())
        self.endpoint=f.manager/'.local/state/resource-protected-v1';self.endpoint.mkdir(mode=0o700)
        for name in ('diagnostics','output-control','output-exports'):(self.endpoint/name).mkdir(mode=0o700)
        self.lock=self.endpoint/'output-control/access.lock'
        f.proof['histories']['output_quiescence']=upgrade.sha(upgrade.canonical(upgrade.output_snapshot(self.endpoint)))
        self.value={'root':'1'*64,'epoch':'2'*32,'seq':0,'native_count':f.proof['native_count'],'cold_count':0,
                    'hot_count':f.proof['native_count'],'registry_count':f.proof['record_count'],'manifest':'3'*64,'marker_sha256':'4'*64}
        def observe(*args,**kw):
            self.assertTrue(kw['history'])
            self.assertEqual(kw['output_proof']['digest'],f.proof['histories']['output_quiescence'])
            if 'preflight' in kw:
                self.assertEqual(args[2],f.old)
                self.assertEqual(f.selector.read_bytes(),f.old_selection)
                return f.proof.copy(),dict(cutoff=kw['preflight']['cutoff'],hot=self.value['hot_count'],
                                           archive=0,archive_bytes=0,shard_bytes=100,sha256='a'*64)
            return f.proof.copy()
        def migrated(*args,**kw):
            self.assertEqual(kw['output_proof']['digest'],f.proof['histories']['output_quiescence']);return self.value.copy()
        for p in (patch.object(upgrade,'observe',side_effect=observe),patch.object(upgrade,'history_observe',side_effect=migrated)):
            p.start();self.addCleanup(p.stop)
        self.assertIn('READY_CLOSED',f.phase('switch'));f.loaded=True
        self.assertEqual(json.loads(f.selector.read_bytes())['state'],'CLOSED')
        self.assertFalse(self.lock.exists())

    def inject(self,before):
        original=upgrade.migration_output_fence;hits=[]
        @contextmanager
        def wrapped(root):
            with original(root) as (check,proof):
                complete=check.complete
                def exact_final_boundary():
                    self.assertEqual(json.loads(self.f.selector.read_bytes())['state'],'PROTECTED_ACTIVE')
                    self.assertFalse(self.f.progress.exists());self.assertFalse(self.lock.exists())
                    hits.append(True)
                    if before:self.lock.touch(mode=0o600)
                    complete()
                    if not before:self.lock.touch(mode=0o600)
                check.complete=exact_final_boundary
                yield check,proof
        return patch.object(upgrade,'migration_output_fence',wrapped),hits

    def test_inert_lock_appears_after_last_exact_active_check_no_false_failure(self):
        context,hits=self.inject(False)
        with context:result=self.f.phase('finalize')
        self.assertEqual(hits,[True]);self.assertIn('PROTECTED_ACTIVE',result)
        self.assertEqual(json.loads(self.f.selector.read_bytes())['state'],'PROTECTED_ACTIVE');self.assertFalse(self.f.progress.exists())
        self.assertEqual(self.lock.read_bytes(),b'');self.assertFalse((self.lock.parent/'clock.json').exists())
        self.assertEqual(list((self.endpoint/'diagnostics').iterdir()),[])

    def test_lock_appears_before_last_exact_active_check_is_classified_closed_hold(self):
        context,hits=self.inject(True)
        with context,self.assertRaisesRegex(upgrade.FinalizationUncertain,'UNKNOWN'):
            self.f.phase('finalize')
        self.assertEqual(hits,[True]);self.assertEqual(json.loads(self.f.selector.read_bytes())['state'],'CLOSED')
        self.assertEqual(json.loads(self.f.progress.read_bytes())['phase'],'FINALIZATION_HELD')
        self.assertEqual(self.f.call('status')[0],75)
