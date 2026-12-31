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
