"""Real filesystem/locks/selector upgrade transaction with synthetic native/package seams.

Actual packaged old→new native Pueue requires separate macOS acceptance.
"""
import contextlib
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import install
import resource_compatible_upgrade as update
import resource_migration_route as route
import resource_package as pkg
import test_migration_route as base


class BorrowedLockTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()/".local/pueue-admission-route"
        self.root.mkdir(parents=True,mode=0o700)
        self.home=Path(tmp.name).resolve()/"manager"
        (self.home/".local/state").mkdir(parents=True,mode=0o700)
        self.paths=update.lock_paths(self.root,self.home)
        self.fds=[]
        for p in self.paths:
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
            self.fds.append(fd);self.addCleanup(os.close,fd)

    def witness(self):
        return update.lock_witness(self.root,self.home,*self.fds)

    def child(self,proof,*,fds=None,sleep=False,timeout=8):
        # Real child inherits the original open file descriptions, not a
        # mocked flock. No installed generation, native endpoint or payload.
        code=("import sys,json,time;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
              "import resource_compatible_upgrade as u;"
              "g,c,check=u.borrowed_locks(json.loads(sys.argv[2]),Path(sys.argv[3]));"
              "check();print('BORROWED_LOCKS_OK',flush=True);"
              "time.sleep(10)" if sleep else
              "import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
              "import resource_compatible_upgrade as u;"
              "g,c,check=u.borrowed_locks(json.loads(sys.argv[2]),Path(sys.argv[3]));"
              "check();print('BORROWED_LOCKS_OK',flush=True)")
        return subprocess.run([sys.executable,"-I","-B","-c",code,str(Path(update.__file__).parent),
                               json.dumps(proof),str(self.home)],stdin=subprocess.DEVNULL,capture_output=True,
                              pass_fds=tuple(self.fds if fds is None else fds),timeout=timeout)

    def lock_all(self,mode=fcntl.LOCK_EX):
        for fd in self.fds:fcntl.flock(fd,mode|fcntl.LOCK_NB)

    def assert_exclusive(self):
        for p in self.paths:
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            finally:os.close(fd)

    def test_inherited_same_ofd_child_and_reaped_timeout_hold_parent_ex(self):
        self.lock_all();proof=self.witness();r=self.child(proof)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(0,b"BORROWED_LOCKS_OK\n",b""))
        self.assert_exclusive();self.assertEqual(self.witness(),proof)
        with self.assertRaises(subprocess.TimeoutExpired) as caught:self.child(proof,sleep=True,timeout=2)
        self.assertIn(b"BORROWED_LOCKS_OK",caught.exception.stdout)
        self.assert_exclusive();self.assertEqual(self.witness(),proof)

    def test_unheld_shared_and_foreign_ofd_denied(self):
        for mode in (None,fcntl.LOCK_SH):
            with self.subTest(mode=mode):
                if mode is not None:self.lock_all(mode)
                r=self.child(self.witness());self.assertNotEqual(r.returncode,0)
                self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
        for fd in self.fds:fcntl.flock(fd,fcntl.LOCK_UN)
        self.lock_all();other=os.open(self.paths[1],os.O_RDWR|os.O_NOFOLLOW)
        try:
            proof=update.lock_witness(self.root,self.home,self.fds[0],other,self.fds[2])
            r=self.child(proof,fds=(self.fds[0],other,self.fds[2]))
            self.assertNotEqual(r.returncode,0);self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
            self.assert_exclusive()
        finally:os.close(other)

    def test_bad_witness_swapped_duplicate_closed_missing_wrong_pid_replaced(self):
        self.lock_all();proof=self.witness()
        for bad,fds in (({**proof,"fds":[self.fds[0],self.fds[2],self.fds[1]]},None),
                        ({**proof,"fds":[self.fds[0],self.fds[0],self.fds[2]]},None),
                        ({**proof,"parent":os.getpid()+1},None),
                        ({**proof,"pins":proof["pins"][:2]},None),
                        (proof,(self.fds[0],self.fds[2]))):
            with self.subTest(bad=bad["fds"],passed=fds):
                r=self.child(bad,fds=fds);self.assertNotEqual(r.returncode,0)
                self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
        self.assert_exclusive()
        self.paths[1].rename(self.paths[1].with_suffix(".old"))
        self.paths[1].touch(mode=0o600)
        self.assertNotEqual(self.child(proof).returncode,0)

    def test_mode_change_and_nonregular_or_wrong_fd_held(self):
        self.lock_all();proof=self.witness()
        self.paths[0].chmod(0o644)
        self.assertNotEqual(self.child(proof).returncode,0)
        self.paths[0].chmod(0o600)
        wrong=os.open(self.paths[0].parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            bad={**self.witness(),"fds":[wrong,*self.fds[1:]]}
            self.assertNotEqual(self.child(bad,fds=(wrong,*self.fds[1:])).returncode,0)
        finally:os.close(wrong)

    def test_closed_writer_cli_rejects_missing_or_foreign_authority_in_real_child(self):
        self.lock_all();proof=self.witness()
        generation=Path(update.__file__).resolve().parent
        alternate=self.root.parent.parent/"foreign"/".local"/self.root.name
        alternate.mkdir(parents=True,mode=0o700)
        for root,witness,fds in ((alternate,proof,self.fds),(self.root,{**proof,"parent":os.getpid()+1},self.fds),
                                 (self.root,proof,())):
            with self.subTest(root=root,fds=fds):
                r=subprocess.run([sys.executable,"-I","-B",str(generation/"resource_compatible_upgrade.py"),
                    "--recover-registration-closed",str(generation),str(root),str(root/"plan.json"),
                    "a"*64,"b"*64,json.dumps(witness)],cwd=generation,pass_fds=tuple(fds),
                    capture_output=True,stdin=subprocess.DEVNULL,timeout=5)
                self.assertEqual((r.returncode,r.stdout,r.stderr),(75,b"",b"HOLD: compatible update observation unavailable\n"))
                self.assertFalse((root/update.PROGRESS).exists())
        self.assert_exclusive()

    def test_standalone_old_probe_argv_no_authority_is_held(self):
        r=subprocess.run([sys.executable,"-I","-B",str(Path(update.__file__)),
                          "--probe","/missing","/missing","null",""],
                         capture_output=True,stdin=subprocess.DEVNULL,timeout=5)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(75,b"",b"HOLD: compatible update observation unavailable\n"))
