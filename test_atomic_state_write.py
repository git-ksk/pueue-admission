"""Owner-only disposable state-writer tests; no live paths or native mutations."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_runtime as rt
import resource_park as park


class AtomicStateWrite(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.state=self.root/"state";self.state.mkdir(mode=0o700)
        self.path=self.state/"record.json"
        self.old=b'{"old": 1}'
        self.path.write_bytes(self.old);self.path.chmod(0o600)

    def test_fixed_stale_temp_regular_hardlink_symlink_fifo_directory_never_touched(self):
        victim=self.root/"unrelated";victim.write_bytes(b"unchanged")
        temp=self.path.with_suffix(".tmp")
        for kind in ("regular","hardlink","symlink","fifo","directory"):
            with self.subTest(kind=kind):
                if kind=="regular":temp.write_bytes(b"stale")
                elif kind=="hardlink":os.link(victim,temp)
                elif kind=="symlink":temp.symlink_to(victim)
                elif kind=="fifo":os.mkfifo(temp)
                else:temp.mkdir();(temp/"keep").touch()
                before=temp.lstat()
                rt.write_lease(self.path,{"kind":kind})
                self.assertEqual(json.loads(self.path.read_bytes()),{"kind":kind})
                after=temp.lstat()
                self.assertEqual(rt._state_file_version(before),rt._state_file_version(after))
                self.assertEqual(victim.read_bytes(),b"unchanged")
                if kind=="regular":self.assertEqual(temp.read_bytes(),b"stale")
                if kind=="directory":self.assertTrue((temp/"keep").exists());(temp/"keep").unlink();temp.rmdir()
                else:temp.unlink()

    def test_collision_with_fresh_random_name_is_never_adopted_or_deleted(self):
        collision=self.state/(".resource-state-write-"+"f"*32+".tmp")
        victim=self.root/"unrelated";victim.write_bytes(b"unchanged")
        for new in (lambda:collision.write_bytes(b"collision"),lambda:collision.symlink_to(victim)):
            new()
            before=collision.lstat()
            with patch.object(rt.uuid,"uuid4",return_value=Mock(hex="f"*32)):
                with self.assertRaises(rt.AtomicStateWriteHeld):rt.write_lease(self.path,{"new":1})
            self.assertEqual(rt._state_file_version(collision.lstat()),rt._state_file_version(before))
            self.assertEqual(self.path.read_bytes(),self.old)
            self.assertEqual(victim.read_bytes(),b"unchanged")
            collision.unlink()

    def test_destination_unsafe_entries_are_not_replaced(self):
        victim=self.root/"unrelated";victim.write_bytes(self.old);victim.chmod(0o600)
        for kind in ("symlink","hardlink","fifo","directory","public"):
            with self.subTest(kind=kind):
                if self.path.exists():self.path.unlink()
                if kind=="symlink":self.path.symlink_to(victim)
                elif kind=="hardlink":os.link(victim,self.path)
                elif kind=="fifo":os.mkfifo(self.path,0o600)
                elif kind=="directory":self.path.mkdir()
                else:self.path.write_bytes(self.old);self.path.chmod(0o644)
                before=self.path.lstat()
                with self.assertRaises(rt.AtomicStateWriteHeld):rt.write_lease(self.path,{"new":1})
                self.assertEqual(rt._state_file_version(before),rt._state_file_version(self.path.lstat()))
                self.assertEqual(victim.read_bytes(),self.old)
                self.assertFalse(list(self.state.glob(".resource-state-write-*")))
                if kind=="directory":self.path.rmdir()
                else:self.path.unlink()

    def test_valid_existing_owner_only_destination_and_new_file(self):
        for mode in (0o400,0o600):
            self.path.chmod(mode)
            rt.write_lease(self.path,{"new":mode})
            st=self.path.lstat()
            self.assertEqual((stat.S_IMODE(st.st_mode),st.st_nlink,st.st_uid),(0o600,1,os.getuid()))
            self.assertEqual(json.loads(self.path.read_bytes()),{"new":mode})
        self.path.unlink()
        rt.write_lease(self.path,{"fresh":1})
        self.assertEqual(json.loads(self.path.read_bytes()),{"fresh":1})
        self.assertFalse(list(self.state.glob(".resource-state-write-*")))

    def test_partial_serialization_and_file_fsync_failure_preserve_old(self):
        def partial(obj,stream):
            stream.write('{"partial":')
            raise OSError("fixture partial write")
        real=os.fsync
        def fail_file(fd):
            if stat.S_ISREG(os.fstat(fd).st_mode):raise OSError("fixture write sync")
            real(fd)
        for injected in (patch.object(rt.json,"dump",side_effect=partial),
                         patch.object(rt.os,"fsync",side_effect=fail_file)):
            with injected,self.assertRaises(rt.AtomicStateWriteHeld):
                rt.write_lease(self.path,{"new":1})
            self.assertEqual(self.path.read_bytes(),self.old)
            self.assertFalse(list(self.state.glob(".resource-state-write-*")))

    def test_replace_failure_before_and_after_publication_never_rolls_back(self):
        real=os.replace
        for after in (False,True):
            def fail_replace(*args,**kwargs):
                if after:real(*args,**kwargs)
                raise OSError("fixture replace response lost")
            with patch.object(rt.os,"replace",side_effect=fail_replace),self.assertRaises(rt.AtomicStateWriteHeld):
                rt.write_lease(self.path,{"new":1})
            if after:self.assertEqual(json.loads(self.path.read_bytes()),{"new":1})
            else:self.assertEqual(self.path.read_bytes(),self.old)
            self.assertFalse(list(self.state.glob(".resource-state-write-*")))

    def test_directory_sync_failure_after_replace_preserves_new_evidence(self):
        real=os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError("fixture directory sync")
            real(fd)
        with patch.object(rt.os,"fsync",side_effect=fail_directory),self.assertRaises(rt.AtomicStateWriteHeld):
            rt.write_lease(self.path,{"new":1})
        self.assertEqual(json.loads(self.path.read_bytes()),{"new":1})
        self.assertFalse(list(self.state.glob(".resource-state-write-*")))

    def test_destination_changed_during_write_preserves_newly_observed_record(self):
        real=os.fsync
        def concurrent(fd):
            real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                replacement=self.state/"new-owner";replacement.write_bytes(b"new evidence");replacement.chmod(0o600)
                replacement.replace(self.path)
        with patch.object(rt.os,"fsync",side_effect=concurrent),self.assertRaises(rt.AtomicStateWriteHeld):
            rt.write_lease(self.path,{"new":1})
        self.assertEqual(self.path.read_bytes(),b"new evidence")
        self.assertFalse(list(self.state.glob(".resource-state-write-*")))

    def test_replaced_temp_is_never_cleaned_as_owned(self):
        real=os.fsync
        victim=self.root/"unrelated";victim.write_bytes(b"unchanged")
        planted=[]
        def concurrent(fd):
            real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                temp=next(self.state.glob(".resource-state-write-*"))
                temp.rename(self.state/"displaced-owned")
                temp.symlink_to(victim);planted.append(temp)
        with patch.object(rt.os,"fsync",side_effect=concurrent),self.assertRaises(rt.AtomicStateWriteHeld):
            rt.write_lease(self.path,{"new":1})
        self.assertEqual(self.path.read_bytes(),self.old)
        self.assertEqual(victim.read_bytes(),b"unchanged")
        self.assertTrue(planted[0].is_symlink())
        self.assertTrue((self.state/"displaced-owned").is_file())

    def test_directory_renamed_while_writing_fences_both_locations(self):
        real=os.fsync
        old=self.root/"renamed-state"
        def moved(fd):
            real(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                self.state.rename(old)
                self.state.mkdir(mode=0o700)
                self.path.write_bytes(b"unrelated replacement");self.path.chmod(0o600)
        with patch.object(rt.os,"fsync",side_effect=moved),self.assertRaises(rt.AtomicStateWriteHeld):
            rt.write_lease(self.path,{"new":1})
        self.assertEqual((old/self.path.name).read_bytes(),self.old)
        self.assertEqual(self.path.read_bytes(),b"unrelated replacement")
        self.assertFalse(list(old.glob(".resource-state-write-*")))

    def test_wait_receipt_after_publication_fault_still_blocks_replay(self):
        import resource_waiting as waiting
        rec={"task":"1","created_at":"2026-12-25T19:00:00+09:00","kind":"unit",
             "token":"ab"*16,"generation":waiting.GEN,"first_wait":1.0,"owner_pid":os.getpid()}
        real=os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError("fixture directory sync")
            real(fd)
        with patch.object(rt,"S",self.state):
            waiting.mark(rec,"waiting","fixture")
            with patch.object(rt.os,"fsync",side_effect=fail_directory),self.assertRaises(rt.AtomicStateWriteHeld):
                waiting.mark(rec,"launch-boundary","fixture")
            receipt=self.state/"resource-waiting"/(rec["token"]+".json")
            self.assertEqual(json.loads(receipt.read_text())["phase"],"launch-boundary")
            with self.assertRaises(rt.Deferred):waiting.previous(rec)

    def test_tick_deadline_remains_tickexpired_and_old_evidence_untouched(self):
        with patch.object(rt.os,"fsync",side_effect=park.TickExpired("fixture deadline")),self.assertRaises(park.TickExpired):
            rt.write_lease(self.path,{"new":1})
        self.assertEqual(self.path.read_bytes(),self.old)

    def test_prelaunch_inner_directory_fsync_fault_keeps_lease_and_never_launches(self):
        real=os.fsync
        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):raise OSError("fixture directory sync")
            real(fd)
        with patch.object(rt,"S",self.state),patch.object(rt.os,"fsync",side_effect=fail_directory),patch.object(rt,"launch_serial",side_effect=AssertionError("never launch")):
            gate=Mock(fd=None)
            self.assertEqual(rt.supervise(["/usr/bin/true"],"v2-fixture",0,gate),75)
            lease=rt.lease_path("v2-fixture")
            self.assertEqual(json.loads(lease.read_text())["phase"],"starting")
            self.assertFalse(rt.health_live("v2-fixture"))


if __name__=="__main__":unittest.main()
