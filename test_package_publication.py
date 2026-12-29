"""Isolated filesystem tests of package-root publication and durable holds."""
import errno
import fcntl
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

import resource_package as pkg


class PackagePublication(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent=Path(self.temp.name).resolve()/"versions"
        self.parent.mkdir(mode=0o700)
        self.fd=os.open(self.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        self.addCleanup(os.close,self.fd)
        fcntl.flock(self.fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        self.old=self.parent/("1"*32);self.old.mkdir(mode=0o700)
        self.old_file=self.old/"retained";self.old_file.write_bytes(b"old")
        self.old_file.chmod(0o400);self.old.chmod(0o500)
        self.link=self.parent.parent/"bin";self.link.symlink_to(self.old)
        self.new=self.parent/("2"*32)
        self.stage=self.parent/(".pending-"+self.new.name);self.stage.mkdir(mode=0o700)
        nested=self.stage/"nested";nested.mkdir(mode=0o700)
        (nested/"child").write_bytes(b"new")
        (nested/"child").chmod(0o400);nested.chmod(0o500);self.stage.chmod(0o500)
        self.marker=self.parent/(".pending-publication-"+self.new.name+".json")
        self.sha="a"*64;self.revision="b"*40
        self.manifest={"artifact_sha256":self.sha,"revision":self.revision,"files":{"nested/child":[0o400,"fixture"]}}
        self.stage_id=(self.stage.stat().st_dev,self.stage.stat().st_ino)
        self.patcher=patch.object(pkg,"verify_generation",side_effect=self.verify)
        self.patcher.start();self.addCleanup(self.patcher.stop)
        # TemporaryDirectory cleanup owns all these synthetic paths.
        # Re-seal tests intentionally leave an unpublished generation held.

    @staticmethod
    def mode(path):return stat.S_IMODE(path.lstat().st_mode)

    def verify(self,path):
        self.assertEqual(self.mode(path),0o500)
        self.assertEqual(self.mode(path/"nested"),0o500)
        self.assertEqual(self.mode(path/"nested/child"),0o400)
        self.assertEqual((path/"nested/child").read_bytes(),b"new")
        return self.manifest.copy()

    def publish(self):
        return pkg.publish_generation(self.fd,self.stage,self.new,self.sha,self.revision)

    def assert_old(self):
        self.assertEqual(self.link.resolve(),self.old)
        self.assertEqual(self.old_file.read_bytes(),b"old")
        self.assertEqual(self.mode(self.old),0o500)
        self.assertEqual(self.mode(self.old_file),0o400)

    def assert_held(self,path,mode=0o500):
        self.assert_old()
        self.assertTrue(self.marker.is_file());self.assertEqual(self.mode(self.marker),0o600)
        record=pkg.strict_json(self.marker.read_bytes())
        self.assertEqual(record["from"],self.stage.name);self.assertEqual(record["to"],self.new.name)
        self.assertEqual(record["root"],list(self.stage_id))
        self.assertEqual(record["artifact_sha256"],self.sha)
        self.assertEqual(self.mode(path),mode)
        self.assertEqual((path.stat().st_dev,path.stat().st_ino),self.stage_id)
        self.assertEqual((path/"nested/child").read_bytes(),b"new")
        self.assertEqual(self.mode(path/"nested"),0o500)
        self.assertEqual(self.mode(path/"nested/child"),0o400)

    def test_root_only_writable_at_rename_and_resealed_before_return(self):
        real=os.rename
        def rename(source,target,**kwargs):
            self.assertEqual((source,target),(self.stage.name,self.new.name))
            self.assertTrue(self.marker.is_file())
            self.assertEqual(self.mode(self.stage),0o700)
            self.assertEqual(self.mode(self.stage/"nested"),0o500)
            self.assertEqual(self.mode(self.stage/"nested/child"),0o400)
            return real(source,target,**kwargs)
        with patch.object(pkg.os,"rename",side_effect=rename) as call:
            self.assertEqual(self.publish(),self.manifest)
            call.assert_called_once()
        self.assertFalse(self.stage.exists());self.assertFalse(self.marker.exists())
        self.assertEqual(self.mode(self.new),0o500)
        self.assertEqual((self.new.stat().st_dev,self.new.stat().st_ino),self.stage_id)
        self.assert_old()

    def test_durable_marker_before_rename_failure_and_no_retry(self):
        with patch.object(pkg.os,"rename",side_effect=PermissionError(errno.EACCES,"synthetic")) as call:
            with self.assertRaises(PermissionError):self.publish()
            call.assert_called_once()
        self.assertFalse(self.new.exists());self.assert_held(self.stage)
        with patch.object(pkg.os,"rename",side_effect=AssertionError("must not rename again")):
            with self.assertRaises(FileExistsError):self.publish()
        self.assert_held(self.stage)

    def test_reseal_failure_holds_and_only_owned_root_resealed(self):
        real=os.fchmod;failed=False
        def chmod(fd,mode):
            nonlocal failed
            st=os.fstat(fd)
            if (not failed and (st.st_dev,st.st_ino)==self.stage_id and mode==0o500):
                failed=True;raise PermissionError(errno.EACCES,"synthetic")
            return real(fd,mode)
        with patch.object(pkg.os,"fchmod",side_effect=chmod):
            with self.assertRaises(PermissionError):self.publish()
        self.assertTrue(failed);self.assertFalse(self.stage.exists());self.assert_held(self.new)

    def test_unrecoverable_reseal_preserves_marker_and_never_selects(self):
        real=os.fchmod
        def chmod(fd,mode):
            st=os.fstat(fd)
            if (st.st_dev,st.st_ino)==self.stage_id and mode==0o500:
                raise PermissionError(errno.EACCES,"synthetic")
            return real(fd,mode)
        with patch.object(pkg.os,"fchmod",side_effect=chmod):
            with self.assertRaises(PermissionError):self.publish()
        self.assert_held(self.new,0o700)

    def test_parent_sync_failure_after_rename_keeps_marker(self):
        real=os.fsync;failed=False
        def sync(fd):
            nonlocal failed
            if fd==self.fd and self.new.exists() and self.marker.exists() and not failed:
                failed=True;raise OSError(errno.EIO,"synthetic")
            return real(fd)
        with patch.object(pkg.os,"fsync",side_effect=sync):
            with self.assertRaises(OSError):self.publish()
        self.assertTrue(failed);self.assert_held(self.new)

    def test_failed_post_rename_manifest_verified_before_marker_retirement(self):
        def verify(path):
            value=self.verify(path)
            if path==self.new:return {**value,"revision":"c"*40}
            return value
        with patch.object(pkg,"verify_generation",side_effect=verify):
            with self.assertRaises(ValueError):self.publish()
        self.assert_held(self.new)

    def test_retirement_sync_failure_restores_marker(self):
        real=os.fsync;failed=False
        def sync(fd):
            nonlocal failed
            if fd==self.fd and self.new.exists() and not self.marker.exists() and not failed:
                failed=True;raise OSError(errno.EIO,"synthetic")
            return real(fd)
        with patch.object(pkg.os,"fsync",side_effect=sync):
            with self.assertRaises(OSError):self.publish()
        self.assertTrue(failed);self.assert_held(self.new)

    def test_marker_sync_failure_never_unseals(self):
        real=os.fsync
        def sync(fd):
            if fd==self.fd:raise OSError(errno.EIO,"synthetic")
            return real(fd)
        with patch.object(pkg.os,"fsync",side_effect=sync),patch.object(pkg.os,"rename") as rename:
            with self.assertRaises(OSError):self.publish()
            rename.assert_not_called()
        self.assertFalse(self.new.exists());self.assert_held(self.stage)

    def test_existing_dangling_destination_refused_without_marker(self):
        self.new.symlink_to("absent")
        with self.assertRaises(ValueError):self.publish()
        self.assertTrue(self.new.is_symlink());self.assertFalse(self.marker.exists())
        self.assertEqual(self.mode(self.stage),0o500);self.assert_old()


if __name__=="__main__":unittest.main()
