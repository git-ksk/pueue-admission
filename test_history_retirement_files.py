"""Actual disposable owner-private archive IO; no native or release authority."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import resource_history_index as hi
import resource_history_retirement as retirement

class RetirementFileTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        root=Path(self.temp.name);self.archive=root/"archive";self.envelopes=root/"envelopes";self.manager=root/"manager"
        for d in (self.archive,self.envelopes,self.manager):d.mkdir(mode=0o700)
        self.token="1"*32;self.alias="2"*64;self.key=b"k"*32;self.context=["synthetic"]
        for d,n,data,mode in ((self.envelopes,self.token+".sealed",b"synthetic-ciphertext",0o600),
                (self.envelopes,self.alias+".intent",b"synthetic-record",0o600),
                (self.envelopes,"peer.bound",b"peer-record",0o600),
                (self.manager,"target",b"synthetic-manager",0o400),(self.manager,"peer",b"peer-manager",0o600)):
            p=d/n;p.write_bytes(data);p.chmod(mode)
        self.source=retirement._capture_sources((
            ("envelope",self.envelopes,lambda n:n.startswith(self.token+".") or n==self.alias+".intent"),
            ("manager",self.manager,lambda n:n=="target")))
        self.items={**self.source.items,"native/row.json":b"synthetic-native"}
        self.prepared=retirement._prepare_archive(self.token,self.items,self.key,self.context)
    def yes(self):return True
    def no(self):return False
    def publish(self):
        return retirement._publish_archive(self.archive,self.prepared,self.items,self.key,self.yes)
    def archive_check(self):
        return retirement._read_archive(self.archive,self.prepared,self.items,self.key)==self.prepared.descriptor
    def test_prepare_no_write_and_exact_durable_archive_before_unlink(self):
        self.assertEqual(list(self.archive.iterdir()),[])
        self.assertFalse(b"synthetic-ciphertext" in self.prepared.raw)
        self.assertNotIn("synthetic-ciphertext",repr(self.prepared))
        self.assertEqual(self.publish(),self.prepared.descriptor)
        with self.assertRaises(FileExistsError):self.publish()
        retirement._retire_sources(self.source,self.yes,self.archive_check)
        self.assertEqual(sorted(p.name for p in self.envelopes.iterdir()),["peer.bound"])
        self.assertEqual(sorted(p.name for p in self.manager.iterdir()),["peer"])
        self.assertEqual((self.envelopes/"peer.bound").read_bytes(),b"peer-record")
        self.assertTrue(self.archive_check())
    def test_false_plan_and_missing_archive_no_source_deletion(self):
        with self.assertRaises(hi.HistoryHeld):
            retirement._publish_archive(self.archive,self.prepared,self.items,self.key,self.no)
        self.assertEqual(list(self.archive.iterdir()),[])
        with self.assertRaises(hi.HistoryHeld):
            retirement._retire_sources(self.source,self.no,self.yes)
        self.assertTrue(retirement._check_sources(self.source))
    def test_peer_drift_or_target_replacement_denies_before_unlink(self):
        self.publish()
        p=self.manager/"peer";p.write_bytes(b"changed")
        with self.assertRaises(hi.HistoryHeld):retirement._retire_sources(self.source,self.yes,self.archive_check)
        self.assertTrue((self.envelopes/(self.token+".sealed")).exists())
    def test_archive_changed_after_publish_deny_no_unlink(self):
        self.publish();p=self.archive/(self.token+".archive")
        p.write_bytes(b"broken")
        with self.assertRaises(hi.HistoryHeld):retirement._retire_sources(self.source,self.yes,self.archive_check)
        self.assertTrue(retirement._check_sources(self.source))
    def test_unlink_fsync_uncertain_not_rolled_back_or_retried(self):
        self.publish()
        with patch.object(retirement.os,"fsync",side_effect=OSError("synthetic sync fault")):
            with self.assertRaises(OSError):retirement._retire_sources(self.source,self.yes,self.archive_check)
        self.assertTrue(self.archive_check())
        with self.assertRaises(hi.HistoryHeld):retirement._retire_sources(self.source,self.yes,self.archive_check)
        self.assertTrue((self.manager/"peer").exists())
