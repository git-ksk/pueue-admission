"""Strict v5 output codec and cooperative retention fences, synthetic data only."""
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidTag
from resource_payload import PayloadUnavailable,PrivateRecords
from resource_output import (OutputPolicy,OutputControl,MAX_TTL,PREFIX,CHANNELS,stamp,strict_epoch)
from resource_diagnostics import DiagnosticWriter
import test_payload_envelope_managed as managed

class OutputTests(unittest.TestCase):
    def setUp(self):
        self.f=managed.ManagedTests("test_bytes_native_scope_and_once")
        self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.root=self.f.root
        self.control=self.root/"control";self.control.mkdir(mode=0o700)
        self.diag=self.root/"diagnostics";self.diag.mkdir(mode=0o700)
        self.clock=1800000000
        self.service=OutputControl(self.control,self.diag,self.f.reopen,OutputPolicy(),lambda:self.clock)
        self.bound=self.f.register();self.f.claim(self.bound)
        self.writer=DiagnosticWriter(self.diag,self.f.reopen,self.bound,self.f.attempt,self.service)
        self.records={"stdout":{"prefix":bytearray(b"private-synthetic\x00\xff"),"total":19,"complete":True},
                      "stderr":{"prefix":bytearray(b"z"*PREFIX),"total":PREFIX+1,"complete":True}}
        self.records["stdout"]["total"]=len(self.records["stdout"]["prefix"])

    def read(self):
        with PrivateRecords(self.diag)._directory() as fd:return self.service.open_capture(self.writer,fd)

    def test_exact_output_index_and_wrong_channel(self):
        self.assertEqual(self.writer.publish(self.records),"truncated")
        i,data,raw,_=self.read()
        self.assertEqual(i["expires"],self.clock+MAX_TTL)
        self.assertEqual(data["stdout"],bytes(self.records["stdout"]["prefix"]))
        self.assertEqual(data["stderr"],b"z"*PREFIX)
        self.assertNotIn(b"private-synthetic",raw["stdout"])
        out=self.diag/(self.bound.token+".diagnostic-stdout")
        out.write_bytes(raw["stderr"])
        with self.assertRaises(InvalidTag):self.read()

    def test_strict_clock_and_policy(self):
        for v in (True,1.0,-1,0,10**500):
            with self.assertRaises(PayloadUnavailable):strict_epoch(v)
        for v in (True,float("nan"),float("inf"),10**500):
            with self.assertRaises(PayloadUnavailable):stamp(v)
        for p in (OutputPolicy(ttl=True),OutputPolicy(ttl=MAX_TTL+1),OutputPolicy(budget=65535)):
            with self.assertRaises(PayloadUnavailable):p.validate()
        self.writer.publish(self.records)
        lane=self.f.reopen()
        self.clock+=10
        with self.service.locked() as fd:self.assertEqual(self.service.now(lane,fd),self.clock)
        self.clock-=1
        with self.service.locked() as fd:
            with self.assertRaises(PayloadUnavailable):self.service.now(lane,fd)
        (self.control/"clock.json").unlink()
        with self.service.locked() as fd:
            with self.assertRaises(PayloadUnavailable):self.service.now(lane,fd,initialize=True)

    def test_corrupt_and_incomplete_never_read(self):
        self.records["stdout"]["complete"]=False
        self.assertEqual(self.writer.publish(self.records),"incomplete")
        with self.assertRaises(PayloadUnavailable):self.read()

    def test_enforcement_before_capture_publication(self):
        # No secret output publication on budget refusal.
        with patch.object(self.service,"budget",side_effect=PayloadUnavailable("budget held")):
            with self.assertRaises(PayloadUnavailable):self.writer.publish(self.records)
        self.assertFalse(list(self.diag.iterdir()))
        self.assertTrue((self.control/"clock.json").is_file())
