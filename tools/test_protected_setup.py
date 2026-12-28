"""Denial-only source setup tests. Actual normal installed path is native-tested."""
from pathlib import Path
import contextlib
import json
import os
import runpy
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_runtime as rt
from resource_payload import PayloadUnavailable

class SetupTests(unittest.TestCase):
    def setUp(self):
        self.setup=runpy.run_path(str(Path(__file__).resolve().parents[1]/"resource-protected-setup"))
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.home=Path(self.temp.name).resolve()/"new";self.home.mkdir(mode=0o700)
        self.state=self.home/".local/state";self.state.mkdir(parents=True,mode=0o700)
        self.root=self.state/"resource-protected-v1"
    def test_source_not_allowed_to_provision(self):
        with self.assertRaises(PayloadUnavailable):self.setup["namespace"]()
    def test_existing_provider_refused_before_gate_or_any_write(self):
        marker=self.state/"resource-protected-delivery-v1.json";marker.write_text('{"schema":1}')
        with patch.dict(self.setup["prepare"].__globals__,{"namespace":lambda:(self.home,self.root)}), \
             patch.object(rt,"S",self.state),patch.object(rt,"Gate",side_effect=AssertionError("gate acquired")):
            for action in (self.setup["prepare"],lambda:self.setup["activate"](Path("/unused/pueue"),123,False)):
                with self.assertRaises(PayloadUnavailable):action()
        self.assertEqual(marker.read_text(),'{"schema":1}')
        self.assertFalse(self.root.exists())
        self.assertFalse((self.home/"private-client").exists())
    def test_prepare_endpoint_only_creates_no_key(self):
        (self.state/"resource-parked").mkdir(mode=0o700)
        index=self.state/"resource-registration-index.json";index.write_text("{}");index.chmod(0o600)
        with patch.dict(self.setup["prepare"].__globals__,{"namespace":lambda:(self.home,self.root)}), \
             patch.object(rt,"S",self.state),patch.object(rt,"Gate",return_value=contextlib.nullcontext()), \
             patch.object(rt,"ensure_current_config"),patch.object(rt,"check_emergency"),patch.object(rt,"lease_names",return_value=set()):
            self.setup["prepare"]()
            prepared=json.loads((self.root/"prepared.json").read_bytes())
            self.assertEqual(prepared["provider"],"file")
            self.assertEqual((self.home/"private-client").read_bytes(),b"#!/bin/sh\nexit 75\n")
            self.assertEqual((self.root/"queue.yml").read_bytes(),self.setup["queue_bytes"](self.root))
            self.assertEqual(list((self.root/"custody").iterdir()),[])
            with self.assertRaises(PayloadUnavailable):self.setup["prepare"]()
        self.assertFalse((self.state/"resource-protected-delivery-v1.json").exists())
