"""Durable intake fault tests. No native process or production keys."""
from dataclasses import replace
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch, Mock

import resource_intake as slot
from resource_payload import ManagedContext, Payload, PayloadUnavailable


class SlotTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        rt=NS(S=root,check_emergency=Mock(),ensure_current_config=Mock())
        endpoint=NS(activation_raw=b"fixture",fresh_intent=(b'{"enable_dispatch":true}',None),verify=Mock())
        self.t=NS(endpoint=endpoint,rt=rt,scope=object(),provider=Mock(),history_runtime=Mock())
        self.t.provider.current_encrypt_key.return_value=NS(key=os.urandom(32))
        self.gate=NS(fd=1)
        self.path=root/slot.NAME
        self.path.write_bytes(slot.seal(self.t,b"fixture",None))
        self.path.chmod(0o600)
        h="a"*64
        ctx=ManagedContext(4,os.geteuid(),"1"*32,"2"*32,1,h,h,h,h,"park","unit",
                           512,15.0,h,"unit","3"*32,1,h,"","","","")
        self.claim=slot.Claim("ACCEPTED","4"*32,ctx,Payload((b"private-argument",),b"/fixture",{},b"label"))

    def change(self,old,new,**kw):
        slot.transition(self.t,self.gate,old,new,**kw)

    def test_fresh_activation_cannot_ignore_missing_slot(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):slot.snapshot(self.t)
        self.t.endpoint.fresh_intent=None
        self.assertEqual(slot.snapshot(self.t),(None,()))

    def test_fault_after_replace_requires_ack_sync(self):
        with patch.object(slot.pkg,"sync_dir",side_effect=OSError):
            with self.assertRaises(OSError):self.change(None,self.claim)
            self.assertEqual(slot.read(self.t),self.claim)
            with self.assertRaises(OSError):slot.confirm(self.t,self.gate,self.claim)
        slot.confirm(self.t,self.gate,self.claim)
        self.assertNotIn(b"private-argument",self.path.read_bytes())

    def test_full_disk_before_replace_keeps_original(self):
        before=self.path.read_bytes()
        with patch.object(slot.pkg,"write_file",side_effect=OSError):
            with self.assertRaises(OSError):self.change(None,self.claim)
        self.assertEqual(self.path.read_bytes(),before)

    def test_unsynced_cancellation_never_observed_as_final(self):
        self.change(None,self.claim)
        with patch.object(slot.pkg,"sync_dir",side_effect=OSError):
            with self.assertRaises(OSError):self.change(self.claim,None,cancel=True)
            with self.assertRaises(OSError):slot.observed(self.t,self.gate)
        self.assertEqual(slot.observed(self.t,self.gate),(None,("a"*64,)))

    def test_tick_deadline_checked_after_preflight(self):
        self.change(None,self.claim)
        self.t._deferred_registration=(self.claim,self.gate,8)
        with patch.object(slot.time,"monotonic",return_value=5.01):
            with self.assertRaises(PayloadUnavailable):
                slot.begin_reservation(self.t,self.claim.token,self.claim.context)
        self.assertEqual(slot.read(self.t),self.claim)
        with patch.object(slot.time,"monotonic",return_value=4):
            slot.begin_reservation(self.t,self.claim.token,self.claim.context)
            with self.assertRaises(PayloadUnavailable):
                slot.begin_reservation(self.t,self.claim.token,self.claim.context)
        self.assertEqual(slot.read(self.t).phase,"ATTEMPTED")

    def test_exclusive_attempt_no_second_owner_or_cancel(self):
        self.change(None,self.claim)
        other=replace(self.claim,token="5"*32)
        with self.assertRaises(PayloadUnavailable):self.change(None,other)
        attempted=replace(self.claim,phase="ATTEMPTED")
        self.change(self.claim,attempted)
        with self.assertRaises(PayloadUnavailable):self.change(self.claim,attempted)
        with self.assertRaises(PayloadUnavailable):self.change(attempted,None,cancel=True)
        self.assertEqual(slot.read(self.t),attempted)

    def test_cancel_retains_identity_and_refuses_overflow(self):
        self.change(None,self.claim)
        self.change(self.claim,None,cancel=True)
        with self.assertRaises(PayloadUnavailable):self.change(None,self.claim)
        other=replace(self.claim,context=replace(self.claim.context,request_alias="b"*64))
        with patch.object(slot,"MAX_CANCELLED",1):
            with self.assertRaises(PayloadUnavailable):self.change(None,other)
        self.change(None,other)
        self.assertEqual(slot.snapshot(self.t),(other,("a"*64,)))

    def test_tamper_wrong_activation_and_missing_file_hold(self):
        self.change(None,self.claim)
        raw=self.path.read_bytes()
        with self.assertRaises(PayloadUnavailable):slot.unseal(self.t,b"other",raw)
        self.path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(PayloadUnavailable):slot.read(self.t)
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):slot.read(self.t)
