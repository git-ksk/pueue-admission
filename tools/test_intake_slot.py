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

    def test_staging_fsync_failure_and_collision_preserve_prior_state(self):
        before=self.path.read_bytes()
        with patch.object(os,"fsync",side_effect=OSError),self.assertRaises(OSError):
            self.change(None,self.claim)
        self.assertEqual(list(self.path.parent.iterdir()),[self.path])
        collision=self.path.with_name(slot.NAME+"."+"ab"*16)
        collision.write_bytes(b"unrelated")
        with patch.object(os,"urandom",side_effect=lambda n:b"\xab"*n),self.assertRaises(FileExistsError):
            self.change(None,self.claim)
        self.assertEqual(collision.read_bytes(),b"unrelated")
        self.assertEqual(self.path.read_bytes(),before)

    def test_failed_staging_close_leaves_no_partial_claim(self):
        import contextlib
        original=os.fdopen
        @contextlib.contextmanager
        def close_error(fd,mode,*args,**kwargs):
            with original(fd,mode,*args,**kwargs) as stream:
                yield stream
            if mode=="wb":raise OSError("synthetic close fault")
        with patch.object(os,"fdopen",close_error),self.assertRaisesRegex(OSError,"synthetic close fault"):
            self.change(None,self.claim)
        self.assertEqual(list(self.path.parent.iterdir()),[self.path])
        self.assertIsNone(slot.read(self.t))

    def test_attempt_and_cancellation_before_and_after_replace(self):
        self.change(None,self.claim)
        attempted=replace(self.claim,phase="ATTEMPTED")
        for updated in (attempted,None):
            with patch.object(os,"replace",side_effect=OSError),self.assertRaises(OSError):
                self.change(self.claim,updated,cancel=updated is None)
            self.assertEqual(slot.snapshot(self.t),(self.claim,()))
            self.assertEqual(list(self.path.parent.iterdir()),[self.path])
        with patch.object(slot.pkg,"sync_dir",side_effect=OSError),self.assertRaises(OSError):
            self.change(self.claim,attempted)
        self.assertEqual(slot.snapshot(self.t),(attempted,()))
        with self.assertRaises(PayloadUnavailable):self.change(self.claim,attempted)
        with self.assertRaises(PayloadUnavailable):self.change(attempted,None,cancel=True)

    def test_cancel_and_attempt_race_has_one_durable_winner(self):
        import resource_runtime as rt
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        self.change(None,self.claim)
        barrier=Barrier(2,timeout=5)
        attempted=replace(self.claim,phase="ATTEMPTED")
        def compete(cancel):
            barrier.wait()
            with rt.Gate(wait=5) as gate:
                try:slot.transition(self.t,gate,self.claim,None if cancel else attempted,cancel=cancel)
                except PayloadUnavailable:return False
                return True
        with patch.object(rt,"START",self.t.rt.S/"start"),ThreadPoolExecutor(2) as pool:
            results=list(pool.map(compete,(True,False)))
        self.assertEqual(sum(results),1)
        self.assertEqual(slot.snapshot(self.t),(None,("a"*64,)) if results[0] else (attempted,()))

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

    def test_registration_and_release_have_independent_alarms(self):
        import resource_park as park
        import signal
        import contextlib
        calls=[]
        def check(name,deadline,limit):
            import time
            remaining=signal.getitimer(signal.ITIMER_REAL)[0]
            self.assertTrue(limit-1<remaining<=limit)
            self.assertTrue(limit-1<deadline-time.monotonic()<=limit)
            calls.append(name)
        def core(controller,deadline,report,decisions,**kw):
            if not kw:return park._REGISTER_PENDING
            self.assertTrue(kw["after_registration"])
            check("release",deadline,8)
            return "7"
        def register(t,gate,deadline):
            check("register",deadline,20)
        with patch.object(park.rt,"lock",return_value=contextlib.nullcontext()), \
             patch.object(park.rt,"Gate",return_value=contextlib.nullcontext(self.gate)), \
             patch.object(park.rt,"ensure_current_config"),patch.object(park.rt,"exists_strict",return_value=False), \
             patch.object(park.markers,"present",return_value=False),patch.object(park,"journal_exists",return_value=False), \
             patch.object(park,"read",return_value={}),patch.object(park,"_tick_locked",side_effect=core),patch.object(slot,"reconcile",side_effect=register):
            self.assertEqual(park.tick(),"7")
            self.assertEqual(calls,["register","release"])
            with patch.object(slot,"reconcile",side_effect=park.TickExpired),self.assertRaises(park.TickExpired):
                park.tick()
            self.assertEqual(calls,["register","release"])
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL)[0],0)

    def test_exclusive_attempt_no_second_owner_or_cancel(self):
        self.change(None,self.claim)
        other=replace(self.claim,token="5"*32)
        with self.assertRaises(PayloadUnavailable):self.change(None,other)
        attempted=replace(self.claim,phase="ATTEMPTED")
        self.change(self.claim,attempted)
        with self.assertRaises(PayloadUnavailable):self.change(self.claim,attempted)
        with self.assertRaises(PayloadUnavailable):self.change(attempted,None,cancel=True)
        self.assertEqual(slot.read(self.t),attempted)

    def test_bounded_pending_order_and_non_head_attempt(self):
        claims=[replace(self.claim,accepted_at=self.claim.accepted_at+10*i,token=str(i)*32,context=replace(
            self.claim.context,request_alias=str(i)*64)) for i in range(1,6)]
        for claim in claims[:4]:self.change(None,claim)
        before=self.path.read_bytes()
        with self.assertRaises(PayloadUnavailable):self.change(None,claims[4])
        with self.assertRaises(PayloadUnavailable):self.change(None,claims[0])
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(slot.observed(self.t,self.gate,"3"*64)[0],claims[2])
        attempted=replace(claims[2],phase="ATTEMPTED")
        self.change(claims[2],attempted)
        self.assertEqual(slot.read(self.t),attempted)
        with patch.object(slot.time,"time",return_value=claims[0].accepted_at+30):
            summary=slot.backlog(self.t,self.gate)
            self.assertEqual((summary["oldest_age_seconds"],summary["age_seconds"]),(30,10))
        with self.assertRaises(PayloadUnavailable):self.change(claims[0],None,cancel=True)
        self.change(attempted,None)
        self.change(claims[1],None,cancel=True)
        self.assertEqual(slot.inventory(self.t),((claims[0],claims[3]),("2"*64,)))

    def test_last_stash_race_with_existing_pending(self):
        from concurrent.futures import ThreadPoolExecutor
        from contextlib import nullcontext
        from threading import Barrier
        import resource_park as park
        import resource_runtime as rt
        self.change(None,self.claim)
        rows={str(i):{"phase":"parked"} for i in range(30)}
        barrier=Barrier(2,timeout=5)
        def submit(key):
            t=NS(**vars(self.t))
            t.ctx=replace(self.claim.context,request_alias=key*64)
            t.require_commit_budget=Mock()
            t.payload=self.claim.payload
            t._intake_read_lane=lambda:nullcontext(object())
            barrier.wait()
            with rt.Gate(wait=5) as gate:
                try:slot.accept(t,gate,key*32)
                except PayloadUnavailable:return False
                return True
        with (patch.object(rt,"START",self.t.rt.S/"start"),
              patch.object(park,"read",return_value=rows),
              patch.object(park,"_check_index_capacity") as capacity,
              patch.object(slot.os,"statvfs",return_value=NS(f_bavail=100*2**30,f_frsize=1)),
              ThreadPoolExecutor(2) as pool):
            results=list(pool.map(submit,"bc"))
        self.assertEqual(sum(results),1)
        winner="bc"[results.index(True)]
        capacity.assert_called_once_with(rows,winner*64,count=2)
        claims,_=slot.inventory(self.t)
        self.assertEqual([c.token for c in claims],[self.claim.token,winner*32])

    def test_expired_budget_after_combined_capacity_preserves_first_claim(self):
        from contextlib import nullcontext
        import resource_park as park
        self.change(None,self.claim)
        raw=self.path.read_bytes()
        self.t.ctx=replace(self.claim.context,request_alias="b"*64)
        self.t.payload=self.claim.payload
        self.t._intake_read_lane=lambda:nullcontext(object())
        self.t.require_commit_budget=Mock()
        def expire(lane,claims):
            self.assertEqual(len(claims),2)
            self.t.require_commit_budget.side_effect=TimeoutError
        self.t.history_runtime.check_pending_capacity.side_effect=expire
        with (patch.object(park,"read",return_value={}),
              patch.object(park,"_check_index_capacity"),
              patch.object(slot.os,"statvfs",return_value=NS(f_bavail=100*2**30,f_frsize=1))):
            with self.assertRaises(TimeoutError):slot.accept(self.t,self.gate,"b"*32)
        self.assertEqual(self.path.read_bytes(),raw)

    def test_reserve_attempt_byte(self):
        size=len(slot.seal(self.t,b"fixture",self.claim))
        with patch.object(slot,"LIMIT",size):
            with self.assertRaises(PayloadUnavailable):self.change(None,self.claim)
        with patch.object(slot,"LIMIT",size+1):
            self.change(None,self.claim)
            self.change(self.claim,replace(self.claim,phase="ATTEMPTED"))
            self.assertEqual(len(self.path.read_bytes()),size+1)

    def test_wake_refuses_later_host_selection(self):
        self.t.rt.INSTALLED=True
        self.t.rt.H=self.t.rt.S.parent
        self.t.rt.exists_strict=Mock(side_effect=[False,True])
        with patch("resource_history_runtime.fresh_host_exclusion"):
            slot.standalone_wake(self.t)
            with self.assertRaises(PayloadUnavailable):slot.standalone_wake(self.t)

    def test_wrong_key_and_size_overflow_preserve_claim(self):
        self.change(None,self.claim)
        raw=self.path.read_bytes()
        with patch.object(self.t.provider,"current_encrypt_key",return_value=NS(key=os.urandom(32))):
            with self.assertRaises(PayloadUnavailable):slot.inventory(self.t)
        with patch.object(slot,"LIMIT",len(raw)):
            other=replace(self.claim,token="b"*32,context=replace(self.claim.context,request_alias="b"*64))
            with self.assertRaises(PayloadUnavailable):self.change(None,other)
        self.assertEqual(self.path.read_bytes(),raw)

    def test_complete_retention_limit_and_safe_diagnostics(self):
        for i in range(128):
            c=replace(self.claim,context=replace(self.claim.context,request_alias=f"{i:064x}"))
            self.change(None,c)
            self.change(c,None,cancel=True)
        raw=self.path.read_bytes()
        with self.assertRaises(PayloadUnavailable):self.change(None,self.claim)
        summary=slot.backlog(self.t,self.gate)
        self.assertEqual((summary["cancelled"],summary["reason"]),(128,"IDENTITY_LIMIT"))
        self.assertEqual(self.path.read_bytes(),raw)
        self.assertNotIn("00000000",str(summary))

    def test_attempt_diagnostics_are_private_and_read_only(self):
        self.change(None,self.claim)
        self.change(self.claim,replace(self.claim,phase="ATTEMPTED"))
        raw=self.path.read_bytes()
        with patch.object(slot.time,"time",return_value=self.claim.accepted_at+15):
            summary=slot.backlog(self.t,self.gate)
        self.assertEqual((summary["phase"],summary["age_seconds"],summary["next_check"]),
                         ("ATTEMPTED",15,"INSPECT_RECEIPT"))
        for secret in (self.claim.token,self.claim.context.request_alias,"/fixture","private-argument"):
            self.assertNotIn(secret,str(summary))
        self.assertEqual(self.path.read_bytes(),raw)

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
