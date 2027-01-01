"""Synthetic provider and durable dispatch checks; no Keychain/native daemon."""
import contextlib
from collections import Counter
from dataclasses import replace
import io
import os
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import Mock,patch

import resource_delivery as delivery
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt
from resource_payload import (CustodyScope,KeyMaterial,KeyRef,ManagedLane,
                              ManagedAttempt,ManagedBinding,Payload,PayloadUnavailable)


class Provider:
    def __init__(self,scope):
        self.scope=scope
        self.ident=KeyMaterial("1"*32,1,b"i"*32)
        self.current=KeyMaterial("2"*32,1,b"a"*32)
        self.refs={KeyRef(self.current.key_id,self.current.version):self.current.key}
        self.calls=Counter()
        self.locked=False
        self.budget=None

    def check(self,scope,kind):
        if scope!=self.scope or self.locked:raise PayloadUnavailable("fixture held")
        self.calls[kind]+=1
        if self.budget is not None and sum(self.calls.values())>self.budget:
            raise park.TickExpired("fake clock budget")

    def identity(self,scope):
        self.check(scope,"identity");return self.ident

    def current_encrypt_key(self,scope):
        self.check(scope,"current");return self.current

    def decrypt_key(self,scope,ref):
        self.check(scope,("ref",ref));return self.refs[ref]

    def rotate(self):
        self.current=KeyMaterial("3"*32,2,b"b"*32)
        self.refs[KeyRef(self.current.key_id,self.current.version)]=self.current.key


class Gate:
    fd=1


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="dispatch-custody-")
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name).resolve()
        self.history=self.root/"history";self.history.mkdir(mode=0o700)
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","4"*32)
        self.p=Provider(self.scope)
        self.gate=Gate()
        self.payload=Payload((b"/synthetic/true",b"password=fixture"),b"/synthetic",
                             {b"LANG":b"token=fixture"},b"secret=fixture")
        lane=ManagedLane(self.history,self.scope,self.p)
        lane.initialize()
        ctx=lane.context(b"fixture-id",self.payload,"a"*64,"b"*64,
                         approval_context=b"approved fixture",route="park",kind="unit",
                         disk=512,floor=15.,group="unit")
        self.native=ManagedBinding(self.scope.deployment,"f"*32,"1","2026-12-26T09:00:00Z","c"*64)
        self.bound=ManagedAttempt(self.native,ctx)
        lane.reserve(ctx,self.native.token);lane.bind_stashed(self.bound,self.payload)
        self.ref=KeyRef(ctx.key_id,ctx.key_version)
        self.p.calls.clear()

    def inspect(self,provider):
        for _ in range(3):
            lane=ManagedLane(self.history,self.scope,provider)
            self.assertEqual(lane.inspect(self.bound),self.payload)

    def test_one_view_per_gate_reads_each_key_once_and_fresh_reconfirm(self):
        self.inspect(self.p)
        uncached=sum(self.p.calls.values())
        self.assertGreater(uncached,30)
        self.p.calls.clear()
        view=delivery._DispatchCustody(self.p,self.scope,self.gate)
        self.inspect(view)
        self.assertEqual(self.p.calls,{"identity":1,"current":1,("ref",self.ref):1})
        view.reconfirm()
        self.assertEqual(sum(self.p.calls.values()),6)
        with self.assertRaises(PayloadUnavailable):view.identity(replace(self.scope,deployment="5"*32))
        with patch.object(delivery.os,"getpid",return_value=os.getpid()+1):
            with self.assertRaises(PayloadUnavailable):view.identity(self.scope)
        self.gate.fd=None
        with self.assertRaises(PayloadUnavailable):view.identity(self.scope)
        view.close()
        self.assertIsNone(view._current);self.assertIsNone(view._identity);self.assertFalse(view._refs)
        with self.assertRaises(PayloadUnavailable):view.current_encrypt_key(self.scope)

    def test_rotation_old_reference_reads_only_once_per_distinct_ref(self):
        self.p.rotate()
        new=KeyRef(self.p.current.key_id,self.p.current.version)
        view=delivery._DispatchCustody(self.p,self.scope,self.gate)
        self.inspect(view)
        self.assertEqual(self.p.calls,{"identity":1,"current":1,("ref",self.ref):1,("ref",new):1})
        view.reconfirm();self.assertEqual(sum(self.p.calls.values()),8)
        view.close()

    def test_budget_bounded_reconciliation_and_uncertain_journal(self):
        def observation(provider):
            self.inspect(provider)
            return {"tasks":{}}
        for cached in (False,True):
            with self.subTest(cached=cached), tempfile.TemporaryDirectory() as directory:
                state=Path(directory);j=state/"reconcile.json"
                self.p.calls.clear();self.p.budget=8
                view=delivery._DispatchCustody(self.p,self.scope,self.gate) if cached else self.p
                with patch.object(rt,"S",state),patch.object(park,"JOURNAL",j), \
                     patch.object(rt,"state",side_effect=lambda:observation(view)),patch.object(park,"reconcile"):
                    if cached:
                        self.assertEqual(park.reconciled_snapshot({}),{"tasks":{}})
                        self.assertFalse(j.exists());self.assertEqual(sum(self.p.calls.values()),3)
                    else:
                        with self.assertRaises(park.TickExpired):park.reconciled_snapshot({})
                        self.assertTrue(j.exists())
                        with self.assertRaises(rt.Deferred):park.reconciled_snapshot({})
                if cached:view.close()
        self.p.budget=None

    def transport(self):
        t=object.__new__(delivery.NativeDelivery)
        t.rt=Mock();t.endpoint=Mock(fresh_intent=None);t.provider=self.p;t.scope=self.scope
        t._identity_pin=self.p.ident;t._dispatch_custody=None;t.permit=None
        t.native=Mock(return_value=(self.native,{}));t.raw=Mock(return_value={})
        t.lane=Mock(return_value=Mock())
        return t

    def test_dispatch_scope_drops_refs_even_if_tick_fails(self):
        t=self.transport()
        with self.assertRaises(park.TickExpired):
            with t.dispatch_read_scope(self.gate):
                view=t._dispatch_custody
                view.current_encrypt_key(self.scope)
                raise park.TickExpired("fixture")
        self.assertIsNone(t._dispatch_custody);self.assertFalse(view.active)
        self.assertIsNone(view.provider);self.assertIsNone(view._current)
        with self.assertRaises(PayloadUnavailable):view.identity(self.scope)

    def test_fresh_release_and_pre_enqueue_drift_denied(self):
        for mode in ("lock-before-release","identity-after-release","rotate-after-release","ref-after-release","ok"):
            with self.subTest(mode=mode):
                self.p.locked=False;self.p.ident=KeyMaterial("1"*32,1,b"i"*32)
                self.p.current=KeyMaterial("2"*32,1,b"a"*32);self.p.refs={self.ref:b"a"*32}
                t=self.transport()
                def drift(bound):
                    if mode=="identity-after-release":self.p.ident=replace(self.p.ident,key=b"x"*32)
                    if mode=="rotate-after-release":self.p.rotate()
                    if mode=="ref-after-release":self.p.refs[self.ref]=b"x"*32
                t.lane.return_value.authorize_release.side_effect=drift
                with t.dispatch_read_scope(self.gate):
                    view=t._dispatch_custody
                    view.current_encrypt_key(self.scope);view.decrypt_key(self.scope,self.ref)
                    if mode=="lock-before-release":self.p.locked=True
                    if mode=="ok":
                        t.release(self.native,self.bound.context)
                        t.endpoint.call.assert_called_once_with(["enqueue","1"])
                    else:
                        with self.assertRaises(PayloadUnavailable):t.release(self.native,self.bound.context)
                        t.endpoint.call.assert_not_called()
                        if mode=="lock-before-release":t.lane.return_value.authorize_release.assert_not_called()
                        else:t.lane.return_value.authorize_release.assert_called_once()
                self.assertIsNone(t._dispatch_custody)

    def test_durable_dispatch_intent_stays_nonreplayable_after_fresh_hold(self):
        import test_dispatch
        state,records=test_dispatch.Dispatch().fixture()
        t=self.transport()
        def drift(bound):self.p.locked=True
        t.lane.return_value.authorize_release.side_effect=drift
        def persist(i,record):records[i]=record
        calls=[]
        def enqueue(i):
            calls.append(i)
            t.release(self.native,self.bound.context)
        with t.dispatch_read_scope(self.gate):
            t._dispatch_custody.current_encrypt_key(self.scope)
            t._dispatch_custody.decrypt_key(self.scope,self.ref)
            with self.assertRaises(PayloadUnavailable):
                dispatch.dispatch_once(state,records,[],(40,1,(1,1)),persist,enqueue)
        self.assertEqual(calls,["1"])
        self.assertEqual(records["1"]["phase"],"dispatching")
        t.endpoint.call.assert_not_called()
        self.assertIsNone(dispatch.choose(state,records,[],(40,1,(1,1))))

    def test_normal_resource_postpone_clears_completed_reconcile(self):
        import test_dispatch
        state,records=test_dispatch.Dispatch().fixture()
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);journal=root/"reconcile.json"
            reasons=[]
            with patch.object(rt,"S",root),patch.object(park,"JOURNAL",journal), \
                 patch.object(rt,"state",return_value=state),patch.object(park,"reconcile"), \
                 patch.object(dispatch.ad,"evaluate",side_effect=dispatch.ad.RetryAdmission("fixture")):
                snapshot=park.reconciled_snapshot(records)
                self.assertIsNone(dispatch.dispatch_once(snapshot,records,[],(40,1,(1,1)),
                                                          self.fail,self.fail,report=reasons.append))
            self.assertEqual(reasons,["resource-postpone"])
            self.assertFalse(journal.exists())

    def test_tick_recovery_is_uncached_before_dispatch_scope(self):
        for parked in (False,True):
            with self.subTest(parked=parked):
                t=self.transport();observations=[]
                self.p.locked=False
                def recovery(gate):
                    self.assertIsNotNone(gate.fd)
                    self.assertIsNone(t._dispatch_custody)
                    observations.append("recovery")
                def inspect(transport,gate,controller,records,deadline,report,*,overflow=False,decisions=None):
                    self.assertIs(overflow,False)
                    self.assertIs(transport,t)
                    self.assertIsNone(t._dispatch_custody)
                    observations.append("inspect")
                records={"1":{"phase":"parked"}} if parked else {}
                with patch.object(rt,"SOURCE_DELIVERY",t),patch.object(rt,"lock"), \
                     patch.object(rt,"Gate"),patch.object(rt,"ensure_current_config"), \
                     patch.object(rt,"exists_strict",return_value=False), \
                     patch.object(rt,"lease_names",return_value={"owned-fixture-lease"}), \
                     patch.object(park,"tick_budget"),patch.object(park,"journal_exists",return_value=False), \
                     patch.object(park.markers,"present",return_value=False),patch.object(park,"read",return_value=records), \
                     patch.object(park.recovery,"recover_locked",side_effect=recovery), \
                     patch.object(park,"_protected_tick",side_effect=inspect):
                    self.assertIsNone(park.tick())
                self.assertEqual(observations,["recovery","inspect"] if parked else ["recovery"])
                self.assertIsNone(t._dispatch_custody)

    def test_fresh_admission_candidate_change_is_not_idle(self):
        import test_dispatch
        state,records=test_dispatch.Dispatch().fixture();reasons=[]
        self.assertIsNone(dispatch.dispatch_once(state,records,[],(40,1,(1,1)),
            self.fail,self.fail,refresh=lambda:state,recheck=lambda _:"2",report=reasons.append))
        self.assertEqual(reasons,["admission-changed"])

    def test_worker_locked_snapshot_keeps_legacy_fallback_and_normalizes_scope_errors(self):
        for transport,installed in ((None,False),(object(),False),(object(),True)):
            with self.subTest(installed=installed,transport=transport):
                with patch.object(rt,"SOURCE_DELIVERY",transport),patch.object(rt,"INSTALLED",installed), \
                     patch.object(rt,"state",return_value={"tasks":{}}) as state:
                    if installed:
                        with self.assertRaises(rt.Deferred):rt.state_locked(self.gate)
                        state.assert_not_called()
                    else:
                        self.assertEqual(rt.state_locked(self.gate),{"tasks":{}})
                        state.assert_called_once_with()
        t=self.transport()
        with patch.object(rt,"SOURCE_DELIVERY",t):
            self.gate.fd=None
            for gate in (None,self.gate,object()):
                with patch.object(rt,"state") as state,self.assertRaisesRegex(rt.Deferred,"protected queue observation unavailable"):
                    rt.state_locked(gate)
                state.assert_not_called()
            self.gate.fd=1
            with patch.object(rt,"state",side_effect=RecursionError("secret=fixture")), \
                 self.assertRaisesRegex(rt.Deferred,"^protected queue observation unavailable$"):
                rt.state_locked(self.gate)
            self.assertIsNone(t._dispatch_custody)

    def test_worker_claim_refuses_any_accidental_cached_view(self):
        t=self.transport()
        with t.dispatch_read_scope(self.gate):
            with self.assertRaises(PayloadUnavailable):t.claim()
            t.rt.ensure_current_config.assert_not_called()


class DiagnosticsTests(unittest.TestCase):
    def test_service_tick_reports_fixed_categories_without_changing_stdout(self):
        cases=(
            (None,"idle",False,"DISPATCH WAIT idle"),
            (None,"resource-postpone",False,"DISPATCH WAIT resource-postpone"),
            (rt.LockBusy("secret=fixture"),None,False,"DISPATCH WAIT lock-busy"),
            (park.TickExpired("secret=fixture"),None,True,"DISPATCH HOLD tick-budget partial-reconciliation"),
            (OSError("secret=fixture"),None,True,"DISPATCH HOLD io partial-reconciliation"),
            (PayloadUnavailable("secret=fixture"),None,False,"DISPATCH HOLD authority"),
        )
        for error,category,partial,expected in cases:
            with self.subTest(expected=expected):
                def invoke(report):
                    if error:raise error
                    report(category);return None
                stdout,stderr=io.StringIO(),io.StringIO()
                with patch.object(sys,"argv",["resource_park.py","service-tick"]), \
                     patch.object(rt,"activate_protected_fixture_observer"),patch.object(park,"tick",side_effect=invoke), \
                     patch.object(park,"journal_exists",return_value=partial), \
                     contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
                    park.main()
                self.assertEqual(stdout.getvalue(),"")
                self.assertEqual(stderr.getvalue(),expected+"\n")
                self.assertNotIn("secret=fixture",stderr.getvalue())
        stdout,stderr=io.StringIO(),io.StringIO()
        with patch.object(sys,"argv",["resource_park.py","service-tick"]), \
             patch.object(rt,"activate_protected_fixture_observer"),patch.object(park,"tick",return_value="7"), \
             contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            park.main()
        self.assertEqual(stdout.getvalue(),"DISPATCH 7\n")
        self.assertEqual(stderr.getvalue(),"")


if __name__=="__main__":unittest.main()
