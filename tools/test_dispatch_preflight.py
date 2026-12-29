"""Protected dispatch #73: real authenticated synthetic history, no real jobs."""
import contextlib
import io
import json
import sys
import unittest
from unittest.mock import patch

import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedLane,PayloadUnavailable
from test_intake_snapshot_scale import ScaleTests
from test_registration_recovery import RecoveryTests


class DispatchPreflight(unittest.TestCase):
    fixture_setup=RecoveryTests.setUp
    put=RecoveryTests.put
    fresh_transport=RecoveryTests.fresh_transport
    seed=ScaleTests.seed
    counted=ScaleTests.counted

    def setUp(self):
        self.fixture_setup()
        patcher=patch.object(park,"FREEZE",self.state/"fixture-freeze");patcher.start();self.addCleanup(patcher.stop)
        patcher=patch.object(rt,"proc_table",return_value={});patcher.start();self.addCleanup(patcher.stop)
        self.endpoint.sample.return_value=(40.,1,(1.,1.))
        native=self.endpoint.call.side_effect
        self.enqueued=[]
        def call(args):
            if args[0]=="enqueue":
                self.calls.append("enqueue");self.enqueued.append(args[1])
                row=self.queue["tasks"][args[1]]
                assert row["status"]=={"Stashed":{"enqueue_at":None}}
                row["status"]={"Queued":row["created_at"]}
                return b""
            return native(args)
        self.endpoint.call.side_effect=call

    def parked(self,begin,count,phase="parked"):
        self.seed(begin,count)
        ident=str(1000+count-1)
        record=park.read()[ident]
        self.queue["tasks"][ident]["status"]={"Stashed":{"enqueue_at":None}}
        park.save(ident,{**record,"phase":phase})
        return ident,record["token"]

    def registry_bytes(self,except_id=None):
        return {p.name:p.read_bytes() for p in self.registry.iterdir() if p.name!=str(except_id)+".json"}

    def service(self):
        stdout,stderr=io.StringIO(),io.StringIO()
        with patch.object(sys,"argv",["resource_park.py","service-tick"]), \
             patch.object(rt,"activate_protected_fixture_observer"), \
             contextlib.redirect_stdout(stdout),contextlib.redirect_stderr(stderr):
            park.main()
        return stdout.getvalue().strip(),stderr.getvalue().strip()

    def absent_release(self,token):
        self.assertFalse((self.history/(token+".release")).exists())

    def test_normal_dispatch_at_38_and_100_rows_under_existing_tick_budget(self):
        for count,begin in ((38,0),(100,38)):
            # Prior candidate finished for the second iteration (a synthetic
            # native terminal transition only; no worker or payload runs).
            if begin:
                row=self.queue["tasks"][str(1000+begin-1)]
                row["status"]={"Done":{}}
            ident,token=self.parked(begin,count,"dispatching")
            before=self.registry_bytes(ident);index=self.index.read_bytes()
            before_enqueues=list(self.enqueued)
            with patch.object(self.transport,"capture_dispatch",wraps=self.transport.capture_dispatch) as capture:
                (out,err),counts,recovery_sec=self.counted(self.service)
            self.assertEqual((out,err),("","DISPATCH WAIT pre-release-intent-recovered"))
            self.assertEqual(capture.call_count,2);self.assertLess(recovery_sec,8.)
            self.assertEqual(self.enqueued,before_enqueues)
            self.assertEqual(park.read()[ident]["phase"],"parked")
            self.assertEqual(self.registry_bytes(ident),before);self.assertEqual(self.index.read_bytes(),index)
            self.absent_release(token)
            print("DISPATCH_RECOVERY_SCALE "+json.dumps({"rows":count,"seconds":round(recovery_sec,4),
                "samples":2,"scans":counts,"enqueue":0}),flush=True)
            scans=[]
            original=self.transport._snapshot
            def snapshot(*args,**kw):
                scans.append(1);return original(*args,**kw)
            with patch.object(self.transport,"_snapshot",side_effect=snapshot), \
                 patch.object(self.transport,"authenticated_projection",side_effect=AssertionError("quadratic selection")):
                (out,err),counts,seconds=self.counted(self.service)
            self.assertEqual((out,err),("DISPATCH "+ident,""))
            self.assertEqual(len(scans),2)
            self.assertLess(seconds,8.)
            self.assertLessEqual(counts["manager"],16);self.assertLessEqual(counts["generation"],16)
            self.assertEqual(self.enqueued[-1:], [ident])
            self.assertEqual(self.enqueued.count(ident),1)
            self.assertEqual(park.read()[ident]["phase"],"dispatched")
            self.assertTrue((self.history/(token+".release")).is_file())
            self.assertEqual(self.registry_bytes(ident),before)
            self.assertEqual(self.index.read_bytes(),index)
            self.assertFalse(park.journal_exists())
            self.assertIsNone(self.transport._dispatch_custody)
            print("DISPATCH_SCALE "+json.dumps({"rows":count,"seconds":round(seconds,4),
                "full_snapshots":len(scans),"scans":counts,"enqueue":1}),flush=True)
        self.assertNotIn("add",self.calls)

    def test_two_independent_recovery_samples_then_same_native_id_next_tick(self):
        ident,token=self.parked(0,3,"dispatching")
        before=self.registry_bytes(ident);index=self.index.read_bytes()
        with patch.object(self.transport,"capture_dispatch",wraps=self.transport.capture_dispatch) as capture:
            (out,err),counts,seconds=self.counted(self.service)
        self.assertEqual((out,err),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(capture.call_count,2);self.assertLess(seconds,8.)
        self.assertEqual(park.read()[ident]["phase"],"parked")
        self.assertEqual(self.registry_bytes(ident),before)
        self.assertEqual(self.index.read_bytes(),index)
        self.assertEqual(self.queue["tasks"][ident]["status"],{"Stashed":{"enqueue_at":None}})
        self.absent_release(token);self.assertEqual(self.enqueued,[])
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident]);self.assertNotIn("add",self.calls)
        self.assertEqual(self.service()[0],"")

    def test_budget_before_phase_does_not_create_a_journal_or_release(self):
        ident,token=self.parked(0,3)
        before=self.registry_bytes();native=json.dumps(self.queue,sort_keys=True)
        with patch.object(park,"DISPATCH_COMMIT_RESERVE",9):
            self.assertEqual(self.service(),("","DISPATCH WAIT budget-before-phase"))
        self.assertEqual(self.registry_bytes(),before)
        self.assertEqual(json.dumps(self.queue,sort_keys=True),native)
        self.assertFalse(park.journal_exists());self.absent_release(token)
        self.assertEqual(park.read()[ident]["phase"],"parked");self.assertEqual(self.enqueued,[])

    def test_pre_release_interruption_recovers_but_does_not_enqueue_in_recovery_tick(self):
        ident,token=self.parked(0,3)
        before=self.registry_bytes(ident);index=self.index.read_bytes()
        with patch.object(self.transport,"pre_release",side_effect=PayloadUnavailable("fixture")):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching");self.absent_release(token)
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(park.read()[ident]["phase"],"parked");self.assertEqual(self.enqueued,[])
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident]);self.assertEqual(self.registry_bytes(ident),before)
        self.assertEqual(self.index.read_bytes(),index)

    def test_custody_lost_after_phase_or_release_never_enqueues(self):
        ident,token=self.parked(0,3)
        save=park.save
        def drift(i,r):
            save(i,r)
            if r["phase"]=="dispatching":self.provider.locked=True
        with patch.object(park,"save",side_effect=drift):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.provider.locked=False
        self.absent_release(token);self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        release=ManagedLane.authorize_release
        def lost(lane,bound):
            release(lane,bound);self.provider.rotate()
        with patch.object(ManagedLane,"authorize_release",lost):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertTrue((self.history/(token+".release")).is_file())
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
        self.assertEqual(self.enqueued,[]);self.assertNotIn("add",self.calls)

    def test_negative_never_released_recovery_keeps_exact_intent(self):
        ident,token=self.parked(0,3,"dispatching")
        record=self.registry/(ident+".json")
        before=record.read_bytes()
        for suffix in ("release","invoked","attempt-observed","entered","claimed"):
            with self.subTest(suffix=suffix):
                path=self.history/(token+"."+suffix)
                path.write_bytes(b"fixture");path.chmod(0o600)
                try:self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
                finally:path.unlink()
                self.assertEqual(record.read_bytes(),before)
        for root,filename in ((self.diagnostics,token+".diagnostic-stdout"),
                              (self.state/"resource-waiting",token+".json"),
                              (self.state/"resource-outcomes",token+"-launch.json"),
                              (self.state,"resource-v2-"+token+"-lease.json"),
                              (self.state,"resource-v2-lease-recovered-"+ident+"-"+token+"-fixture.json")):
            root.mkdir(mode=0o700,exist_ok=True)
            child=root/filename;child.write_bytes(b"fixture");child.chmod(0o600)
            try:
                with patch.object(park.recovery,"recover_locked",return_value=[]):
                    self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
            finally:child.unlink()
            self.assertEqual(record.read_bytes(),before)
        self.assertEqual(self.enqueued,[]);self.assertFalse(park.journal_exists())

    def test_recovery_second_sample_native_or_registry_drift_keeps_intent(self):
        ident,token=self.parked(0,3,"dispatching")
        record=self.registry/(ident+".json");before=record.read_bytes()
        capture=self.transport.capture_dispatch;calls=[]
        def drift(*args):
            obs=capture(*args);calls.append(1)
            if len(calls)==1:self.queue["tasks"][ident]["status"]={"Stashed":{"enqueue_at":"future"}}
            return obs
        with patch.object(self.transport,"capture_dispatch",side_effect=drift):
            self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
        self.assertEqual(len(calls),2);self.assertEqual(record.read_bytes(),before);self.absent_release(token)
        self.queue["tasks"][ident]["status"]={"Stashed":{"enqueue_at":None}}
        original=park.read()["1000"];calls.clear()
        def registry_drift(*args):
            obs=capture(*args);calls.append(1)
            if len(calls)==1:park.save("1000",{**original,"phase":"held"})
            return obs
        with patch.object(self.transport,"capture_dispatch",side_effect=registry_drift):
            self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
        self.assertEqual(record.read_bytes(),before);self.assertEqual(self.enqueued,[])

    def test_native_or_registry_drift_after_phase_never_releases(self):
        ident,token=self.parked(0,3)
        save=park.save
        def drift(i,r):
            save(i,r)
            if r["phase"]=="dispatching":
                self.queue["tasks"][ident]["status"]={"Stashed":{"enqueue_at":"future"}}
        with patch.object(park,"save",side_effect=drift):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
        self.absent_release(token);self.assertEqual(self.enqueued,[])
        # The restored synthetic raw row permits a fresh two-sample recovery.
        self.queue["tasks"][ident]["status"]={"Stashed":{"enqueue_at":None}}
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        other=park.read()["1000"]
        def unrelated(i,r):
            save(i,r)
            if i==ident and r["phase"]=="dispatching":save("1000",{**other,"phase":"held"})
        with patch.object(park,"save",side_effect=unrelated):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.assertEqual(park.read()["1000"],{**other,"phase":"held"})
        self.absent_release(token);self.assertEqual(self.enqueued,[])

    def test_target_proof_is_single_use_and_bound_to_exact_live_locks(self):
        ident,token=self.parked(0,2)
        record=park.read()[ident]
        with rt.lock(self.state/"resource-park-controller.lock") as controller,rt.Gate() as gate:
            observation=self.transport.capture_dispatch(gate,controller)
            self.assertIsNone(self.transport._dispatch_custody)
            with self.assertRaises(PayloadUnavailable):
                observation.fingerprint(dict(observation.state["tasks"][ident]))
            target=observation.target(ident,record,"parked")
            target.take()
            with self.assertRaises(PayloadUnavailable):target.take()
        with self.assertRaises((rt.Deferred,PayloadUnavailable,OSError)):target.check()
        self.absent_release(token);self.assertEqual(self.enqueued,[])

    def test_expiry_after_phase_recovers_exactly_without_new_add(self):
        ident,token=self.parked(0,3)
        def expired(*args,**kwargs):raise park.TickExpired("fixture")
        with patch.object(self.transport,"release_dispatch_target",side_effect=expired):
            self.assertEqual(self.service(),("","DISPATCH HOLD tick-budget stage=protected-release"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching");self.absent_release(token)
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(self.enqueued,[]);self.assertNotIn("add",self.calls)


# Do not expose imported TestCase subclasses to unittest discovery.
del ScaleTests,RecoveryTests
