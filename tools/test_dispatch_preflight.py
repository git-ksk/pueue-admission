"""Protected dispatch #73: real authenticated synthetic history, no real jobs."""
import contextlib
import io
import json
import os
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

    def capacity_fixture(self,count):
        self.seed(0,count)
        records=park.read()
        for ident,row in self.queue["tasks"].items():
            row["status"]={"Stashed":{"enqueue_at":None}}
            park.save(ident,{**records[ident],"phase":"parked"})
        return "1000",records["1000"]["token"]

    def interrupt_first_dispatch(self,ident,token):
        with patch.object(self.transport,"pre_release",side_effect=PayloadUnavailable("fixture")):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.absent_release(token)
        self.assertEqual(self.enqueued,[])

    def submit_capacity(self,request):
        from pathlib import Path
        previous=Path.cwd()
        self.fresh_transport()
        try:
            os.chdir(self.work)
            with patch.object(park,"intake_enabled",return_value=True),contextlib.redirect_stdout(io.StringIO()) as out:
                result=self.transport.submit("unit","synthetic label",["/bin/true","password=synthetic-only"],
                    512,15.0,request,env=self.payload.env)
            self.assertEqual(result,0)
            return out.getvalue().strip()
        finally:os.chdir(previous)

    def assert_capacity_refused(self):
        before=self.registry_bytes(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)
        adds=self.calls.count("add")
        with self.assertRaisesRegex(rt.Deferred,"parked capacity reached"):
            self.submit_capacity("fresh-request-at-capacity")
        self.assertEqual(self.calls.count("add"),adds)
        self.assertEqual((self.registry_bytes(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)),before)
        self.assertFalse(self.journal.exists())

    def test_pending_does_not_preempt_interrupted_dispatch(self):
        ident,token=self.parked(0,3)
        self.interrupt_first_dispatch(ident,token)
        with patch("resource_intake.read",return_value=object()), \
             patch("resource_intake.reconcile",side_effect=AssertionError("second owner")):
            self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(park.read()[ident]["phase"],"parked")
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.enqueued,[])

    def test_capacity_31_with_arrival_has_room_to_recover(self):
        ident,token=self.capacity_fixture(31)
        self.interrupt_first_dispatch(ident,token)
        with self.assertRaisesRegex(rt.Deferred,"dispatch recovery required"):
            self.submit_capacity(self.request)
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(self.enqueued,[])
        self.assertEqual(self.submit_capacity(self.request),"16")
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident]);self.assertEqual(self.calls.count("add"),1)

    def test_capacity_32_reserves_dispatching_and_still_honors_same_id(self):
        ident,token=self.capacity_fixture(32)
        self.interrupt_first_dispatch(ident,token)
        self.assert_capacity_refused()
        self.assertEqual(self.submit_capacity("history-0"),ident)
        self.assertEqual(self.submit_capacity("history-1"),"1001")
        self.assertNotIn("add",self.calls)
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(self.enqueued,[])
        self.assert_capacity_refused()
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident])
        self.assertEqual(self.submit_capacity(self.request),"16")
        self.assertEqual(self.calls.count("add"),1)

    def historical_capacity_overflow(self):
        ident,token=self.capacity_fixture(32)
        self.interrupt_first_dispatch(ident,token)
        # Simulate the one extra ID admitted by the previous parked-only
        # limit, but write it through the real producer and custody.
        with patch.object(park,"MAX_PARKED",park.MAX_PARKED+1),patch.object(park,"_require_no_dispatch_owner"):
            self.assertEqual(self.submit_capacity(self.request),"16")
        self.fresh_transport()
        return ident,token

    def test_historical_capacity_33_recovers_phase_only_and_drains_once_after_restart(self):
        ident,token=self.historical_capacity_overflow()
        before=self.registry_bytes(ident);index=self.index.read_bytes()
        native=json.dumps(self.queue,sort_keys=True)
        self.assert_capacity_refused()
        self.assertEqual(self.submit_capacity(self.request),"16")
        with patch.object(self.transport,"capture_dispatch",wraps=self.transport.capture_dispatch) as capture:
            self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
            self.assertEqual(capture.call_count,2)
        self.assertEqual(park.read()[ident]["phase"],"parked")
        self.assertEqual(self.registry_bytes(ident),before)
        self.assertEqual(self.index.read_bytes(),index)
        self.assertEqual(json.dumps(self.queue,sort_keys=True),native)
        self.assertEqual(self.enqueued,[]);self.absent_release(token)
        self.fresh_transport()
        self.assert_capacity_refused()
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident])
        self.assertEqual(park.read()[ident]["phase"],"dispatched")
        self.assertEqual(self.registry_bytes(ident),before)
        self.assertEqual(self.index.read_bytes(),index)
        self.assertEqual(len(park._reserved_stashes(park.read())),32)
        self.assert_capacity_refused()
        self.assertEqual(self.submit_capacity("history-0"),ident)
        self.assertEqual(self.service()[0],"")
        self.assertEqual(self.enqueued,[ident]);self.assertEqual(self.calls.count("add"),1)

    def test_historical_overflow_holds_unproved_or_changed_stashes(self):
        ident,token=self.historical_capacity_overflow()
        peer="1001";original=park.read()[peer];native=self.queue["tasks"][peer]
        def held():
            snapshots=self.registry_bytes(),self.index.read_bytes()
            self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
            self.assertEqual((self.registry_bytes(),self.index.read_bytes()),snapshots)
            self.assertEqual(self.enqueued,[]);self.absent_release(token)
            self.assertEqual(park.read()[ident]["phase"],"dispatching")
        # Failed exact native witness and a raw/unregistered additional stash.
        native["status"]={"Stashed":{"enqueue_at":"future"}}
        held()
        native["status"]={"Stashed":{"enqueue_at":None}}
        self.queue["tasks"]["9"]={**native,"id":9,"command":"/bin/true","original_command":"/bin/true","label":""}
        held()
        del self.queue["tasks"]["9"]
        # No repair of duplicate intents or false registry identity.
        park.save(peer,{**original,"phase":"dispatching"})
        held()
        park.save(peer,{**original,"authorized":False})
        held()
        park.save(peer,original)
        # A late witness for any peer, not just the dispatching target, holds.
        release=self.history/(original["token"]+".release")
        self.put(release,{"synthetic":"not authorization"})
        held()
        release.unlink()
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        # On restart, the overflow drain checks fresh proof, not a prior
        # successful recovery tick. A new mismatch does not hold or drop a peer.
        self.fresh_transport()
        statuses=self.registry_bytes()
        native["status"]={"Stashed":{"enqueue_at":"future"}}
        self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(self.registry_bytes(),statuses);self.assertEqual(self.enqueued,[])
        native["status"]={"Stashed":{"enqueue_at":None}}
        raw="/synthetic/bin/resource-submit v2-run --parked v2 -- /bin/true"
        self.queue["tasks"]["9"]={**native,"id":9,"status":{"Done":{}},
                                   "command":raw,"original_command":raw,"label":""}
        self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(self.registry_bytes(),statuses);self.assertEqual(self.enqueued,[])

    def test_compound_after_index_commit_and_controller_contention(self):
        from pathlib import Path
        ident,token=self.parked(0,3)
        self.interrupt_first_dispatch(ident,token)
        original=Path.unlink
        def interrupt(path,*args,**kwargs):
            if path==park.REGISTRATION:raise OSError("interrupted before journal retirement")
            return original(path,*args,**kwargs)
        with patch.object(park,"_require_no_dispatch_owner"),patch.object(Path,"unlink",interrupt):
            with self.assertRaisesRegex(rt.Deferred,"registration uncertain"):
                self.submit_capacity(self.request)
        self.assertEqual(park.read()["16"]["phase"],"parked")
        before=self.journal.read_bytes(),self.index.read_bytes(),self.registry_bytes()
        with rt.lock(rt.S/"resource-park-controller.lock"):
            self.assertEqual(self.service(),("","DISPATCH WAIT lock-busy"))
        for _ in range(2):
            self.fresh_transport()
            self.assertEqual(self.service(),("","DISPATCH WAIT compound-recovery-hold"))
            with rt.observation_gate() as gate:
                self.assertEqual(park.recovery_status(self.transport,gate)["phase"],"COMPOUND_HOLD")
            self.assertEqual((self.journal.read_bytes(),self.index.read_bytes(),self.registry_bytes()),before)
            self.assertEqual(self.calls.count("add"),1)
            self.assertEqual(self.enqueued,[])
            self.absent_release(token)

    def test_capacity_does_not_block_reconcile_of_an_already_accepted_journal(self):
        from test_registration_recovery import RecoveryTests
        ident,token=self.capacity_fixture(32)
        self.interrupt_first_dispatch(ident,token)
        self.historical=park.read()
        # Prior release accepted the native add, then stopped before registry
        # commit. Explicit #63 reconciliation must not be treated as intake.
        with patch.object(park,"MAX_PARKED",park.MAX_PARKED+1), \
             patch.object(park,"_require_no_dispatch_owner"),patch.object(park,"save",side_effect=OSError("synthetic write interruption")):
            with self.assertRaisesRegex(rt.Deferred,"registration uncertain"):
                self.submit_capacity(self.request)
        self.assertTrue(self.journal.exists())
        before=self.journal.read_bytes(),self.registry_bytes()
        for _ in range(2):
            self.assertEqual(self.service(),("","DISPATCH WAIT compound-recovery-hold"))
            with rt.Gate() as gate:
                report=park.recovery_status(self.transport,gate)
            self.assertEqual(report["phase"],"COMPOUND_HOLD")
            self.assertNotIn(token,json.dumps(report))
            self.assertEqual((self.journal.read_bytes(),self.registry_bytes()),before)
            self.assertEqual(self.enqueued,[])
        RecoveryTests.recover(self)
        self.assertEqual(len(park._reserved_stashes(park.read())),33)
        self.assertEqual(self.service(),("","DISPATCH WAIT pre-release-intent-recovered"))
        self.assertEqual(self.enqueued,[]);self.absent_release(token)
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(self.enqueued,[ident]);self.assertEqual(self.calls.count("add"),1)

    def test_historical_overflow_does_not_drain_34_exact_stashes(self):
        ident,token=self.capacity_fixture(34)
        park.save(ident,{**park.read()[ident],"phase":"dispatching"})
        before=self.registry_bytes(),self.index.read_bytes()
        with patch.object(self.transport,"capture_dispatch",wraps=self.transport.capture_dispatch) as capture:
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
            capture.assert_not_called()
        self.assertEqual((self.registry_bytes(),self.index.read_bytes()),before)
        self.assertEqual(self.enqueued,[]);self.absent_release(token)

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

    def running_worker(self,begin,count):
        import resource_waiting as waiting
        ident,token=self.parked(begin,count,"dispatched")
        row=self.queue["tasks"][ident];stamp=row["created_at"]
        row["status"]={"Running":{"enqueued_at":stamp,"start":stamp}}
        t=self.transport
        t.bound,t.prepared=t.inspect_row(ident,row)
        t.ctx=t.bound.context;t.payload=t.prepared
        t.attempt=waiting.native_attempt(row["status"])
        self.assertIsNotNone(t.attempt)
        return ident,token,t

    def test_worker_four_fresh_observations_at_38_and_100_rows(self):
        for count,begin in ((38,0),(100,38)):
            if begin:self.queue["tasks"][str(1000+begin-1)]["status"]={"Done":{}}
            ident,token,t=self.running_worker(begin,count)
            raw_before=json.dumps(self.queue,sort_keys=True)
            registry=self.registry_bytes();index=self.index.read_bytes()
            views=[];original=t._scoped_snapshot
            def observed(*args,**kwargs):
                view=t._dispatch_custody
                self.assertTrue(view.active);views.append(view)
                return original(*args,**kwargs)
            with rt.Gate(wait=1) as gate,patch.object(t,"_scoped_snapshot",side_effect=observed):
                values=[]
                for _ in range(3):
                    snapshot,scans,seconds=self.counted(lambda:rt.state_locked(gate))
                    self.assertEqual(scans,{"manager":2,"generation":2})
                    self.assertIsNone(t._dispatch_custody)
                    values.append(snapshot)
                projected,scans,seconds=self.counted(lambda:t.project(gate=gate))
                self.assertLessEqual(scans.get("manager",0),6)
                self.assertLessEqual(scans.get("generation",0),6)
            self.assertEqual(len(views),4)
            self.assertEqual(len({id(view) for view in views}),4)
            self.assertTrue(all(not view.active and view.provider is None and not view._refs
                                and view._identity is None and view._current is None for view in views))
            self.assertEqual(values,[values[0]]*3)
            self.assertEqual(projected,values[0]["tasks"][ident])
            self.assertEqual(set(values[0]["tasks"]),set(self.queue["tasks"]))
            # Full authenticated projection parity against the independently
            # established exact registry fingerprints and raw native identity.
            lane=t.lane();records=park.read()
            for i,row in values[0]["tasks"].items():
                self.assertEqual(lane.fingerprint(row),records[i]["fingerprint"])
                self.assertEqual(row["status"],self.queue["tasks"][i]["status"])
                self.assertEqual(row["created_at"],self.queue["tasks"][i]["created_at"])
                self.assertEqual(row["path"],os.fsdecode(self.payload.cwd))
            self.assertEqual(json.dumps(self.queue,sort_keys=True),raw_before)
            self.assertEqual(self.registry_bytes(),registry);self.assertEqual(self.index.read_bytes(),index)
            self.assertFalse((self.history/(token+".claimed")).exists())
            self.assertIsNone(t._dispatch_custody)
            print("WORKER_OBSERVATION_SCALE "+json.dumps({"rows":count,"fresh_views":len(views),
                "project_scans":scans,"project_seconds":round(seconds,4)}),flush=True)
        self.assertNotIn("add",self.calls);self.assertNotIn("enqueue",self.calls)

    def test_worker_scope_closed_before_claim_and_faults_fail_before_claim(self):
        ident,token,t=self.running_worker(0,3)
        row=self.queue["tasks"][ident];stamp=row["created_at"]
        old_status=row["status"]
        # Fresh observations must not reuse a previous projection if the
        # native attempt changes; claim still rejects the old attempt.
        with rt.Gate(wait=1) as gate,patch.object(ManagedLane,"consume") as consume:
            self.assertEqual(rt.state_locked(gate)["tasks"][ident]["status"],old_status)
            row["status"]={"Running":{"enqueued_at":stamp,"start":"2026-12-26T09:00:00Z"}}
            self.assertEqual(rt.state_locked(gate)["tasks"][ident]["status"],row["status"])
            with self.assertRaises(PayloadUnavailable):t.claim(gate=gate)
            consume.assert_not_called()
        row["status"]=old_status
        registry=self.registry_bytes();index=self.index.read_bytes()
        with rt.Gate(wait=1) as gate,patch.object(ManagedLane,"consume") as consume:
            original=t._snapshot
            def drift(*args,**kwargs):
                value=original(*args,**kwargs);self.provider.locked=True;return value
            try:
                with patch.object(t,"_snapshot",side_effect=drift),self.assertRaises(PayloadUnavailable):
                    t.claim(gate=gate)
                self.assertIsNone(t._dispatch_custody);consume.assert_not_called()
            finally:self.provider.locked=False
            # Reject a changed metadata pin as well, independently of custody.
            metadata=t._snapshot_metadata_pin;observations=[]
            def changed():
                value=metadata();observations.append(1)
                return value if len(observations)==1 else (value,"fixture drift")
            with patch.object(t,"_snapshot_metadata_pin",side_effect=changed),self.assertRaises(PayloadUnavailable):
                t.claim(gate=gate)
            self.assertIsNone(t._dispatch_custody);consume.assert_not_called()
            gate.close()
            with self.assertRaises(PayloadUnavailable):t.claim(gate=gate)
            with self.assertRaises(rt.Deferred):rt.state_locked(gate)
            consume.assert_not_called()
        self.assertFalse((self.history/(token+".claimed")).exists())
        self.assertEqual(self.registry_bytes(),registry);self.assertEqual(self.index.read_bytes(),index)

        # Exercise the actual claim checks up to the isolated consume boundary;
        # no cached lane/key view may survive into authorization or consumption.
        previous=os.getcwd()
        try:
            os.chdir(self.work)
            with rt.Gate(wait=1) as gate:
                def before_consume(lane,bound,payload,attempt):
                    self.assertIsNone(t._dispatch_custody)
                    self.assertIs(lane.custody,self.provider)
                    self.assertEqual((bound,payload,attempt),(t.bound,t.prepared,t.attempt))
                    self.assertEqual(t.permit,("claim",bound,attempt))
                    return payload
                verify=t.verify_primary;authorized=park.worker_authorized
                def fresh_primary(*args):
                    self.assertIsNone(t._dispatch_custody);return verify(*args)
                def fresh_park(*args):
                    self.assertIsNone(t._dispatch_custody);return authorized(*args)
                with patch.object(t,"verify_primary",side_effect=fresh_primary), \
                     patch.object(park,"worker_authorized",side_effect=fresh_park), \
                     patch.object(ManagedLane,"consume",autospec=True,side_effect=before_consume) as consume:
                    t.claim(gate=gate)
                    consume.assert_called_once()
                self.assertIsNone(t._dispatch_custody);self.assertIsNone(t.permit)
        finally:os.chdir(previous)
        self.assertFalse((self.history/(token+".claimed")).exists())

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

    def test_expected_release_creation_allows_apfs_history_directory_nlink_change_only(self):
        ident,token=self.parked(0,3)
        pin=self.transport._snapshot_metadata_pin
        def apfs_pin():
            fresh=pin()
            exists=any(name==token+".release" for name,_ in fresh[0][1])
            # Model Darwin's regular-entry nlink semantics even if the
            # fixture filesystem is not APFS. Other pins are unchanged.
            history=((*fresh[0][0][:4],999+int(exists)),fresh[0][1])
            return (history,*fresh[1:])
        with patch.object(self.transport,"_snapshot_metadata_pin",side_effect=apfs_pin):
            self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertTrue((self.history/(token+".release")).exists())
        self.assertEqual(self.enqueued,[ident])
        self.assertEqual(park.read()[ident]["phase"],"dispatched")

    def test_release_history_directory_identity_drift_is_not_nlink_exception(self):
        ident,token=self.parked(0,3)
        pin=self.transport._snapshot_metadata_pin
        def changed():
            fresh=pin()
            if any(name==token+".release" for name,_ in fresh[0][1]):
                history=((fresh[0][0][0],fresh[0][0][1]+1,*fresh[0][0][2:]),fresh[0][1])
                return (history,*fresh[1:])
            return fresh
        with patch.object(self.transport,"_snapshot_metadata_pin",side_effect=changed):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertTrue((self.history/(token+".release")).exists())
        self.assertEqual(self.enqueued,[])
        self.assertEqual(park.read()[ident]["phase"],"dispatching")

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
        before=self.registry_bytes(),self.index.read_bytes()
        with rt.observation_gate() as gate:
            report=park.recovery_status(self.transport,gate)
            self.assertEqual(report["phase"],"DISPATCH_UNCERTAIN")
            self.assertNotIn(token,json.dumps(report))
            witness=park._dispatch_witness
            def changed(**kwargs):
                value=witness(**kwargs)
                if not getattr(changed,"once",False):
                    changed.once=True
                    park.save(ident,park.read()[ident])
                return value
            with patch.object(park,"_dispatch_witness",side_effect=changed):
                report=park.recovery_status(self.transport,gate)
            self.assertEqual(report["phase"],"REGISTRY_UNVERIFIED")
        self.assertEqual((self.registry_bytes(),self.index.read_bytes()),before)

    def test_confirmed_enqueue_records_dispatched_despite_unrelated_post_ack_lease_drift(self):
        ident,token=self.parked(0,3)
        endpoint=self.endpoint.call.side_effect
        # Synthetic unrelated marker after native enqueue acknowledgement.
        # It must not change the already confirmed enqueue into uncertainty.
        lease=self.state/("resource-v2-"+"e"*32+"-lease.json")
        def acknowledged(args):
            result=endpoint(args)
            if args[0]=="enqueue":
                self.put(lease,{"phase":"running"})
                self.put(self.state/"resource-v2-fixture-emergency.json",{"phase":"fixture"})
                park.FREEZE.write_bytes(b"fixture-freeze");park.FREEZE.chmod(0o600)
            return result
        self.endpoint.call.side_effect=acknowledged
        self.assertEqual(self.service(),("DISPATCH "+ident,""))
        self.assertEqual(park.read()[ident]["phase"],"dispatched")
        self.assertEqual(self.enqueued,[ident])
        self.assertTrue((self.history/(token+".release")).exists())
        self.assertEqual(lease.read_bytes(),json.dumps({"phase":"running"}).encode())
        self.assertEqual((self.state/"resource-v2-fixture-emergency.json").read_bytes(),json.dumps({"phase":"fixture"}).encode())
        self.assertEqual(park.FREEZE.read_bytes(),b"fixture-freeze")
        self.assertEqual(self.service(),("","DISPATCH WAIT frozen"))
        self.assertEqual(self.enqueued,[ident])

    def _enqueue_reply_fault(self,effect):
        ident,token=self.parked(0,3)
        native=self.endpoint.call.side_effect
        calls=[]
        def lost(args):
            if args[0]!="enqueue":return native(args)
            calls.append(args[1])
            if effect:native(args)
            raise OSError("synthetic uncertain reply")
        self.endpoint.call.side_effect=lost
        self.assertEqual(self.service()[0],"")
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        release=self.history/(token+".release")
        proof=release.stat().st_ino,release.read_bytes()
        registry=self.registry_bytes()
        for _ in range(2):
            self.fresh_transport()
            self.assertEqual(self.service(),("","DISPATCH WAIT authority-hold"))
            self.assertEqual(park.read()[ident]["phase"],"dispatching")
            self.assertEqual(self.registry_bytes(),registry)
            self.assertEqual(calls,[ident])
            self.assertNotIn("add",self.calls)
            self.assertEqual(self.enqueued,[ident] if effect else [])
            self.assertEqual((release.stat().st_ino,release.read_bytes()),proof)

    def test_lost_enqueue_before_possible_effect(self):self._enqueue_reply_fault(False)
    def test_lost_enqueue_after_possible_effect(self):self._enqueue_reply_fault(True)

    def _post_ack_drift(self,mode):
        ident,token=self.parked(0,3)
        endpoint=self.endpoint.call.side_effect
        def acknowledged(args):
            result=endpoint(args)
            if args[0]=="enqueue":
                if mode=="target":park.save(ident,park.read()[ident])
                if mode=="index":rt.write_lease(self.index,json.loads(self.index.read_bytes()))
            return result
        self.endpoint.call.side_effect=acknowledged
        def ensure():
            if mode=="config" and self.enqueued:raise rt.Deferred("fixture config changed")
        with patch.object(rt,"ensure_current_config",side_effect=ensure):
            self.assertEqual(self.service(),("","DISPATCH HOLD authority"))
        self.assertEqual(park.read()[ident]["phase"],"dispatching")
        self.assertEqual(self.enqueued,[ident])
        self.assertTrue((self.history/(token+".release")).exists())
        release=self.history/(token+".release")
        before=release.stat().st_ino,release.read_bytes()
        for _ in range(2):
            self.service()
            self.assertEqual(self.enqueued,[ident])
            self.assertEqual((release.stat().st_ino,release.read_bytes()),before)
            self.assertNotIn("add",self.calls)

    def test_confirmed_enqueue_target_inode_drift_holds(self):self._post_ack_drift("target")

    def test_confirmed_enqueue_index_inode_drift_holds(self):self._post_ack_drift("index")

    def test_confirmed_enqueue_config_drift_holds(self):self._post_ack_drift("config")

    def test_final_registry_scan_consuming_reserve_waits_without_phase_write(self):
        ident,token=self.parked(0,3)
        original=park._dispatch_registry
        before=self.registry_bytes();native=json.dumps(self.queue,sort_keys=True)
        # Advance only the logical deadline clock during the last registry
        # scan after the final target proof. Actual SIGALRM remains intact.
        class Clock:
            now=0.
            def monotonic(self):return self.now
        clock=Clock();checks=[]
        recheck=self.transport.recheck_dispatch_target
        def proof(*args,**kwargs):
            result=recheck(*args,**kwargs);checks.append(True);return result
        def registry(*args,**kwargs):
            result=original(*args,**kwargs)
            if checks:clock.now=7.
            return result
        fake_time=__import__("types").SimpleNamespace(monotonic=clock.monotonic)
        with patch.object(park,"time",fake_time),patch.object(self.transport,"recheck_dispatch_target",side_effect=proof),              patch.object(park,"_dispatch_registry",side_effect=registry):
            self.assertEqual(self.service(),("","DISPATCH WAIT budget-before-phase"))
        self.assertTrue(checks)
        self.assertEqual(self.registry_bytes(),before)
        self.assertEqual(json.dumps(self.queue,sort_keys=True),native)
        self.absent_release(token);self.assertEqual(self.enqueued,[])
        self.assertFalse(park.journal_exists())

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
