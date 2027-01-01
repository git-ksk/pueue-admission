"""Fixed-lane parsing and invocation boundary; no real cleanup."""
import os
import signal
import time
from contextlib import contextmanager,nullcontext
import json
import tempfile
from types import SimpleNamespace
from pathlib import Path
import unittest
from unittest.mock import Mock,patch

from resource_maintenance import FixedMaintenance, encoding, unscheduled
from resource_payload import PayloadUnavailable
import resource_runtime as rt
import resource_delivery as delivery
import resource_history_runtime as history
import resource_maintenance as maintenance
import test_intake_snapshot_scale as scale


class FixedMaintenanceTests(unittest.TestCase):
    def test_only_unscheduled_stashes_or_done_are_idle(self):
        self.assertTrue(unscheduled({"status":{"Done":{}}}))
        self.assertTrue(unscheduled({"status":{"Stashed":{"enqueue_at":None}}}))
        for status in ({"Stashed":{"enqueue_at":"tomorrow"}},{"Stashed":{}},{"Queued":{}},{"Running":{}},{"Paused":{}},{}):
            self.assertFalse(unscheduled({"status":status}))

    def test_native_invocation_rechecks_process_cwd_and_environment(self):
        lane=object.__new__(FixedMaintenance)
        native={"HOME":"/private-owner","PATH":"/usr/bin","TMPDIR":"/private-owner/tmp"}
        lane.endpoint=Mock(cwd=Path("/private-owner/queue"))
        lane.endpoint.native_env.return_value=native
        env={**native,"PUEUE_GROUP":"heavy","PUEUE_WORKER_ID":"1"}
        row={"envs":env}
        with patch.object(Path,"cwd",return_value=lane.endpoint.cwd),patch.dict(os.environ,env,clear=True):
            lane.invocation(row)
            with patch.object(Path,"cwd",return_value=Path("/wrong")):
                with self.assertRaises(PayloadUnavailable):lane.invocation(row)
            for field in native:
                with patch.dict(os.environ,{field:"/wrong"}):
                    with self.assertRaises(PayloadUnavailable):lane.invocation(row)
            with patch.dict(os.environ,{"__CF_USER_TEXT_ENCODING":"invalid"}):
                with self.assertRaises(PayloadUnavailable):lane.invocation(row)
        self.assertTrue(encoding(f"0x{os.geteuid():x}:0x0:0x0"))
        self.assertFalse(encoding(f"0x{os.geteuid()+1:x}:0x0:0x0"))
        self.assertFalse(encoding("arbitrary"))


    def test_real_descendants_still_hold_when_only_probe_removed(self):
        lane=object.__new__(FixedMaintenance)
        lane.rt=Mock()
        pid=os.getpid()
        own=(1,pid,"birth","R")
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own}
        lane.no_children()
        child=pid+1
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own,child:(pid,pid,"birth","S")}
        with self.assertRaises(PayloadUnavailable):lane.no_children()
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own,child:(pid,pid,"birth","Z"),child+1:(child,pid,"birth","S")}
        with self.assertRaises(PayloadUnavailable):lane.no_children()


    def test_submit_read_scope_ends_before_reservation_native_and_index_writes(self):
        for fail in ("none","lease","finish","no-disk-pressure","pending"):
            with self.subTest(fail=fail):
                lane=object.__new__(FixedMaintenance);lane.rt=Mock();lane.transport=Mock();lane.endpoint=lane.transport.endpoint
                lane.endpoint.fresh_intent=None
                lane.argv=["/fixture/disk-maintenance","clean"];lane.submitted=False
                token="a"*32;ident="9";events=[];held=[];gate=SimpleNamespace(fd=7)
                @contextmanager
                def lock(*,wait):
                    self.assertFalse(held);held.append(gate)
                    try:yield gate
                    finally:held.pop()
                lane.rt.Gate.side_effect=lock;lane.rt.HOST.disk_free_bytes.return_value=(26 if fail=="no-disk-pressure" else 9)*2**30
                before={"tasks":{},"groups":{}}
                row={"status":{"Stashed":{"enqueue_at":None}},"created_at":"birth"}
                after={**before,"tasks":{ident:row}}
                def read(actual):
                    self.assertEqual(held,[gate]);self.assertIs(actual,gate)
                    events.append("read");return before
                lane.rt.state_locked.side_effect=read;lane.rt.valid.return_value=True
                lane.verify=Mock()
                lane.no_leases=Mock(side_effect=PayloadUnavailable("lease") if fail=="lease" else None)
                def mutation(name,value=None):
                    def call(*args):
                        self.assertEqual(held,[gate]);events.append(name);return value
                    return call
                lane.reserve=Mock(side_effect=mutation("reserve",token));lane.row=Mock(return_value=row)
                lane.write=Mock(side_effect=lambda step,value:mutation(step)())
                lane.transport.raw.side_effect=[before,after]
                h=lane.transport.history_runtime
                h.begin_maintenance.side_effect=mutation("root-reserve","prior")
                def finish(*args):
                    mutation("root-finish")()
                    if fail=="finish":raise PayloadUnavailable("held")
                h.finish_maintenance.side_effect=finish
                def native(args):
                    mutation(args[0])()
                    return ident.encode()
                lane.endpoint.call.side_effect=native
                if fail=="none":
                    self.assertEqual(lane.submit(),ident)
                    self.assertEqual(events,["read","reserve","root-reserve","add","bound","root-finish","enqueue","returned"])
                    h.begin_maintenance.assert_called_once_with(lane,gate,token,before)
                    h.finish_maintenance.assert_called_once_with(lane,gate,token,ident,"prior")
                elif fail=="pending":
                    with patch("resource_intake.read",return_value=object()):
                        with self.assertRaises(PayloadUnavailable):lane.submit()
                    lane.reserve.assert_not_called();lane.endpoint.call.assert_not_called()
                elif fail=="no-disk-pressure":
                    self.assertIsNone(lane.submit());self.assertEqual(events,["read"])
                    lane.reserve.assert_not_called();lane.endpoint.call.assert_not_called()
                else:
                    with self.assertRaises(PayloadUnavailable):lane.submit()
                    self.assertNotIn("enqueue",events);self.assertNotIn("returned",events)
                    if fail=="lease":self.assertEqual(events,["read"])
                    else:self.assertEqual(events,["read","reserve","root-reserve","add","bound","root-finish"])
                self.assertFalse(held)
                with self.assertRaises(PayloadUnavailable):lane.submit()

    def test_external_observation_timeout_disarms_and_releases_shared_gate_before_hold(self):
        # Real alarm and real owned START lock. Shorten only the test's
        # clock budget; production uses the existing 4s read-only limit.
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();lane=object.__new__(FixedMaintenance)
            lane.rt=rt;lane.verify=Mock();lane.write=Mock()
            prior=signal.getsignal(signal.SIGALRM);timer=signal.getitimer(signal.ITIMER_REAL)
            self.assertEqual(timer,(0.0,0.0));self.assertEqual(prior,signal.SIG_DFL)
            def slow(gate):
                self.assertIsNotNone(gate.fd)
                self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0],0)
                time.sleep(.2)
                self.fail("read escaped its deadline")
            with patch.object(rt,"S",root),patch.object(rt,"START",root/"start.lock"), \
                 patch.object(rt,"state_locked",side_effect=slow),patch.object(maintenance,"READ_OBSERVATION_SECONDS",.05):
                with rt.Gate(wait=1):pass
                with self.assertRaisesRegex(PayloadUnavailable,"protected delivery held"):lane.snapshot()
                # No mandatory cleanup I/O while alarm is armed, no
                # leaked SH lock, no policy or writer action on timeout.
                self.assertEqual(signal.getsignal(signal.SIGALRM),prior)
                self.assertEqual(signal.getitimer(signal.ITIMER_REAL),timer)
                with rt.Gate(wait=0):pass
                lane.write.assert_not_called()
            self.assertEqual(maintenance.READ_OBSERVATION_SECONDS,4)

    def test_exact_worker_identity_and_foreign_lease_hold_under_existing_gate(self):
        import shlex
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();lane=object.__new__(FixedMaintenance)
            lane.rt=rt;lane.verify=Mock();lane.endpoint=Mock(cwd=root)
            native={"HOME":str(root),"PATH":"/usr/bin"};lane.endpoint.native_env.return_value=native
            env={**native,"PUEUE_GROUP":"heavy","PUEUE_WORKER_ID":"0"}
            token="a"*32;ident="7";birth="2026-01-01T00:00:00+00:00"
            attempt=["2026-01-01T00:00:01+00:00","2026-01-01T00:00:02+00:00"]
            lane.argv=[str(rt.B/"disk-maintenance"),"clean"]
            command=shlex.join([*lane.argv,token])
            row={"id":7,"command":command,"original_command":command,"path":str(root),"group":"heavy",
                 "label":maintenance.LABEL,"created_at":birth,"envs":env,
                 "status":{"Running":{"enqueued_at":attempt[0],"start":attempt[1]}}}
            view={"tasks":{ident:row},"groups":{k:{"parallel_tasks":1} for k in rt.GROUPS}}
            with patch.object(rt,"S",root),patch.object(rt,"START",root/"start.lock"), \
                 patch.object(rt,"state_locked",return_value=view) as state,patch.object(Path,"cwd",return_value=root), \
                 patch.dict(os.environ,env,clear=True),rt.Gate(wait=1) as gate:
                self.assertEqual(lane.running(token,ident,birth,gate=gate),(attempt,view))
                state.assert_called_once_with(gate)
                with self.assertRaises(PayloadUnavailable):lane.running(token,ident,"different",gate=gate)
                lease=root/"resource-foreign-lease.json";lease.write_bytes(b"{}");lease.chmod(0o600)
                with self.assertRaises(PayloadUnavailable):lane.running(token,ident,birth,gate=gate)
                self.assertEqual(lease.read_bytes(),b"{}")
                # Missing/closed Gate denies before reading the queue.
                state.reset_mock()
                with self.assertRaises(PayloadUnavailable):lane.snapshot_locked(SimpleNamespace(fd=None))
                state.assert_not_called()

    def test_worker_policy_views_acquire_fresh_shared_gate_never_nested_and_fence_holds(self):
        for fail in (None,"lease","expired"):
            with self.subTest(fail=fail),tempfile.TemporaryDirectory() as folder:
                lane=object.__new__(FixedMaintenance);lane.rt=Mock();lane.rt.S=Path(folder).resolve()
                lane.endpoint=Mock();lane.endpoint.private.side_effect=lambda p,n:p.read_bytes()
                lane.rt.lock.side_effect=lambda p:nullcontext()
                held=[];gates=[];events=[];records={"returned":{"queued":True}}
                @contextmanager
                def gate(kind):
                    self.assertFalse(held);g=SimpleNamespace(fd=len(gates)+3)
                    held.append((kind,g));gates.append(g)
                    try:yield g
                    finally:held.pop();g.fd=None
                lane.rt.Gate.side_effect=lambda *,wait:gate("EX")
                lane.rt.observation_gate.side_effect=lambda:gate("SH")
                lane.rt.observation_budget.side_effect=lambda deadline:nullcontext()
                lane.rt.ObservationExpired=rt.ObservationExpired
                lane.verify=Mock();lane.stages=Mock(return_value=3);token="b"*32
                lane.reserved=Mock(return_value=token);lane.bound=Mock(return_value=("3","birth"))
                lane.read=Mock(side_effect=lambda step:records[step]);lane.pin={"fixture":True}
                lane.no_children=Mock()
                attempt=["queued","started"]
                def running(token,ident,created,*,gate,own_fence=None):
                    self.assertEqual(held[-1][1],gate)
                    events.append((held[-1][0],own_fence is not None))
                    if own_fence is not None:
                        self.assertTrue((lane.rt.S/own_fence[0]).is_file())
                        if fail=="lease":raise PayloadUnavailable("unexpected lease")
                        if fail=="expired":raise rt.ObservationExpired
                    return attempt,{"tasks":{}}
                lane.running=Mock(side_effect=running)
                def write(step,value):
                    self.assertEqual(held[-1][0],"EX");records[step]=value
                lane.write=Mock(side_effect=write)
                def policy(ident,view):
                    self.assertFalse(held);view();self.assertFalse(held);view();self.assertFalse(held)
                    return 0,True
                with patch.object(maintenance,"quiet_policy",return_value=nullcontext()):
                    if fail:
                        with self.assertRaises(PayloadUnavailable):lane.clean(token,policy)
                        self.assertNotIn("result",records)
                        self.assertTrue((lane.rt.S/("resource-fixed-maintenance-"+token+"-emergency.json")).is_file())
                        self.assertEqual(events,[("EX",False),("SH",True)])
                    else:
                        self.assertEqual(lane.clean(token,policy),0)
                        self.assertEqual(records["result"],{"attempt":attempt,"code":0})
                        self.assertFalse((lane.rt.S/("resource-fixed-maintenance-"+token+"-emergency.json")).exists())
                        self.assertEqual(events,[("EX",False),("SH",True),("SH",True),("SH",True),("EX",True)])
                self.assertFalse(held);self.assertEqual(len(gates),len({id(g) for g in gates}))


class MaintenanceScaleTests(unittest.TestCase):
    setUp=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    fresh_transport=scale.ScaleTests.fresh_transport
    seed=scale.ScaleTests.seed
    counted=scale.ScaleTests.counted

    def test_fixed_maintenance_real_custody_scoped_views_small_and_100(self):
        for n,before in ((8,0),(100,8)):
            self.seed(before,n);self.queue["groups"]["default"]={"parallel_tasks":1}
            lane=object.__new__(FixedMaintenance);lane.rt=rt;lane.transport=self.transport;lane.verify=Mock()
            with rt.Gate(wait=1) as gate:
                s,scans,seconds=self.counted(lambda:lane.snapshot_locked(gate))
                self.assertEqual(scans,{"manager":2,"generation":2})
                # Existing writer scope is closed before any later mutation.
                self.assertIsNone(self.transport._dispatch_custody)
                calls=list(self.calls)
                with self.assertRaises(rt.Deferred):lane.snapshot()
                self.assertEqual(self.calls,calls)
            shared,shared_scans,shared_seconds=self.counted(lane.snapshot)
            self.assertEqual(shared,s);self.assertEqual(shared_scans,scans)
            self.assertEqual(len(s["tasks"]),n)
            self.assertEqual(set(s["tasks"]),set(self.queue["tasks"]))
            print("FIXED_MAINTENANCE_SCOPE",json.dumps({"rows":n,"exclusive_scans":scans,"shared_scans":shared_scans,
                "exclusive_seconds":round(seconds,4),"shared_seconds":round(shared_seconds,4)}),flush=True)
        prior_current=self.provider.current;prior_refs=dict(self.provider.refs)
        original=delivery.NativeDelivery._snapshot
        def drift(t,*args,**kwargs):
            value=original(t,*args,**kwargs);self.provider.rotate();return value
        try:
            with patch.object(delivery.NativeDelivery,"_snapshot",drift),self.assertRaises(rt.Deferred):lane.snapshot()
        finally:self.provider.current=prior_current;self.provider.refs=prior_refs
        self.assertIsNone(self.transport._dispatch_custody)
        self._actual_hot_root_maintenance()

    def _actual_hot_root_maintenance(self):
        # Existing real sealed/bound synthetic history with real HMAC index/
        # anchor writes; only host adoption and native endpoint are synthetic.
        import test_history_index as fx
        from datetime import datetime
        from resource_payload import KeyRef
        t=self.transport;h=object.__new__(history.RuntimeHistory);h.transport=t
        ip=self.state.parent/"hot-test-index";ap=self.state.parent/"hot-test-anchor"
        ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
        h.keys={"tail":b"t"*32,"aggregate":b"a"*32}
        before=t.raw()
        with rt.Gate(wait=1) as gate:
            with h._maintenance_read(gate) as lane:
                pairs=h.hot_pairs(lane)
                current=lane.custody.current_encrypt_key(t.scope);ref=KeyRef(current.key_id,current.version)
                generation={"key_ref":ref.record(),"key_proof":lane._commitment(ref,current.key)}
                identity=lane._identity_ref.record()
                tail=history.native_tail(before,t,h.keys["tail"])
            h.index=history.hi.HistoryIndex(ip,ap,t.scope.record(),identity,b"i"*32,b"a"*32)
            manifest=fx.manifest(pairs,generation,tail,native_count=100)
            manifest["config_digest"]=rt.CONFIG.identity_digest
            context=[t.scope.record(),identity,fx.EPOCH,manifest["config_digest"],generation,t.policy_digest(),t.endpoint.config_digest]
            runtime={"pair_count":100,"native_count":100,"cold":history.retained_descriptor({},context,h.keys["aggregate"]),
                     "hot":history.hi.runtime_projection(pairs),"policy":t.policy_digest(),"endpoint_config":t.endpoint.config_digest,
                     "pending_token":None,"raw_pending":None,"cold_registry_max_created":None,
                     "raw":history.raw_descriptor({},context,h.keys["aggregate"])}
            witness=h.index.initialize(pairs,manifest,generation,tail,fx.EPOCH,runtime=runtime)
            # Real authenticated root/anchor each read; installed host mode
            # validation remains a separate native acceptance constraint.
            h.read_root=h.index.runtime_root
            m=Mock(transport=t);token="f"*32;ident="1100"
            m.reserved.return_value=token;m.stages.return_value=1
            prior,begin_scans,begin_seconds=self.counted(lambda:h.begin_maintenance(m,gate,token,before))
            self.assertEqual(prior[1]["runtime"],runtime)
            self.assertEqual(h.index.runtime_root()[1]["runtime"]["raw_pending"],token)
            row={"id":int(ident),"created_at":datetime.now().astimezone().isoformat(),"group":"heavy",
                 "command":"fixture/disk-maintenance clean "+token,"original_command":"fixture/disk-maintenance clean "+token,
                 "path":str(self.endpoint.cwd),"label":maintenance.LABEL,"dependencies":[],
                 "status":{"Stashed":{"enqueue_at":None}}}
            self.queue["tasks"][ident]=row;m.stages.return_value=2;m.row.return_value=row
            m.bound.return_value=(ident,row["created_at"])
            _,finish_scans,finish_seconds=self.counted(lambda:h.finish_maintenance(m,gate,token,ident,prior))
            final,root=h.index.runtime_root()
            self.assertEqual((final.seq,root["runtime"]["pair_count"],root["runtime"]["hot"]["count"],
                              root["runtime"]["native_count"],root["runtime"]["raw"]["count"],root["runtime"]["raw_pending"]),
                             (witness.seq+2,100,100,101,1,None))
            self.assertEqual(h.index.audit(),100)
            self.assertIsNone(t._dispatch_custody)
            self.assertLessEqual(begin_scans.get("manager",0),2);self.assertLessEqual(begin_scans.get("generation",0),2)
            self.assertLessEqual(finish_scans.get("manager",0),4);self.assertLessEqual(finish_scans.get("generation",0),4)
            print("FIXED_MAINTENANCE_HOT_ROOT",json.dumps({"rows":100,"begin_scans":begin_scans,"finish_scans":finish_scans,
                "begin_seconds":round(begin_seconds,4),"finish_seconds":round(finish_seconds,4)}),flush=True)

    def test_raw_history_phases_close_read_scope_before_index_writes_and_recheck(self):
        self.seed(0,2)
        t=self.transport;h=object.__new__(history.RuntimeHistory);h.transport=t;h.index=Mock()
        token="e"*32;ident="1002";row={"id":int(ident),"created_at":"birth","status":{"Stashed":{"enqueue_at":None}}}
        m=Mock(transport=t);m.reserved.return_value=token;m.stages.return_value=1
        before=t.raw();old={"runtime":{"raw_pending":None}};pending_root={"runtime":{"raw_pending":token}}
        h.keys={"tail":b"t"*32,"aggregate":b"a"*32};events=[]
        def partition(raw,lane):
            self.assertIsNotNone(t._dispatch_custody);self.assertIsNotNone(lane._snapshot_generation)
            events.append("partition")
            return raw,{}, "w1",old
        h.partition=Mock(side_effect=partition)
        def begin(witness,actual):
            self.assertIsNone(t._dispatch_custody);self.assertIsNone(t._intake_observation)
            self.assertEqual((witness,actual),("w1",token));events.append("begin");return "w2"
        h.index.begin_raw.side_effect=begin
        with rt.Gate(wait=1) as gate:
            prior=h.begin_maintenance(m,gate,token,before)
            self.assertEqual(prior,("w2",old,before))
            m.stages.return_value=2;m.row.return_value=row;m.bound.return_value=(ident,"birth")
            self.queue["tasks"][ident]=row
            def verify(lane,*,allow_raw_pending):
                self.assertTrue(allow_raw_pending);self.assertIsNotNone(t._dispatch_custody)
                self.assertIsNotNone(lane._snapshot_generation)
                events.append("verify");return "w2",pending_root,[]
            h.verify_hot=Mock(side_effect=verify)
            def peers(raw,verified):
                self.assertEqual(raw,before);self.assertIsNotNone(t._dispatch_custody)
                events.append("peers")
            h._partition=Mock(side_effect=peers)
            def finish(*args):
                self.assertIsNone(t._dispatch_custody);self.assertIsNone(t._intake_observation)
                events.append("finish");return "w3"
            h.index.finish_raw.side_effect=finish
            h.index.current.return_value="w3"
            with patch.object(history,"native_tail",return_value={"task_id":ident,"kind":"raw"}), \
                 patch.object(history,"aggregate_context",return_value=[]),patch.object(history,"raw_descriptor",return_value={"count":1,"digest":"a"*64}), \
                 patch.object(t,"candidate",return_value=False):
                # Peer change cannot reach the index publication.
                self.queue["tasks"]["1000"]["path"]+="/drift"
                with self.assertRaises(history.hi.HistoryHeld):h.finish_maintenance(m,gate,token,ident,prior)
                h.index.finish_raw.assert_not_called();self.assertIsNone(t._dispatch_custody)
                self.queue.clear();self.queue.update(json.loads(json.dumps(before)));self.queue["tasks"][ident]=row
                h.finish_maintenance(m,gate,token,ident,prior)
            self.assertEqual(events,["partition","begin","verify","verify","peers","finish","partition"])
            self.assertIsNone(t._dispatch_custody)
