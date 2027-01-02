"""Authenticated file-backed producer path with synthetic retired identities.

Use the existing synthetic endpoint and authority fixture. Never attach to a
native manager or claim that in-process timing includes installed CLI startup.
"""
from contextlib import ExitStack
import json
import time
import unittest
from unittest.mock import patch

import resource_history_index as hi
import resource_history_projection as projection
import resource_intake as intake
import test_history_index as fixtures
import test_history_retirement_schema as schema
import test_intake_boundary_matrix as boundary


class PendingScale(unittest.TestCase):
    first_native_id=10001
    setUp=boundary.IntakeBoundaryMatrix.setUp
    put=boundary.IntakeBoundaryMatrix.put
    native_call=boundary.IntakeBoundaryMatrix.native_call
    submit=boundary.IntakeBoundaryMatrix.submit
    capture=boundary.IntakeBoundaryMatrix.capture
    lookup=boundary.IntakeBoundaryMatrix.lookup

    def populate(self,count):
        t=self.transport
        h=self.b3
        h.root=self.state
        _,root=h.read_root()
        lane=t.lane()
        pairs=h.hot_pairs(lane,verify_generation=True)
        self.assertEqual(len(pairs),1)
        cold=[fixtures.pair(n,"ARCHIVED",generation=self.generation) for n in range(1,count)]
        for _,record in cold:
            record["binding"]["queue"]=self.scope.deployment
            record["terminal_facts"]=schema.fact(record)
        cold[0][1]["alias"]=lane.request_alias(b"archived-key")
        runtime=root["runtime"]
        runtime.update(removed_count=len(cold),aborted_count=0,retirement=None,pair_count=count,
                       projection=projection.archive_bootstrap(time.time(),(
                           projection.Fact(**r["terminal_facts"]["telemetry"]) for _,r in cold)))
        pairs.extend(cold)
        tail=root["native_tail"]
        manifest=fixtures.manifest(pairs,self.generation,tail,native_count=1)
        manifest.update(deployment=self.scope.deployment,config_digest=root["config_digest"])
        index=self.state/"scale-index"
        anchor=self.state/"scale-anchor"
        for path in (index,anchor):path.mkdir(mode=0o700)
        h.index=hi.HistoryIndex(index,anchor,h.index.scope,h.index.identity_ref,b'i'*32,b'a'*32)
        h.read_root=h.index.runtime_root
        h.index.initialize(pairs,manifest,self.generation,tail,root["epoch"],runtime=runtime)
        self.assertEqual(h.index.audit(),count)
        self.endpoint.fresh_intent=(b'{"enable_dispatch":true}',None)
        self.endpoint.activation_raw=b'synthetic'
        path=self.state/intake.NAME
        path.write_bytes(intake.seal(t,self.endpoint.activation_raw,None))
        path.chmod(0o600)
        t.durable_ack=True

    def exercise(self,count):
        self.populate(count)
        before=self.capture()
        started=time.monotonic()
        with patch.object(self.b3.index,"audit",side_effect=AssertionError("full audit on intake")):
            rc,out,err=self.submit("new-unit")
        elapsed=time.monotonic()-started
        self.assertEqual((rc,json.loads(out),err),(0,{"schema":1,"state":"PENDING"},""))
        self.assertEqual(self.capture(),before)
        self.assertEqual(len(intake.inventory(self.transport)[0]),1)
        self.assertEqual(self.submit("new-unit"),(rc,out,err))
        self.assertEqual(self.capture(),before)
        self.assertEqual(self.lookup("prior-fixture-key"),("MATCH","10001"))
        import resource_runtime as rt
        metrics={}
        for key,expected in (("new-unit","PENDING"),("archived-key","ARCHIVED"),
                            ("prior-fixture-key","MATCH"),("missing-key","NOT_FOUND")):
            started=time.monotonic()
            with rt.observation_gate() as gate:
                self.assertEqual(self.transport.observe_request(gate,started+4,key,durable=True)[0],expected)
            metrics[expected]=round(time.monotonic()-started,6)
        self.assertEqual(self.capture(),before)
        transition=intake.transition
        def cancel_write(t,*args,**kwargs):
            self.assertIsNone(t._dispatch_custody)
            self.assertIsNone(t._intake_observation)
            return transition(t,*args,**kwargs)
        with rt.Gate() as gate,patch.object(intake,"transition",side_effect=cancel_write) as write:
            intake.cancel(self.transport,gate,"new-unit")
            write.assert_called_once()
        started=time.monotonic()
        with rt.observation_gate() as gate:
            self.assertEqual(self.transport.observe_request(gate,started+4,"new-unit",durable=True)[0],"CANCELLED")
        metrics["CANCELLED"]=round(time.monotonic()-started,6)
        self.assertEqual(self.capture(),before)
        print("SYNTHETIC_INTAKE",count,round(elapsed,6),"hot=1 native=1",metrics)

    def read_profile(self,count):
        from resource_payload import ManagedLane,PayloadUnavailable
        self.populate(count)
        t=self.transport
        slot=self.state/intake.NAME
        before=self.capture()
        # Generation scans, HOT verification, metadata pins and shard reads.
        limits={"new":(8,5,20,4),"duplicate":(6,3,14,1),"changed":(6,3,14,1),
                "hit":(2,1,5,3),"miss":(2,1,5,1),"cancel":(5,4,12,2)}
        def measured(route,operation):
            with ExitStack() as scope:
                counters=[]
                for target,name in ((ManagedLane,"_generation_history"),(self.b3,"verify_hot"),
                                    (t,"_snapshot_metadata_pin"),(self.b3.index,"_shard")):
                    original=getattr(target,name)
                    counters.append(scope.enter_context(patch.object(target,name,autospec=True,side_effect=original)))
                scope.enter_context(patch.object(self.b3.index,"audit",side_effect=AssertionError("full audit")))
                result=operation()
                reads=tuple(counter.call_count for counter in counters)
                print("SYNTHETIC_READS",count,route,reads,flush=True)
                for actual,limit in zip(reads,limits[route],strict=True):
                    self.assertGreater(actual,0,route)
                    self.assertLessEqual(actual,limit,route)
                return result
        receipt=measured("new",lambda:self.submit("new-unit"))
        self.assertEqual((receipt[0],json.loads(receipt[1]),receipt[2]),(0,{"schema":1,"state":"PENDING"},""))
        committed=slot.read_bytes()
        self.assertEqual(measured("duplicate",lambda:self.submit("new-unit")),receipt)
        def conflict():
            with self.assertRaises(PayloadUnavailable):
                self.submit("new-unit",command=["/bin/false"])
        measured("changed",conflict)
        self.assertEqual(slot.read_bytes(),committed)
        self.assertEqual(measured("hit",lambda:self.lookup("prior-fixture-key")),("MATCH","10001"))
        self.assertEqual(measured("miss",lambda:self.lookup("missing-key"))[0],"NOT_FOUND")
        import resource_runtime as rt
        with rt.Gate() as gate:
            measured("cancel",lambda:intake.cancel(t,gate,"new-unit"))
        with rt.observation_gate() as gate:
            self.assertEqual(t.observe_request(gate,time.monotonic()+4,"new-unit",durable=True)[0],"CANCELLED")
        self.assertEqual(self.capture(),before)

        if count>=1000:
            self.contended_submissions(count)
            self.assertEqual(self.capture(),before)

    def contended_submissions(self,count):
        # One real flock collision per new identity. This isolates submission
        # wait/hold from CLI activation and from the read-counter instrumentation.
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from contextlib import contextmanager
        import resource_runtime as rt
        samples=[]
        lock=rt.lock
        def holder():
            with lock(rt.START):
                ready.set()
                self.assertTrue(collided.wait(5))
        @contextmanager
        def timed(path):
            nonlocal entered
            if path!=rt.START:
                with lock(path) as fd:yield fd
                return
            if entered is None:entered=time.monotonic()
            with ExitStack() as stack:
                try:fd=stack.enter_context(lock(path))
                except rt.LockBusy:
                    collided.set()
                    raise
                acquired=time.monotonic()
                yield fd
                samples.append((round(acquired-entered,6),round(time.monotonic()-acquired,6)))
        with ThreadPoolExecutor(max_workers=1) as pool:
            for n in range(3):
                ready,collided=Event(),Event()
                entered=None
                future=pool.submit(holder)
                self.assertTrue(ready.wait(5))
                with patch.object(rt,"lock",timed):
                    rc,out,err=self.submit("competing-"+str(n))
                future.result(timeout=5)
                self.assertEqual((rc,json.loads(out),err),(0,{"schema":1,"state":"PENDING"},""))
                with rt.Gate(wait=0):pass
        self.assertEqual(len(samples),3)
        self.assertEqual(len(intake.inventory(self.transport)[0]),3)
        print("SYNTHETIC_CONTENTION",count,"wait_hold_seconds",samples,flush=True)

    def test_reads_medium(self):self.read_profile(1000)
    def test_reads_small(self):self.read_profile(3)
    def test_reads_large(self):self.read_profile(10000)

    def test_same_bytes_replacement_during_lookup(self):
        from resource_payload import PayloadUnavailable
        self.populate(3)
        path=self.state/intake.NAME
        lookup=self.b3.index.lookup_alias
        def replace(alias):
            tmp=path.with_suffix(".new")
            tmp.write_bytes(path.read_bytes())
            tmp.chmod(0o600)
            tmp.replace(path)
            return lookup(alias)
        with patch.object(self.b3.index,"lookup_alias",side_effect=replace),self.assertRaises(PayloadUnavailable):
            self.lookup("missing-fixture-key")

    def test_1000(self):self.exercise(1000)
    def test_small(self):self.exercise(3)
    def test_128(self):self.exercise(128)
    def test_200(self):self.exercise(200)
    def test_10000(self):self.exercise(10000)
