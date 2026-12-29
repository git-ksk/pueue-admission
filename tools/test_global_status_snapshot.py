"""Read-only protected status: real synthetic custody, no daemon or payloads."""
from contextlib import contextmanager,redirect_stderr,redirect_stdout
import io
import json
from pathlib import Path
import runpy
import shlex
import signal
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_park as park
import resource_runtime as rt
from resource_payload import PayloadUnavailable
import test_intake_snapshot_scale as scale


class GlobalStatus(unittest.TestCase):
    setUp_fixture=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport
    counted=scale.ScaleTests.counted

    def setUp(self):
        self.setUp_fixture()
        self.status=runpy.run_path(str(Path(__file__).resolve().parents[1]/"resource-status"))
        self.namespace=self.status["main"].__globals__
        self.now=time.time()
        with rt.Gate(wait=1):pass
        real=self.endpoint.call.side_effect
        self.native_timeouts=[]
        def call(args,*,timeout=None):
            if timeout is not None:
                self.assertEqual(args,["status","--json"])
                self.assertGreater(timeout,0)
                self.assertLessEqual(timeout,self.status["STATUS_OBSERVATION_SECONDS"])
                self.native_timeouts.append(timeout)
            return real(args)
        self.endpoint.call.side_effect=call

    def invoke(self,*,observe=None,monotonic=time.monotonic):
        out,err=io.StringIO(),io.StringIO()
        clock=SimpleNamespace(time=lambda:self.now,monotonic=monotonic,sleep=time.sleep)
        with patch.object(sys,"argv",["resource-status","--json"]), \
             patch.dict(self.namespace,{"time":clock,"observe":observe or self.status["observe"]}), \
             redirect_stdout(out),redirect_stderr(err):
            code=self.status["main"]()
        self.assertEqual(err.getvalue(),"")
        self.assertNotIn("synthetic-only",out.getvalue())
        self.assertNotIn(str(self.work),out.getvalue())
        return code,json.loads(out.getvalue())

    def assert_available_to_writer(self):
        self.assertIsNone(self.transport._dispatch_custody)
        with rt.Gate(wait=1):pass

    def assert_unavailable(self,**kwargs):
        code,data=self.invoke(**kwargs)
        self.assertEqual(code,1)
        self.assertEqual(data["jobs"],[])
        self.assertEqual(data["recovery"]["queue_observation"],"unavailable")
        self.assertEqual(data["warnings"],[{"code":"QUEUE_OBSERVATION_UNAVAILABLE"}])

    def mixed_active(self):
        self.seed(0,7)
        records=park.read()
        for i,row in enumerate(self.queue["tasks"].values()):
            stamp=row["created_at"]
            if i<4:row["status"]={"Running":{"enqueued_at":stamp,"start":stamp}}
            elif i==4:row["status"]={"Queued":{"enqueued_at":stamp}}
            else:
                ident=str(1000+i)
                row["status"]={"Stashed":{"enqueue_at":None}}
                park.save(ident,{**records[ident],"phase":"parked"})
        r=self.queue["tasks"]["1000"]
        self.put(rt.lease_path("v2-"+records["1000"]["token"]),{
            "task":"1000","created_at":r["created_at"],"phase":"running","supervisor":123,"pgid":456,
            "health_protocol":1,"supervisor_birth":"fixture","leader_birth":"fixture","time":self.now})
        waiting=self.state/"resource-waiting";waiting.mkdir(mode=0o700)
        self.put(waiting/(records["1001"]["token"]+".json"),{
            "task":"1001","created_at":self.queue["tasks"]["1001"]["created_at"],
            "token":records["1001"]["token"],"phase":"waiting","first_wait":self.now-10,"updated":self.now,
            "reason":"repository/worktree or working directory conflict"})
        path=waiting/(records["1006"]["token"]+".json")
        self.put(path,{"fixture":"deliberately unsafe mode"});path.chmod(0o644)
        # A genuine legacy parked native row survives a mixed status read
        # using the old command digest, not a protected receipt/permit.
        token="f"*32
        wire=shlex.join([str(rt.B/"resource-submit"),"v2-run","--class","unit","--token",token,
                         "--disk-mib","512","--min-free-gib","15","--parked","v2",
                         *rt.config_worker_args(),"--","/bin/true"])
        raw={**self.queue["tasks"]["1005"],"id":999,"command":wire,"original_command":wire,
             "label":"legacy native fixture"}
        self.queue["tasks"]["999"]=raw
        park.save("999",{"id":"999","version":2,"phase":"parked","authorized":True,"token":token,
                        "task_created_at":raw["created_at"],"created":max(r["created"] for r in records.values())+1.,
                        "fingerprint":ad.command_digest(raw),"request_id":None,"request_hash":None})
        rt.write_lease(self.index,park.registration_index(park._read_records()))

    def test_mixed_global_status_parity_and_bounded_scans_at_0_8_40_100_completed(self):
        self.mixed_active()
        legacy=self.transport.snapshot()
        expected=self.status["observe"](legacy,self.now)
        jobs={r["id"]:r for r in expected["jobs"]}
        self.assertEqual(jobs["1000"]["state"],"EXECUTING")
        self.assertEqual(jobs["1001"]["reason_code"],"REPOSITORY_CONFLICT")
        self.assertEqual(jobs["1004"]["blocking_job_ids"],["1000","1001","1002","1003"])
        self.assertEqual([jobs[i]["parked_age_rank"] for i in ("1005","1006","999")],[1,2,3])
        self.assertEqual(expected["warnings"],[{"id":"1006","code":"OBSERVATION_UNAVAILABLE"}])
        self.assertEqual(expected["recovery"]["state"],"NO_FENCE_OBSERVED")
        previous=0
        for count in (0,8,40,100):
            with self.subTest(completed=count):
                if count>previous:self.seed(previous+7,count+7)
                previous=count
                before=park.read(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)
                offset=len(self.native_timeouts)
                def classify(*args,**kw):
                    self.assert_available_to_writer()
                    return self.status["observe"](*args,**kw)
                with patch.object(self.transport,"authenticated_projection",side_effect=AssertionError("unscoped fingerprint")):
                    (code,result),scans,elapsed=self.counted(lambda:self.invoke(observe=classify))
                self.assertEqual((code,result),(0,expected))
                self.assertEqual(scans,{"manager":2,"generation":2})
                self.assertEqual(len(self.native_timeouts),offset+1)
                self.assertEqual((park.read(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)),before)

    def test_contention_fails_without_native_read_or_fallback(self):
        before=len(self.calls)
        with rt.Gate(wait=1),patch.object(self.transport,"snapshot",side_effect=AssertionError("raw fallback")):
            start=time.monotonic()
            self.assert_unavailable()
            self.assertLess(time.monotonic()-start,1.)
        self.assertEqual(len(self.calls),before)
        self.assert_available_to_writer()

    def test_total_timeout_releases_gate_and_restores_alarm(self):
        handler=signal.getsignal(signal.SIGALRM)
        read=self.endpoint.call.side_effect
        def stalled(args,*,timeout=None):
            self.assertGreater(timeout,0.)
            self.assertLessEqual(timeout,.08)
            time.sleep(1.)
            raise AssertionError("global observation budget did not interrupt")
        self.endpoint.call.side_effect=stalled
        releases=[]
        @contextmanager
        def checked_gate():
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
            with self.status["task_observation_gate"]() as gate:
                try:yield gate
                finally:
                    # Check while the old Gate still owns the lock, before
                    # its final identity recheck and close can run.
                    self.assertIsNotNone(gate.fd)
                    self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
                    self.assertIs(signal.getsignal(signal.SIGALRM),handler)
                    releases.append(1)
        with patch.dict(self.namespace,{"STATUS_OBSERVATION_SECONDS":.08,"task_observation_gate":checked_gate}), \
             patch.object(self.transport,"snapshot",side_effect=AssertionError("raw fallback")):
            start=time.monotonic()
            self.assert_unavailable()
            self.assertLess(time.monotonic()-start,.8)
        self.assertEqual(releases,[1])
        self.assertIs(signal.getsignal(signal.SIGALRM),handler)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
        self.assert_available_to_writer()
        self.endpoint.call.side_effect=read
        self.assertEqual(self.invoke()[0],0)

    def test_budget_rejects_expiry_in_acquisition_or_gate_teardown(self):
        for when in ("acquire","teardown"):
            with self.subTest(when=when):
                now=[time.monotonic()]
                handler=signal.getsignal(signal.SIGALRM)
                reads=self.endpoint.call.call_count
                @contextmanager
                def boundary_gate():
                    self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
                    self.assertIs(signal.getsignal(signal.SIGALRM),handler)
                    with self.status["task_observation_gate"]() as gate:
                        if when=="acquire":
                            now[0]+=self.status["STATUS_OBSERVATION_SECONDS"]
                        try:yield gate
                        finally:
                            self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
                            self.assertIs(signal.getsignal(signal.SIGALRM),handler)
                            if when=="teardown":
                                now[0]+=self.status["STATUS_OBSERVATION_SECONDS"]
                def classify(snapshot,now,**kwargs):
                    self.assertIsNone(snapshot,"expired result reached classification")
                    return self.status["observe"](snapshot,now,**kwargs)
                with patch.dict(self.namespace,{"task_observation_gate":boundary_gate}):
                    self.assert_unavailable(observe=classify,monotonic=lambda:now[0])
                self.assertEqual(self.endpoint.call.call_count-reads,int(when=="teardown"))
                self.assert_available_to_writer()

    def test_does_not_replace_an_existing_alarm_owner(self):
        previous=signal.getsignal(signal.SIGALRM)
        def existing(*_):raise AssertionError("unexpected existing alarm signal")
        signal.signal(signal.SIGALRM,existing)
        try:
            before=self.endpoint.call.call_count
            self.assert_unavailable()
            self.assertIs(signal.getsignal(signal.SIGALRM),existing)
            signal.setitimer(signal.ITIMER_REAL,10.)
            self.assert_unavailable()
            self.assertIs(signal.getsignal(signal.SIGALRM),existing)
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0],8.)
            self.assertEqual(self.endpoint.call.call_count,before)
        finally:
            signal.setitimer(signal.ITIMER_REAL,0)
            signal.signal(signal.SIGALRM,previous)
        self.assert_available_to_writer()

    def test_rotated_custody_metadata_drift_and_bad_native_hold(self):
        self.mixed_active()
        original=self.transport._snapshot_metadata_pin
        for kind in ("key","metadata"):
            with self.subTest(kind=kind):
                checks=[]
                def drift():
                    pinned=original()
                    checks.append(1)
                    if kind=="key" and len(checks)==2:self.provider.rotate()
                    return ("metadata drift",) if kind=="metadata" and len(checks)==2 else pinned
                with patch.object(self.transport,"_snapshot_metadata_pin",side_effect=drift):
                    self.assert_unavailable()
                self.assertEqual(len(checks),2)
                self.assert_available_to_writer()
        row=self.queue["tasks"]["1005"]
        original_command=row["original_command"]
        row["original_command"]="/synthetic/identity-changed"
        self.assert_unavailable()
        self.assert_available_to_writer()
        row["original_command"]=original_command
        self.assertEqual(self.invoke()[0],0)

    def test_fingerprint_rejects_mismatched_row_and_missing_map(self):
        self.mixed_active()
        with self.status["task_observation_gate"]() as gate:
            snapshot,digest=self.transport.capture_status(gate,time.monotonic()+4.)
        original=snapshot["tasks"]["1005"]
        self.assertEqual(digest(original),park.read()["1005"]["fingerprint"])
        self.assertEqual(digest(snapshot["tasks"]["999"]),ad.command_digest(self.queue["tasks"]["999"]))
        self.assertIsNone(self.transport.permit)
        with self.assertRaises(PayloadUnavailable):digest(dict(original))
        original["created_at"]="synthetic changed birth"
        with self.assertRaises(PayloadUnavailable):digest(original)
        snapshot_impl=self.transport._scoped_snapshot
        def missing(raw,*,evidence):
            captured=snapshot_impl(raw,evidence=evidence)
            evidence["rows"].pop("1005")
            return captured
        with patch.object(self.transport,"_scoped_snapshot",side_effect=missing):
            self.assert_unavailable()
        self.assert_available_to_writer()


if __name__=="__main__":
    unittest.main()
