"""Synthetic protected telemetry and disposable SQLite only."""
from contextlib import closing
from dataclasses import replace
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import sqlite3
import sys
import time
import unittest
from unittest.mock import Mock, patch
import resource_admission as ad
import resource_delivery as delivery
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedAttempt,ManagedBinding,PrivateRecords,PayloadUnavailable
import test_intake_snapshot_scale as scale

class TelemetrySnapshot(unittest.TestCase):
    setUp_fixture=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport
    counted=scale.ScaleTests.counted
    def setUp(self):
        self.setUp_fixture()
        self.telemetry=runpy.run_path(str(Path(__file__).resolve().parents[1]/"resource-telemetry"))
        self.ns=self.telemetry["sample"].__globals__
        self.root=self.state/"metrics"
        previous=os.umask(0o077);self.addCleanup(os.umask,previous)
        with rt.Gate(wait=1):pass
        actual=self.endpoint.call.side_effect
        def endpoint(args,*,timeout=None):
            if timeout is not None:
                self.assertEqual(args,["status","--json"]);self.assertGreater(timeout,0);self.assertLessEqual(timeout,4)
            return actual(args)
        self.endpoint.call.side_effect=endpoint
        host=Mock()
        host.process_rows.return_value={};host.pressure.return_value=1
        host.disk_free_bytes.return_value=30*2**30;host.memory_bytes.return_value=16*2**30
        host.swap_mib.return_value=0;host.load_averages.return_value=(1.,1.,1.)
        def probe(**kwargs):
            self.assertIsNone(self.transport._dispatch_custody)
            with rt.Gate(wait=1):pass
            return {}
        host.process_rows.side_effect=probe
        self.host=host
        p=patch.dict(self.ns,{"HOST":host,"S":self.state});p.start();self.addCleanup(p.stop)
    def read_rows(self):
        with closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
            return tuple(c.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall() for name in ("host","jobs","samples"))
    def baseline(self):
        self.seed(0,2)
        row=self.queue["tasks"]["1000"];stamp=row["created_at"]
        row["status"]={"Running":{"enqueued_at":stamp,"start":stamp}}
        self.queue["tasks"]["1001"]["status"]={"Queued":{"enqueued_at":self.queue["tasks"]["1001"]["created_at"]}}
        # Genuine old/raw native stanza; legacy digest must remain byte-for-byte.
        wire=shlex.join([str(rt.B/"resource-submit"),"v2-run","--class","unit","--token","f"*32,
                          "--disk-mib","512","--min-free-gib","15",*rt.config_worker_args(),"--","/bin/true"])
        self.queue["tasks"]["9"]={**row,"id":9,"command":wire,"original_command":wire,"label":"fixture legacy",
                                     "status":{"Queued":{"enqueued_at":stamp}}}
        # Genuine protected parallel row, authenticated through existing custody.
        t=self.transport;lane=t.lane();token="e"*32
        payload=replace(self.payload,route_options=(b"fixture reason",b"128",b"1000",stamp.encode()))
        floor=float(ad.THRESHOLDS.extra_unit_reserve_gib)
        approval=t.approval_context("parallel","parallel",0,floor,"opportunistic","","","d"*64,"e"*64)
        ctx=lane.context(b"fixture-parallel",payload,rt.CONFIG.identity_digest,t.policy_digest(),
                         approval_context=approval,route="parallel",kind="parallel",disk=0,floor=floor,group="opportunistic",
                         primary_binding="d"*64,child_binding="e"*64)
        manager=PrivateRecords(self.state)
        name="resource-payload-token-"+token+".json"
        with manager._directory() as fd:manager._publish_record(fd,name,lane._encode_record(name,t.manager_proof(lane,ctx,token)))
        lane.reserve(ctx,token)
        native=ManagedBinding(self.scope.deployment,token,"8",datetime.now().astimezone().isoformat(),self.endpoint.config_digest)
        lane.bind_stashed(ManagedAttempt(native,ctx),payload)
        wire=shlex.join(t.wire(token,ctx))
        self.queue["tasks"]["8"]={"id":8,"command":wire,"original_command":wire,"path":str(self.endpoint.cwd),
                                 "label":delivery.NATIVE_LABEL,"group":"opportunistic","created_at":native.created_at,
                                 "status":{"Running":{"start":native.created_at}}}
        self.fresh_transport()
    def test_mixed_sample_0_8_40_100_scans_and_digest_parity(self):
        self.baseline()
        old=self.transport.snapshot()
        expected={i:self.telemetry["managed"](r) for i,r in old["tasks"].items()}
        previous=0
        for n in (0,8,40,100):
            if n>previous:self.seed(previous+2,n+2)
            previous=n
            snapshot=json.dumps(self.queue,sort_keys=True)
            with patch.object(self.transport,"authenticated_projection",side_effect=AssertionError("unscoped per-row authentication")):
                _,counts,_=self.counted(lambda:self.telemetry["sample"](self.root))
            self.assertEqual(counts,{"manager":2,"generation":2})
            rows=self.read_rows()[1]
            self.assertEqual(len(rows),n+4)
            for row in rows:
                expected_info=expected.get(row[1],expected["1000"])
                self.assertEqual((row[3],row[4],row[5]),(expected_info[0],*expected_info[2:]))
            self.assertEqual(self.read_rows()[2],[])
            self.assertEqual(json.dumps(self.queue,sort_keys=True),snapshot)
            self.assertIsNone(self.transport._dispatch_custody);self.assertIsNone(self.transport.permit)
        with closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
            contents=" ".join(c.iterdump())
            self.assertNotIn("password=synthetic-only",contents);self.assertNotIn(str(self.work),contents)
            self.assertNotIn("fixture legacy",contents);self.assertNotIn("fixture reason",contents)
    def test_drift_contention_and_restart_preserve_previous_sample(self):
        self.seed(0,2);self.telemetry["sample"](self.root)
        before=self.read_rows()
        with rt.Gate(wait=1),self.assertRaises(rt.Deferred):self.telemetry["sample"](self.root)
        self.assertEqual(self.read_rows(),before)
        original=self.transport._snapshot_metadata_pin
        calls=[]
        def drift():
            pin=original();calls.append(1)
            if len(calls)==2:self.provider.rotate()
            return pin
        with patch.object(self.transport,"_snapshot_metadata_pin",side_effect=drift),self.assertRaises(PayloadUnavailable):self.telemetry["sample"](self.root)
        self.assertEqual(self.read_rows(),before)
        self.fresh_transport()
        with rt.Gate(wait=1):pass
        self.telemetry["sample"](self.root)
        self.assertEqual(len(self.read_rows()[0]),2)
        self.assertEqual([row[:6] for row in self.read_rows()[1]],[row[:6] for row in before[1]])
    def test_atomic_prune_missing_and_insert_rollback(self):
        self.seed(0,1);self.queue["tasks"]["1000"]["status"]={"Running":{"start":self.queue["tasks"]["1000"]["created_at"]}}
        self.telemetry["sample"](self.root)
        db=self.root/"metrics.sqlite3"
        with closing(sqlite3.connect(db)) as c:
            with c:
                c.execute("INSERT INTO host SELECT ts-15*86400,free_bytes,mem_bytes,pressure,swap_mib,load1,load5,running,queued FROM host")
                c.execute("CREATE TRIGGER synthetic_fail BEFORE INSERT ON host WHEN NEW.ts>0 BEGIN SELECT RAISE(ABORT,'fixture'); END")
        before=self.read_rows()
        self.queue["tasks"]["1000"]["status"]={"Done":{}}
        with self.assertRaises(sqlite3.Error):self.telemetry["sample"](self.root)
        self.assertEqual(self.read_rows(),before)
        with rt.Gate(wait=1):pass
        with closing(sqlite3.connect(db)) as c:
            with c:c.execute("DROP TRIGGER synthetic_fail")
        self.telemetry["sample"](self.root)
        self.assertEqual(len(self.read_rows()[0]),2)
        self.assertEqual(self.read_rows()[1][0][6],"Done")
    def test_queue_return_contains_only_sanitized_facts_and_refuses_missing_proof(self):
        self.baseline()
        facts=self.telemetry["queue_sample"](time.monotonic()+20.)
        text=repr(facts)
        self.assertNotIn("password=synthetic-only",text);self.assertNotIn(str(self.work),text)
        self.assertNotIn("fixture reason",text);self.assertNotIn("fixture legacy",text)
        self.assertIsNone(self.transport._dispatch_custody);self.assertIsNone(self.transport.permit)
        original=self.transport._scoped_snapshot
        def incomplete(*args,**kwargs):
            rows=original(*args,**kwargs)
            kwargs["evidence"]["metrics"].pop("1000")
            return rows
        with patch.object(self.transport,"_scoped_snapshot",side_effect=incomplete),self.assertRaises(PayloadUnavailable):
            self.telemetry["queue_sample"](time.monotonic()+20.)
        with rt.Gate(wait=1):pass
    def test_database_contention_releases_shared_gate_and_preserves_rows(self):
        self.seed(0,1);self.telemetry["sample"](self.root)
        before=self.read_rows();db=self.root/"metrics.sqlite3"
        with closing(sqlite3.connect(db)) as c:
            c.execute("BEGIN EXCLUSIVE")
            with self.assertRaises(sqlite3.Error):self.telemetry["sample"](self.root)
            with rt.Gate(wait=1):pass
            c.rollback()
        self.assertEqual(before,self.read_rows())
    def test_capacity_eviction_rollback(self):
        self.seed(0,1);self.telemetry["sample"](self.root)
        before=self.read_rows()
        with closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
            with c:c.execute("CREATE TRIGGER test_fail BEFORE INSERT ON host BEGIN SELECT RAISE(ABORT,'fixture'); END")
            pages=c.execute("PRAGMA page_count").fetchone()[0]
            self.assertGreater(pages-c.execute("PRAGMA freelist_count").fetchone()[0],.8*pages)
            c.execute("PRAGMA max_page_count="+str(pages))
            statements=[]
            c.set_trace_callback(statements.append)
            facts=self.telemetry["queue_sample"](time.monotonic()+20.)
            batch=self.telemetry["prepare"](facts,{},(1,1,1,0,1,1),time.time(),self.state)
            with self.assertRaises(sqlite3.Error):
                self.telemetry["write_sample"](c,batch,deadline=time.monotonic()+20.)
            self.assertTrue(any("ORDER BY ts LIMIT 5000" in sql for sql in statements))
        self.assertEqual(before,self.read_rows())

    def test_changed_native_second_sample_leaves_database_untouched(self):
        self.seed(0,1);self.telemetry["sample"](self.root)
        previous=self.read_rows()
        native=self.endpoint.call.side_effect;calls=[]
        def drift(args,*,timeout=None):
            calls.append(1)
            if len(calls)==2:self.queue["tasks"]["1000"]["status"]={"Queued":{"enqueued_at":self.queue["tasks"]["1000"]["created_at"]}}
            return native(args,timeout=timeout)
        with patch.object(self.endpoint.call,"side_effect",drift),self.assertRaises(PayloadUnavailable):
            self.telemetry["sample"](self.root)
        self.assertEqual(len(calls),2);self.assertEqual(previous,self.read_rows())
        with rt.Gate(wait=1):pass
    def test_host_budget_failure_does_not_touch_prior_sample(self):
        from types import SimpleNamespace
        self.seed(0,1);self.telemetry["sample"](self.root)
        previous=self.read_rows()
        fake=[time.monotonic()]
        def expire(**kwargs):
            fake[0]+=21.
            return {}
        clock=SimpleNamespace(time=time.time,monotonic=lambda:fake[0])
        with patch.dict(self.ns,{"time":clock}),patch.object(self.host.process_rows,"side_effect",expire),self.assertRaises(rt.Deferred):
            self.telemetry["sample"](self.root)
        self.assertEqual(previous,self.read_rows())
    def test_activation_deadline_precedes_sample_and_preserves_data(self):
        from types import SimpleNamespace
        self.seed(0,1);self.telemetry["sample"](self.root)
        previous=self.read_rows()
        now=[time.monotonic()]
        def delayed_activation():now[0]+=21.
        clock=SimpleNamespace(time=time.time,monotonic=lambda:now[0])
        with patch.dict(self.ns,{"time":clock}),patch.object(rt,"activate_protected_fixture_observer",side_effect=delayed_activation), \
             patch.object(sys,"argv",["resource-telemetry","collect","--root",str(self.root)]), \
             self.assertRaises(rt.Deferred):
            self.telemetry["main"]()
        self.assertEqual(previous,self.read_rows())
    def test_sqlite_setup_deadline_preserves_all_tables(self):
        from types import SimpleNamespace
        self.seed(0,1);self.telemetry["sample"](self.root)
        previous=self.read_rows()
        now=[time.monotonic()];seen=[]
        def trace(sql):
            if sql.strip().startswith("CREATE INDEX IF NOT EXISTS"):
                now[0]+=21.;seen.append(1)
        class SlowSetup(sqlite3.Connection):
            def __init__(self,*args,**kwargs):
                super().__init__(*args,**kwargs);self.set_trace_callback(trace)
        connect=sqlite3.connect
        clock=SimpleNamespace(time=time.time,monotonic=lambda:now[0])
        with patch.dict(self.ns,{"time":clock}),patch.object(sqlite3,"connect",side_effect=lambda *a,**kw:connect(*a,factory=SlowSetup,**kw)), \
             self.assertRaises((rt.Deferred,sqlite3.Error)):
            self.telemetry["sample"](self.root)
        self.assertEqual(seen,[1]);self.assertEqual(previous,self.read_rows())
        with rt.Gate(wait=1):pass
    def test_sql_vm_expiry_rolls_back_at_host_jobs_and_samples_boundaries(self):
        from types import SimpleNamespace
        self.seed(0,1);self.telemetry["sample"](self.root)
        previous=self.read_rows()
        facts=self.telemetry["queue_sample"](time.monotonic()+20.)
        batch=self.telemetry["prepare"](facts,{},(1,1,1,0,1,1),time.time(),self.state)
        cutoff,host,jobs,samples=batch
        samples=[(host[0],jobs[0][0],1024,1.,1)]
        for table,operation in (("host","INSERT"),("jobs","UPDATE"),("samples","INSERT")):
            with self.subTest(table=table),closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
                witness=[]
                now=[time.monotonic()]
                with c:
                    c.execute("CREATE TRIGGER vm_fixture AFTER "+operation+" ON "+table+
                              " BEGIN SELECT (WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<2000) SELECT sum(x) FROM seq); END")
                def trace(sql):
                    if sql.strip().startswith("INSERT "+("INTO jobs" if table=="jobs" else "OR REPLACE INTO "+table)):
                        now[0]+=21.;witness.append(table)
                c.set_trace_callback(trace)
                clock=SimpleNamespace(time=time.time,monotonic=lambda:now[0])
                with patch.dict(self.ns,{"time":clock}),self.assertRaisesRegex(sqlite3.OperationalError,"interrupted"):
                    self.telemetry["write_sample"](c,(cutoff,host,jobs,samples),deadline=now[0]+20.)
                self.assertTrue(witness)
                self.assertFalse(c.in_transaction)
                c.set_trace_callback(None)
                # Expired clock remains, but previous progress handler was
                # removed before rollback; a long read must still succeed.
                self.assertEqual(c.execute("WITH RECURSIVE seq(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM seq WHERE x<2000) SELECT count(*) FROM seq").fetchone()[0],2000)
                with c:c.execute("DROP TRIGGER vm_fixture")
                self.assertEqual(previous,self.read_rows())
                with rt.Gate(wait=1):pass
    def test_running_parallel_and_unit_resource_samples_match_existing_measure(self):
        self.baseline()
        old=self.transport.snapshot();processes={}
        for i,supervisor,leader,child,lease_name in (("1000",50,51,52,"resource-v2-"+"%032x"%1+"-lease.json"),
                 ("8",60,61,62,"resource-extra-lease.json")):
            birth=old["tasks"][i]["created_at"]
            lease_time=time.time()-4.
            self.put(self.state/lease_name,{"task":i,"created_at":birth,"phase":"running","supervisor":supervisor,
                "supervisor_birth":"supervisor birth","pgid":leader,"leader_birth":"leader birth",
                "known":{},"observed":{},"time":lease_time})
            processes[supervisor]=(1,supervisor,10,1.,"R","supervisor birth")
            processes[leader]=(supervisor,leader,100,2.5,"R","leader birth")
            processes[child]=(leader,leader,200,3.5,"R","child birth")
        expected={}
        for i in ("1000","8"):
            row=old["tasks"][i];info=self.telemetry["managed"](row)
            expected[i]=self.telemetry["measure"](row,i,info,processes,self.state)
        def observed(**kwargs):
            self.assertIsNone(self.transport._dispatch_custody)
            with rt.Gate(wait=1):pass
            return processes
        with patch.object(self.host.process_rows,"side_effect",observed):
            self.telemetry["sample"](self.root)
        with closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
            values=c.execute("SELECT j.task_id,s.rss_bytes,s.cpu_pct,s.processes,j.payload_first FROM jobs j JOIN samples s ON j.key=s.key").fetchall()
        self.assertEqual({row[0]:row[1:] for row in values},expected)
        self.assertEqual(len(values),2)

    def test_age_boundary_and_missing_or_corrupt(self):
        age=self.telemetry["freshness"]
        self.assertEqual(age({"ts":10.},100.)["sample_state"],"current")
        self.assertEqual(age({"ts":10.},100.1)["sample_state"],"stale")
        for latest in (None,{"ts":"invalid"},{"ts":101.}):
            self.assertEqual(age(latest,100.)["sample_state"],"unknown")

if __name__=="__main__":unittest.main()
