"""Synthetic C2 proposed contract tests, no native daemon or installed state."""
import hashlib
import os
import tempfile
from types import SimpleNamespace
from dataclasses import asdict
import runpy
import sqlite3
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import resource_history_projection as c

NOW=20000*c.DAY+1000

def fact(i,ended=NOW,*,reg=None,result="Success",code=None):
    return c.Fact(str(i),hashlib.sha256(str(i).encode()).hexdigest(),
                  ended-100,"unit","a"*64,"b"*64,ended-90,ended-50,
                  ended,result,code,reg)

def add(summary,buckets,f,now=NOW):
    # Simulate exactly one C1 transition writing the proposed changed bucket;
    # do not load old/unrelated buckets into writer. Nothing touches disk.
    needed=next((d for d in summary.days if d.day==int(f.ended//c.DAY) and d.max_end>=now-c.RETENTION),None)
    new,updated=c.append_terminal(summary,f,now,target_rows=buckets[needed.day] if needed and f.ended>=now-c.RETENTION else None)
    if updated:
        day,rows=updated;buckets[day]=rows
    return new

class C2Projection(unittest.TestCase):
    def test_top8_exact_zero_seven_eight_numeric_tie_and_older_pending(self):
        all_orders=[(i,str(i)) for i in range(1,10001)]
        orders=[(t,int(i)) for t,i in all_orders]+[(10001,2),(10001,10),(10001,20)]
        summary=c.bootstrap(NOW,dispatched_orders=orders)
        for pending in ((10002,1),(10001,10),(9998,9998),(9996,9996),(9993,9993),(1,1),(10001,2)):
            for hot in (0,1,6,8):
                with self.subTest(pending=pending,hot=hot):
                    self.assertEqual(c.younger_count(summary.latest,pending,hot),
                                     min(8,hot+sum(p>pending for p in orders)))
        self.assertEqual(len(summary.latest),8)

    def test_old_terminal_order_survives_expiration_and_nonkeyed_not_counted(self):
        s=c.bootstrap(NOW); b={}
        s=add(s,b,fact(1,NOW-c.RETENTION-1,reg=10))
        s=add(s,b,fact(2,reg=20))
        s=add(s,b,fact(3))
        self.assertEqual(s.latest,((10,1),(20,2)))
        self.assertEqual(c.wanted_days(s,NOW), (int(NOW//c.DAY),))
        future=NOW+c.RETENTION+1
        s=add(s,b,fact(4,future,reg=30),future)
        self.assertEqual(s.latest,((10,1),(20,2),(30,4)))
        self.assertEqual(s.omitted_max,NOW)
        self.assertEqual(c.wanted_days(s,future),(int(future//c.DAY),))
        with self.assertRaises(c.Held):c.wanted_days(s,NOW)

    def test_inclusive_cutoff_utc_midnight_and_max15_buckets(self):
        s=c.bootstrap(NOW);b={}
        for k in range(15):
            ended=(int(NOW//c.DAY)-k)*c.DAY+1000
            s=add(s,b,fact(k+1,ended))
        s=add(s,b,fact(16,NOW-c.RETENTION-1))
        self.assertEqual(len(s.days),15)
        wanted=c.wanted_days(s,NOW)
        self.assertEqual(len(c.telemetry_jobs(s,NOW,{d:b[d] for d in wanted})),15)
        self.assertEqual(len(c.wanted_days(s,NOW+1)),14)
        self.assertEqual(s.omitted_max,NOW-c.RETENTION-1)
        with self.assertRaises(c.Held):c.wanted_days(s,NOW-1)

    def test_partial_cutoff_day_retains_exact_append_and_filters_read(self):
        before=NOW-100
        cutoff=NOW-c.RETENTION
        first=fact(1,cutoff-50)
        second=fact(2,cutoff+25)
        third=fact(3,cutoff+50)
        s=c.bootstrap(before)
        b={}
        s=add(s,b,first,before)
        s=add(s,b,second,before)
        day=int(cutoff//c.DAY)
        self.assertEqual(s.days[0].count,2)
        self.assertEqual(s.omitted_max,None)
        s=add(s,b,third,NOW)
        self.assertEqual(s.days[0].day,day)
        self.assertEqual(s.days[0].count,3)
        self.assertEqual(s.omitted_max,None)
        self.assertEqual({r[1] for r in c.telemetry_jobs(s,NOW,{day:b[day]})},{"2","3"})
        # Later all three expire; whole day descriptor drops with exact max.
        later=NOW+51
        s=add(s,b,fact(4,later),later)
        self.assertNotIn(day,c.wanted_days(s,later))
        self.assertEqual(s.omitted_max,cutoff+50)

    def test_bucket_missing_tamper_duplicate_identity_and_hot_overlap_hold(self):
        s=c.bootstrap(NOW); b={}
        f=fact(1)
        s=add(s,b,f)
        day,wanted=int(NOW//c.DAY),c.wanted_days(s,NOW)
        self.assertEqual(wanted,(day,))
        for bad in ({},{day:(replace(f,result="Killed"),)}, {day:(f,f)}, {day:(f,),day+1:(f,)}):
            with self.subTest(case=len(bad)),self.assertRaises(c.Held):c.telemetry_jobs(s,NOW,bad)
        for duplicate in (f,replace(f,key="c"*64),replace(f,task_id="2")):
            with self.assertRaises(c.Held):c.append_terminal(s,duplicate,NOW,target_rows=b[day])
        row=c.telemetry_jobs(s,NOW,b)[0]
        with self.assertRaises(c.Held):c.telemetry_jobs(s,NOW,b,(row,))
        with self.assertRaises(c.Held):c.telemetry_jobs(s,NOW,b,(replace_tuple(row,0,"c"*64),))
        s2=add(s,b,fact(2,NOW-c.DAY)); old_day=int((NOW-c.DAY)//c.DAY)
        # Cross-day duplicate identity is precluded by prior HOT transition
        # authority; reader still refuses inconsistent authenticated buckets.
        dup=fact(1,NOW-c.DAY)
        rows=(dup,)
        bad=replace(s2,days=(c.rows_for_day(old_day,rows),s2.days[-1]))
        with self.assertRaises(c.Held):c.telemetry_jobs(bad,NOW,{old_day:rows,day:(f,)})

    def test_capacity_and_invalid_times_fail_before_transition(self):
        s=c.bootstrap(NOW);b={};s=add(s,b,fact(1))
        before=(s,dict(b));day=int(NOW//c.DAY)
        for cap in ("BUCKET_ROWS","BUCKET_BYTES"):
            with patch.object(c,cap,1),self.assertRaises(c.Held):
                c.append_terminal(s,fact(2),NOW,target_rows=b[day])
            self.assertEqual((s,b),before)
        for time in (float("nan"),float("inf"),True,-1,10**999):
            with self.assertRaises(c.Held):c.wanted_days(s,time)

    def test_inventory_receipt_wrapper_result_is_not_payload_code(self):
        birth=datetime.fromtimestamp(NOW-100,timezone.utc).isoformat()
        key=c.job_key("1",birth)
        binding={"task_id":"1","created_at":birth}
        info=("unit","not persisted","a"*64,"b"*64)
        receipt={"epoch":"protected","task_id":"1","native_state":"Done","wrapper_result":"Failed",
                 "wrapper_code":75,"payload_state":"EXIT_OBSERVED","payload_exit_code":0,
                 "cleanup_fence":"NO_FENCE_OBSERVED"}
        row=("1",birth,NOW-100,key,info,("Done",NOW-80,NOW-50,NOW,"Failed",75))
        f=c.from_verified_inventory(row,binding,receipt,proof_kind="STARTED_EXIT",registry_created=20)
        self.assertEqual((f.result,f.exit_code,f.key),("Failed",75,key))
        self.assertNotIn("not persisted",repr(f))
        for malformed in (dict(receipt,cleanup_fence="HOLD"),dict(receipt,payload_state="UNKNOWN"),
                          dict(receipt,wrapper_code=0),dict(receipt,task_id="2")):
            with self.assertRaises(c.Held):c.from_verified_inventory(row,binding,malformed,proof_kind="STARTED_EXIT")
        no_start=dict(receipt,wrapper_result="DependencyFailed",wrapper_code=None,
                      payload_state="UNKNOWN",payload_exit_code=None)
        row2=(*row[:5],("Done",NOW-80,NOW-10,NOW,"DependencyFailed",None))
        f2=c.from_verified_inventory(row2,binding,no_start,proof_kind="VERIFIED_NO_START")
        self.assertIsNone(f2.started);self.assertEqual(f2.reported_start,NOW-10)
        self.assertEqual(c.fact_fields(f2)["reported_start"],NOW-10)
        self.assertNotIn("reported_start",c.fact_fields(f))
        s=c.bootstrap(NOW);b={};s=add(s,b,f2)
        self.assertEqual(c.telemetry_jobs(s,NOW,b)[0][8],NOW-10)
        with self.assertRaises(c.Held):
            c.from_verified_inventory((*row2[:5],("Done",NOW-80,None,NOW,"DependencyFailed",None)),
                binding,no_start,proof_kind="VERIFIED_NO_START")
        no_spawn=dict(no_start,wrapper_result="FailedToSpawn")
        row3=(*row[:5],("Done",NOW-80,NOW-10,NOW,"Other",None))
        self.assertEqual(c.from_verified_inventory(row3,binding,no_spawn,proof_kind="VERIFIED_NO_START").result,"Other")
        for proof in ("ABORTED","STARTED_EXIT","UNKNOWN"):
            with self.assertRaises(c.Held):c.from_verified_inventory(row2,binding,no_start,proof_kind=proof)

    def test_strict_receipt_shape_boolean_and_signed_int32_bounds(self):
        birth=datetime.fromtimestamp(NOW-100,timezone.utc).isoformat()
        binding={"task_id":"1","created_at":birth}
        info=("unit","not persisted","a"*64,"b"*64)
        receipt={"epoch":"protected","task_id":"1","native_state":"Done","wrapper_result":"Failed",
                 "wrapper_code":1,"payload_state":"EXIT_OBSERVED","payload_exit_code":1,
                 "cleanup_fence":"NO_FENCE_OBSERVED"}
        row=("1",birth,NOW-100,c.job_key("1",birth),info,("Done",NOW-80,NOW-50,NOW,"Failed",1))
        for bad in (dict(receipt,wrapper_code=True),dict(receipt,payload_exit_code=True),
                    dict(receipt,payload_exit_code=2**31),dict(receipt,payload_exit_code=-2**31-1),
                    dict(receipt,extra=False),{k:v for k,v in receipt.items() if k!="wrapper_code"}):
            with self.assertRaises(c.Held):c.from_verified_inventory(row,binding,bad,proof_kind="STARTED_EXIT")
        for valid in (-2**31,2**31-1):
            r=dict(receipt,wrapper_code=valid,payload_exit_code=valid)
            f=c.from_verified_inventory((*row[:5],(*row[5][:-1],valid)),binding,r,proof_kind="STARTED_EXIT")
            self.assertEqual(f.exit_code,valid)
        for invalid in (-2**31-1,2**31):
            r=dict(receipt,wrapper_code=invalid)
            with self.assertRaises(c.Held):c.from_verified_inventory((*row[:5],(*row[5][:-1],invalid)),binding,r,proof_kind="STARTED_EXIT")
        no_start=dict(receipt,wrapper_result="FailedToSpawn",wrapper_code=None,payload_state="UNKNOWN",payload_exit_code=None)
        row2=(*row[:5],("Done",NOW-80,NOW-10,NOW,"Other",None))
        for bad in (dict(no_start,wrapper_code=0),dict(no_start,wrapper_code=False),
                    dict(no_start,payload_exit_code=0),dict(no_start,payload_exit_code=False)):
            with self.assertRaises(c.Held):c.from_verified_inventory(row2,binding,bad,proof_kind="VERIFIED_NO_START")
        self.assertEqual(c.from_verified_inventory(row2,binding,no_start,proof_kind="VERIFIED_NO_START").result,"Other")

    def test_immutable_store_readback_exact_and_sqlite_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            h=SimpleNamespace(root=Path(folder).resolve())
            store=h.root/"projection";store.mkdir(mode=0o700)
            base=c.serialized(c.bootstrap(NOW))
            def prepare(root,f,now=NOW):
                return c.prepare_append(h,root,{"proof_kind":"STARTED_EXIT","telemetry":asdict(f)},now)
            p=prepare(base,fact(1,reg=10));self.assertFalse(list(store.iterdir()))
            with self.assertRaises(c.Held):c.publish(p,lambda:False)
            c.publish(p,lambda:True);self.assertTrue(c.verify(p,p.projection_after))
            first=next(store.iterdir());original=first.read_bytes()
            with self.assertRaises(c.Held):c.publish(p,lambda:True)
            q=prepare(p.projection_after,fact(2,reg=20))
            c.publish(q,lambda:True);self.assertTrue(c.verify(q,q.projection_after))
            self.assertEqual(first.read_bytes(),original)
            self.assertEqual(len(list(store.iterdir())),2)
            observed=c.merge_inventory(h,q.projection_after,NOW,(0,0,[]))
            self.assertEqual([r[0] for r in observed[2]],["1","2"])
            telemetry=runpy.run_path(str(Path(__file__).resolve().parent/"resource-telemetry"))
            prepared=telemetry["prepare"](observed,{},(123,456,1,0,1.,1.),NOW,None)
            self.assertEqual(tuple(prepared[2]),c.read_facts(h,q.projection_after,NOW))
            with self.assertRaises(c.Held):
                c.merge_inventory(h,q.projection_after,NOW,(0,0,[observed[2][0]]))
            with patch.object(c,"BUCKET_ROWS",2),self.assertRaises(c.Held):prepare(q.projection_after,fact(3))
            self.assertEqual(len(list(store.iterdir())),2)
            current=store/c._name(q.bucket);current.write_bytes(b"damaged")
            with self.assertRaises(c.Held):c.read_facts(h,q.projection_after,NOW)
            self.assertEqual(c.read_facts(h,q.projection_after,NOW+c.RETENTION+1),())

    def test_postcommit_reclaim_many_rewrites_and_whole_day_expiry(self):
        with tempfile.TemporaryDirectory() as folder:
            h=SimpleNamespace(root=Path(folder).resolve())
            store=h.root/"projection";store.mkdir(mode=0o700)
            unknown=store/"unrelated-artifact";unknown.write_text("keep")
            root=c.serialized(c.bootstrap(NOW))
            def append(f,now):
                nonlocal root
                p=c.prepare_append(h,root,{"proof_kind":"STARTED_EXIT","telemetry":asdict(f)},now)
                c.publish(p,lambda:True)
                self.assertTrue(c.reclaim_obsolete(p,p.projection_after,lambda:True))
                root=p.projection_after
            for i in range(1,101):
                append(fact(i,reg=i+10),NOW)
                self.assertEqual(len(list(store.glob("bucket-*.json"))),1)
            next_day=NOW+c.DAY
            append(fact(101,next_day,reg=111),next_day)
            self.assertEqual(len(list(store.glob("bucket-*.json"))),2)
            # Whole-day exact cutoff is inclusive: keep old buckets at equality.
            append(fact(102,NOW+c.RETENTION,reg=112),NOW+c.RETENTION)
            self.assertEqual(len(list(store.glob("bucket-*.json"))),3)
            append(fact(103,NOW+c.RETENTION+1,reg=113),NOW+c.RETENTION+1)
            self.assertEqual(len(list(store.glob("bucket-*.json"))),2)
            self.assertEqual(unknown.read_text(),"keep")
            self.assertEqual(len(c.read_facts(h,root,NOW+c.RETENTION+1)),3)
            # An expired-only append may drop all previous days without
            # creating any replacement file; latest-eight still advances.
            later=NOW+3*c.RETENTION
            append(fact(104,NOW,reg=114),later)
            self.assertEqual(list(store.iterdir()),[unknown])
            self.assertEqual(root["latest"][-1],[114,104])

    def test_reclaim_refuses_wrong_root_symlinks_tamper_and_uncertain_fsync(self):
        for fault in ("authority","wrong-root","symlink","hardlink","tamper","fsync","missing"):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory() as folder:
                h=SimpleNamespace(root=Path(folder).resolve())
                store=h.root/"projection";store.mkdir(mode=0o700)
                def prepare(root,i):
                    return c.prepare_append(h,root,{"proof_kind":"STARTED_EXIT","telemetry":asdict(fact(i,reg=i+10))},NOW)
                p=prepare(c.serialized(c.bootstrap(NOW)),1);c.publish(p,lambda:True)
                q=prepare(p.projection_after,2);c.publish(q,lambda:True)
                old=store/c._name(p.bucket);new=store/c._name(q.bucket)
                original=new.read_bytes();other=h.root/"untouched"
                other.write_bytes(old.read_bytes());other.chmod(0o600)
                if fault=="symlink":old.unlink();old.symlink_to(other)
                elif fault=="hardlink":old.unlink();os.link(other,old)
                elif fault=="tamper":old.write_bytes(b"bad")
                elif fault=="missing":old.unlink()
                expected=p.projection_after if fault=="wrong-root" else q.projection_after
                check=lambda:fault!="authority"
                with (patch.object(c.os,"fsync",side_effect=OSError("fixture failure")) if fault=="fsync" else patch.object(c,"MAX_DAYS",15)):
                    with self.assertRaises(c.hi.HistoryHeld):
                        c.reclaim_obsolete(q,expected,check)
                self.assertEqual(new.read_bytes(),original)
                self.assertTrue(other.is_file())
                if fault in ("authority","wrong-root","symlink","hardlink","tamper"):
                    self.assertTrue(old.exists())
                # No implicit retry based on absence after an uncertain sync.
                if fault in ("fsync","missing"):
                    with self.assertRaises(c.hi.HistoryHeld):
                        c.reclaim_obsolete(q,q.projection_after,lambda:True)
                self.assertEqual(c.read_facts(h,q.projection_after,NOW)[-1][6],"Done")

    def test_scoped_snapshot_keeps_latest_outside_native_row_evidence(self):
        import contextlib
        import resource_delivery as delivery
        from unittest.mock import Mock
        t=object.__new__(delivery.NativeDelivery)
        t.history_runtime=object()
        root={"runtime":{"pair_count":1,"native_count":1,"cold":{},"hot":{},"policy":"",
                         "endpoint_config":"","pending_token":None,"raw":{},"raw_pending":None,
                         "cold_registry_max_created":None,"retirement":None,"projection":
                         c.serialized(c.bootstrap(NOW,dispatched_orders=((10,9),))),"removed_count":1,"aborted_count":0}}
        t._snapshot_metadata_pin=lambda:((None,["owned"]),(None,[]),(None,[]))
        t._reconfirm_dispatch=lambda:None
        t._dispatch_custody=SimpleNamespace(witness=lambda:"custody")
        def indexed_generation(*,project_first):
            self.assertIs(project_first,True)
            return contextlib.nullcontext()
        lane=SimpleNamespace(snapshot_generation=indexed_generation,_current=lambda:None)
        t.lane=lambda:lane
        row=object()
        def actual_boundary(raw,lane=None,*,evidence=None,cold_observation=None,**kwargs):
            self.assertIs(lane,expected_lane)
            evidence["16"]=row
            self.assertEqual(set(evidence),{"16"})
            cold_observation.extend(({},object(),root))
            return raw
        expected_lane=lane;t._snapshot=actual_boundary
        for requested in (False,True):
            outer={"rows":{}}
            if requested:outer["cold_observation"]=[]
            self.assertEqual(t._scoped_snapshot({"tasks":{}},evidence=outer),{"tasks":{}})
            self.assertEqual(outer["rows"],{"16":row})
            self.assertEqual(outer["history_latest"],((10,9),))
            if requested:self.assertIs(outer["cold_observation"][2],root)

    def test_protected_scheduler_uses_retired_exact_latest8(self):
        import resource_dispatch as dispatch
        import resource_runtime as rt
        import test_dispatch
        state,records=test_dispatch.Dispatch().fixture()
        records["1"]["created"]=100
        records["2"]["created"]=500
        with patch.object(rt,"compatible",side_effect=lambda x,y:x!=y):
            for count,want in ((7,"2"),(8,None)):
                with self.subTest(count=count):
                    latest=tuple((100+j,1000+j) for j in range(1,count+1))
                    self.assertEqual(dispatch.choose(state,records,[("unit",64,"/busy")],(40,1,(1,1)),cold_latest=latest),want)

    def test_actual_existing_sqlite_writer_parity_and_duplicate_sample_key(self):
        telemetry=runpy.run_path(str(Path(__file__).resolve().parent/"resource-telemetry"))
        f=fact(1);s=c.bootstrap(NOW);b={};s=add(s,b,f)
        observed=(0,0,[(f.task_id,"unused",f.created,f.key,
                     (f.kind,"unused",f.repo_hash,f.command_hash),
                     ("Done",f.enqueued,f.started,f.ended,f.result,f.exit_code))])
        host=(123,456,1,0,1.,1.)
        expected=telemetry["prepare"](observed,{},host,NOW,None)
        cold=c.telemetry_jobs(s,NOW,b)
        self.assertEqual(tuple(expected[2]),cold)
        with sqlite3.connect(":memory:") as old,sqlite3.connect(":memory:") as new:
            for db in (old,new):
                db.executescript(telemetry["SCHEMA"])
                # Earlier Running sample has payload_first, sampled peaks.
                previous=NOW-50
                telemetry["write_sample"](db,(previous-c.RETENTION,(previous,*host,1,0),
                    [(f.key,f.task_id,f.created,f.kind,f.repo_hash,f.command_hash,"Running",f.enqueued,f.started,
                      None,None,None,previous,previous)],[(previous,f.key,1024,1.,1)]))
            for _ in range(2):
                telemetry["write_sample"](old,expected)
                telemetry["write_sample"](new,(expected[0],expected[1],cold,[]))
            for name in ("host","jobs","samples"):
                self.assertEqual(old.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall(),
                                 new.execute("SELECT * FROM "+name+" ORDER BY 1").fetchall())
            self.assertEqual(new.execute("SELECT COUNT(*), MAX(payload_first) FROM jobs").fetchone(),(1,NOW-50))
            before=new.execute("SELECT * FROM jobs").fetchall()
            with self.assertRaises(c.Held):c.telemetry_jobs(s,NOW-1,b)
            self.assertEqual(new.execute("SELECT * FROM jobs").fetchall(),before)

def replace_tuple(r,index,value):
    return r[:index]+(value,)+r[index+1:]
