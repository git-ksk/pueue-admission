"""Synthetic real custody/history scale, no native client or payload execution."""
from collections import Counter
from contextlib import redirect_stdout,redirect_stderr
from datetime import datetime
import io
import json
import os
import shlex
import time
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_delivery as delivery
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedBinding,ManagedAttempt,ManagedLane,PrivateRecords,PayloadUnavailable
import test_registration_recovery as registration_fixture


class ScaleTests(unittest.TestCase):
    setUp=registration_fixture.RecoveryTests.setUp
    put=registration_fixture.RecoveryTests.put
    fresh_transport=registration_fixture.RecoveryTests.fresh_transport

    def seed(self,begin,end):
        """Create regular authenticated custody history with the existing writer."""
        lane=self.transport.lane()
        for n in range(begin,end):
            i=str(1000+n);token=("%032x"%(n+1))
            approval=self.transport.approval_context("park","unit",512,15.0,"unit","","","","")
            ctx=lane.context(("history-%d"%n).encode(),self.payload,rt.CONFIG.identity_digest,
                self.transport.policy_digest(),approval_context=approval,route="park",kind="unit",disk=512,floor=15.0,group="unit")
            manager=PrivateRecords(self.state)
            name="resource-payload-token-"+token+".json"
            with manager._directory() as fd:
                manager._publish_record(fd,name,lane._encode_record(name,self.transport.manager_proof(lane,ctx,token)))
            lane.reserve(ctx,token)
            native=ManagedBinding(self.scope.deployment,token,i,datetime.now().astimezone().isoformat(),self.endpoint.config_digest)
            lane.bind_stashed(ManagedAttempt(native,ctx),self.payload)
            wire=shlex.join(self.transport.wire(token,ctx))
            row={"id":int(i),"command":wire,"original_command":wire,"path":str(self.endpoint.cwd),
                "label":delivery.NATIVE_LABEL,"group":"unit","created_at":native.created_at,
                "status":{"Done":{}}}
            self.queue["tasks"][i]=row
            projected=shlex.join(self.transport.virtual(token,ctx,self.payload))
            projection={**row,"command":projected,"original_command":projected,"path":os.fsdecode(self.payload.cwd),
                "_protected_delivery":token,"_protected_route":"park","_protected_info":("unit",token,512,15.0),"_source_opaque":token}
            rec={"id":i,"version":2,"phase":"dispatched","authorized":True,"token":token,"created":time.time(),
                "task_created_at":native.created_at,"fingerprint":lane.fingerprint(projection),
                "request_id":ctx.request_alias,"request_hash":lane.request_digest(ctx)}
            park.save(i,rec)
        rt.write_lease(self.index,park.registration_index(park._read_records()))
        self.fresh_transport()

    def counted(self,fn):
        scans=Counter();generation=ManagedLane._generation_history;manager=delivery.NativeDelivery.manager_proofs
        def g(obj,*a,**kw):scans["generation"]+=1;return generation(obj,*a,**kw)
        def m(obj,*a,**kw):scans["manager"]+=1;return manager(obj,*a,**kw)
        with patch.object(ManagedLane,"_generation_history",g),patch.object(delivery.NativeDelivery,"manager_proofs",m):
            now=time.perf_counter();result=fn();elapsed=time.perf_counter()-now
        return result,dict(scans),elapsed

    def scoped(self,gate):
        with self.transport.intake_observation_scope(gate):return self.transport.snapshot()

    def test_scaling_single_view_and_actual_same_id_intake(self):
        # Distinct authenticated histories at 0, 16, 100. No persisted cache,
        # exact projected row and fingerprint parity, real normal registration.
        for count,before in ((0,0),(16,0),(100,16)):
            self.seed(before,count)
            with rt.Gate(wait=1) as gate:
                if count<=16:
                    unscoped,old_scans,old_sec=self.counted(self.transport.snapshot)
                scoped,new_scans,new_sec=self.counted(lambda:self.scoped(gate))
            self.assertEqual(new_scans,{"manager":2,"generation":2})
            self.assertEqual(set(scoped["tasks"]),set(self.queue["tasks"]))
            if count<=16:self.assertEqual(scoped,unscoped)
            elif count==100:
                # Full expected projection matches the same authenticated
                # receipt fingerprint. Do not execute quadratic legacy scan.
                lane=self.transport.lane()
                for i,row in scoped["tasks"].items():
                    rec=park.read()[i]
                    self.assertEqual(lane.fingerprint(row),rec["fingerprint"])
                    self.assertEqual(row["path"],os.fsdecode(self.payload.cwd))
                    self.assertEqual(row["_protected_route"],"park")
            print("SNAPSHOT_SCALE",json.dumps({"rows":count,"scoped_scans":new_scans,
                "scoped_seconds":round(new_sec,4),"baseline_scans":old_scans if count<=16 else None,
                "baseline_seconds":round(old_sec,4) if count<=16 else None}),flush=True)
        self.fresh_transport()
        from pathlib import Path
        previous=Path.cwd()
        try:
            os.chdir(self.work)
            with patch.object(park,"intake_enabled",return_value=True),redirect_stdout(io.StringIO()) as out:
                # Actual producer. Existing 100 history stays, fake native
                # returns ID16 once. Same normal 15 second budget.
                result,scans,elapsed=self.counted(lambda:self.transport.submit("unit","synthetic label",
                    ["/bin/true","password=synthetic-only"],512,15.0,self.request,env=self.payload.env))
            self.assertEqual((result,out.getvalue()),(0,"16\n"))
            self.assertFalse(self.journal.exists());self.assertEqual(len(park.read()),101)
            self.assertEqual(self.calls.count("add"),1)
            self.assertEqual(set(self.calls),{"status","add"})
            self.assertIsNone(getattr(self.transport,"_intake_observation",None))
            self.assertIsNone(self.transport._dispatch_custody)
            print("INTAKE_SCALE",json.dumps({"history":100,"seconds":round(elapsed,4),"scans":scans}),flush=True)
        finally:os.chdir(previous)

    def test_scope_drift_and_fresh_observations(self):
        self.seed(0,2)
        old=self.transport._inspect_row
        first=self.history/("1".zfill(32)+".sealed")
        exact=first.read_bytes()
        def drift(i,row,lane):
            value=old(i,row,lane)
            if i=="1000":
                # Change a file already validated, restoring bytes is not
                # enough: inode/ctime change must invalidate this snapshot.
                first.write_bytes(exact)
            return value
        with rt.Gate(wait=1) as gate:
            with patch.object(self.transport,"_inspect_row",side_effect=drift),self.assertRaises(PayloadUnavailable):
                self.scoped(gate)
            self.assertIsNone(self.transport._dispatch_custody)
            self.assertIsNone(getattr(self.transport,"_intake_observation",None))
            self.assertEqual(len(self.scoped(gate)["tasks"]),2)
            # A later snapshot observes a changed phase; never reuse the
            # previous projected row. Invalid or duplicate native rows HOLD.
            row=self.queue["tasks"]["1000"];row["status"]={"Stashed":{"enqueue_at":None}}
            self.assertEqual(self.scoped(gate)["tasks"]["1000"]["status"],row["status"])
            self.queue["tasks"]["9999"]={**row,"id":9999}
            with self.assertRaises(PayloadUnavailable):self.scoped(gate)
            del self.queue["tasks"]["9999"]
            first.write_bytes(exact[:-1]+bytes([exact[-1]^1]))
            with self.assertRaises(PayloadUnavailable):self.scoped(gate)
            first.write_bytes(exact)
            marker=self.history/"unknown-fixture-file";marker.touch(mode=0o600)
            with self.assertRaises(PayloadUnavailable):self.scoped(gate)
            marker.unlink()
            self.provider.locked=True
            with self.assertRaises(PayloadUnavailable):self.scoped(gate)
            self.provider.locked=False
            self.assertEqual(len(self.scoped(gate)["tasks"]),2)

    def test_post_commit_native_mismatch_stays_held_and_fixed_stage(self):
        self.seed(0,1)
        self.fresh_transport()
        normal=self.transport.confirm_parked_commit
        def changed(i,rec,row):
            self.queue["tasks"][i]["status"]={"Stashed":{"enqueue_at":"changed"}}
            return normal(i,rec,row)
        from pathlib import Path
        previous=Path.cwd()
        try:
            os.chdir(self.work)
            with patch.object(park,"intake_enabled",return_value=True),patch.object(self.transport,"confirm_parked_commit",side_effect=changed),redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(rt.Deferred):
                    self.transport.submit("unit","synthetic label",["/bin/true","password=synthetic-only"],
                        512,15.0,self.request,env=self.payload.env)
            self.assertEqual(err.getvalue(),"INTAKE HOLD stage=commit-confirmation\n")
            self.assertTrue(self.journal.exists());self.assertIn("16",park.read())
            self.assertEqual(self.calls.count("add"),1);self.assertEqual(set(self.calls),{"status","add"})
        finally:os.chdir(previous)


if __name__=="__main__":unittest.main()
