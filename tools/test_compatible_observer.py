"""Scoped compatible proof with real synthetic custody; no live endpoint."""
from collections import Counter
from contextlib import redirect_stdout
import copy
import io
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest.mock import patch

import resource_compatible_upgrade as update
import resource_delivery as delivery
import resource_park as park
import resource_runtime as rt
import resource_protected as protected
from resource_payload import ManagedLane,PayloadUnavailable
import test_intake_snapshot_scale as scale


class ObserverTests(unittest.TestCase):
    setUp=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    fresh_transport=scale.ScaleTests.fresh_transport
    seed=scale.ScaleTests.seed

    def configured(self,n):
        self.seed(0,n)
        for g in self.queue["groups"].values():g["status"]="Running"
        self.queue["groups"]["default"]={"parallel_tasks":1,"status":"Running"}
        self.endpoint.marker=self.state/"activation.json"
        self.put(self.endpoint.marker,{"fixture":True})
        self.endpoint.authority_snapshot={"fixture":"authority"}
        self.generation=Path(update.__file__).resolve().parent
        self.controller=self.state/"resource-park-controller.lock"
        self.controller.touch(mode=0o600)

    def invoke(self):
        self.fresh_transport()
        # The production native fixture executes --probe through the actual
        # parent updater. This source-only fixture supplies the existing
        # synthetic endpoint and real manager Gate; inherited OFD validation
        # is separately exercised in real Python subprocesses.
        fd=os.open(self.controller,os.O_RDWR|os.O_NOFOLLOW)
        try:
            import fcntl
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with rt.Gate(wait=1) as gate,patch.object(update,"borrowed_locks",return_value=(gate,fd,lambda:None)), \
                 patch.object(protected,"InstalledTransport",delivery.NativeDelivery), \
                 patch.object(rt,"activate_protected_fixture_observer"), \
                 patch.object(sys,"path",list(sys.path)),redirect_stdout(io.StringIO()) as out:
                update.probe([str(self.generation),str(self.generation/"resource_registration_recovery.py"),"null","","{}"])
                return json.loads(out.getvalue())
        finally:os.close(fd)

    def baseline(self):
        self.fresh_transport()
        snap=self.transport.snapshot()
        lane=self.transport.lane()
        native=[(i,r["created_at"],r["status"],lane.fingerprint(r)) for i,r in sorted(snap["tasks"].items())]
        return update.sha(update.canonical(native)),update.sha(update.canonical(park.read()))

    def test_scoped_probe_small_parity_and_real_custody_scale(self):
        self.configured(3)
        native,registry=self.baseline()
        result=self.invoke()
        self.assertEqual((result["native"],result["registry"]),(native,registry))
        self.assertEqual(result["native_count"],3)
        self.assertFalse(result["pending"]);self.assertFalse(result["target_registered"])
        self.assertIsNone(self.transport._dispatch_custody)
        self.seed(3,86)
        scans=Counter();generation=ManagedLane._generation_history;manager=delivery.NativeDelivery.manager_proofs
        def g(obj,*args,**kwargs):
            scans["generation"]+=1;return generation(obj,*args,**kwargs)
        def m(obj,*args,**kwargs):
            scans["manager"]+=1;return manager(obj,*args,**kwargs)
        start=time.monotonic()
        with patch.object(ManagedLane,"_generation_history",g),patch.object(delivery.NativeDelivery,"manager_proofs",m):
            large=self.invoke()
        elapsed=time.monotonic()-start
        self.assertEqual((large["native_count"],large["record_count"]),(86,86))
        self.assertEqual(large["registry"],update.sha(update.canonical(park.read())))
        self.assertLess(elapsed,90)
        self.assertLessEqual(scans["generation"],4);self.assertLessEqual(scans["manager"],4)
        self.assertEqual(set(self.calls),{"status"})
        self.assertIsNone(self.transport._dispatch_custody)
        print("COMPATIBLE_OBSERVER_SYNTHETIC",json.dumps({"rows":86,"seconds":round(elapsed,4),"scans":dict(scans)}),flush=True)

    def test_raw_row_registry_custody_or_history_drift_held(self):
        self.configured(3)
        original=delivery.NativeDelivery.capture_dispatch
        initial_queue=copy.deepcopy(self.queue);records=park.read()
        for mode in ("raw-before","row","raw-after","registry","custody","metadata"):
            with self.subTest(mode=mode):
                def drift(t,gate,controller):
                    if mode=="raw-before":self.queue["tasks"]["1000"]["status"]={"Done":{"result":"Success"}}
                    obs=original(t,gate,controller)
                    if mode=="row":obs.state["tasks"]["1000"]["path"]+="/changed"
                    if mode=="raw-after":self.queue["tasks"]["1000"]["status"]={"Done":{"result":"Success"}}
                    if mode=="registry":
                        changed={**records["1000"],"created":records["1000"]["created"]+1}
                        park.save("1000",changed);rt.write_lease(self.index,park.registration_index({**records,"1000":changed}))
                    if mode=="custody":self.provider.rotate()
                    if mode=="metadata":
                        extra=self.diagnostics/"synthetic-drift";extra.write_bytes(b"changed");extra.chmod(0o600)
                    return obs
                prior_current=self.provider.current;prior_refs=dict(self.provider.refs)
                try:
                    with patch.object(delivery.NativeDelivery,"capture_dispatch",drift),self.assertRaises((ValueError,PayloadUnavailable,rt.Deferred)):
                        self.invoke()
                    self.assertIsNone(self.transport._dispatch_custody)
                finally:
                    self.queue.clear();self.queue.update(copy.deepcopy(initial_queue))
                    if mode=="registry":
                        park.save("1000",records["1000"]);rt.write_lease(self.index,park.registration_index(records))
                    self.provider.current=prior_current;self.provider.refs=prior_refs
                    (self.diagnostics/"synthetic-drift").unlink(missing_ok=True)
        self.assertEqual(set(self.calls),{"status"})


if __name__=="__main__":unittest.main()
