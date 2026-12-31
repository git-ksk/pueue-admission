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
import resource_history_runtime as history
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
        root=self.state.parent
        self.observer_host=root/"observer-login/.local/pueue-admission-route"
        self.observer_manager=root/"observer-manager"
        for p in (self.observer_host.parent.parent,self.observer_host.parent,self.observer_host,
                  self.observer_manager,self.observer_manager/".local"):
            p.mkdir(mode=0o700)
        (self.observer_manager/".local/bin").symlink_to(self.generation)
        self.host_lock=self.observer_host/"handoff.lock"
        self.host_lock.touch(mode=0o600)
        self.selector=self.observer_host/"selector.json"
        st=self.host_lock.stat()
        self.put(self.selector,{"schema":1,"state":"CLOSED","manager_home":str(self.observer_manager),
            "generation":"a"*32,"revision":"b"*40,"artifact_sha256":"c"*64,"manager_config":"d"*64,
            "activation_digest":"e"*64,"legacy_digest":"f"*64,"quarantine_digest":None,
            "legacy_fenced":True,"lock":[st.st_dev,st.st_ino]})

    def invoke(self,*,alter_proof=None,alter_selector=False):
        self.fresh_transport()
        # The production native fixture executes --probe through the actual
        # parent updater. Real inherited OFD validation is separately
        # exercised in actual subprocesses. This synthetic endpoint uses
        # real held Gate/controller locks and genuine CLOSED observation.
        import fcntl
        fd=os.open(self.controller,os.O_RDWR|os.O_NOFOLLOW)
        host=os.open(self.host_lock,os.O_RDWR|os.O_NOFOLLOW)
        original=self.selector.read_bytes()
        entered=[]
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            fcntl.flock(host,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with rt.Gate(wait=1) as gate:
                proof={"parent":os.getppid(),"root":str(self.observer_host),
                       "fds":[host,gate.fd,fd],"pins":[list(update.lock_pin(path,held))
                           for path,held in ((self.host_lock,host),(rt.START,gate.fd),(self.controller,fd))]}
                expected=copy.deepcopy(proof)
                if alter_proof is not None:proof=alter_proof(proof)
                def borrow(actual,manager):
                    self.assertEqual(actual,expected);self.assertEqual(manager,self.observer_manager)
                    def check():
                        for path,held,pin in zip((self.host_lock,rt.START,self.controller),expected["fds"],expected["pins"]):
                            update.inherited_exclusive(path,held,tuple(pin))
                    check()
                    return gate,fd,check
                def activate():
                    self.assertIsNotNone(history._CLOSED_OBSERVATION)
                    self.assertEqual(history._CLOSED_OBSERVATION[:3],(self.observer_host,self.observer_manager,self.generation))
                    history._CLOSED_OBSERVATION[-1]()
                    entered.append(True)
                    if alter_selector:self.put(self.selector,{"state":"changed"})
                with patch.object(update,"borrowed_locks",side_effect=borrow), \
                     patch.object(protected,"InstalledTransport",delivery.NativeDelivery), \
                     patch.object(rt,"H",self.observer_manager),patch.object(rt,"activate_protected_fixture_observer",side_effect=activate), \
                     patch.object(sys,"path",list(sys.path)),redirect_stdout(io.StringIO()) as out:
                    try:update.probe([str(self.generation),str(self.generation/"resource_registration_recovery.py"),"null","",json.dumps(proof)])
                    finally:
                        self.assertEqual(entered,[] if alter_proof is not None else [True])
                        self.assertIsNone(history._CLOSED_OBSERVATION)
                    return json.loads(out.getvalue())
        finally:
            os.close(host);os.close(fd)
            if alter_selector:
                self.selector.write_bytes(original)
                self.selector.chmod(0o600)

    def test_invalid_lock_proof_held_before_observation_and_closed_selector_drift(self):
        self.configured(0)
        prior=list(self.calls)
        for bad in (lambda p:{},lambda p:{"root":None},
                    lambda p:{**p,"parent":p["parent"]+1},
                    lambda p:{**p,"root":"/foreign"},
                    lambda p:{**p,"pins":p["pins"][:2]}):
            with self.subTest(bad=bad),self.assertRaisesRegex(ValueError,"compatible protected update held"):
                self.invoke(alter_proof=bad)
        self.assertEqual(self.calls,prior)
        with self.assertRaises(history.hi.HistoryHeld):
            self.invoke(alter_selector=True)
        self.assertEqual(self.calls,prior)

    def test_borrowed_mode_absence_only_verified_old_closed_and_expected_shadow(self):
        from dataclasses import replace
        from types import SimpleNamespace
        import fcntl
        import resource_migration_route as route
        self.configured(0)
        endpoint=self.state.parent/"observer-endpoint";endpoint.mkdir(mode=0o700)
        manager=self.observer_manager;local=manager/".local"
        mstate=local/"state";mstate.mkdir(mode=0o700)
        packages=local/"admission-versions";packages.mkdir(mode=0o700)
        generation=packages/("9"*32);generation.mkdir(mode=0o700)
        (local/"bin").unlink();(local/"bin").symlink_to(generation)
        activation=mstate/"resource-protected-delivery-v1.json"
        activation.write_bytes(b"synthetic activation fixture");activation.chmod(0o600)
        controller=mstate/"resource-park-controller.lock";controller.touch(mode=0o600)
        start=mstate/"resource-start.lock"
        old=json.loads(self.selector.read_bytes())
        cfg=route.config.default_config(manager)
        cfg=replace(cfg,is_default=False,identity_digest=old["manager_config"],
                    paths=replace(cfg.paths,pueue=manager/"private-client"))
        active={**old,"state":"PROTECTED_ACTIVE","generation":generation.name,
                "activation_digest":route.digest(activation.read_bytes())}
        schema2={**active,"schema":2,"history":{"epoch":"1"*32,"manifest":"2"*64,"marker_sha256":"3"*64}}
        t=SimpleNamespace(rt=rt,endpoint=SimpleNamespace(root=endpoint))
        def verified_package(path):
            self.assertEqual(path,generation)
            return {"revision":active["revision"],"artifact_sha256":active["artifact_sha256"]}
        host=os.open(self.host_lock,os.O_RDWR|os.O_NOFOLLOW)
        fd=os.open(controller,os.O_RDWR|os.O_NOFOLLOW)
        try:
            fcntl.flock(host,fcntl.LOCK_EX|fcntl.LOCK_NB);fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            # Real private root, selector, manager and OFDs; real read_active
            # uses the same explicit synthetic package/config authority seam
            # as the existing migration-route tests. Actual artifact verification
            # is a distinct native package acceptance test.
            with patch.object(rt,"H",manager),patch.object(rt,"S",mstate),patch.object(rt,"START",start), \
                 patch.object(rt,"__file__",str(generation/"resource_runtime.py")), \
                 patch.object(route.package,"verify_generation",side_effect=verified_package), \
                 patch.object(route.config,"load_config",return_value=cfg),rt.Gate(wait=1) as gate:
                paths=(self.host_lock,start,controller);fds=(host,gate.fd,fd)
                pins=[update.lock_pin(path,held) for path,held in zip(paths,fds)]
                def check():
                    for path,held,pin in zip(paths,fds,pins):update.inherited_exclusive(path,held,pin)
                def select(selector,expected=None):
                    self.put(self.selector,selector)
                    with history.closed_observation(self.observer_host,manager,generation,gate,fd,check,
                                                    expect_history=expected):
                        return history.preselect(t)
                self.assertFalse(history.RuntimeHistory.present(t))
                # Exact old CLOSED selector intentionally names a previous
                # generation; current bin is the candidate generation.
                self.assertFalse(select(old));self.assertFalse(select(old,False))
                for selector,expected in ((old,True),(active,None),(schema2,None),({**schema2,"state":"CLOSED"},None),
                                          ({**old,"schema":True},None)):
                    with self.subTest(schema=selector["schema"],state=selector["state"],expected=expected):
                        with self.assertRaises((history.hi.HistoryHeld,route.Held,OSError)):select(selector,expected)
                        self.assertIsNone(history._CLOSED_OBSERVATION)
                self.assertFalse(history.RuntimeHistory.present(t))
                # Structural preselection is not HMAC authorization; actual
                # active RuntimeHistory also authenticates the mode/root/custody.
                shadow=endpoint/history.SHADOW;shadow.mkdir(mode=0o700)
                dirs={}
                for name,path in (("shadow",shadow),("envelopes",shadow/"hot-envelopes"),
                                  ("diagnostics",shadow/"hot-diagnostics"),("manager",shadow/"hot-manager")):
                    if path!=shadow:path.mkdir(mode=0o700)
                    dirs[name]=list(history.hi._dir_pin(path.lstat()))
                mode={"data":{"epoch":"1"*32,"manifest":"2"*64,"dirs":dirs},"tag":"4"*64}
                mode_bytes=history.hi._canonical(mode)
                marker=mstate/history.MARKER;marker.write_bytes(mode_bytes);marker.chmod(0o600)
                adopted={"epoch":"1"*32,"manifest":"2"*64,"marker_sha256":history.hi._sha(mode_bytes)}
                required=local/history.REQUIRED
                required.write_bytes(history.hi._canonical({"data":{**adopted,"host_root":str(self.observer_host)},"tag":"5"*64}));required.chmod(0o600)
                exact={**schema2,"history":adopted}
                self.assertTrue(select(exact))
                self.assertTrue(select({**exact,"state":"CLOSED"},True))
                self.assertTrue(select(old,True))
                mismatch={**schema2,"history":{**adopted,"manifest":"6"*64}}
                for selector,expected in ((old,False),(active,None),(mismatch,None),({**mismatch,"state":"CLOSED"},True),
                    ({**exact,"generation":"8"*32},None),({**exact,"revision":"7"*40},None),
                    ({**exact,"artifact_sha256":"7"*64},None),({**exact,"manager_home":str(manager/"foreign")},None)):
                    with self.assertRaises((history.hi.HistoryHeld,route.Held,OSError)):select(selector,expected)
                    self.assertIsNone(history._CLOSED_OBSERVATION)
                check()
        finally:os.close(fd);os.close(host)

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
