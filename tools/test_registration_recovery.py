"""Protected registration interruption tests; no live native client or payload."""
from contextlib import redirect_stdout
from datetime import datetime
import io
import json
import os
from pathlib import Path
import shlex
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_admission as ad
import resource_delivery as delivery
import resource_park as park
import resource_runtime as rt
from resource_payload import CustodyScope,Payload
from test_dispatch_custody_snapshot import Provider


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory();self.addCleanup(folder.cleanup)
        root=Path(folder.name).resolve()
        self.state=root/"state";self.state.mkdir(mode=0o700)
        self.history=root/"history";self.history.mkdir(mode=0o700)
        self.diagnostics=root/"diagnostic";self.diagnostics.mkdir(mode=0o700)
        self.work=root/"work";self.work.mkdir(mode=0o700)
        self.registry=self.state/"resource-parked";self.registry.mkdir(mode=0o700)
        self.index=self.state/"index.json";self.put(self.index,{})
        self.journal=self.state/"registration.json"
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","4"*32)
        self.provider=Provider(self.scope)
        self.endpoint=Mock()
        self.endpoint.queue=self.scope.deployment
        self.endpoint.config_digest="6"*64
        self.endpoint.cwd=root
        self.endpoint.worker_prefix=(str(root/"bin"/"resource-submit"),)
        self.endpoint.worker_flags=[]
        self.endpoint.private=lambda p,n:delivery.ConfiguredEndpoint.private(self.endpoint,p,n)
        self.endpoint.payload_allowed.return_value=True
        self.queue={"groups":{k:{"parallel_tasks":v} for k,v in ad.CAP.items()},"tasks":{}}
        self.calls=[]
        def native(args):
            self.calls.append(args[0])
            if args==["status","--json"]:return json.dumps(self.queue).encode()
            if args[0]=="add":
                i="16";command=shlex.join(args[args.index("--")+1:])
                self.queue["tasks"][i]={"id":16,"command":command,"original_command":command,
                    "path":str(root),"label":delivery.NATIVE_LABEL,"group":"unit",
                    "created_at":datetime.now().astimezone().isoformat(),
                    "status":{"Stashed":{"enqueue_at":None}}}
                return i.encode()
            raise AssertionError("unexpected native mutation")
        self.endpoint.call.side_effect=native
        for obj,key,value in ((rt,"S",self.state),(rt,"START",self.state/"start.lock"),
                              (rt,"B",root/"bin"),(rt,"INSTALLED",True),(park,"ROOT",self.registry),
                              (park,"INDEX",self.index),(park,"REGISTRATION",self.journal),
                              (park,"JOURNAL",self.state/"reconcile.json")):
            fixture=patch.object(obj,key,value);fixture.start();self.addCleanup(fixture.stop)
        ensure=patch.object(rt,"ensure_current_config");ensure.start();self.addCleanup(ensure.stop)
        self.transport=delivery.NativeDelivery(rt,ad,self.endpoint,self.provider,self.scope,self.history,self.diagnostics)
        current=patch.object(rt,"SOURCE_DELIVERY",self.transport);current.start();self.addCleanup(current.stop)
        self.payload=Payload((b"/bin/true",b"password=synthetic-only"),os.fsencode(self.work),
                             {b"PATH":b"/usr/bin"},b"synthetic label")
        self.request="stable-fixture-id"
        lane=self.transport.lane(initialize=True)
        approval=self.transport.approval_context("park","unit",512,15.0,"unit","","","","")
        self.ctx=lane.context(self.request.encode(),self.payload,rt.CONFIG.identity_digest,
            self.transport.policy_digest(),approval_context=approval,route="park",kind="unit",disk=512,floor=15.0,group="unit")
        self.transport.ctx=self.ctx;self.transport.payload=self.payload

    def put(self,path,value):
        path.write_bytes(json.dumps(value).encode());path.chmod(0o600)

    def interrupt(self,mode="before-registry"):
        # Actual normal protected writer: authenticated witness, reservation,
        # envelope and native add. Inject failure only at the durable write
        # boundary, not in the proof code under test.
        save=park.save;write=rt.write_lease
        def stopped_save(i,r):
            if mode=="before-registry":raise OSError("fixture")
            save(i,r)
        def stopped_index(p,v):
            if p==self.index and mode=="before-index":raise OSError("fixture")
            return write(p,v)
        sync=park.sync_state
        def stopped_sync():
            if mode=="after-index" and json.loads(self.index.read_text()):
                raise OSError("fixture")
            return sync()
        with patch.object(park,"save",side_effect=stopped_save),patch.object(rt,"write_lease",side_effect=stopped_index),patch.object(park,"sync_state",side_effect=stopped_sync):
            with rt.Gate(wait=1),self.assertRaises(rt.Deferred):
                park.register_locked("unit","synthetic label",512,15.0,["/bin/true","password=synthetic-only"],
                    self.work,rt.state(),park.read(),request_id=self.ctx.request_alias)
        self.assertEqual(self.calls.count("add"),1)
        self.assertTrue(self.journal.exists());self.assertIn("16",self.queue["tasks"])
        token=json.loads(self.journal.read_text())["token"]
        self.fresh_transport()
        return token

    def fresh_transport(self):
        # Each observer/producer is a new process-equivalent transport.
        # Only the durable custody and native endpoint persist.
        self.transport=delivery.NativeDelivery(rt,ad,self.endpoint,self.provider,self.scope,self.history,self.diagnostics)
        rt.SOURCE_DELIVERY=self.transport
        self.assertIsNone(self.transport.ctx);self.assertIsNone(self.transport.payload)

    def recover(self):
        # Actual park CLI parser/action; no source-only proof bypass.
        self.fresh_transport()
        with patch.object(sys,"argv",["resource_park.py","reconcile-registration",self.request]),redirect_stdout(io.StringIO()) as out:
            park.main()
        self.assertEqual(out.getvalue(),"16\n")
        self.assertFalse(self.journal.exists())
        self.assertEqual(list(park.read()),["16"])
        self.assertEqual(self.calls.count("add"),1)
        self.assertEqual(set(self.calls),{"status","add"})
        record=park.read()["16"]
        self.assertEqual(record["phase"],"parked")
        # Original submission API from a separate fresh producer, using the
        # same caller ID and effective payload; no reused ctx/payload.
        self.fresh_transport()
        previous=Path.cwd()
        try:
            os.chdir(self.work)
            with redirect_stdout(io.StringIO()) as receipt:
                code=self.transport.submit("unit","synthetic label",["/bin/true","password=synthetic-only"],
                    512,15.0,self.request,env=self.payload.env)
            self.assertEqual(code,0);self.assertEqual(receipt.getvalue(),"16\n")
        finally:os.chdir(previous)
        self.assertEqual(self.calls.count("add"),1)

    def test_after_bound_before_registry(self):
        self.interrupt();self.recover()

    def test_registry_only_partial_commit(self):
        self.interrupt("before-index");self.recover()

    def test_registry_and_index_committed(self):
        self.interrupt("after-index");self.recover()

    def test_recovery_fault_preserves_journal_then_same_id(self):
        self.interrupt()
        write=rt.write_lease
        def fail_index(p,v):
            if p==self.index:raise OSError("fixture")
            return write(p,v)
        with patch.object(rt,"write_lease",side_effect=fail_index):
            with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        self.assertTrue(self.journal.exists());self.assertTrue((self.registry/"16.json").exists())
        self.assertEqual(json.loads(self.index.read_text()),{});self.recover()

    def test_negative_wrong_alias_duplicate_native_or_execution_evidence(self):
        token=self.interrupt()
        old=self.queue["tasks"]["16"]
        with self.assertRaises(rt.Deferred):park.reconcile_registration("other-fixture-id")
        del self.queue["tasks"]["16"]
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        self.queue["tasks"]["16"]=old
        self.queue["tasks"]["17"]={**old,"id":17}
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        del self.queue["tasks"]["17"]
        old["status"]={"Stashed":{"enqueue_at":"later"}}
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        old["status"]={"Stashed":{"enqueue_at":None}}
        for p in (rt.lease_path("v2-"+token),self.history/(token+".release"),self.history/(token+".entered")):
            p.touch(mode=0o600)
            with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
            p.unlink()
        self.assertTrue(self.journal.exists());self.assertEqual(list(self.registry.iterdir()),[])
        self.assertEqual(set(self.calls),{"status","add"})

    def test_negative_unrelated_index_and_changed_fingerprint(self):
        self.interrupt("before-index")
        p=self.registry/"16.json";record=json.loads(p.read_text())
        self.put(self.index,{"99":["unknown"]})
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        self.put(self.index,{})
        self.put(self.index,park.registration_index({"16":record}));p.unlink()
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        self.put(self.index,{})
        self.put(p,{**record,"fingerprint":"0"*64})
        with self.assertRaises(rt.Deferred):park.reconcile_registration(self.request)
        self.assertTrue(self.journal.exists());self.assertEqual(set(self.calls),{"status","add"})


if __name__=="__main__":unittest.main()
