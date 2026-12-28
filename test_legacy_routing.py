"""Deterministic owner-private legacy routing fixtures; no real queue/client."""
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import resource_legacy_routing as routing

CREATED="2026-12-20T12:00:00+00:00"
END="2026-12-20T12:01:00+00:00"
KEY="legacy-request-fixture"
TOKEN="ab"*16
COMMAND="/synthetic/bin/resource-submit v2-run --class unit --token "+TOKEN+" --disk-mib 128 --min-free-gib 10 --parked v2 -- /bin/echo synthetic-secret-canary"
REQUEST_HASH=routing.legacy_request_hash("unit","synthetic-label",128,10,["/bin/echo","synthetic-secret-canary"],"/synthetic/work")


def done(result):
    return {"Done":{"enqueued_at":CREATED,"start":CREATED,"end":END,"result":result}}


def native(ident="7",command=COMMAND,status=None):
    return {"id":int(ident),"created_at":CREATED,"group":"unit","path":"/synthetic/work","command":command,
            "original_command":command,"label":"synthetic-private-label","envs":{"SECRET":"synthetic-secret-canary"},
            "status":done({"Failed":75}) if status is None else status}


def projection(rows):
    return routing.project_native(json.dumps({"tasks":rows}).encode())


def registration(ident="7",phase="dispatched",row=None,token=TOKEN,request=KEY):
    row=native(ident) if row is None else row
    return {"id":ident,"version":2,"phase":phase,"authorized":phase!="revoked",
            "fingerprint":projection({ident:row})[0].fingerprint,"token":token,"created":1.5,"task_created_at":CREATED,
            "request_id":request,"request_hash":REQUEST_HASH}


class LegacyRouting(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.state=Path(self.temp.name).resolve()/"legacy-state";self.state.mkdir(mode=0o700);self.state.chmod(0o755)
        self.parked=self.state/"resource-parked";self.parked.mkdir(mode=0o700)
        self.index=self.state/"resource-registration-index.json"
        self.freeze=self.state/"resource-park-dispatch-frozen";self.write(self.freeze,b"frozen\n")
        self.rows={"7":native()};self.records={"7":registration()};self.publish()

    def write(self,path,raw):
        path.write_bytes(raw);path.chmod(0o600)

    def publish(self):
        for ident,rec in self.records.items():self.write(self.parked/(ident+".json"),json.dumps(rec).encode())
        index={i:[r.get(k) for k in ("token","fingerprint","request_id","request_hash","created")] for i,r in self.records.items()}
        self.write(self.index,json.dumps(index).encode())

    def view(self):
        return routing.build_view(routing.read_registry(self.state),projection(self.rows))

    def decide(self,view,request=KEY,hash_=REQUEST_HASH,epoch="protected",pin=None):
        return routing.decide(view,epoch=epoch,pinned_digest=view.digest if pin is None else pin,
                              request_id=request,request_hash=hash_)

    def test_legacy_hash_matches_stock_formula_and_result_not_payload(self):
        import resource_park as park
        self.assertEqual(REQUEST_HASH,park.request_hash("unit","synthetic-label",128,10,["/bin/echo","synthetic-secret-canary"],"/synthetic/work"))
        # Source reader accepts old state0755 and private registry/index only.
        view=self.view();self.assertTrue(view.drained)
        decision=self.decide(view);self.assertEqual((decision.action,decision.reason),("HOLD","LEGACY_REQUEST_EXISTS"))
        self.assertEqual(decision.legacy_task,routing.LegacyTask("legacy","7","dispatched","Done","Failed",75))
        self.assertNotIn(KEY,repr(decision));self.assertNotIn("synthetic-secret-canary",repr(decision))
        self.assertNotIn(TOKEN,repr(view));self.assertNotIn(KEY,repr(view))
        # No bare legacy native ID is returned as a new registration; even a
        # new queue whose next native ID is also 7 is a different epoch.
        new=self.decide(view,request="never-registered")
        self.assertEqual((new.action,new.legacy_task),("PROTECTED_CANDIDATE",None))
        self.assertEqual(self.decide(view,hash_="0"*64).reason,"LEGACY_REQUEST_MISMATCH")
        for epoch in ("legacy","transition"):
            self.assertEqual(self.decide(view,request="never-registered",epoch=epoch).action,"HOLD")
        for pin in ("", "f"*64):
            self.assertEqual(self.decide(view,request="never-registered",pin=pin).reason,"LEGACY_EPOCH_UNCONFIRMED")

    def test_revoked_parked_missing_and_active_held_without_replay(self):
        stash={"Stashed":{"enqueue_at":None}}
        self.rows={"7":native(status=stash)};self.records={"7":registration(phase="revoked",row=self.rows["7"])};self.publish()
        view=self.view();self.assertTrue(view.drained);self.assertEqual(self.decide(view).legacy_task.native_state,"Stashed")
        self.records={"7":registration(phase="parked",row=self.rows["7"])};self.publish()
        view=self.view();self.assertFalse(view.drained);self.assertEqual(self.decide(view).action,"HOLD")
        self.assertEqual(self.decide(view,request="never-registered").action,"HOLD")
        self.rows={};view=self.view();self.assertEqual(self.decide(view).reason,"LEGACY_NATIVE_UNCONFIRMED")
        self.assertEqual(self.decide(view,request="never-registered").action,"HOLD")
        self.records={"7":registration()};self.publish();self.rows={"7":native(status={"Running":{}})}
        view=self.view();self.assertFalse(view.drained);self.assertEqual(self.decide(view,request="never-registered").action,"HOLD")

    def test_unregistered_parked_and_scheduled_stash_are_global_holds(self):
        self.rows["8"]=native("8",COMMAND.replace(TOKEN,"cd"*16),{"Stashed":{"enqueue_at":None}})
        self.assertFalse(self.view().drained)
        self.rows["8"]=native("8","/usr/bin/true",{"Stashed":{"enqueue_at":CREATED}})
        self.assertFalse(self.view().drained)
        self.rows["8"]=native("8","/usr/bin/true",{"Stashed":{"enqueue_at":None}})
        self.assertTrue(self.view().drained)
        self.freeze.unlink();self.assertFalse(self.view().drained)
        self.write(self.freeze,b"frozen\n");self.write(self.state/"resource-park-reconcile.json",b"{}")
        self.assertFalse(self.view().drained)

    def test_malformed_incomplete_or_changed_registry_refused(self):
        original=self.index.read_bytes();self.index.unlink()
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        self.assertFalse(self.index.exists())
        self.index.symlink_to(self.parked/"7.json")
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        self.index.unlink();self.write(self.index,original)
        twin=self.state/"index-hardlink";os.link(self.index,twin)
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        twin.unlink();self.index.chmod(0o644)
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        self.index.chmod(0o600);self.write(self.index,b"{}")
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        self.write(self.index,original)
        self.records["8"]=registration("8",row=native("8",COMMAND.replace(TOKEN,"cd"*16)),token="cd"*16)
        self.publish()
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)
        self.records.pop("8");(self.parked/"8.json").unlink();self.publish()
        self.parked.chmod(0o755)
        with self.assertRaises(routing.LegacyUnavailable):routing.read_registry(self.state)

    def test_file_replacement_after_read_detected(self):
        original=routing._read
        def read_and_replace(fd,name,limit):
            value=original(fd,name,limit)
            if name=="resource-registration-index.json":
                temp=self.state/"replacement";self.write(temp,value[0]);os.replace(temp,self.index)
            return value
        old_view=self.view()
        with patch.object(routing,"_read",side_effect=read_and_replace):
            with self.assertRaisesRegex(routing.LegacyUnavailable,"legacy routing evidence unavailable"):
                routing.read_registry(self.state)
        # Even byte-identical replacement after the earlier pin changes the
        # original-file evidence and invalidates the old epoch.
        new_view=self.view();self.assertNotEqual(new_view.digest,old_view.digest)
        self.assertEqual(self.decide(new_view,request="never-registered",pin=old_view.digest).action,"HOLD")

    def test_stale_forged_or_untrusted_projection_never_routes_new(self):
        view=self.view()
        altered=replace(view.registry.records[0],request_id="newly-forged-request")
        forged_registry=replace(view.registry,records=(altered,))
        forged=routing.build_view(forged_registry,view.native)
        self.assertNotEqual(forged.digest,view.digest)
        self.assertEqual(self.decide(forged,request=KEY,pin=view.digest).action,"HOLD")
        self.assertEqual(self.decide(replace(view,registry=forged_registry),request=KEY).action,"HOLD")
        malformed=replace(view.native[0],result="sensitive native diagnostic")
        with self.assertRaises(routing.LegacyUnavailable):routing.build_view(view.registry,(malformed,))
        # Native fingerprints include exact old command bytes and creation.
        changed=native(command=COMMAND+" altered")
        stale=routing.build_view(view.registry,projection({"7":changed}))
        self.assertFalse(stale.drained);self.assertEqual(self.decide(stale,request=KEY).reason,"LEGACY_NATIVE_UNCONFIRMED")
        for raw in (b'{"tasks":{},"tasks":{}}',b'{"tasks":{"7":{"id":7,"id":7}}}'):
            with self.assertRaises(routing.LegacyUnavailable):routing.project_native(raw)
        with self.assertRaises(routing.LegacyUnavailable):projection({"7":native(status=done({"Unknown":"secret"}))})
        suppressed=projection({"7":native(status=done({"FailedToSpawn":"sensitive native diagnostic"}))})[0]
        self.assertEqual(suppressed.result,"FailedToSpawn");self.assertIsNone(suppressed.native_code)


if __name__=="__main__":unittest.main()
