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

    def test_reviewed_quarantine_exact_historical_and_revoked_set_only(self):
        def add(ident,token,phase,row,key):
            rec=registration(ident,phase,row,token,key)
            self.records[ident]=rec
            if row is not None:self.rows[ident]=row
            return rec
        # Historical v1 unkeyed direct registration: no creation field or
        # parked marker, but its exact native fingerprint/worker token agrees.
        token8="cd"*16;row8=native("8",COMMAND.replace(TOKEN,token8).replace(" --parked v2",""),done("Success"))
        rec8=add("8",token8,"dispatched",row8,"unused8")
        for k in ("task_created_at","version","request_id","request_hash"):rec8.pop(k)
        rec8["legacy_fingerprint"]="1"*64
        # Historical v2 unkeyed registration with its parked marker intact.
        token9="ef"*16;row9=native("9",COMMAND.replace(TOKEN,token9),done("Killed"))
        rec9=add("9",token9,"dispatched",row9,"unused9")
        for k in ("task_created_at","request_id","request_hash"):rec9.pop(k)
        # Revoked keyed history may be missing only as explicitly reviewed
        # deny-only evidence, not a new task or proof of what executed.
        token10="23"*16;rec10=registration("10","revoked",native("10",COMMAND.replace(TOKEN,token10)),token10,"revoked-missing")
        self.records["10"]=rec10
        token11="45"*16;row11=native("11",COMMAND.replace(TOKEN,token11),{"Stashed":{"enqueue_at":None}})
        add("11",token11,"revoked",row11,"revoked-stash")
        self.publish();view=self.view()
        self.assertFalse(view.drained);self.assertTrue(view.reviewed_drain_possible)
        self.assertEqual({x.classification for x in view.review_items},{"UNKEYED_V1_NO_CREATION_TERMINAL","UNKEYED_V2_NO_CREATION_TERMINAL",
                          "REVOKED_NATIVE_MISSING","REVOKED_STASH_PRESERVED"})
        self.assertEqual(len(view.review_items),4)
        self.assertEqual(self.decide(view,request="new-key").action,"HOLD")
        review=routing.QuarantineReview(view.digest,view.review_items,view.review_digest)
        def route(request="new-key",approval=review,selected=view):
            return routing.decide(selected,epoch="protected",pinned_digest=selected.digest,request_id=request,
                                  request_hash=REQUEST_HASH,reviewed_quarantine=approval)
        self.assertEqual(route().action,"PROTECTED_CANDIDATE")
        self.assertEqual(route(KEY).reason,"LEGACY_REQUEST_EXISTS")
        self.assertEqual(route("revoked-missing").reason,"LEGACY_NATIVE_UNCONFIRMED")
        self.assertEqual(route("revoked-stash").legacy_task.epoch,"legacy")
        self.assertEqual(route(None).action,"HOLD")
        for altered in (replace(review,items=review.items[:-1]),replace(review,items=review.items+(review.items[-1],)),
                        replace(review,review_digest="0"*64),replace(review,snapshot_digest="0"*64),
                        replace(review,items=tuple(replace(x,record_digest="0"*64) for x in review.items))):
            self.assertEqual(route(approval=altered).action,"HOLD")
        # An actual revocation receipt is no longer a never-dispatched
        # exception. Even a newly assembled review cannot bypass this hold.
        waiting=self.state/"resource-waiting";waiting.mkdir(mode=0o700);self.write(waiting/(token10+".json"),b"{}")
        changed=self.view();self.assertFalse(changed.reviewed_drain_possible)
        self.assertEqual(route(selected=changed).action,"HOLD")
        self.assertEqual(route(approval=routing.QuarantineReview(changed.digest,changed.review_items,changed.review_digest),selected=changed).action,"HOLD")
        (waiting/(token10+".json")).unlink()
        archive=self.state/("resource-v2-lease-recovered-10-"+token10+"-20261220-120001-000001-evidence.json")
        self.write(archive,b"synthetic archived material must remain unread")
        changed=self.view();self.assertFalse(changed.reviewed_drain_possible)
        self.assertEqual(route(approval=routing.QuarantineReview(changed.digest,changed.review_items,changed.review_digest),selected=changed).action,"HOLD")
        archive.unlink()
        # Another numeric row with the revoked token is not "missing" even
        # when its terminal native command lacks the parked option.
        self.rows["12"]=native("12",COMMAND.replace(TOKEN,token10).replace(" --parked v2",""),done("Success"))
        changed=self.view();self.assertFalse(changed.reviewed_drain_possible)
        self.assertEqual(route(approval=routing.QuarantineReview(changed.digest,changed.review_items,changed.review_digest),selected=changed).action,"HOLD")
        self.rows.pop("12")
        self.rows["8"]=native("8",row8["command"]+" changed",done("Success"))
        changed=self.view();self.assertFalse(changed.reviewed_drain_possible)
        self.assertEqual(route(approval=routing.QuarantineReview(changed.digest,changed.review_items,changed.review_digest),selected=changed).action,"HOLD")

    def test_one_exact_unregistered_direct_terminal_pair_is_deny_only_review(self):
        token="aa"*16;direct=COMMAND.replace(TOKEN,token).replace(" --parked v2","")
        self.rows["8"]=native("8",direct,done("Success"))
        self.rows["9"]=native("9",direct,done({"Failed":75}))
        view=self.view();self.assertFalse(view.drained);self.assertTrue(view.reviewed_drain_possible)
        self.assertEqual([x.classification for x in view.review_items],["UNREGISTERED_DIRECT_TERMINAL_PAIR"])
        self.assertEqual(self.decide(view,request="new-key").action,"HOLD")
        approval=routing.QuarantineReview(view.digest,view.review_items,view.review_digest)
        def route(selected,request="new-key"):
            return routing.decide(selected,epoch="protected",pinned_digest=selected.digest,request_id=request,
                                  request_hash=REQUEST_HASH,reviewed_quarantine=approval)
        self.assertEqual(route(view).action,"PROTECTED_CANDIDATE")
        self.assertEqual(route(view,KEY).reason,"LEGACY_REQUEST_EXISTS")
        self.assertEqual(route(view,None).action,"HOLD")
        # Any changed member needs a different exact reviewed pin, never
        # inherits the first pair's approval.
        self.rows["9"]["status"]["Done"]["end"]="2026-12-20T12:03:00+00:00"
        changed=self.view();self.assertNotEqual(changed.review_digest,view.review_digest)
        self.assertEqual(route(changed).action,"HOLD")
        self.rows["10"]=native("10",direct,done("Success"))
        with self.assertRaises(routing.LegacyUnavailable):self.view()
        self.rows.pop("10")
        self.rows["9"]=native("9",direct,{"Running":{}})
        with self.assertRaises(routing.LegacyUnavailable):self.view()
        self.rows["9"]=native("9",COMMAND.replace(TOKEN,token),done("Success"))
        with self.assertRaises(routing.LegacyUnavailable):self.view()
        self.rows["9"]=native("9",direct,done("Success"))
        other=direct.replace(token,"bb"*16);self.rows["10"]=native("10",other,done("Success"));self.rows["11"]=native("11",other,done("Success"))
        with self.assertRaises(routing.LegacyUnavailable):self.view()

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
        restarted=native();restarted["status"]["Done"]["enqueued_at"]=END
        restarted["status"]["Done"]["start"]=END
        restarted["status"]["Done"]["end"]="2026-12-20T12:02:00+00:00"
        observed=projection({"7":restarted});self.assertEqual(view.native[0].fingerprint,observed[0].fingerprint)
        restarted_view=routing.build_view(view.registry,observed)
        self.assertNotEqual(view.digest,restarted_view.digest)
        self.assertEqual(self.decide(restarted_view,request="new-key",pin=view.digest).action,"HOLD")
        duplicate=native("8",COMMAND.replace(" --parked v2",""),done("Success"))
        with self.assertRaises(routing.LegacyUnavailable):routing.build_view(view.registry,projection({"7":self.rows["7"],"8":duplicate}))
        changed=native(command=COMMAND+" altered")
        stale=routing.build_view(view.registry,projection({"7":changed}))
        self.assertFalse(stale.drained);self.assertEqual(self.decide(stale,request=KEY).reason,"LEGACY_NATIVE_UNCONFIRMED")
        for raw in (b'{"tasks":{},"tasks":{}}',b'{"tasks":{"7":{"id":7,"id":7}}}'):
            with self.assertRaises(routing.LegacyUnavailable):routing.project_native(raw)
        with self.assertRaises(routing.LegacyUnavailable):projection({"7":native(status=done({"Unknown":"secret"}))})
        suppressed=projection({"7":native(status=done({"FailedToSpawn":"sensitive native diagnostic"}))})[0]
        self.assertEqual(suppressed.result,"FailedToSpawn");self.assertIsNone(suppressed.native_code)


if __name__=="__main__":unittest.main()
