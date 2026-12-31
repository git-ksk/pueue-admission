"""C3 pure index retirement transaction: synthetic evidence only, no native IO."""
import copy
import unittest
from unittest.mock import patch
import resource_history_index as hi
import test_history_index as fixtures
import test_history_retirement_schema as schema

class RetirementTransactionTests(unittest.TestCase):
    def setUp(self):
        self.f=schema.RetirementSchemaTests();self.addCleanup(self.f.doCleanups)
        self.token,self.old=fixtures.pair(1,bound=True);self.hot=[(self.token,self.old)]
        self.store,self.index,self.anchor,self.root=self.f.fixture(self.hot,tail=fixtures.raw_tail())
        _,self.archived=fixtures.pair(1,"ARCHIVED")
        self.archived["native_presence"]="RETAINED";self.archived["policy"]=fixtures.sha("policy")
        self.archived["terminal_facts"]=schema.fact(self.archived)
        fact=self.archived["terminal_facts"]["telemetry"];day=int(fact["ended"]//86400)
        b=hi._canonical([fact]);self.projection={"latest":[[fact["registry_created"],1]],"days":[
            {"day":day,"count":1,"size":len(b),"digest":hi._sha(b),"max_end":fact["ended"]}],
            "watermark":fact["ended"]+1,"omitted_max":None}
        self.cold={"count":1,"digest":fixtures.sha("retained")}
        self.before=fixtures.sha("source-authenticated-before");self.after=fixtures.sha("source-authenticated-after")
        self.stages=[]

    def snapshot(self):return self.f.snapshot(self.index,self.anchor)
    def held(self,call,*args,**kw):self.f.assert_held(call,*args,**kw)
    def plan(self):
        return self.store.plan_retirement(self.root,self.token,self.archived,self.hot,self.cold,self.projection,self.before,self.after)
    def verify(self,plan,stage):
        self.stages.append(stage)
        return {"plan_sha256":hi._sha(hi._canonical(plan)),"stage":stage,"archive":plan["new_record"]["archive"],
                "projection":plan["projection_after"],
                "source_proof":plan["source_before"] if stage=="archive_durable" else plan["source_after"]}
    def prepare(self):
        plan=self.plan();digest=hi._sha(hi._canonical(plan))
        return self.store.begin_retirement(self.root,plan,self.hot),digest,plan
    def archive(self):
        root,digest,plan=self.prepare()
        root=self.store.commit_archive(root,digest,self.hot,self.verify)
        return self.store.finish_archive(root,digest,[],self.verify)

    def test_archive_then_remove_permanent_alias_and_monotonic_tail(self):
        before=self.snapshot();plan=self.plan();self.assertEqual(self.snapshot(),before)
        root,digest,_=self.prepare()
        self.held(self.store.lookup_token,self.token);self.held(self.store.current)
        with self.store._dirs() as (fd,afd):
            snap=self.store._load(fd,afd,allow_retirement=True);self.assertEqual(snap[0]["runtime"]["retirement"]["phase"],"prepared")
            self.assertEqual(self.store._lookup(fd,snap[0],"token:"+self.token,{}),self.old)
        root=self.store.commit_archive(root,digest,self.hot,self.verify)
        self.held(self.store.current)
        with self.store._dirs() as (fd,afd):
            snap=self.store._load(fd,afd,allow_retirement=True);self.assertEqual(snap[0]["runtime"]["retirement"]["phase"],"archive_committed")
            self.assertEqual(self.store._lookup(fd,snap[0],"token:"+self.token,{}),self.archived)
        root=self.store.finish_archive(root,digest,[],self.verify)
        self.assertFalse((self.anchor/hi.RETIREMENT_PLAN).exists());self.assertEqual(self.store.current(),root)
        self.assertEqual(self.store.resolve_alias(self.old["alias"],self.old["contract"]).record,self.archived)
        _,v=self.store.runtime_root()
        self.assertEqual(v["runtime"]["native_count"],2);self.assertEqual(v["runtime"]["hot"]["count"],0)
        self.assertEqual(v["runtime"]["cold"]["count"],1);self.assertEqual(v["native_tail"],fixtures.raw_tail())
        self.assertEqual(self.stages,["archive_durable","archive_retired","archive_retired"])
        removed={**self.archived,"native_presence":"REMOVED"}
        plan=self.store.plan_retirement(root,self.token,removed,[],{"count":0,"digest":fixtures.sha("empty-retained")},
                                         self.projection,self.before,self.after)
        digest=hi._sha(hi._canonical(plan));prepared=self.store.begin_retirement(root,plan,[])
        self.held(self.store.current)
        root=self.store.finish_remove(prepared,digest,[],self.verify)
        _,v=self.store.runtime_root()
        self.assertEqual(v["runtime"]["native_count"],1);self.assertEqual(v["runtime"]["removed_count"],1)
        self.assertEqual(v["runtime"]["cold"]["count"],0);self.assertEqual(v["runtime"]["pair_count"],1)
        self.assertEqual(v["native_tail"],fixtures.raw_tail());self.assertEqual(v["runtime"]["projection"],self.projection)
        self.assertEqual(self.store.resolve_alias(self.old["alias"],self.old["contract"]).record,removed)
        self.assertEqual(self.store.audit(),1);self.held(self.store.finish_remove,prepared,digest,[],self.verify)

    def test_wrong_projection_and_stable_identity_hold_before_writes(self):
        before=self.snapshot()
        bad=copy.deepcopy(self.projection);bad["latest"]=[]
        self.held(self.store.plan_retirement,self.root,self.token,self.archived,self.hot,self.cold,bad,self.before,self.after)
        bad=copy.deepcopy(self.archived);bad["contract"]=fixtures.sha("different-contract")
        self.held(self.store.plan_retirement,self.root,self.token,bad,self.hot,self.cold,self.projection,self.before,self.after)
        self.assertEqual(self.snapshot(),before)
        plan=self.plan();plan["cold_after"]["count"]=2
        self.held(self.store.begin_retirement,self.root,plan,self.hot)
        self.assertEqual(self.snapshot(),before)

    def test_typed_projection_and_retained_facts_cannot_reencode(self):
        original=self.snapshot()
        projection=copy.deepcopy(self.projection)
        projection["latest"][0][0]=int(projection["latest"][0][0])
        self.assertEqual(projection,self.projection)
        self.held(self.store.plan_retirement,self.root,self.token,self.archived,self.hot,self.cold,
                  projection,self.before,self.after)
        projection=copy.deepcopy(self.projection)
        projection["days"][0]["max_end"]=int(projection["days"][0]["max_end"])
        self.assertEqual(projection,self.projection)
        self.held(self.store.plan_retirement,self.root,self.token,self.archived,self.hot,self.cold,
                  projection,self.before,self.after)
        self.assertEqual(original,self.snapshot())
        root=self.archive();original=self.snapshot()
        removed={**copy.deepcopy(self.archived),"native_presence":"REMOVED"}
        removed["terminal_facts"]["telemetry"]["created"]=int(removed["terminal_facts"]["telemetry"]["created"])
        self.assertEqual(removed,{**self.archived,"native_presence":"REMOVED"})
        cold={"count":0,"digest":fixtures.sha("empty-retained")}
        self.held(self.store.plan_retirement,root,self.token,removed,[],cold,self.projection,self.before,self.after)
        removed={**self.archived,"native_presence":"REMOVED"}
        self.held(self.store.plan_retirement,root,self.token,removed,[],cold,projection,self.before,self.after)
        self.assertEqual(original,self.snapshot())

    def test_projection_retains_partially_live_cutoff_day(self):
        fact=copy.deepcopy(self.archived["terminal_facts"]["telemetry"])
        day=int(fact["ended"]//86400);base=day*86400
        fact["ended"]=base+30
        prior={"latest":[],"days":[{"day":day,"count":2,"size":300,"digest":fixtures.sha("prior-day"),
                   "max_end":base+20}],"watermark":base+hi.PROJECTION_RETENTION,
               "omitted_max":None}
        updated={"latest":[[fact["registry_created"],int(fact["task_id"])]],
                 "days":[{"day":day,"count":3,"size":450,"digest":fixtures.sha("updated-day"),
                          "max_end":base+30}],"watermark":base+hi.PROJECTION_RETENTION+10,"omitted_max":None}
        hi._projection_advance(prior,updated,fact)
        bad=copy.deepcopy(updated);bad["days"][0]["count"]=2
        self.held(hi._projection_advance,prior,bad,fact)
        bad=copy.deepcopy(updated);bad["omitted_max"]=base+1
        self.held(hi._projection_advance,prior,bad,fact)

    def test_operation_local_pending_view_requires_exact_plan_and_phase(self):
        root,digest,plan=self.prepare()
        with self.store._retirement_read_scope(plan,"prepared") as (witness,descriptor,check):
            self.assertEqual(witness,root);self.assertTrue(check())
            self.assertEqual(descriptor["runtime"]["retirement"]["phase"],"prepared")
            self.held(self.store.current)
            bad=copy.deepcopy(plan);bad["source_before"]="e"*64
            with self.assertRaises(hi.HistoryHeld):
                with self.store._retirement_read_scope(bad,"prepared"):pass
            with self.assertRaises(hi.HistoryHeld):
                with self.store._retirement_read_scope(plan,"archive_committed"):pass
        root=self.store.commit_archive(root,digest,self.hot,self.verify)
        with self.store._retirement_read_scope(plan,"archive_committed") as (witness,_,check):
            self.assertEqual(witness,root);self.assertTrue(check())
        phases=[]
        def verify(p,stage):
            phase="archive_committed" if not phases else "verified"
            with self.store._retirement_read_scope(p,phase) as (_,descriptor,check):
                phases.append(descriptor["runtime"]["retirement"]["phase"]);self.assertTrue(check())
            return self.verify(p,stage)
        self.store.finish_archive(root,digest,[],verify)
        self.assertEqual(phases,["archive_committed","verified"])
        with self.assertRaises(hi.HistoryHeld):
            with self.store._retirement_read_scope(plan,"verified"):pass

    def test_plan_only_orphan_is_denial_only_before_index_marker(self):
        plan=self.plan()
        with patch.object(self.store,"_commit_changes",side_effect=OSError("synthetic-before-index-marker")):
            with self.assertRaises(hi.HistoryHeld):self.store.begin_retirement(self.root,plan,self.hot)
        self.assertTrue((self.anchor/hi.RETIREMENT_PLAN).exists())
        self.held(self.store.current);self.held(self.store.resolve_alias,self.old["alias"],self.old["contract"])
        before=self.snapshot();self.held(self.store.begin_retirement,self.root,plan,self.hot);self.assertEqual(self.snapshot(),before)

    def test_archive_readback_denial_preserves_pending_intent_no_write(self):
        root,digest,plan=self.prepare();before=self.snapshot()
        self.held(self.store.commit_archive,root,digest,self.hot,lambda p,s:False)
        def wrong_typed(p,s):
            proof=self.verify(p,s);proof["archive"]={**proof["archive"],"bytes":float(proof["archive"]["bytes"])}
            return proof
        self.held(self.store.commit_archive,root,digest,self.hot,wrong_typed)
        self.held(self.store.commit_archive,root,"f"*64,self.hot,self.verify)
        self.assertEqual(self.snapshot(),before);self.held(self.store.current)

    def test_index_partial_commit_never_looks_like_available_state(self):
        root,digest,plan=self.prepare();original=hi._replace
        def fail(fd,name,data,pin):
            original(fd,name,data,pin)
            if name.startswith("shard-"):raise OSError("synthetic lost shard write acknowledgement")
        with patch.object(hi,"_replace",side_effect=fail):
            with self.assertRaises(hi.HistoryHeld):self.store.commit_archive(root,digest,self.hot,self.verify)
        self.assertTrue((self.anchor/hi.INTENT).exists());self.assertTrue((self.anchor/hi.RETIREMENT_PLAN).exists())
        self.held(self.store.current);self.held(self.store.lookup_token,self.token)

    def test_final_external_readback_failure_keeps_plan_and_verified_root(self):
        root,digest,_=self.prepare();root=self.store.commit_archive(root,digest,self.hot,self.verify)
        calls=[]
        def fail(plan,stage):
            calls.append(stage)
            return self.verify(plan,stage) if len(calls)==1 else False
        self.held(self.store.finish_archive,root,digest,[],fail)
        self.assertEqual(calls,["archive_retired","archive_retired"])
        self.assertTrue((self.anchor/hi.RETIREMENT_PLAN).exists())
        self.held(self.store.current);self.held(self.store.lookup_token,self.token)
        with self.store._dirs() as (fd,afd):
            snap=self.store._load(fd,afd,allow_retirement=True);self.assertEqual(snap[0]["runtime"]["retirement"]["phase"],"verified")

    def test_remove_external_readback_denied_no_index_removal(self):
        root=self.archive();removed={**self.archived,"native_presence":"REMOVED"}
        plan=self.store.plan_retirement(root,self.token,removed,[],{"count":0,"digest":fixtures.sha("empty-retained")},
                                         self.projection,self.before,self.after)
        digest=hi._sha(hi._canonical(plan));root=self.store.begin_retirement(root,plan,[])
        before=self.snapshot()
        self.held(self.store.finish_remove,root,digest,[],lambda p,s:False)
        self.assertEqual(self.snapshot(),before);self.held(self.store.current)


    def test_plan_unlink_fsync_failure_preserves_verified_root_hold(self):
        root,digest,_=self.prepare();root=self.store.commit_archive(root,digest,self.hot,self.verify)
        original=hi.os.fsync
        def fail(fd):
            if not (self.anchor/hi.RETIREMENT_PLAN).exists():raise OSError("synthetic plan retirement fsync")
            return original(fd)
        with patch.object(hi.os,"fsync",side_effect=fail):
            self.held(self.store.finish_archive,root,digest,[],self.verify)
        self.assertFalse((self.anchor/hi.RETIREMENT_PLAN).exists())
        self.held(self.store.current);self.held(self.store.lookup_token,self.token)
        with self.store._dirs() as (fd,afd):
            snap=self.store._load(fd,afd,allow_retirement=True)
            self.assertEqual(snap[0]["runtime"]["retirement"]["phase"],"verified")

if __name__=="__main__":unittest.main()
