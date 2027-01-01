"""C1 schema, permanent identity capacity and denial-only retirement marker.
All actual files are disposable synthetic index records. No native/authority IO.
"""
import copy
import json
import os
import unittest
from datetime import datetime
from unittest.mock import patch

import resource_history_index as hi
import test_history_index as fixtures

NOW=1767225600.0

def projection():
    return {"latest":[],"days":[],"watermark":NOW,"omitted_max":None}

def runtime(pairs=(),tail=None):
    pairs=list(pairs)
    retained=sum(r["state"]=="ARCHIVED" and r["native_presence"]=="RETAINED" for _,r in pairs)
    removed=sum(r["state"]=="ARCHIVED" and r["native_presence"]=="REMOVED" for _,r in pairs)
    aborted=sum(r["state"]=="ABORTED" for _,r in pairs)
    hot=[(t,r) for t,r in pairs if r["state"]=="HOT"]
    raw=int(tail is not None and tail["kind"]=="raw")
    return {"pair_count":len(pairs),"native_count":sum(r["binding"] is not None for _,r in hot)+retained+raw,
            "hot":hi.runtime_projection(hot),"cold":{"count":retained,"digest":fixtures.sha("cold")},
            "raw":{"count":raw,"digest":fixtures.sha("raw")},"policy":fixtures.sha("policy"),
            "endpoint_config":fixtures.CONF,"pending_token":None,"raw_pending":None,"cold_registry_max_created":None,
            "retirement":None,"projection":projection(),"removed_count":removed,"aborted_count":aborted}

def fresh_manifest():
    value=fixtures.manifest([])
    value.update(schema=2,kind="fresh",source_version="0.1.7")
    return value

def fact(record,kind="STARTED_EXIT"):
    binding=record["binding"];birth=datetime.fromisoformat(binding["created_at"]).timestamp()
    term=record["terminal"];wrapper=term["wrapper_result"]
    result=wrapper if wrapper in ("Success","Failed","Killed","DependencyFailed") else "Other"
    value={"schema":1,"proof_kind":kind,"kind":"unit","group":"unit","telemetry":{
        "task_id":binding["task_id"],"key":hi._sha((binding["task_id"]+"|"+binding["created_at"]).encode()),
        "created":birth,"kind":"unit","repo_hash":fixtures.sha("repo"),"command_hash":fixtures.sha("command"),
        "enqueued":birth,"started":birth if kind=="STARTED_EXIT" else None,"ended":birth+1,
        "result":result,"exit_code":term["wrapper_code"],"registry_created":birth}}
    if kind=="VERIFIED_NO_START":value["telemetry"]["reported_start"]=birth+1
    return value

class RetirementSchemaTests(unittest.TestCase):
    def fixture(self,pairs=(),tail=None,*,fresh=False):
        f=fixtures.TestHistoryIndex();self.addCleanup(f.doCleanups)
        store,index,anchor=f.fixture(initialize=False)
        values=list(pairs);r=runtime(values,tail)
        m=fresh_manifest() if fresh else fixtures.manifest(values,tail=tail,native_count=r["native_count"])
        root=store.initialize(values,m,fixtures.GEN,tail,fixtures.EPOCH,runtime=r)
        return store,index,anchor,root

    def assert_held(self,fn,*args,**kw):
        with self.assertRaises(hi.HistoryHeld):fn(*args,**kw)

    def snapshot(self,index,anchor):
        return {str(p):p.read_bytes() for directory in (index,anchor) for p in directory.iterdir()}

    def test_fresh_provenance_distinct_and_empty_current_projection(self):
        store,index,anchor,root=self.fixture(fresh=True)
        self.assertEqual(root,store.current());self.assertEqual(store.audit(),0)
        self.assertEqual(store.runtime_root()[1]["runtime"]["projection"],projection())
        f=fixtures.TestHistoryIndex();self.addCleanup(f.doCleanups)
        store,index,anchor=f.fixture(initialize=False)
        m=fresh_manifest();m["inventory"]["native"]["count"]=1
        self.assert_held(store.initialize,[],m,fixtures.GEN,None,fixtures.EPOCH,runtime=runtime())
        self.assertEqual(list(index.iterdir()),[]);self.assertEqual(list(anchor.iterdir()),[])

    def test_typed_terminal_facts_crosslink_and_no_start_aborted(self):
        t,r=fixtures.pair(1,"ARCHIVED");r["terminal_facts"]=fact(r)
        hi._token_entry(r,t,fixtures.SCOPE,fixtures.IDENTITY)
        dep_t,dep=fixtures.pair(2,"ARCHIVED");dep["terminal"].update(wrapper_result="DependencyFailed",payload_state="UNKNOWN",payload_exit_code=None)
        dep["terminal_facts"]=fact(dep,"VERIFIED_NO_START");hi._token_entry(dep,dep_t,fixtures.SCOPE,fixtures.IDENTITY)
        spawn_t,spawn=fixtures.pair(3,"ARCHIVED");spawn["terminal"].update(wrapper_result="FailedToSpawn",payload_state="UNKNOWN",payload_exit_code=None)
        spawn["terminal_facts"]=fact(spawn,"VERIFIED_NO_START");hi._token_entry(spawn,spawn_t,fixtures.SCOPE,fixtures.IDENTITY)
        abort_t,abort=fixtures.pair(4,"ABORTED");abort["terminal_facts"]={"schema":1,"proof_kind":"ABORTED","kind":"unit","group":"unit","telemetry":None}
        hi._token_entry(abort,abort_t,fixtures.SCOPE,fixtures.IDENTITY)
        for obj,key,wrong in ((r,"key","f"*64),(r,"task_id","2"),(r,"created",NOW+1),
                              (dep,"started",NOW),(dep,"exit_code",0),(spawn,"result","Success")):
            bad=copy.deepcopy(obj);bad["terminal_facts"]["telemetry"][key]=wrong
            self.assert_held(hi._token_entry,bad,bad["binding"]["token"],fixtures.SCOPE,fixtures.IDENTITY)
        for rec in (dep,spawn):
            bad=copy.deepcopy(rec);bad["terminal_facts"]["telemetry"].pop("reported_start")
            self.assert_held(hi._token_entry,bad,bad["binding"]["token"],fixtures.SCOPE,fixtures.IDENTITY)
        bad=copy.deepcopy(r);bad["terminal_facts"]["telemetry"]["reported_start"]=NOW
        self.assert_held(hi._token_entry,bad,t,fixtures.SCOPE,fixtures.IDENTITY)
        bad=copy.deepcopy(r);bad["terminal_facts"]["group"]="build"
        self.assert_held(hi._token_entry,bad,t,fixtures.SCOPE,fixtures.IDENTITY)
        bad=copy.deepcopy(abort);bad["terminal_facts"].pop("kind")
        self.assert_held(hi._token_entry,bad,abort_t,fixtures.SCOPE,fixtures.IDENTITY)
        bad=copy.deepcopy(abort);bad["terminal_facts"]["telemetry"]=fact(r)["telemetry"]
        self.assert_held(hi._token_entry,bad,abort_t,fixtures.SCOPE,fixtures.IDENTITY)
        t,hot=fixtures.pair(5,bound=True);hot["terminal_facts"]=fact(r)
        self.assert_held(hi._token_entry,hot,t,fixtures.SCOPE,fixtures.IDENTITY)

    def test_reserve_for_all_colliding_hot_records_before_native_add(self):
        first=fixtures.pair(1,bound=True,alias_bucket=1,token_bucket=2)
        second=fixtures.pair(2,alias_bucket=3,token_bucket=2)
        distinct=fixtures.pair(3,alias_bucket=4,token_bucket=5)
        with patch.object(hi,"SHARD_LIMIT",6000):
            store,index,anchor,root=self.fixture([first],tail=fixtures.raw_tail())
            before=self.snapshot(index,anchor)
            self.assert_held(store.check_insert_pair,root,*second,fixtures.GEN,hot_pairs=[first])
            self.assert_held(store.insert_pair,root,*second,fixtures.GEN,hot_pairs=[first])
            self.assertEqual(self.snapshot(index,anchor),before);self.assertEqual(store.current(),root)
            self.assertIsNone(store.lookup_alias(second[1]["alias"]))
            new=store.insert_pair(root,*distinct,fixtures.GEN,hot_pairs=[first])
            self.assertEqual(new,store.current());self.assertEqual(store.lookup_token(distinct[0]),distinct[1])

    def test_pending_marker_deny_all_ordinary_reads_even_authenticated(self):
        store,index,anchor,witness=self.fixture(fresh=True)
        _,root=store.runtime_root()
        marker={"schema":1,"kind":"archive","phase":"prepared","token":"a"*32,"plan_sha256":"b"*64,"prior_seq":0}
        root["seq"]=1;root["runtime"]["retirement"]=marker
        raw=store._encode(hi.ROOT,root["epoch"],root,hi.ROOT_LIMIT)
        ar=store._encode(hi.ANCHOR,root["epoch"],store._anchor_value(root,raw),hi.ANCHOR_LIMIT,True)
        (index/hi.ROOT).write_bytes(raw);(anchor/hi.ANCHOR).write_bytes(ar)
        before=self.snapshot(index,anchor)
        self.assert_held(store.current);self.assert_held(store.runtime_root);self.assert_held(store.lookup_token,"a"*32);self.assert_held(store.audit)
        self.assertEqual(self.snapshot(index,anchor),before)
        with store._dirs() as (fd,afd):
            exact=store._load(fd,afd,allow_retirement=True);self.assertEqual(exact[0]["runtime"]["retirement"],marker)
        bad=copy.deepcopy(root);bad["runtime"]["retirement"]["prior_seq"]=1
        self.assert_held(store._root_schema,bad)

    def test_c_counts_projection_and_legacy_shape_exact(self):
        t,r=fixtures.pair(1,"ARCHIVED");r["terminal_facts"]=fact(r)
        tail=fixtures.raw_tail()
        rtime=runtime([(t,r)],tail);hi._runtime_fields(rtime)
        for key,value in (("removed_count",0),("aborted_count",1),("pair_count",2)):
            wrong=copy.deepcopy(rtime);wrong[key]=value;self.assert_held(hi._runtime_fields,wrong)
        bad=copy.deepcopy(rtime);bad["projection"]["latest"]=[[NOW,5],[NOW+1,5]]
        self.assert_held(hi._runtime_fields,bad)
        bad=copy.deepcopy(rtime);bad["projection"]["omitted_max"]=NOW
        self.assert_held(hi._runtime_fields,bad)
        legacy={k:v for k,v in rtime.items() if k not in hi._RUNTIME_C}
        hi._runtime_fields(legacy)
        legacy["retirement"]=None;self.assert_held(hi._runtime_fields,legacy)


    def signed_shard_replace(self,store,index,anchor,token,update):
        # Synthetic signed-but-structurally-invalid state reproduces failures
        # at the selected-read boundary without an actual mutation authority.
        bucket=int(token[:2],16);name=hi._shard_name(bucket)
        with store._dirs() as (fd,afd):
            snap=store._load(fd,afd);root=copy.deepcopy(snap[0]);data,_=store._shard(fd,root,bucket)
        update(data["token:"+token])
        raw=store._encode(name,root["epoch"],data,hi.SHARD_LIMIT)
        root["shards"][bucket]={"digest":hi._sha(raw),"count":len(data)}
        rr=store._encode(hi.ROOT,root["epoch"],root,hi.ROOT_LIMIT)
        aa=store._encode(hi.ANCHOR,root["epoch"],store._anchor_value(root,rr),hi.ANCHOR_LIMIT,True)
        (index/name).write_bytes(raw);(index/hi.ROOT).write_bytes(rr);(anchor/hi.ANCHOR).write_bytes(aa)

    def test_selected_c_terminal_facts_required_legacy_facts_forbidden(self):
        token,record=fixtures.pair(1,"ARCHIVED");record["terminal_facts"]=fact(record)
        store,index,anchor,_=self.fixture([(token,record)],tail=fixtures.raw_tail())
        self.assertEqual(store.lookup_token(token),record)
        self.signed_shard_replace(store,index,anchor,token,lambda r:r.pop("terminal_facts"))
        before=self.snapshot(index,anchor)
        self.assert_held(store.lookup_token,token);self.assert_held(store.resolve_alias,record["alias"],record["contract"]);self.assert_held(store.audit)
        self.assertEqual(self.snapshot(index,anchor),before)
        legacy=fixtures.TestHistoryIndex();self.addCleanup(legacy.doCleanups)
        token,record=fixtures.pair(2,"ARCHIVED")
        store,index,anchor=legacy.fixture([(token,record)],tail=fixtures.raw_tail())
        self.signed_shard_replace(store,index,anchor,token,lambda r:r.update(terminal_facts=fact(r)))
        before=self.snapshot(index,anchor)
        self.assert_held(store.lookup_token,token);self.assert_held(store.audit)
        self.assertEqual(self.snapshot(index,anchor),before)

    def test_selected_c_signed_shard_future_reserve_is_checked(self):
        first=fixtures.pair(1,bound=True,alias_bucket=1,token_bucket=2)
        second=fixtures.pair(2,bound=True,alias_bucket=3,token_bucket=2)
        store,index,anchor,_=self.fixture([first,second],tail=fixtures.raw_tail())
        self.assertLess((index/hi._shard_name(2)).stat().st_size,6000)
        before=self.snapshot(index,anchor)
        with patch.object(hi,"SHARD_LIMIT",6000):
            self.assert_held(store.lookup_token,first[0]);self.assert_held(store.audit)
        self.assertEqual(self.snapshot(index,anchor),before)

if __name__=="__main__":unittest.main()
