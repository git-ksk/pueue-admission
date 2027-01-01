"""C1/C3 authenticated FILE-BACKED scale and C2 30-day model acceptance.

All keys, terminal/source witnesses and native IDs are synthetic. No running
daemon, real releases, file-backed payload archives, worker locks or native
retirement authority are claimed. This does not replace actual Mac acceptance.
"""
import os
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

import resource_history_index as hi
import resource_history_projection as project
import test_history_index as fixtures
import test_history_retirement_schema as schema


class ContinuousHistoryScale(unittest.TestCase):
    def create(self,count,hot_count):
        fixture=fixtures.TestHistoryIndex()
        self.addCleanup(fixture.doCleanups)
        store,index,anchor=fixture.fixture(initialize=False)
        terminal=[fixtures.pair(i,"ARCHIVED") for i in range(1,count+1)]
        for token,record in terminal:
            record["terminal_facts"]=schema.fact(record)
        hot=[fixtures.pair(count+i,bound=True) for i in range(1,hot_count+1)]
        values=terminal+hot;tail=fixtures.raw_tail()
        runtime=schema.runtime(values,tail)
        # The initial model represents a verified old migrated inventory.
        # All old terminal observations are earlier than the telemetry window.
        now=schema.NOW+15*project.DAY
        runtime["projection"]=project.archive_bootstrap(now,
            (project.Fact(**r["terminal_facts"]["telemetry"]) for _,r in terminal))
        witness=store.initialize(values,fixtures.manifest(values,tail=tail,native_count=runtime["native_count"]),
                                 fixtures.GEN,tail,fixtures.EPOCH,runtime=runtime)
        self.assertEqual(store.audit(),count+hot_count)  # explicit offline inventory only
        # Synthetic archive/lock names deliberately exist but cannot be
        # interpreted or opened by normal selected index reads.
        archives=index.parent/"archive-synthetic";archives.mkdir(mode=0o700)
        (archives/"opaque.sealed").write_bytes(b"not a decryptable archive")
        lockdir=index.parent/"historical-locks";lockdir.mkdir(mode=0o700)
        for name in ("old-1.lock","old-10000.lock"):(lockdir/name).touch(mode=0o600)
        return fixture,store,index,anchor,witness,terminal,hot

    def assert_lookup(self,fixture,store,index,anchor,fn,expected,*,max_shards):
        # Deterministic actual open counts and no directory scans. Timing is
        # diagnostic only; no flaky platform-specific elapsed-time claim.
        start=time.monotonic()
        with fixture.file_opens() as opened,patch.object(hi.os,"listdir",side_effect=AssertionError("selected lookup scanned directory")):
            self.assertEqual(fn(),expected)
        elapsed=time.monotonic()-start
        shards=[name for name in opened if name.startswith("shard-")]
        self.assertLessEqual(len(shards),max_shards)
        self.assertEqual(opened.count(hi.ROOT),2);self.assertEqual(opened.count(hi.ANCHOR),2)
        self.assertEqual(set(opened),{str(index),str(anchor),hi.ROOT,hi.ANCHOR,*shards})
        self.assertLessEqual(len(opened),max_shards+8)
        return elapsed

    def test_c1_large_authenticated_identity_lookup_no_full_history_reads(self):
        self.check_scale(((1000,0),(10000,32),(10000,64)))

    def test_quick_synthetic_history(self):
        self.check_scale(((128,32),(200,32)))

    def check_scale(self,cases):
        for count,hot_count in cases:
            with self.subTest(count=count,hot=hot_count):
                f,store,index,anchor,witness,terminal,hot=self.create(count,hot_count)
                _,root=store.runtime_root();runtime=root["runtime"]
                self.assertEqual((runtime["removed_count"],runtime["hot"]["count"],runtime["pair_count"]),
                                 (count,hot_count,count+hot_count))
                sample=terminal[-1];token,record=sample
                elapsed=self.assert_lookup(f,store,index,anchor,lambda:store.resolve_alias(record["alias"],record["contract"]),
                    hi.AliasResolution("ARCHIVED",record),max_shards=2)
                self.assert_lookup(f,store,index,anchor,lambda:store.lookup_token(token),record,max_shards=1)
                self.assert_lookup(f,store,index,anchor,lambda:store.lookup_token("f"*32),None,max_shards=1)
                self.assert_lookup(f,store,index,anchor,lambda:store.resolve_alias("f"*64,"9"*64),
                                   hi.AliasResolution("ABSENT",None),max_shards=1)
                if hot:
                    t,r=hot[-1]
                    self.assert_lookup(f,store,index,anchor,lambda:store.resolve_alias(r["alias"],r["contract"]),
                                       hi.AliasResolution("HOT",r),max_shards=2)
                # Past identity remains permanent; it cannot use a fresh HOT
                # slot under an old alias, even though the existing pair is removed.
                with self.assertRaises(hi.HistoryHeld):store.resolve_alias(record["alias"],"0"*64)
                candidate_token,candidate=fixtures.pair(30001)
                replay={**candidate,"alias":record["alias"],"contract":record["contract"]}
                self.assertEqual(replay["state"],"HOT")
                with self.assertRaises(hi.HistoryHeld):
                    store.check_insert_pair(witness,candidate_token,replay,fixtures.GEN,hot_pairs=hot)
                with self.assertRaises(hi.HistoryHeld):
                    store.check_insert_pair(witness,token,candidate,fixtures.GEN,hot_pairs=hot)
                unseen=fixtures.pair(30002)
                store.check_insert_pair(witness,*unseen,fixtures.GEN,hot_pairs=hot)
                self.assertEqual(store.current(),witness)
                # Wrong scope/key and touched shard corruption deny rather than
                # manufacturing an absent alias or falling back to native data.
                wrong=hi.HistoryIndex(index,anchor,{**fixtures.SCOPE,"deployment":"9"*32},
                                      fixtures.IDENTITY,fixtures.INDEX_KEY,fixtures.ANCHOR_KEY)
                with self.assertRaises(hi.HistoryHeld):wrong.lookup_token(token)
                selected=index/hi._shard_name(int(token[:2],16));original=selected.read_bytes()
                selected.write_bytes(original[:-1]+b"x")
                with self.assertRaises(hi.HistoryHeld):store.lookup_token(token)
                selected.write_bytes(original)
                self.assertEqual(store.lookup_token(token),record)
                self.assertLessEqual(max(p.stat().st_size for p in index.glob("shard-*.json")),hi.SHARD_LIMIT)
                print(f"C1_SCALE terminal={count} hot={hot_count} selected_seconds={elapsed:.6f} no_scans=True")

    def test_real_shard_reserve_pressure_refuses_before_any_mutation(self):
        fixture=fixtures.TestHistoryIndex();self.addCleanup(fixture.doCleanups)
        store,index,anchor=fixture.fixture(initialize=False)
        values=[];bucket=31
        # Exact canonical encoded token-bucket length: tag is always 64 hex
        # chars and object punctuation is fixed. No reduced cap or fake IO.
        total=len(hi._canonical({"data":{},"tag":"0"*64}))
        for i in range(1,hi.SHARD_ENTRIES):
            token,record=fixtures.pair(i,"ARCHIVED",token_bucket=bucket,alias_bucket=32)
            record["terminal_facts"]=schema.fact(record)
            contribution=len(hi._canonical("token:"+token))+1+len(hi._canonical(record))+bool(values)
            if total+contribution>hi.SHARD_LIMIT:break
            values.append((token,record));total+=contribution
            if total+hi.TERMINAL_RECORD_LIMIT>hi.SHARD_LIMIT:break
        self.assertGreater(total+hi.TERMINAL_RECORD_LIMIT,hi.SHARD_LIMIT)
        self.assertLess(len(values),hi.SHARD_ENTRIES)
        tail=fixtures.raw_tail();runtime=schema.runtime(values,tail)
        runtime["projection"]=project.archive_bootstrap(schema.NOW+15*project.DAY,
            (project.Fact(**r["terminal_facts"]["telemetry"]) for _,r in values))
        witness=store.initialize(values,fixtures.manifest(values,tail=tail,native_count=runtime["native_count"]),
                                 fixtures.GEN,tail,fixtures.EPOCH,runtime=runtime)
        self.assertEqual((index/hi._shard_name(bucket)).stat().st_size,total)
        new=fixtures.pair(30000,token_bucket=bucket,alias_bucket=33)
        before=(index/hi.ROOT).read_bytes(),(anchor/hi.ANCHOR).read_bytes()
        with patch.object(hi,"_publish_new",side_effect=AssertionError("reserve refusal wrote file")), \
             patch.object(hi,"_replace",side_effect=AssertionError("reserve refusal changed file")):
            with self.assertRaises(hi.HistoryHeld):
                store.check_insert_pair(witness,*new,fixtures.GEN,hot_pairs=[])
        self.assertEqual(store.current(),witness)
        self.assertEqual(((index/hi.ROOT).read_bytes(),(anchor/hi.ANCHOR).read_bytes()),before)
        self.assertIsNone(store.lookup_alias(new[1]["alias"]))
        print(f"C1_SCALE reserved shard bytes={total} entries={len(values)} cap={hi.SHARD_LIMIT}")

    def test_c3_archive_frees_hot_slot_after_actual_lifetime_limit(self):
        # Actual 256-HOT ceiling enforced, independent of thousands of
        # durable terminal identity records; a completed C3 transition
        # releases exactly one current slot, not an artificial cap override.
        f,store,index,anchor,witness,terminal,hot=self.create(1000,hi.HOT_LIMIT)
        _,root=store.runtime_root();new=fixtures.pair(30001)
        with self.assertRaises(hi.HistoryHeld):store.check_insert_pair(witness,*new,fixtures.GEN,hot_pairs=hot)
        token,old=hot[0];_,record=fixtures.pair(int(old["binding"]["task_id"]),"ARCHIVED")
        record["native_presence"]="RETAINED";record["policy"]=fixtures.sha("policy")
        record["terminal_facts"]=schema.fact(record)
        now=root["runtime"]["projection"]["watermark"]
        h=SimpleNamespace(root=index.parent);(h.root/"projection").mkdir(mode=0o700)
        pending=project.prepare_append(h,root["runtime"]["projection"],record["terminal_facts"],now)
        plan=store.plan_retirement(witness,token,record,hot,{"count":1,"digest":fixtures.sha("retained")},
            pending.projection_after,fixtures.sha("before"),fixtures.sha("after"))
        digest=hi._sha(hi._canonical(plan));prepared=store.begin_retirement(witness,plan,hot)
        with self.assertRaises(hi.HistoryHeld):store.current()
        with store._retirement_read_scope(plan,"prepared") as (_,_,check):
            project.publish(pending,check)
        def proof(p,stage):
            return {"plan_sha256":digest,"stage":stage,"archive":p["new_record"]["archive"],
                    "projection":p["projection_after"],
                    "source_proof":p["source_before"] if stage=="archive_durable" else p["source_after"]}
        committed=store.commit_archive(prepared,digest,hot,proof)
        with self.assertRaises(hi.HistoryHeld):store.lookup_token(token)
        with store._retirement_read_scope(plan,"archive_committed") as (_,_,check):
            self.assertTrue(project.reclaim_obsolete(pending,plan["projection_after"],check))
        remaining=hot[1:];finished=store.finish_archive(committed,digest,remaining,proof)
        self.assertEqual(store.lookup_token(token),record)
        self.assertEqual(store.resolve_alias(record["alias"],record["contract"]).state,"ARCHIVED")
        self.assertEqual(store.runtime_root()[1]["runtime"]["hot"]["count"],hi.HOT_LIMIT-1)
        store.check_insert_pair(finished,*new,fixtures.GEN,hot_pairs=remaining)
        self.assertEqual(store.current(),finished)


class ContinuousProjectionModel(unittest.TestCase):
    def fact(self,i,ended):
        return project.Fact(str(i),fixtures.sha("job-"+str(i)),ended-120,"unit",
                            fixtures.sha("repo"),fixtures.sha("cmd"),ended-90,ended-30,
                            ended,"Success",None,ended-110)

    def test_30_day_20_and_100_daily_terminals_without_lifetime_stop(self):
        for per_day in (20,100):
            with self.subTest(per_day=per_day):
                start=20000*project.DAY;state=project.bootstrap(start);buckets={};all_facts=[]
                for day in range(30):
                    for turn in range(per_day):
                        end=start+day*project.DAY+(turn+1)*600
                        f=self.fact(len(all_facts)+1,end)
                        previous=project.serialized(state)
                        target=next((d for d in state.days if d.day==int(end//project.DAY) and
                                     d.max_end>=end-project.RETENTION),None)
                        state,replacement=project.append_terminal(state,f,end,target_rows=buckets[target.day] if target else None)
                        next_descriptor=project.serialized(state)
                        # Every model transition is checked by the actual C3
                        # compact-root append validator, not a cap bypass.
                        hi._projection_advance(previous,next_descriptor,project.fact_fields(f))
                        if replacement:buckets[replacement[0]]=replacement[1]
                        live={d.day for d in state.days}
                        buckets={day:rows for day,rows in buckets.items() if day in live}
                        all_facts.append(f)
                        self.assertLessEqual(len(buckets),project.MAX_DAYS)
                    expected=[f for f in all_facts if f.ended>=end-project.RETENTION]
                    jobs=project.telemetry_jobs(state,end,buckets)
                    self.assertEqual({r[0] for r in jobs},{f.key for f in expected})
                    self.assertEqual(state.latest,tuple(project.order(f) for f in all_facts[-8:]))
                self.assertEqual(len(all_facts),30*per_day)
                self.assertGreater(len(all_facts),hi.HOT_LIMIT)
                self.assertLessEqual(max(d.count for d in state.days),per_day)
                print(f"C2_MODEL days=30 rate={per_day} terminals={len(all_facts)} buckets={len(buckets)}")

    def test_exact_recent_bucket_pressure_refuses_before_next_transition(self):
        now=20000*project.DAY+600;day=int(now//project.DAY)
        # Actual production row limit, not reduced or monkeypatched capacity.
        rows=tuple(sorted((self.fact(i,now) for i in range(1,project.BUCKET_ROWS+1)),key=lambda f:f.key))
        descriptor=project.rows_for_day(day,rows)
        state=project.Summary(project.newest8(project.order(f) for f in rows),(descriptor,),now,None)
        self.assertEqual(descriptor.count,project.BUCKET_ROWS)
        self.assertLessEqual(descriptor.size,project.BUCKET_BYTES)
        with self.assertRaises(project.Held):
            project.append_terminal(state,self.fact(project.BUCKET_ROWS+1,now),now,target_rows=rows)
        self.assertEqual(project.rows_for_day(day,rows),descriptor)
