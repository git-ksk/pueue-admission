"""User D2/D6 scheduling edges on projected and file-backed B3 fixtures.

No native daemon, real payload, installed account or live history.
"""
import copy
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import resource_dispatch as dispatch
import resource_history_index as index_module
import resource_history_runtime as history
import resource_runtime as runtime
from resource_payload import ManagedBinding
import test_dispatch
import test_history_index as index_fixture
from test_history_cold import retained, POLICY, ENDPOINT


class HistoryScheduling(unittest.TestCase):
    def history_with_candidates(self):
        state, records = test_dispatch.Dispatch().fixture()
        for i in range(1,1001):
            key=str(i+100)
            row={"status":{"Done":{"result":"Success"}},"group":"unit",
                 "command":f"/bin/true history-{i}","created_at":str(i)}
            state["tasks"][key]=row
            records[key]={"created":int(key),"phase":"dispatched",
                          "fingerprint":dispatch.fingerprint(row)}
        return state,records

    def test_only_younger_dispatched_history_counts_toward_backfill(self):
        state,records=self.history_with_candidates()
        records["2"]["created"]=1101
        with patch.object(runtime,"compatible",side_effect=lambda x,y:x!=y):
            for age,expected in ((1100.5,"2"),(1093.5,"2"),(1093,None)):
                with self.subTest(age=age):
                    records["1"]["created"]=age
                    reasons=[];before=copy.deepcopy((state,records))
                    result=dispatch.choose(state,records,[("unit",64,"/busy")],
                                           (40,1,(1,1)),report=reasons.append)
                    self.assertEqual((result,reasons),(expected,[] if expected else ["resource-postpone"]))
                    self.assertEqual((state,records),before)

    def test_unresolved_or_replaced_history_blocks_an_eligible_candidate(self):
        state,records=self.history_with_candidates()
        sample=(40,1,(1,1))
        self.assertEqual(dispatch.choose(state,records,[],sample),"1")
        for fault in ("dispatching","replaced","missing"):
            with self.subTest(fault=fault):
                state,records=self.history_with_candidates()
                if fault=="dispatching":records["601"]["phase"]="dispatching"
                elif fault=="replaced":state["tasks"]["601"]["created_at"]="different-birth"
                else:del state["tasks"]["601"]
                before=copy.deepcopy((state,records));reasons=[]
                self.assertIsNone(dispatch.choose(state,records,[],sample,report=reasons.append))
                self.assertEqual(reasons,["authority-hold"])
                self.assertEqual((state,records),before)


class B3SchedulingHistory(unittest.TestCase):
    def fixture(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        base=Path(temp.name).resolve();ip=base/"index";ap=base/"anchor"
        ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
        index=index_module.HistoryIndex(ip,ap,index_fixture.SCOPE,index_fixture.IDENTITY,
                                         index_fixture.INDEX_KEY,index_fixture.ANCHOR_KEY)
        pairs=[];cold={};cold_records={}
        # Actual authenticated synthetic retained fields and raw-row aggregate
        # are persisted in the real B3 root, shards and independent anchor.
        for i in range(1,1001):
            pair,row,_,_=retained(i)
            pairs.append(pair);cold[str(i)]=row
            cold_records[str(i)]={"created":i,"phase":"dispatched",
                                  "fingerprint":dispatch.fingerprint(row)}
        projected,records=test_dispatch.Dispatch().fixture();hot={};hot_pairs=[];bindings={}
        for i in range(1001,1011):
            key=str(i);pair=index_fixture.pair(i,bound=True)
            token,record=pair;record["binding"]["config_digest"]=ENDPOINT
            hot_pairs.append(pair);bindings[key]=record["binding"]
            if i<=1002:
                old=str(i-1000)
                row=copy.deepcopy(projected["tasks"][old]);r=copy.deepcopy(records[old])
                row["command"]=row["command"].replace(r["token"],token)
                r.update(token=token,created=2008 if i==1002 else 2007.5)
            else:
                row={"status":{"Done":{"result":"Success"}},"group":"unit","command":"/bin/true",
                     "path":"/synthetic/peer"}
                r={"phase":"dispatched","created":2000+i-1003}
            row.update(id=i,created_at=index_fixture.STAMP,original_command=row["command"])
            hot[key]=row;r["fingerprint"]=dispatch.fingerprint(row)
            records[key]=r
        records.pop("1");records.pop("2")
        pairs.extend(hot_pairs)
        tail={"task_id":"1010","created_at":index_fixture.STAMP,"queue":index_fixture.DEPLOYMENT,
              "config_digest":ENDPOINT,"kind":"protected","identity":hot_pairs[-1][0]}
        context=[index_fixture.SCOPE,index_fixture.IDENTITY,index_fixture.EPOCH,index_fixture.CONF,
                 index_fixture.GEN,POLICY,ENDPOINT];key=b"g"*32
        descriptor={"pair_count":len(pairs),"native_count":len(cold)+len(hot),
                    "cold":history.retained_descriptor(cold,context,key),
                    "hot":index_module.runtime_projection(hot_pairs),"policy":POLICY,
                    "endpoint_config":ENDPOINT,"pending_token":None,"raw_pending":None,
                    "cold_registry_max_created":1000,"raw":history.raw_descriptor({},context,key)}
        index.initialize(pairs,index_fixture.manifest(pairs,tail=tail,native_count=len(cold)+len(hot)),
                         index_fixture.GEN,tail,index_fixture.EPOCH,runtime=descriptor)
        h=object.__new__(history.RuntimeHistory);h.index=index;h.read_root=index.runtime_root
        h.keys={"aggregate":key,"tail":b"t"*32}
        # Only synthetic native binding is injected. Compare actual row birth
        # to the persisted identity via the real partition, not a constant
        # binding that would accept a replaced birth.
        def binding(ident,row):
            return ManagedBinding(**{**bindings[ident],"created_at":row["created_at"]}),[]
        h.transport=SimpleNamespace(candidate=lambda row:True,binding=binding,_binding_fields=binding,raw_token=lambda row:None,
                    endpoint=SimpleNamespace(queue=index_fixture.DEPLOYMENT,config_digest=ENDPOINT,verify=lambda:None))
        state={"tasks":{**cold,**hot},"groups":projected["groups"]}
        return h,state,records,cold_records,hot_pairs,ip,ap

    @staticmethod
    def files(ip,ap):
        return {(root.name,str(p.relative_to(root))):p.read_bytes()
                for root in (ip,ap) for p in root.iterdir() if p.is_file()}

    @staticmethod
    def partition(h,state,pairs):
        # Fixture HOT pair input is synthetic, but validate its exact
        # permanent projection against the real authenticated root before
        # partitioning. No live custody or native projection is claimed.
        with patch.object(h,"hot_pairs",return_value=pairs):
            verified=h.verify_hot(SimpleNamespace(_current=lambda:None))
        return h._partition(state,verified)

    def test_authenticated_older_retained_history_does_not_consume_backfill(self):
        h,state,records,cold_records,pairs,ip,ap=self.fixture()
        before=self.files(ip,ap)
        with patch.object(index_module,"_publish_new",side_effect=AssertionError("scheduler write")), \
             patch.object(index_module,"_replace",side_effect=AssertionError("scheduler replace")), \
             patch.object(runtime,"compatible",side_effect=lambda x,y:x!=y):
            filtered,cold,_,_=self.partition(h,state,pairs)
            self.assertEqual(len(cold),1000);self.assertEqual(len(filtered["tasks"]),10)
            for age,expected in ((2007.5,"1002"),(2000.5,"1002"),(2000,None)):
                with self.subTest(age=age):
                    # Equal creation time: candidate 1001 sorts before
                    # dispatched peer 1003, making the eighth younger.
                    records["1001"]["created"]=age
                    h.check_pending_order(records)
                    full={**cold_records,**records}
                    for snapshot,registry in ((state,full),(filtered,records)):
                        reasons=[];prior=copy.deepcopy((snapshot,registry))
                        result=dispatch.choose(snapshot,registry,[("unit",64,"/busy")],
                                               (40,1,(1,1)),report=reasons.append)
                        self.assertEqual((result,reasons),(expected,[] if expected else ["resource-postpone"]))
                        self.assertEqual((snapshot,registry),prior)
            # Cold max registration age is authenticated. A pending record
            # at the old maximum is invalid, even with a correct native row.
            records["1001"]["created"]=1000
            with self.assertRaises(index_module.HistoryHeld):h.check_pending_order(records)
        self.assertEqual(self.files(ip,ap),before)

    def test_b3_retained_or_authority_drift_holds_before_scheduling(self):
        h,state,records,_,pairs,ip,ap=self.fixture()
        before=self.files(ip,ap)
        with patch.object(index_module,"_publish_new",side_effect=AssertionError("scheduler write")), \
             patch.object(index_module,"_replace",side_effect=AssertionError("scheduler replace")):
            filtered,cold,_,_=self.partition(h,state,pairs)
            self.assertEqual(len(cold),1000)
            self.assertEqual(dispatch.choose(filtered,records,[],(40,1,(1,1))),"1001")
            # A lost enqueue acknowledgment is still HOT and unresolved.
            held=copy.deepcopy(records);held["1003"]["phase"]="dispatching";reasons=[]
            prior=copy.deepcopy((filtered,held))
            self.assertIsNone(dispatch.choose(filtered,held,[],(40,1,(1,1)),report=reasons.append))
            self.assertEqual(reasons,["authority-hold"]);self.assertEqual((filtered,held),prior)
            for fault in ("retained-birth","retained-missing","hot-birth"):
                with self.subTest(fault=fault):
                    changed=copy.deepcopy(state)
                    if fault=="retained-missing":del changed["tasks"]["501"]
                    elif fault=="retained-birth":changed["tasks"]["501"]["created_at"]="2001-01-01T00:00:00+00:00"
                    else:changed["tasks"]["1003"]["created_at"]="2001-01-01T00:00:00+00:00"
                    with self.assertRaises(index_module.HistoryHeld):self.partition(h,changed,pairs)
                    self.assertEqual(self.files(ip,ap),before)
            # No fallback to projected legacy records if active authority is
            # unavailable. Restore only our private synthetic fault fixture.
            for path in (ip/index_module.ROOT,ap/index_module.ANCHOR):
                saved=path.with_name(path.name+".test-held");path.rename(saved)
                try:
                    faulted=self.files(ip,ap)
                    with self.assertRaises(index_module.HistoryHeld):self.partition(h,state,pairs)
                    self.assertEqual(self.files(ip,ap),faulted)
                finally:saved.rename(path)
        self.assertEqual(self.files(ip,ap),before)


if __name__=="__main__":unittest.main()
