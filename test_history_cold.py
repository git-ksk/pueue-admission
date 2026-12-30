"""Phase B2 synthetic retained terminal proof; no real native/custody access."""
import copy
from dataclasses import replace
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import resource_history_index as hi
import resource_history_lookup as hl
import resource_history_cold as hc
from resource_payload import EnvelopeLane
import test_history_index as fx

COLD_KEY = b"c"*32
OLD_FINGERPRINT_KEY = b"p"*32
ENDPOINT = "d"*64
POLICY = fx.sha("synthetic-policy")
SCOPE = (fx.SCOPE["owner"],fx.SCOPE["application"],fx.SCOPE["deployment"])
IDENTITY = (fx.IDENTITY["key_id"],fx.IDENTITY["version"])
GENERATION = (fx.GEN["key_ref"]["key_id"],fx.GEN["key_ref"]["version"],fx.GEN["key_proof"])


def retained(n, *, alias_bucket=None, token_bucket=None):
    token, record=fx.pair(n,"ARCHIVED",alias_bucket=alias_bucket,token_bucket=token_bucket)
    record["binding"]["config_digest"]=ENDPOINT
    b=hl.Binding(**record["binding"])
    # Actual original lane.fingerprint method, only a synthetic derived key
    # and synthetic virtual row; no provider, lane construction or decrypt.
    virtual={"created_at":fx.STAMP,"group":"unit","path":"/synthetic/payload",
             "command":"synthetic-virtual-command --synthetic-not-a-secret"}
    fingerprint=EnvelopeLane.fingerprint(SimpleNamespace(_native_key=OLD_FINGERPRINT_KEY),virtual)
    wire=f"synthetic-worker protected-run --protected-worker 1 --token {token}"
    raw={"id":n,"created_at":fx.STAMP,"command":wire,"original_command":wire,"path":"/synthetic/native",
         "label":"protected-resource-task-v4","group":"unit","envs":{"PUEUE_GROUP":"unit","PUEUE_WORKER_ID":"0",
                "SYNTHETIC_ONLY":"opaque-test-value"},
         "dependencies":[],"status":{"Done":{"enqueued_at":"2026-01-01T00:00:01+00:00",
            "start":"2026-01-01T00:00:02+00:00","end":"2026-01-01T00:00:03+00:00","result":"Success"}},
         "priority":0,"opaque_metadata":{"number":2,"enabled":True,"items":["synthetic",None]}}
    issuance=hc.ColdIssuance(SCOPE,IDENTITY,fx.EPOCH,record["alias"],record["contract"],b,
            (record["key_ref"]["key_id"],record["key_ref"]["version"]),record["key_proof"],fx.CONF,POLICY,
            fingerprint,copy.deepcopy(record["terminal"]),copy.deepcopy(record["archive"]),True)
    issuance=hc.pin_full_auth_source(raw,issuance,COLD_KEY)
    record.update(hc.issue_retained_fields(raw,issuance,COLD_KEY))
    return (token,record),raw,issuance,virtual


class ColdTests(unittest.TestCase):
    def fixture(self,pairs,*,tail=None,initialize=True):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        base=Path(temp.name).resolve();ip=base/"index";ap=base/"anchor"
        ip.mkdir(mode=0o700);ap.mkdir(mode=0o700)
        index=hi.HistoryIndex(ip,ap,fx.SCOPE,fx.IDENTITY,fx.INDEX_KEY,fx.ANCHOR_KEY)
        if initialize:
            pairs=list(pairs);tail=tail or fx.raw_tail()
            index.initialize(pairs,fx.manifest(pairs,tail=tail),fx.GEN,tail,fx.EPOCH)
        return index,ip,ap

    @staticmethod
    def authority(index):
        return hc.ColdAuthority(hl.Authority(hl.HistoryMode.EXPECTED_ACTIVE,hl.Evidence.CURRENT,
                    SCOPE,IDENTITY,GENERATION,"b"*64,fx.CONF,"c"*64,True,True,index.current()),POLICY,ENDPOINT)

    @staticmethod
    def source(authority,raw,issuance):
        return hc.ColdSourceWitness(authority,issuance.binding,raw,issuance,True,True,True,True,True,True,True,True,"NO_FENCE_OBSERVED")

    def verify(self,index,token,authority=None,source=None,observe=None,read=None,key=COLD_KEY):
        authority=authority or self.authority(index)
        return hc.verify_cold_terminal(token,authority,observe or (lambda:authority), index,
                       read or (lambda *args:source),key)

    def assert_held(self,call,*args,**kwargs):
        with self.assertRaises(hi.HistoryHeld):
            call(*args,**kwargs)

    def test_exact_started_retained_old_keyed_fingerprint_and_no_raw_result(self):
        item,raw,issuance,virtual=retained(3)
        index,_,_=self.fixture([item],tail=fx.raw_tail(9));authority=self.authority(index)
        source=self.source(authority,raw,issuance);read=Mock(return_value=source)
        result=self.verify(index,item[0],authority,read=read)
        self.assertEqual(result,hc.ColdDecision(hc.ColdKind.RETAINED_TERMINAL,
             hl.HistoricalSummary("Success",None,"EXIT_OBSERVED",0,"NO_FENCE_OBSERVED"),issuance.projected_fingerprint))
        expected=hmac.new(OLD_FINGERPRINT_KEY,json.dumps([virtual[k] for k in ("created_at","group","path","command")],
                   ensure_ascii=True,separators=(",",":")).encode("ascii"),hashlib.sha256).hexdigest()
        self.assertEqual(result.projected_fingerprint,expected)
        self.assertNotEqual(result.projected_fingerprint,fx.sha(json.dumps(virtual,sort_keys=True)))
        self.assertNotIn(raw["command"],repr(result))
        self.assertNotIn(raw["envs"]["SYNTHETIC_ONLY"],repr(result))
        self.assertFalse(hasattr(result,"task_id"))
        self.assertNotIn(raw["envs"]["SYNTHETIC_ONLY"],repr(source))
        read.assert_called_once_with(item[0],item[1]["alias"],item[1]["contract"],authority)

    def test_old_full_auth_pinned_raw_proof_cannot_issue_altered_source(self):
        item,raw,w,_=retained(17)
        fields=hc.issue_retained_fields(raw,w,COLD_KEY)
        self.assertEqual(fields["native_row_proof"],w.native_row_proof)
        valid_drift=copy.deepcopy(raw)
        valid_drift["envs"]["SYNTHETIC_ONLY"]="different"
        valid_drift["command"]+=" extra"
        valid_drift["original_command"]=valid_drift["command"]
        with patch.object(hi,"_publish_new",side_effect=AssertionError("issuance write")),patch.object(hi,"_replace",side_effect=AssertionError("issuance replace")):
            self.assert_held(hc.issue_retained_fields,valid_drift,w,COLD_KEY)
            self.assert_held(hc.pin_full_auth_source,valid_drift,w,COLD_KEY)
            self.assert_held(hc.issue_retained_fields,raw,replace(w,native_row_proof=None),COLD_KEY)
        index,_,_=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
        self.assert_held(self.verify,index,item[0],a,replace(s,issuance=replace(w,native_row_proof="e"*64)))
        self.assertEqual(self.verify(index,item[0],a,s).kind,hc.ColdKind.RETAINED_TERMINAL)

    def test_full_raw_drift_wire_env_result_dependencies_metadata_types(self):
        item,raw,issuance,_=retained(4)
        index,_,_=self.fixture([item]);authority=self.authority(index)
        edits=[]
        for k,v in (("path","/another-native"),("group","review"),("label","another"),("priority",1),
                    ("id",9),("created_at","2026-02-01T00:00:00+00:00"),("dependencies",[1])):
            changed=copy.deepcopy(raw);changed[k]=v;edits.append(changed)
        changed=copy.deepcopy(raw);changed["command"]+=" extra";changed["original_command"]=changed["command"];edits.append(changed)
        changed=copy.deepcopy(raw);changed["envs"]["SYNTHETIC_ONLY"]="different";edits.append(changed)
        changed=copy.deepcopy(raw);changed["opaque_metadata"]["number"]=2.0;edits.append(changed)
        changed=copy.deepcopy(raw);changed["opaque_metadata"]["enabled"]=1;edits.append(changed)
        changed=copy.deepcopy(raw);changed["status"]["Done"]["end"]="2026-01-01T00:00:04+00:00";edits.append(changed)
        changed=copy.deepcopy(raw);changed["status"]["Done"]["result"]={"Failed":1};edits.append(changed)
        changed=copy.deepcopy(raw);changed["extra_metadata"]="synthetic";edits.append(changed)
        changed=copy.deepcopy(raw);changed["opaque_metadata"]["bad"]=float("nan");edits.append(changed)
        changed=copy.deepcopy(raw);changed["opaque_metadata"]["bad"]={"set"};edits.append(changed)
        changed=copy.deepcopy(raw);changed["_protected_delivery"]=item[0];edits.append(changed)
        changed=copy.deepcopy(raw);changed["dependencies"]=[True];edits.append(changed)
        changed=copy.deepcopy(raw);changed["opaque_metadata"]["bad"]="x"*(64*1024+1);edits.append(changed)
        for i,changed in enumerate(edits):
            with self.subTest(i=i):
                self.assert_held(self.verify,index,item[0],authority,self.source(authority,changed,issuance))
        self.assertEqual(self.verify(index,item[0],authority,self.source(authority,raw,issuance)).kind,hc.ColdKind.RETAINED_TERMINAL)

    def test_same_numeric_different_binding_queue_birth_token_or_endpoint_denies(self):
        item,raw,issuance,_=retained(5)
        index,_,_=self.fixture([item]);authority=self.authority(index);source=self.source(authority,raw,issuance)
        for field,value in (("queue","f"*32),("created_at","2026-02-01T00:00:00+00:00"),("token","f"*32),("config_digest","f"*64)):
            with self.subTest(field=field):
                changed=replace(issuance.binding,**{field:value})
                self.assert_held(self.verify,index,item[0],authority,replace(source,binding=changed,issuance=replace(issuance,binding=changed)))
        changed=copy.deepcopy(raw);changed["created_at"]="2026-02-01T00:00:00+00:00"
        changed["command"]=changed["original_command"]=raw["command"].replace(item[0],"f"*32)
        self.assert_held(self.verify,index,item[0],authority,replace(source,raw_row=changed))
        # Even exact same historical numeric ID cannot establish a different token membership.
        self.assert_held(self.verify,index,"f"*32,authority,source)

    def test_bad_terminal_receipt_fence_or_unverified_old_issuance_holds(self):
        item,raw,issuance,_=retained(6)
        index,_,_=self.fixture([item]);authority=self.authority(index);source=self.source(authority,raw,issuance)
        for changes in ({"payload_exit_code":1},{"cleanup_fence":"FENCE_OBSERVED"},{"wrapper_result":"Failed","wrapper_code":1},
                        {"payload_state":"UNKNOWN","payload_exit_code":None},{"task_id":"7"},{"native_state":"Running"}):
            terminal={**issuance.terminal,**changes}
            with self.subTest(changes=changes):
                self.assert_held(hc.issue_retained_fields,raw,replace(issuance,terminal=terminal),COLD_KEY)
                self.assert_held(self.verify,index,item[0],authority,replace(source,issuance=replace(issuance,terminal=terminal)))
        for flag in ("protected_binding_verified","issuance_verified","lineage_verified","no_active_lease","no_recovery",
                     "no_emergency","no_unknown_or_foreign","no_inbound_dependents"):
            with self.subTest(flag=flag):
                self.assert_held(self.verify,index,item[0],authority,replace(source,**{flag:False}))
        self.assert_held(self.verify,index,item[0],authority,replace(source,cleanup_fence="UNKNOWN"))
        self.assert_held(hc.issue_retained_fields,raw,replace(issuance,full_authenticated=False),COLD_KEY)
        self.assert_held(self.verify,index,item[0],authority,replace(source,issuance=replace(issuance,projected_fingerprint="e"*64)))
        # Exact started failure receipt keeps native wrapper code separate
        # from independently observed payload exit.
        failure,failed_raw,failed_issue,_=retained(7)
        failed_raw["status"]["Done"]["result"]={"Failed":1}
        terminal={**failed_issue.terminal,"wrapper_result":"Failed","wrapper_code":1,"payload_exit_code":3}
        failed_issue=replace(failed_issue,terminal=terminal,native_row_proof=None);failure[1]["terminal"]=terminal
        failed_issue=hc.pin_full_auth_source(failed_raw,failed_issue,COLD_KEY)
        failure[1].update(hc.issue_retained_fields(failed_raw,failed_issue,COLD_KEY))
        index,_,_=self.fixture([failure]);a=self.authority(index)
        result=self.verify(index,failure[0],a,self.source(a,failed_raw,failed_issue))
        self.assertEqual(result.historical,hl.HistoricalSummary("Failed",1,"EXIT_OBSERVED",3,"NO_FENCE_OBSERVED"))

    def test_manager_policy_endpoint_provider_lineage_and_key_mismatch(self):
        item,raw,w,_=retained(8)
        index,_,_=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
        for wrong in (replace(a,policy_sha256="e"*64),replace(a,endpoint_config_sha256="e"*64),
                      replace(a,history=replace(a.history,configuration_sha256="e"*64)),
                      replace(a,history=replace(a.history,scope=(SCOPE[0],SCOPE[1],"e"*32))),
                      replace(a,history=replace(a.history,identity_ref=("e"*32,1))),
                      replace(a,history=replace(a.history,generation=(GENERATION[0],GENERATION[1]+1,"e"*64))),
                      replace(a,history=replace(a.history,provider_verified=False))):
            self.assert_held(self.verify,index,item[0],wrong,replace(s,authority=wrong))
        for field,value in (("manager_config","e"*64),("policy","e"*64),("key_proof","e"*64),("key_ref",("e"*32,1)),
                            ("epoch","e"*32),("alias","e"*64),("contract","e"*64),("identity_ref",("e"*32,1))):
            self.assert_held(self.verify,index,item[0],a,replace(s,issuance=replace(w,**{field:value})))
        self.assert_held(self.verify,index,item[0],a,s,key=b"z"*32)
        self.assert_held(self.verify,index,item[0],a,s,key=fx.INDEX_KEY)
        self.assert_held(self.verify,index,item[0],a,s,key=fx.ANCHOR_KEY)

    def test_hot_aborted_absent_removed_no_start_have_no_cold_shortcut(self):
        hot=fx.pair(8,bound=True);aborted=fx.pair(9,"ABORTED");removed=fx.pair(10,"ARCHIVED")
        nostart=fx.pair(11,"ARCHIVED")
        nostart[1]["native_presence"]="RETAINED"
        nostart[1]["terminal"].update(wrapper_result="DependencyFailed",payload_state="UNKNOWN",payload_exit_code=None)
        index,_,_=self.fixture([hot,aborted,removed,nostart])
        a=self.authority(index);read=Mock(side_effect=AssertionError("not eligible for retained callback"))
        self.assertEqual(self.verify(index,hot[0],a,read=read),hc.ColdDecision(hc.ColdKind.FULL_AUTH_REQUIRED))
        for token in (aborted[0],removed[0],nostart[0],"f"*32):
            self.assert_held(self.verify,index,token,a,read=read)
        read.assert_not_called()
        # Old no-start receipt cannot be invented from the old started terminal verifier.
        item,raw,w,_=retained(12)
        terminal={**w.terminal,"wrapper_result":"DependencyFailed","payload_state":"UNKNOWN","payload_exit_code":None}
        raw["status"]["Done"]["result"]="DependencyFailed"
        self.assert_held(hc.issue_retained_fields,raw,replace(w,terminal=terminal),COLD_KEY)

    def test_schema_only_archived_fields_and_actual_retained_native_count(self):
        item,raw,w,_=retained(13)
        variants=[]
        broken=copy.deepcopy(item);del broken[1]["native_row_proof"];variants.append(broken)
        broken=copy.deepcopy(item);broken[1]["native_presence"]="UNKNOWN";variants.append(broken)
        broken=copy.deepcopy(item);broken[1]["manager_config"]="not-a-proof";variants.append(broken)
        for state in ("HOT","ABORTED"):
            broken=fx.pair(14,state);broken[1]["native_presence"]="RETAINED";variants.append(broken)
        for variant in variants:
            index,ip,ap=self.fixture([],initialize=False)
            tail=fx.raw_tail()
            with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
                self.assert_held(index.initialize,[variant],fx.manifest([variant],tail=tail),fx.GEN,tail,fx.EPOCH)
                publish.assert_not_called()
            self.assertFalse(list(ip.iterdir()));self.assertFalse(list(ap.iterdir()))
        index,ip,ap=self.fixture([],initialize=False)
        tail=fx.raw_tail()
        # Retained terminal must still be present in the native count, plus
        # raw tail. Exact tail identity may independently be protected HOT.
        with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
            self.assert_held(index.initialize,[item],fx.manifest([item],tail=tail,native_count=1),fx.GEN,tail,fx.EPOCH)
            publish.assert_not_called()
        self.assertFalse(list(ip.iterdir()));self.assertFalse(list(ap.iterdir()))
        hot=fx.pair(15,bound=True)
        with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
            self.assert_held(index.initialize,[item,hot],fx.manifest([item,hot],tail=tail,native_count=1),fx.GEN,tail,fx.EPOCH)
            publish.assert_not_called()
        self.assertFalse(list(ip.iterdir()));self.assertFalse(list(ap.iterdir()))

    def test_token_alias_crosslink_root_anchor_intent_corruption(self):
        item,raw,w,_=retained(14,alias_bucket=1,token_bucket=2)
        index,ip,ap=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
        for path in (ip/hi.ROOT,ap/hi.ANCHOR,ip/"shard-01.json",ip/"shard-02.json"):
            old=path.read_bytes();path.write_bytes(old+b" ")
            self.assert_held(self.verify,index,item[0],a,s)
            path.write_bytes(old)
        marker=ap/hi.INTENT;marker.write_bytes(b"synthetic interruption");marker.chmod(0o600)
        self.assert_held(self.verify,index,item[0],a,s)
        marker.unlink()
        # A synthetic signed inconsistent writer image, not a real attack.
        root=hi._parse((ip/hi.ROOT).read_bytes())["data"]
        alias_path=ip/"shard-01.json";data=hi._parse(alias_path.read_bytes())["data"]
        data["alias:"+item[1]["alias"]]["contract"]="e"*64
        encoded=index._encode(alias_path.name,fx.EPOCH,data,hi.SHARD_LIMIT)
        alias_path.write_bytes(encoded);root["shards"][1]["digest"]=hi._sha(encoded)
        rr=index._encode(hi.ROOT,fx.EPOCH,root,hi.ROOT_LIMIT);(ip/hi.ROOT).write_bytes(rr)
        (ap/hi.ANCHOR).write_bytes(index._encode(hi.ANCHOR,fx.EPOCH,index._anchor_value(root,rr),hi.ANCHOR_LIMIT,True))
        a=self.authority(index);self.assert_held(self.verify,index,item[0],a,self.source(a,raw,w))

    def test_gate_root_and_selected_shard_midcallback_drift(self):
        item,raw,w,_=retained(15,alias_bucket=1,token_bucket=2)
        index,ip,ap=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
        for drift in (replace(a,history=replace(a.history,gate_held=False)),
                      replace(a,history=replace(a.history,gate_sha256="e"*64)),
                      replace(a,policy_sha256="e"*64)):
            self.assert_held(self.verify,index,item[0],a,s,observe=Mock(side_effect=[a,drift]))
        changed=hi.RootWitness(a.history.root.epoch,a.history.root.seq+1,"e"*64)
        with patch.object(index,"current",side_effect=[a.history.root,changed]):
            self.assert_held(self.verify,index,item[0],a,s)
        def corrupt(*args):
            p=ip/"shard-01.json";p.write_bytes(p.read_bytes()+b" ")
            return s
        self.assert_held(self.verify,index,item[0],a,read=corrupt)
        self.assertEqual(index.current(),a.history.root)
        item,raw,w,_=retained(16,alias_bucket=1,token_bucket=2)
        index,ip,ap=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
        calls=[]
        def final_observe():
            calls.append(1)
            if len(calls)==2:(ip/"shard-02.json").unlink()
            return a
        self.assert_held(self.verify,index,item[0],a,s,observe=final_observe)

    def test_final_authority_callback_cannot_invalidate_pinned_raw_or_issuance(self):
        for changed in ("raw-environment", "issuance-terminal", "issuance-archive"):
            with self.subTest(changed=changed):
                item,raw,w,_=retained(18,alias_bucket=1,token_bucket=2)
                index,_,_=self.fixture([item]);a=self.authority(index);s=self.source(a,raw,w)
                calls=[]
                def observe():
                    calls.append(1)
                    if len(calls)==2:
                        if changed=="raw-environment": raw["envs"]["SYNTHETIC_ONLY"]="drift"
                        elif changed=="issuance-terminal": w.terminal["payload_exit_code"]=9
                        else: w.archive.clear()
                    return a
                read=Mock(return_value=s)
                self.assert_held(self.verify,index,item[0],a,observe=observe,read=read)
                self.assertEqual(len(calls),2)
                read.assert_called_once_with(item[0],item[1]["alias"],item[1]["contract"],a)
                self.assertEqual(index.current(),a.history.root)

    def test_actual_target_shards_zero_write_archive_open_1k_10k(self):
        for count in (1000,10000):
            with self.subTest(count=count):
                pairs=[fx.pair(i,"ARCHIVED") for i in range(count)]
                same,raw1,w1,_=retained(20001,alias_bucket=31,token_bucket=31)
                diff,raw2,w2,_=retained(20002,alias_bucket=32,token_bucket=33)
                pairs.extend([same,diff])
                index,ip,ap=self.fixture(pairs);a=self.authority(index)
                cold=ip.parent/"cold-synthetic";cold.mkdir(mode=0o700);(cold/"archive").write_bytes(b"synthetic opaque bytes")
                for item,raw,w,buckets in ((same,raw1,w1,1),(diff,raw2,w2,2)):
                    s=self.source(a,raw,w);opened=[];actual=os.open
                    def capture(path,flags,*args,**kwargs):
                        opened.append((os.fspath(path),flags))
                        return actual(path,flags,*args,**kwargs)
                    start=time.monotonic()
                    with patch.object(hi.os,"open",side_effect=capture),patch.object(hi,"_publish_new",side_effect=AssertionError("cold write")),patch.object(hi,"_replace",side_effect=AssertionError("cold replace")):
                        v=self.verify(index,item[0],a,s)
                    elapsed=time.monotonic()-start
                    self.assertEqual(v.kind,hc.ColdKind.RETAINED_TERMINAL)
                    self.assertEqual(v.projected_fingerprint,w.projected_fingerprint)
                    names=[n for n,_ in opened]
                    self.assertEqual(sum(n.startswith("shard-") for n in names),buckets)
                    permitted={str(ip),str(ap),hi.ROOT,hi.ANCHOR,*[n for n in names if n.startswith("shard-")]}
                    self.assertEqual(set(names),permitted)
                    self.assertTrue(all(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)==0 for _,flags in opened))
                    print(f"B2_SCALE pairs={len(pairs)} shard_opens={buckets} root_reads={names.count(hi.ROOT)} anchor_reads={names.count(hi.ANCHOR)} write_opens=0 cold_opens=0 seconds={elapsed:.6f}")
                self.assertEqual(index.current(),a.history.root)


if __name__ == "__main__":
    unittest.main()
