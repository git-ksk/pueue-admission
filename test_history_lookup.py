"""B1 read-only seam tests on actual Phase A synthetic authenticated shards."""
import copy
from dataclasses import replace
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import resource_history_index as hi
import resource_history_lookup as hl
import test_history_index as fx


class HistoryLookupTests(unittest.TestCase):
    def fixture(self, entries=(), *, native_tail=None):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        index_path, anchor_path = base / "index", base / "anchor"
        index_path.mkdir(mode=0o700); anchor_path.mkdir(mode=0o700)
        idx = hi.HistoryIndex(index_path, anchor_path, fx.SCOPE, fx.IDENTITY, fx.INDEX_KEY, fx.ANCHOR_KEY)
        entries = list(entries)
        idx.initialize(entries, fx.manifest(entries, tail=native_tail), fx.GEN, native_tail, fx.EPOCH)
        return idx, index_path, anchor_path

    def authority(self, index=None, *, mode=hl.HistoryMode.EXPECTED_ACTIVE, evidence=None):
        if evidence is None:
            evidence = hl.Evidence.ABSENT if mode is hl.HistoryMode.LEGACY_DISABLED else hl.Evidence.CURRENT
        return hl.Authority(mode, evidence,
            (fx.SCOPE["owner"], fx.SCOPE["application"], fx.SCOPE["deployment"]),
            (fx.IDENTITY["key_id"], fx.IDENTITY["version"]),
            (fx.GEN["key_ref"]["key_id"], fx.GEN["key_ref"]["version"], fx.GEN["key_proof"]),
            "b"*64, fx.CONF, "c"*64, True, True,
            index.current() if index is not None else None)

    @staticmethod
    def absent(alias, contract, authority):
        return hl.HotWitness(hl.HotState.ABSENT, authority, alias, contract, None, None)

    @staticmethod
    def exact(item, authority, *, phase="parked", state="Stashed"):
        token, record = item
        b = hl.Binding(**record["binding"])
        fingerprint = fx.sha("independent authenticated projected fingerprint")
        return hl.HotWitness(hl.HotState.EXACT, authority, record["alias"], record["contract"],
            hl.RegistryWitness(record["alias"], record["contract"], token, b.task_id, b.created_at,
                               fingerprint, phase, 2, True),
            hl.NativeWitness(record["alias"], record["contract"], b, fingerprint, state))

    def resolve(self, index, item, authority=None, read_hot=None, observe=None, route="park"):
        authority = authority or self.authority(index)
        return hl.resolve_keyed_history(route, item[1]["alias"], item[1]["contract"], authority,
                observe or (lambda: authority), index, read_hot or self.absent)

    def assert_held(self, call, *args, **kwargs):
        with self.assertRaises(hi.HistoryHeld):
            call(*args, **kwargs)

    def test_explicit_legacy_disabled_clean_and_non_keyed_unchanged(self):
        authority = self.authority(mode=hl.HistoryMode.LEGACY_DISABLED)
        observe = Mock(return_value=authority)
        hot = Mock(side_effect=AssertionError("must not read hot on clean legacy path"))
        outcome = self.resolve(None, fx.pair(1), authority, hot, observe)
        self.assertEqual(outcome, hl.Decision(hl.DecisionKind.LEGACY_PATH))
        self.assertEqual(observe.call_count, 2)
        hot.assert_not_called()
        for route in ("direct","parallel","deploy","readonly","cloud-run","legacy-raw"):
            with self.subTest(route=route):
                callback = Mock(side_effect=AssertionError("out of scope"))
                result = hl.resolve_keyed_history(route, None, None, None, callback, None, callback)
                self.assertEqual(result.kind, hl.DecisionKind.OUT_OF_SCOPE)
                callback.assert_not_called()
        self.assert_held(hl.resolve_keyed_history,"unexpected",None,None,None,observe,None,hot)

    def test_legacy_cannot_fall_back_from_missing_or_present_evidence(self):
        item = fx.pair(1)
        index, _, _ = self.fixture()
        authority = self.authority(mode=hl.HistoryMode.LEGACY_DISABLED)
        self.assert_held(self.resolve,index,item,authority)
        for evidence in (hl.Evidence.CURRENT,hl.Evidence.MISSING,hl.Evidence.CORRUPT,
                         hl.Evidence.PARTIAL,hl.Evidence.UNKNOWN,hl.Evidence.RESIDUE):
            wrong = replace(authority,evidence=evidence)
            self.assert_held(self.resolve,None,item,wrong)
        stale = self.authority(index)
        self.assert_held(self.resolve,None,item,stale)
        self.assert_held(self.resolve,index,item,replace(stale,mode=hl.HistoryMode.UNKNOWN))
        for evidence in (hl.Evidence.ABSENT,hl.Evidence.MISSING,hl.Evidence.CORRUPT,
                         hl.Evidence.PARTIAL,hl.Evidence.RESIDUE,hl.Evidence.UNKNOWN):
            self.assert_held(self.resolve,index,item,replace(stale,evidence=evidence))

    def test_active_missing_corrupt_intent_and_stale_root_fail_closed(self):
        item=fx.pair(1)
        index,p,a=self.fixture([item])
        expected=self.authority(index)
        hot=Mock(side_effect=AssertionError("index failure must not use hot or legacy"))
        for root in (p/hi.ROOT,a/hi.ANCHOR):
            raw=root.read_bytes()
            root.unlink()
            self.assert_held(self.resolve,index,item,expected,hot)
            root.write_bytes(raw);root.chmod(0o600)
            root.write_bytes(raw+b" ")
            self.assert_held(self.resolve,index,item,expected,hot)
            root.write_bytes(raw)
        marker=a/hi.INTENT;marker.write_bytes(b"corrupt interrupted cutover");marker.chmod(0o600)
        self.assert_held(self.resolve,index,item,expected,hot)
        marker.unlink()
        # Authentic append elsewhere changes root; caller pin must not silently refresh.
        index.insert_pair(index.current(),*fx.pair(2),fx.GEN)
        self.assert_held(self.resolve,index,item,expected,hot)
        hot.assert_not_called()

    def test_archived_typed_no_numeric_or_retry_conflict(self):
        item=fx.pair(3,"ARCHIVED",alias_bucket=1,token_bucket=2)
        index,_,_=self.fixture([item],native_tail=fx.raw_tail(9))
        expected=self.authority(index)
        hot=Mock(side_effect=self.absent)
        result=self.resolve(index,item,expected,hot)
        self.assertEqual(result.kind,hl.DecisionKind.ARCHIVED)
        self.assertIsNone(result.existing)
        self.assertEqual(result.historical,hl.HistoricalSummary("Success",None,"EXIT_OBSERVED",0,"NO_FENCE_OBSERVED"))
        self.assertFalse(hasattr(result.historical,"task_id"))
        hot.assert_called_once_with(item[1]["alias"],item[1]["contract"],expected)
        wrong_contract=(item[0],{**item[1],"contract":"f"*64})
        hot.reset_mock()
        self.assert_held(self.resolve,index,wrong_contract,expected,hot)
        hot.assert_not_called()
        # A false positive current HOT receipt for archived alias is conflict
        # even if it describes precisely the historical numeric ID.
        conflict=self.exact(item,expected)
        self.assert_held(self.resolve,index,item,expected,lambda *args:conflict)

    def test_aborted_is_not_success_or_existing(self):
        item=fx.pair(4,"ABORTED")
        index,_,_=self.fixture([item],native_tail=fx.raw_tail(9))
        outcome=self.resolve(index,item)
        self.assertEqual(outcome,hl.Decision(hl.DecisionKind.ABORTED))
        self.assert_held(self.resolve,index,item,read_hot=lambda *args:self.exact(item,self.authority(index)))

    def test_hot_exact_unique_registry_native_receipt(self):
        item=fx.pair(5,bound=True)
        index,_,_=self.fixture([item],native_tail=fx.raw_tail(9))
        expected=self.authority(index)
        hot=self.exact(item,expected)
        outcome=self.resolve(index,item,expected,lambda *args:hot)
        self.assertEqual(outcome.kind,hl.DecisionKind.HOT_EXISTING)
        self.assertEqual(outcome.existing,hl.ExistingReceipt(hot.native.binding,"parked","Stashed"))
        self.assertIsNone(outcome.historical)
        self.assertFalse(hasattr(outcome,"task_id"))
        # Already-dispatched exact receipt remains a typed existing task; no replay.
        done=self.exact(item,expected,phase="dispatched",state="Done")
        self.assertEqual(self.resolve(index,item,expected,lambda *args:done).existing.native_state,"Done")
        revoked=replace(done,registry=replace(done.registry,phase="revoked",authorized=False))
        descriptive=self.resolve(index,item,expected,lambda *args:revoked)
        self.assertEqual(descriptive.existing.phase,"revoked")
        self.assertFalse(hasattr(descriptive,"authorized"))

    def test_hot_missing_unbound_conflicting_receipt(self):
        item=fx.pair(6,bound=True)
        index,_,_=self.fixture([item],native_tail=fx.raw_tail(9))
        expected=self.authority(index);hot=self.exact(item,expected)
        self.assert_held(self.resolve,index,item,expected)
        variants=[
            replace(hot,state=hl.HotState.UNAVAILABLE),
            replace(hot,state=hl.HotState.UNBOUND),
            replace(hot,state=hl.HotState.CONFLICT),
            replace(hot,state=hl.HotState.ABSENT), # contradictory evidence
            replace(hot,native=None),
            replace(hot,registry=None),
            replace(hot,registry=replace(hot.registry,fingerprint="e"*64)),
            replace(hot,registry=replace(hot.registry,alias="e"*64)),
            replace(hot,native=replace(hot.native,contract="e"*64)),
            replace(hot,authority=replace(expected,gate_sha256="e"*64)),
            replace(hot,registry=replace(hot.registry,version=True)),
            replace(hot,native=replace(hot.native,binding=replace(hot.native.binding,config_digest="e"*64))),
        ]
        for variant in variants:
            with self.subTest(state=variant.state):
                self.assert_held(self.resolve,index,item,expected,lambda *args:variant)
        unbound=fx.pair(7)
        index,_,_=self.fixture([unbound])
        expected=self.authority(index)
        fakebound=fx.pair(7,bound=True)
        self.assert_held(self.resolve,index,unbound,expected,lambda *args:self.exact(fakebound,expected))

    def test_verified_absence_is_miss_not_permission_and_hot_conflict_holds(self):
        index,_,_=self.fixture()
        item=fx.pair(8);expected=self.authority(index)
        miss=self.resolve(index,item,expected)
        self.assertEqual(miss,hl.Decision(hl.DecisionKind.VERIFIED_MISS))
        self.assertFalse(hasattr(miss,"authorized"))
        contradictory=fx.pair(8,bound=True)
        hot=self.exact(contradictory,expected)
        self.assert_held(self.resolve,index,item,expected,lambda *args:hot)
        self.assert_held(self.resolve,index,item,expected,lambda *args:replace(self.absent(*args),state=hl.HotState.UNAVAILABLE))

    def test_historical_reused_numeric_id_never_binds_current_receipt(self):
        archived=fx.pair(9,"ARCHIVED")
        index,_,_=self.fixture([archived],native_tail=fx.raw_tail(12))
        expected=self.authority(index)
        unrelated=fx.pair(10,bound=True)
        unrelated[1]["binding"]["task_id"]=archived[1]["binding"]["task_id"]
        current=self.exact(unrelated,expected)
        # Targeted alias lookup sees no match for the unrelated current row;
        # historical result is based on the permanent typed alias entry.
        seen=[]
        def read(alias,contract,authority):
            seen.append((alias,contract))
            return current if alias==current.alias else self.absent(alias,contract,authority)
        outcome=self.resolve(index,archived,expected,read)
        self.assertEqual(outcome.kind,hl.DecisionKind.ARCHIVED)
        self.assertEqual(seen,[(archived[1]["alias"],archived[1]["contract"])])
        self.assertFalse(hasattr(outcome.historical,"task_id"))
        self.assert_held(self.resolve,index,archived,expected,lambda *args:current)

        item=fx.pair(11,bound=True)
        index,_,_=self.fixture([item],native_tail=fx.raw_tail(12))
        expected=self.authority(index);hot=self.exact(item,expected)
        # Both current receipt sides may corroborate a reused numeric ID,
        # yet neither agrees with the archived/original exact native birth.
        different_birth="2026-02-01T00:00:00+00:00"
        b=replace(hot.native.binding,created_at=different_birth)
        wrong=replace(hot,registry=replace(hot.registry,created_at=different_birth),native=replace(hot.native,binding=b))
        self.assert_held(self.resolve,index,item,expected,lambda *args:wrong)
        b=replace(hot.native.binding,token="e"*32)
        wrong=replace(hot,registry=replace(hot.registry,token="e"*32),native=replace(hot.native,binding=b))
        self.assert_held(self.resolve,index,item,expected,lambda *args:wrong)

    def test_expected_scope_identity_generation_configuration_and_mode_drift_hold(self):
        index,_,_=self.fixture()
        item=fx.pair(1);expected=self.authority(index)
        for wrong in (
            replace(expected,scope=(expected.scope[0],expected.scope[1],"e"*32)),
            replace(expected,identity_ref=("e"*32,1)),
            replace(expected,generation=(expected.generation[0],expected.generation[1]+1,"e"*64)),
            replace(expected,generation=(expected.generation[0],expected.generation[1],"e"*64)),
            replace(expected,configuration_sha256="e"*64),
        ):
            self.assert_held(self.resolve,index,item,wrong)
        for drift in (replace(expected,selector_sha256="e"*64),
                      replace(expected,gate_sha256="e"*64),
                      replace(expected,gate_held=False),
                      replace(expected,provider_verified=False),
                      replace(expected,identity_ref=("e"*32,1)),
                      replace(expected,generation=(expected.generation[0],expected.generation[1],"e"*64))):
            self.assert_held(self.resolve,index,item,expected,observe=lambda:drift)
            actual=Mock(side_effect=[expected,drift])
            self.assert_held(self.resolve,index,item,expected,observe=actual)
            self.assertEqual(actual.call_count,2)
        self.assert_held(self.resolve,index,item,expected,observe=Mock(side_effect=OSError("unavailable")))
        self.assert_held(self.resolve,index,item,expected,read_hot=Mock(side_effect=LookupError("unverified")))
        self.assert_held(self.resolve,index,item,expected,observe=lambda:None)
        changed=hi.RootWitness(expected.root.epoch,expected.root.seq+1,"e"*64)
        with patch.object(index,"current",side_effect=[expected.root,changed]):
            self.assert_held(self.resolve,index,item,expected)
        self.assert_held(self.resolve,index,item,replace(expected,root=None))

    def test_selected_shard_pins_survive_hot_and_final_authority_callbacks(self):
        for kind in ("MISS","ARCHIVED","HOT"):
            with self.subTest(kind=kind):
                if kind == "MISS":
                    item=fx.pair(1,alias_bucket=1,token_bucket=2)
                    index,ip,ap=self.fixture()
                elif kind == "ARCHIVED":
                    item=fx.pair(2,"ARCHIVED",alias_bucket=1,token_bucket=2)
                    index,ip,ap=self.fixture([item],native_tail=fx.raw_tail(9))
                else:
                    item=fx.pair(5,bound=True,alias_bucket=1,token_bucket=2)
                    index,ip,ap=self.fixture([item],native_tail=fx.raw_tail(9))
                expected=self.authority(index)
                def drift(alias,contract,authority):
                    if kind=="MISS":
                        (ip/"shard-01.json").unlink()
                    elif kind=="ARCHIVED":
                        # Same authenticated bytes, different inode: scope
                        # must detect selected token shard replacement too.
                        target=ip/"shard-02.json";temp=ip/"replacement"
                        temp.write_bytes(target.read_bytes());temp.chmod(0o600);os.replace(temp,target)
                    else:
                        target=ip/"shard-02.json";target.write_bytes(target.read_bytes()+b" ")
                    return self.exact(item,authority) if kind=="HOT" else self.absent(alias,contract,authority)
                with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish, patch.object(hi,"_replace",wraps=hi._replace) as replaced:
                    self.assert_held(self.resolve,index,item,expected,drift)
                    publish.assert_not_called();replaced.assert_not_called()
                # Unchanged root and anchor alone would still succeed; the
                # selected proof pin, not root mismatch, caused the HOLD.
                self.assertEqual(index.current(),expected.root)
        item=fx.pair(6,"ARCHIVED",alias_bucket=1,token_bucket=2)
        index,ip,ap=self.fixture([item],native_tail=fx.raw_tail(9))
        expected=self.authority(index);calls=[]
        def observe():
            calls.append(1)
            if len(calls)==2:(ip/"shard-02.json").unlink()
            return expected
        self.assert_held(self.resolve,index,item,expected,observe=observe)
        self.assertEqual(len(calls),2)
        self.assertEqual(index.current(),expected.root)

    def test_actual_target_shards_and_zero_write_open_1k_10k(self):
        for count in (1000,10000):
            with self.subTest(count=count):
                entries=[fx.pair(i,"ARCHIVED") for i in range(count)]
                archive=fx.pair(20001,"ARCHIVED",alias_bucket=31,token_bucket=31)
                hot=fx.pair(20002,bound=True,alias_bucket=32,token_bucket=33)
                entries.extend([archive,hot])
                index,ip,ap=self.fixture(entries,native_tail=fx.raw_tail())
                expected=self.authority(index)
                cold=ip.parent/"cold-synthetic";cold.mkdir(mode=0o700)
                (cold/"encrypted-archive").write_bytes(b"opaque synthetic witness")
                miss=("f"*32,{"alias":"f"*64,"contract":"d"*64})
                def lookup(alias,contract,authority):
                    return self.exact(hot,authority) if alias==hot[1]["alias"] else self.absent(alias,contract,authority)
                for item,kind,buckets in ((archive,hl.DecisionKind.ARCHIVED,1),(hot,hl.DecisionKind.HOT_EXISTING,2),(miss,hl.DecisionKind.VERIFIED_MISS,1)):
                    opened=[];actual=os.open
                    def capture(path,flags,*args,**kwargs):
                        opened.append((os.fspath(path),flags))
                        return actual(path,flags,*args,**kwargs)
                    start=time.monotonic()
                    with patch.object(hi.os,"open",side_effect=capture), patch.object(hi,"_publish_new",side_effect=AssertionError("B1 write")), patch.object(hi,"_replace",side_effect=AssertionError("B1 replace")):
                        result=self.resolve(index,item,expected,lookup)
                    elapsed=time.monotonic()-start
                    self.assertEqual(result.kind,kind)
                    names=[n for n,_ in opened]
                    self.assertEqual(sum(n.startswith("shard-") for n in names),buckets)
                    permitted={str(ip),str(ap),hi.ROOT,hi.ANCHOR,*[n for n in names if n.startswith("shard-")]}
                    self.assertEqual(set(names),permitted)
                    self.assertTrue(all(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)==0 for _,flags in opened))
                    print(f"B1_SCALE pairs={len(entries)} decision={kind.value} shard_opens={buckets} root_reads={names.count(hi.ROOT)} anchor_reads={names.count(hi.ANCHOR)} write_opens=0 cold_opens=0 seconds={elapsed:.6f}")
                self.assertEqual(index.current(),expected.root)


if __name__ == "__main__":
    unittest.main()
