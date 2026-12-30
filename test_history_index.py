"""Pure Phase A synthetic custody/index proof; no real resource state."""
import contextlib
import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import resource_history_index as hi

DEPLOYMENT = "4" * 32
SCOPE = {"owner": os.geteuid(), "application": "pueue-admission", "deployment": DEPLOYMENT}
IDENTITY = {"key_id": "1" * 32, "version": 1}
GEN = {"key_ref": {"key_id": "2" * 32, "version": 3}, "key_proof": "3" * 64}
NEW_GEN = {"key_ref": {"key_id": "5" * 32, "version": 4}, "key_proof": "6" * 64}
EPOCH = "a" * 32
INDEX_KEY = b"i" * 32
ANCHOR_KEY = b"a" * 32
STAMP = "2026-01-01T00:00:00+00:00"
CONF = "7" * 64


def sha(value):
    return hashlib.sha256(value.encode()).hexdigest()


def pair(n, state="HOT", *, generation=GEN, alias_bucket=None, token_bucket=None, bound=False):
    alias = sha(f"alias-{n}")
    token = sha(f"token-{n}")[:32]
    if alias_bucket is not None:
        alias = f"{alias_bucket:02x}" + alias[2:]
    if token_bucket is not None:
        token = f"{token_bucket:02x}" + token[2:]
    record = {"alias": alias, "contract": sha(f"contract-{n}"),
              "key_ref": copy.deepcopy(generation["key_ref"]), "key_proof": generation["key_proof"],
              "state": state, "binding": None, "terminal": None, "archive": None}
    if bound or state in ("ARCHIVED", "ABORTED"):
        record["binding"] = {"queue": DEPLOYMENT, "token": token, "task_id": str(n), "created_at": STAMP, "config_digest": CONF}
    if state in ("ARCHIVED", "ABORTED"):
        record["archive"] = {"kind": "terminal" if state == "ARCHIVED" else "abort", "ref": token,
                             "manifest_sha256": sha(f"archive-{n}"), "bytes": 512, "proof_sha256": sha(f"proof-{n}")}
    if state == "ARCHIVED":
        # Phase A fixture metadata only, not actual old full-auth issuance.
        record.update(native_presence="REMOVED",
                      native_row_proof=hmac.new(INDEX_KEY, f"synthetic-row-{n}".encode(), hashlib.sha256).hexdigest(),
                      projected_fingerprint=hmac.new(INDEX_KEY, f"synthetic-projection-{n}".encode(), hashlib.sha256).hexdigest(),
                      manager_config=CONF, policy=sha("synthetic-policy"))
        record["terminal"] = {"epoch": "protected", "task_id": str(n), "native_state": "Done",
                              "wrapper_result": "Success", "wrapper_code": None, "payload_state": "EXIT_OBSERVED",
                              "payload_exit_code": 0, "cleanup_fence": "NO_FENCE_OBSERVED"}
    return token, record


def raw_tail(n=999999):
    return {"task_id": str(n), "created_at": STAMP, "queue": DEPLOYMENT, "config_digest": CONF,
            "kind": "raw", "identity": sha("synthetic-native-identity")}


def manifest(pairs, generation=GEN, tail=None, *, native_count=None):
    if native_count is None:
        native_count = 0 if tail is None else 1 + sum(r["binding"] is not None and
                    (r["state"] == "HOT" or r["state"] == "ARCHIVED" and r["native_presence"] == "RETAINED") for _, r in pairs)
    return {"schema": 1, "source_schema": 4, "source_version": "0.1.5", "source_revision": "b" * 40,
            "deployment": DEPLOYMENT, "config_digest": CONF, "pairs": len(pairs),
            "projection_sha256": hi.projection_digest(pairs), "generation": copy.deepcopy(generation),
            "native_tail": copy.deepcopy(tail), "inventory": {
                "native": {"digest": sha("native"), "count": native_count},
                "registry": {"digest": sha("registry"), "count": 0},
                "manager": {"digest": sha("manager"), "count": len(pairs)},
                "lineage": {"digest": sha("lineage"), "count": 3}}}


class TestHistoryIndex(unittest.TestCase):
    def fixture(self, pairs=(), *, tail=None, initialize=True, generation=GEN):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        index, anchor = base / "index", base / "anchor"
        index.mkdir(mode=0o700); anchor.mkdir(mode=0o700)
        store = hi.HistoryIndex(index, anchor, SCOPE, IDENTITY, INDEX_KEY, ANCHOR_KEY)
        if initialize:
            pairs = list(pairs)
            store.initialize(pairs, manifest(pairs, generation, tail), generation, tail, EPOCH)
        return store, index, anchor

    def assert_held(self, call, *args, **kwargs):
        with self.assertRaises(hi.HistoryHeld):
            call(*args, **kwargs)

    @contextlib.contextmanager
    def file_opens(self):
        actual = os.open; names = []
        def capture(path, *args, **kwargs):
            name = os.fspath(path)
            names.append(name)
            return actual(path, *args, **kwargs)
        with patch.object(hi.os, "open", side_effect=capture):
            yield names

    def test_typed_outcome_and_pair_contract(self):
        hot = pair(1); archived = pair(2, "ARCHIVED"); aborted = pair(3, "ABORTED")
        dependency = pair(4, "ARCHIVED")
        dependency[1]["terminal"].update(wrapper_result="DependencyFailed", payload_state="UNKNOWN", payload_exit_code=None)
        store, _, _ = self.fixture([hot, archived, aborted, dependency],tail=raw_tail())
        for token, value in (hot, archived, aborted, dependency):
            self.assertEqual(store.lookup_token(token), value)
            self.assertEqual(store.lookup_alias(value["alias"]), {"token": token, "contract": value["contract"]})
            result = store.resolve_alias(value["alias"], value["contract"])
            self.assertEqual(result.state, value["state"])
            self.assertEqual(result.record, value)
            result.record["state"] = "CHANGED"
            self.assertEqual(store.lookup_token(token), value)
            self.assert_held(store.resolve_alias, value["alias"], "f" * 64)
        self.assertEqual(store.resolve_alias("f"*64, "9"*64), hi.AliasResolution("ABSENT", None))
        self.assertIsNone(store.lookup_token("f"*32))
        self.assertEqual(store.audit(), 4)
        self.assert_held(store.insert_pair, store.current(), archived[0], archived[1], GEN)

    def test_scale_actual_file_opens_1000_and_10000(self):
        for count in (1000, 10000):
            with self.subTest(count=count):
                entries = [pair(i, "ARCHIVED") for i in range(count)]
                same, different = pair(20000, alias_bucket=31, token_bucket=31), pair(20001, alias_bucket=32, token_bucket=33, bound=True)
                entries.extend([same, different, pair(20002, "ABORTED")])
                start = time.monotonic()
                store, index, anchor = self.fixture(entries, tail=raw_tail())
                cold=index.parent/"cold-synthetic";cold.mkdir(mode=0o700);(cold/"opaque.sealed").write_bytes(b"synthetic encrypted witness")
                init = time.monotonic() - start
                self.assertEqual(store.audit(), len(entries))
                for alias, contract, expected, bucket_count in (
                    ("f"*64, "c"*64, "ABSENT", 1),
                    (same[1]["alias"], same[1]["contract"], "HOT", 1),
                    (different[1]["alias"], different[1]["contract"], "HOT", 2),
                ):
                    start = time.monotonic()
                    with self.file_opens() as opened:
                        resolved = store.resolve_alias(alias, contract)
                    elapsed = time.monotonic() - start
                    self.assertEqual(resolved.state, expected)
                    self.assertEqual(sum(x.startswith("shard-") for x in opened), bucket_count)
                    self.assertEqual(opened.count(hi.ROOT), 2)
                    self.assertEqual(opened.count(hi.ANCHOR), 2)
                    self.assertNotIn(hi.MANIFEST, opened)
                    self.assertNotIn(hi.INTENT, opened)
                    expected_opens={str(index),str(anchor),hi.ROOT,hi.ANCHOR,*[x for x in opened if x.startswith("shard-")]}
                    self.assertEqual(set(opened),expected_opens) # every actual open instrumented; no cold/manager/other files
                    print(f"HISTORY_SCALE pairs={len(entries)} resolve={expected} shard_opens={bucket_count} seconds={elapsed:.6f}")
                new = pair(30000, alias_bucket=11, token_bucket=12)
                start = time.monotonic()
                new_witness = store.insert_pair(store.current(), new[0], new[1], GEN)
                elapsed = time.monotonic() - start
                self.assertEqual(new_witness.seq, 1)
                self.assertEqual(store.resolve_alias(new[1]["alias"], new[1]["contract"]).state, "HOT")
                max_size = max(p.stat().st_size for p in index.glob("shard-*.json"))
                self.assertLessEqual(max_size, hi.SHARD_LIMIT)
                print(f"HISTORY_SCALE pairs={len(entries)} initialize_audit_seconds={init:.3f} append_seconds={elapsed:.6f} max_shard_bytes={max_size}")

    def test_insert_same_and_different_bucket_no_replay(self):
        for a, t in ((0, 0), (1, 2)):
            with self.subTest(alias_bucket=a,token_bucket=t):
                store, index, anchor = self.fixture()
                token, record = pair(9, alias_bucket=a, token_bucket=t)
                old = store.current()
                seen = []
                actual = hi._replace
                def capture(fd, name, raw, pin):
                    seen.append(name)
                    return actual(fd, name, raw, pin)
                with patch.object(hi, "_replace", side_effect=capture):
                    new = store.insert_pair(old, token, record, GEN)
                self.assertEqual(new.seq, 1)
                self.assertEqual(set(seen), {hi.ROOT, hi.ANCHOR, f"shard-{a:02x}.json", f"shard-{t:02x}.json"})
                self.assertEqual(store.audit(), 1)
                self.assertFalse((anchor/hi.INTENT).exists())
                self.assert_held(store.insert_pair, old, *pair(10), GEN)
                self.assert_held(store.insert_pair, new, token, record, GEN)
                other, wrong = pair(10)
                wrong["alias"] = record["alias"]
                self.assert_held(store.insert_pair, new, other, wrong, GEN)
                other, wrong = pair(11)
                self.assert_held(store.insert_pair, new, token, wrong, GEN)
                self.assert_held(store.insert_pair, hi.RootWitness(new.epoch, True, new.root_sha256), *pair(12), GEN)
                self.assertEqual(store.current(), new)

    def test_caps_deny_before_intent_or_any_replace(self):
        old = pair(1, alias_bucket=4, token_bucket=5)
        store, index, anchor = self.fixture([old])
        witness = store.current()
        new = pair(2, alias_bucket=4, token_bucket=6)
        with patch.object(hi, "SHARD_ENTRIES", 1), patch.object(hi, "_publish_new", wraps=hi._publish_new) as publish:
            self.assert_held(store.insert_pair, witness, *new, GEN)
            publish.assert_not_called()
        new = pair(3, alias_bucket=6, token_bucket=5)
        limit = (index / "shard-05.json").stat().st_size + 20
        with patch.object(hi, "SHARD_LIMIT", limit), patch.object(hi, "_publish_new", wraps=hi._publish_new) as publish:
            self.assert_held(store.insert_pair, witness, *new, GEN)
            publish.assert_not_called()
        self.assertFalse((anchor/hi.INTENT).exists())
        self.assertEqual(store.current(), witness)

    def test_actual_fixed_entry_capacity_denies_before_intent(self):
        entries=[pair(i,alias_bucket=6,token_bucket=6) for i in range(hi.SHARD_ENTRIES//2)]
        store,index,anchor=self.fixture(entries)
        current=store.current()
        new=pair(99999,alias_bucket=6,token_bucket=6)
        with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
            self.assert_held(store.insert_pair,current,*new,GEN)
            publish.assert_not_called()
        self.assertFalse((anchor/hi.INTENT).exists())
        self.assertEqual(store.current(),current)
        self.assertEqual(store.audit(),hi.SHARD_ENTRIES//2)
        print(f"HISTORY_CAP actual_entries={hi.SHARD_ENTRIES} bytes={(index/'shard-06.json').stat().st_size} before_write_hold=True")

    def test_append_generation_lineage_and_reservation_only(self):
        store, _, _ = self.fixture([pair(1, "ARCHIVED")],tail=raw_tail())
        w = store.current()
        lower = {"key_ref": {"key_id": "8"*32, "version": 2}, "key_proof": "8"*64}
        self.assert_held(store.insert_pair, w, *pair(2, generation=lower), lower)
        altered = copy.deepcopy(GEN); altered["key_proof"] = "9"*64
        self.assert_held(store.insert_pair, w, *pair(2, generation=altered), altered)
        reuse = copy.deepcopy(NEW_GEN); reuse["key_ref"]["key_id"] = GEN["key_ref"]["key_id"]
        self.assert_held(store.insert_pair, w, *pair(2,generation=reuse), reuse)
        self.assert_held(store.insert_pair, w, *pair(2,bound=True), GEN)
        self.assert_held(store.insert_pair, w, *pair(2,generation=NEW_GEN), NEW_GEN)
        new = pair(2)
        w2 = store.insert_pair(w, *new, GEN)
        self.assertEqual(store.audit(), 2)
        self.assertEqual(store.lookup_token(new[0]), new[1])
        self.assert_held(store.insert_pair, w2, *pair(3,generation=NEW_GEN), NEW_GEN)

    def test_unrelated_historic_key_id_cannot_be_reused_as_new_generation(self):
        # Prior v1/A and current v2/B; proposed v3/A only targets two other
        # buckets. Without an independently complete key lineage authority,
        # Phase A must reject all advances before publishing any intent.
        historic = {"key_ref":{"key_id":"8"*32,"version":1},"key_proof":"8"*64}
        current = {"key_ref":{"key_id":"2"*32,"version":2},"key_proof":"2"*64}
        reused = {"key_ref":{"key_id":historic["key_ref"]["key_id"],"version":3},"key_proof":"9"*64}
        older = pair(31,"ARCHIVED",generation=historic,alias_bucket=11,token_bucket=12)
        newest = pair(32,generation=current,alias_bucket=15,token_bucket=16)
        store,index,anchor=self.fixture([older,newest],generation=current,tail=raw_tail())
        witness=store.current()
        proposed=pair(33,generation=reused,alias_bucket=13,token_bucket=14)
        with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish, patch.object(hi,"_replace",wraps=hi._replace) as replace:
            self.assert_held(store.insert_pair,witness,*proposed,reused)
            publish.assert_not_called();replace.assert_not_called()
        self.assertFalse((anchor/hi.INTENT).exists())
        self.assertEqual(store.current(),witness)
        self.assertEqual(store.lookup_token(older[0]),older[1])
        self.assertEqual(store.resolve_alias(older[1]["alias"],older[1]["contract"]).state,"ARCHIVED")
        self.assertEqual(store.audit(),2)
        self.assertIsNone(store.lookup_token(proposed[0]))
        self.assertIsNone(store.lookup_alias(proposed[1]["alias"]))

    def test_initialize_rejects_bad_manifest_tail_duplicate_and_invalid_typed_record(self):
        old = pair(1)
        for kind in ("projection", "duplicate", "lineage", "invalid_archived", "bad_tail", "nonunique_native", "wrong_raw_tail"):
            with self.subTest(kind=kind):
                store, index, anchor = self.fixture(initialize=False)
                pairs, tail = [copy.deepcopy(old)], None
                if kind == "duplicate":
                    pairs.append(copy.deepcopy(old))
                elif kind == "lineage":
                    other = pair(2); other[1]["key_proof"] = "a"*64; pairs.append(other)
                elif kind == "invalid_archived":
                    p = pair(3, "ARCHIVED"); p[1]["terminal"]["payload_exit_code"] = False; pairs = [p]
                elif kind == "bad_tail":
                    pairs = [pair(5,bound=True)]; tail = raw_tail(4)
                elif kind == "nonunique_native":
                    a, b = pair(6,bound=True), pair(7,bound=True); b[1]["binding"]["task_id"] = a[1]["binding"]["task_id"]
                    pairs=[a,b];tail=raw_tail(8)
                elif kind == "wrong_raw_tail":
                    pairs = [pair(9,bound=True)]; tail=raw_tail(9)
                m = manifest(pairs, tail=tail)
                if kind == "projection":
                    m["projection_sha256"] = "f"*64
                self.assert_held(store.initialize, pairs, m, GEN, tail, EPOCH)
                self.assertEqual(list(index.iterdir()), [])
                self.assertEqual(list(anchor.iterdir()), [])
        token, record = pair(10,bound=True)
        tail = {k: record["binding"][k] for k in ("task_id","created_at","queue","config_digest")}
        tail.update(kind="protected",identity=token)
        store, _, _ = self.fixture([(token,record)], tail=tail)
        self.assertEqual(store.audit(), 1)

    def test_historical_bound_id_tail_and_collision_denial_before_writes(self):
        archived=pair(2,"ARCHIVED"); aborted=pair(3,"ABORTED")
        hot=pair(4,bound=True)
        invalid=[
            ([archived],None), ([aborted],None),
            ([archived],raw_tail(1)), ([archived],raw_tail(2)), ([aborted],raw_tail(3)),
        ]
        # Any duplicate numeric bound identity in this one-epoch A format
        # must deny: even two historical records or historical+current.
        other_archived=pair(5,"ARCHIVED")
        other_archived[1]["binding"]["task_id"]="2";other_archived[1]["terminal"]["task_id"]="2"
        invalid.append(([archived,other_archived],raw_tail(9)))
        other_aborted=pair(6,"ABORTED");other_aborted[1]["binding"]["task_id"]="2"
        invalid.append(([archived,other_aborted],raw_tail(9)))
        colliding_hot=pair(7,bound=True);colliding_hot[1]["binding"]["task_id"]="2"
        invalid.append(([archived,colliding_hot],raw_tail(9)))
        # Protected tail must be the exact retained HOT binding, not an
        # archived record or the wrong token/birth.
        for pair_value in (archived,hot):
            token,record=pair_value;tail={k:record["binding"][k] for k in ("task_id","created_at","queue","config_digest")}
            tail.update(kind="protected",identity=token)
            if pair_value is hot:tail["identity"]="f"*32
            invalid.append(([pair_value],tail))
        for pairs,tail in invalid:
            with self.subTest(states=[r["state"] for _,r in pairs],tail_kind=None if tail is None else tail["kind"]):
                store,index,anchor=self.fixture(initialize=False)
                with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
                    self.assert_held(store.initialize,pairs,manifest(pairs,tail=tail),GEN,tail,EPOCH)
                    publish.assert_not_called()
                self.assertEqual(list(index.iterdir()),[])
                self.assertEqual(list(anchor.iterdir()),[])
        valid,index,anchor=self.fixture([archived,aborted],tail=raw_tail(9))
        self.assertEqual(valid.audit(),2)
        self.assertEqual(valid.resolve_alias(archived[1]["alias"],archived[1]["contract"]).state,"ARCHIVED")
        token,record=hot
        tail={k:record["binding"][k] for k in ("task_id","created_at","queue","config_digest")}
        tail.update(kind="protected",identity=token)
        valid,index,anchor=self.fixture([archived,aborted,hot],tail=tail)
        self.assertEqual(valid.audit(),3)
        valid.insert_pair(valid.current(),*pair(11),GEN)
        self.assertEqual(valid.audit(),4)

    def test_audit_rejects_signed_historical_tail_conflict_after_append(self):
        archived=pair(2,"ARCHIVED",alias_bucket=1,token_bucket=2)
        store,index,anchor=self.fixture([archived],tail=raw_tail(9))
        store.insert_pair(store.current(),*pair(10,alias_bucket=3,token_bucket=4),GEN)
        self.assertEqual(store.audit(),2)
        # A synthetic already-signed image models an invalid future writer.
        # The immutable source manifest projection is not compared against
        # appended pairs, so the full tail validation must run at seq>0 too.
        token,_=archived
        root=hi._parse((index/hi.ROOT).read_bytes())["data"]
        p=index/"shard-02.json";data=hi._parse(p.read_bytes())["data"]
        data["token:"+token]["binding"]["task_id"]="9"
        data["token:"+token]["terminal"]["task_id"]="9"
        raw=store._encode(p.name,EPOCH,data,hi.SHARD_LIMIT)
        p.write_bytes(raw);root["shards"][2]["digest"]=hi._sha(raw)
        rootraw=store._encode(hi.ROOT,EPOCH,root,hi.ROOT_LIMIT)
        (index/hi.ROOT).write_bytes(rootraw)
        (anchor/hi.ANCHOR).write_bytes(store._encode(hi.ANCHOR,EPOCH,store._anchor_value(root,rootraw),hi.ANCHOR_LIMIT,True))
        self.assert_held(store.audit)

    def test_nonspawn_cannot_report_payload_exit(self):
        for wrapper in ("DependencyFailed","FailedToSpawn"):
            for state,code in (("EXIT_OBSERVED",0),("EXIT_OBSERVED",5),("UNKNOWN",0)):
                with self.subTest(wrapper=wrapper,state=state,code=code):
                    item=pair(1,"ARCHIVED")
                    item[1]["terminal"].update(wrapper_result=wrapper,payload_state=state,payload_exit_code=code)
                    store,index,anchor=self.fixture(initialize=False)
                    tail=raw_tail(2)
                    with patch.object(hi,"_publish_new",wraps=hi._publish_new) as publish:
                        self.assert_held(store.initialize,[item],manifest([item],tail=tail),GEN,tail,EPOCH)
                        publish.assert_not_called()
                    self.assertEqual(list(index.iterdir()),[])
                    self.assertEqual(list(anchor.iterdir()),[])
            item=pair(1,"ARCHIVED")
            item[1]["terminal"].update(wrapper_result=wrapper,payload_state="UNKNOWN",payload_exit_code=None)
            store,index,anchor=self.fixture([item],tail=raw_tail(2))
            self.assertEqual(store.audit(),1)

    def test_init_incomplete_and_no_reinit(self):
        store, index, anchor = self.fixture(initialize=False)
        pairs = [pair(1)]
        actual = hi._publish_new
        def fault(fd, name, raw):
            if name == "shard-05.json":
                raise OSError("fixture interrupted")
            return actual(fd,name,raw)
        with patch.object(hi, "_publish_new", side_effect=fault):
            self.assert_held(store.initialize, pairs, manifest(pairs), GEN, None, EPOCH)
        self.assertTrue((anchor/hi.INTENT).exists())
        self.assert_held(store.lookup_alias, "f"*64)
        self.assert_held(store.initialize, pairs, manifest(pairs), GEN, None, EPOCH)
        valid, _, _ = self.fixture()
        self.assert_held(valid.initialize, [], manifest([]), GEN, None, EPOCH)

    def test_append_faults_before_after_each_durable_replace(self):
        for fail_at in range(1, 5):
            for after in (False, True):
                with self.subTest(fail_at=fail_at, after=after):
                    store, index, anchor = self.fixture()
                    prior = store.current()
                    new = pair(1, alias_bucket=4, token_bucket=5)
                    actual = hi._replace; calls = []
                    def fault(fd,name,raw,pin):
                        calls.append(name)
                        if len(calls) == fail_at and not after:
                            raise OSError("fixture interruption before replace")
                        actual(fd,name,raw,pin)
                        if len(calls) == fail_at and after:
                            raise OSError("fixture interruption after replace")
                    with patch.object(hi, "_replace", side_effect=fault):
                        self.assert_held(store.insert_pair, prior, *new, GEN)
                    self.assertTrue((anchor/hi.INTENT).exists())
                    self.assert_held(store.lookup_alias, new[1]["alias"])
                    self.assert_held(store.lookup_token, new[0])
                    self.assert_held(store.insert_pair, prior, *new, GEN)
                    self.assert_held(store.audit)

    def test_intent_publish_fault_and_final_unlink_uncertainty(self):
        store, index, anchor = self.fixture()
        old = store.current(); new = pair(1)
        with patch.object(hi, "_publish_new", side_effect=OSError("fixture pre-intent")):
            self.assert_held(store.insert_pair, old, *new, GEN)
        self.assertFalse((anchor/hi.INTENT).exists())
        self.assertEqual(store.current(), old)
        actual = hi._publish_new
        def fault(fd,name,raw):
            actual(fd,name,raw)
            if name == hi.INTENT:
                raise OSError("fixture after intent fsync")
        with patch.object(hi,"_publish_new",side_effect=fault):
            self.assert_held(store.insert_pair,old,*new,GEN)
        self.assertTrue((anchor/hi.INTENT).exists())
        self.assert_held(store.current)
        store,index,anchor=self.fixture()
        old=store.current(); original=[]
        def interrupted(afd,raw,pin):
            original.append(raw)
            os.unlink(hi.INTENT,dir_fd=afd)
            raise OSError("fixture final directory fsync unknown")
        with patch.object(store,"_retire_intent",side_effect=interrupted):
            self.assert_held(store.insert_pair,old,*new,GEN)
        # Shards/root/anchor had been synced before final unlink. If absence
        # survived, the new coherent proof is valid; reappearing marker holds.
        self.assertEqual(store.resolve_alias(new[1]["alias"],new[1]["contract"]).state,"HOT")
        marker=anchor/hi.INTENT; marker.write_bytes(original[0]);marker.chmod(0o600)
        self.assert_held(store.current)

    def test_rollback_missing_anchor_and_root(self):
        store,index,anchor=self.fixture()
        old_a=(anchor/hi.ANCHOR).read_bytes();old_r=(index/hi.ROOT).read_bytes()
        old_shards={p.name:p.read_bytes() for p in index.glob("shard-*.json")}
        token,record=pair(1)
        store.insert_pair(store.current(),token,record,GEN)
        new_a=(anchor/hi.ANCHOR).read_bytes();new_r=(index/hi.ROOT).read_bytes()
        (index/hi.ROOT).write_bytes(old_r)
        self.assert_held(store.lookup_alias,record["alias"])
        (index/hi.ROOT).write_bytes(new_r)
        (anchor/hi.ANCHOR).write_bytes(old_a)
        self.assert_held(store.lookup_alias,record["alias"])
        (anchor/hi.ANCHOR).write_bytes(new_a)
        self.assertEqual(store.resolve_alias(record["alias"],record["contract"]).state,"HOT")
        # Roll back all history files while independent manager anchor stays.
        (index/hi.ROOT).write_bytes(old_r)
        for name,raw in old_shards.items():(index/name).write_bytes(raw)
        self.assert_held(store.lookup_alias,record["alias"])
        (anchor/hi.ANCHOR).unlink()
        self.assert_held(store.current)

    def test_target_shard_corruption_no_global_scan_and_no_fallback(self):
        target=pair(1,alias_bucket=1,token_bucket=2); other=pair(2,alias_bucket=3,token_bucket=4)
        store,index,anchor=self.fixture([target,other])
        p=index/"shard-03.json";raw=p.read_bytes()
        p.write_bytes(raw+b" ")
        with self.file_opens() as opens:
            self.assertEqual(store.resolve_alias(target[1]["alias"],target[1]["contract"]).state,"HOT")
        self.assertNotIn("shard-03.json",opens)
        self.assert_held(store.audit)
        self.assert_held(store.lookup_alias,other[1]["alias"])
        p.write_bytes(raw)
        p.unlink()
        self.assert_held(store.lookup_alias,other[1]["alias"])
        (anchor/hi.INTENT).write_bytes(b"invalid")
        (anchor/hi.INTENT).chmod(0o600)
        self.assert_held(store.lookup_alias,target[1]["alias"])

    def test_read_byte_caps_duplicate_and_post_read_replacement(self):
        token, record = pair(1, alias_bucket=1, token_bucket=2)
        store,index,anchor=self.fixture([(token,record)])
        root, a = index/hi.ROOT, anchor/hi.ANCHOR
        for p, cap in ((root, hi.ROOT_LIMIT),(a,hi.ANCHOR_LIMIT),(index/"shard-01.json",hi.SHARD_LIMIT)):
            original=p.read_bytes()
            p.write_bytes(b"x"*(cap+1))
            self.assert_held(store.lookup_alias,record["alias"])
            p.write_bytes(original)
        actual=root.read_bytes()
        root.write_bytes(actual[:-1]+b',"tag":"duplicate"}')
        self.assert_held(store.current)
        root.write_bytes(actual)
        # Same bytes, new inode between the target read and post-verification.
        actual_shard=store._shard
        def replace_after(fd,root,bucket):
            value,pin=actual_shard(fd,root,bucket)
            p=index/hi._shard_name(bucket);tmp=index/"replacement"
            tmp.write_bytes(p.read_bytes());tmp.chmod(0o600);os.replace(tmp,p)
            return value,pin
        with patch.object(store,"_shard",side_effect=replace_after):
            self.assert_held(store.lookup_alias,record["alias"])
        self.assertEqual(store.lookup_alias(record["alias"])["token"],token)
        extra=index/"unexpected";extra.write_bytes(b"anything")
        self.assert_held(store.audit)

    def test_initial_and_temporary_publish_faults(self):
        for name in (hi.ROOT,hi.ANCHOR):
            for after in (False,True):
                with self.subTest(name=name,after=after):
                    store,index,anchor=self.fixture(initialize=False)
                    actual=hi._publish_new
                    def fault(fd,filename,raw):
                        if filename==name and not after:raise OSError("fixture before initialization write")
                        actual(fd,filename,raw)
                        if filename==name and after:raise OSError("fixture after initialization write")
                    with patch.object(hi,"_publish_new",side_effect=fault):
                        self.assert_held(store.initialize,[],manifest([]),GEN,None,EPOCH)
                    self.assertTrue((anchor/hi.INTENT).exists())
                    self.assert_held(store.current)
        store,index,anchor=self.fixture()
        old=store.current();actual=hi._publish_new
        def temp_fault(fd,filename,raw):
            actual(fd,filename,raw)
            if filename.startswith(".pending-"):raise OSError("fixture durable temporary")
        with patch.object(hi,"_publish_new",side_effect=temp_fault):
            self.assert_held(store.insert_pair,old,*pair(4),GEN)
        self.assertTrue((anchor/hi.INTENT).exists())
        self.assert_held(store.current)

    def test_signed_crosslink_mismatch_is_not_resolved(self):
        target=pair(1,alias_bucket=1,token_bucket=2)
        store,index,anchor=self.fixture([target])
        token,rec=target
        # Synthetic adversarial already-authenticated bad writer image:
        # root and anchor agree, but the selected pair does not.
        root=hi._parse((index/hi.ROOT).read_bytes())["data"]
        p=index/"shard-02.json"; data=hi._parse(p.read_bytes())["data"]
        data["token:"+token]["contract"]="f"*64
        raw=store._encode(p.name,EPOCH,data,hi.SHARD_LIMIT)
        p.write_bytes(raw); root["shards"][2]["digest"]=hi._sha(raw)
        rootraw=store._encode(hi.ROOT,EPOCH,root,hi.ROOT_LIMIT)
        (index/hi.ROOT).write_bytes(rootraw)
        (anchor/hi.ANCHOR).write_bytes(store._encode(hi.ANCHOR,EPOCH,store._anchor_value(root,rootraw),hi.ANCHOR_LIMIT,True))
        self.assert_held(store.resolve_alias,rec["alias"],rec["contract"])
        self.assert_held(store.audit)

    def test_strict_canonical_and_owner_disjoint_no_symlink_or_hardlink(self):
        store,index,anchor=self.fixture()
        root=index/hi.ROOT
        raw=root.read_bytes()
        root.write_bytes(b" "+raw)
        self.assert_held(store.current)
        root.write_bytes(raw)
        root.chmod(0o644)
        self.assert_held(store.current)
        root.chmod(0o600)
        alias=index/"hardlink-root"
        os.link(root,alias)
        self.assert_held(store.current)
        alias.unlink()
        moved=index/"other-root";root.rename(moved);root.symlink_to(moved)
        self.assert_held(store.current)
        root.unlink();moved.rename(root)
        self.assertEqual(store.current().seq,0)
        same=hi.HistoryIndex(index,index,SCOPE,IDENTITY,INDEX_KEY,ANCHOR_KEY)
        self.assert_held(same.current)
        nested=index/"nested";nested.mkdir(mode=0o700)
        self.assert_held(hi.HistoryIndex(index,nested,SCOPE,IDENTITY,INDEX_KEY,ANCHOR_KEY).current)
        other=copy.deepcopy(SCOPE);other["deployment"]="c"*32
        self.assert_held(hi.HistoryIndex(index,anchor,other,IDENTITY,INDEX_KEY,ANCHOR_KEY).current)
        self.assert_held(hi.HistoryIndex(index,anchor,SCOPE,IDENTITY,b"x"*32,ANCHOR_KEY).current)
        self.assert_held(hi.HistoryIndex,index,anchor,SCOPE,IDENTITY,INDEX_KEY,INDEX_KEY)


if __name__ == "__main__":
    unittest.main()
