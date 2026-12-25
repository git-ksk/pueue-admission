"""Opt-in synthetic tests for the versioned direct envelope lane."""
from dataclasses import replace
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload_fixture import Binding, Payload, PayloadUnavailable
from resource_payload_fixture import BoundAttempt, FixtureLane


class DirectLaneTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "envelopes"
        self.root.mkdir(mode=0o700)
        self.key = AESGCM.generate_key(bit_length=256)
        self.lane = FixtureLane(self.root, self.key)
        self.payload = Payload((b"/usr/bin/true", b"--token=synthetic-not-a-secret"), b"/fixture",
                               {b"KEY": b"value"})
        self.context = self.lane.context(b"test-request", self.payload, "a"*64, "b"*64)
        self.native = Binding("c"*32, "d"*32, "1", "2026-12-25T11:00:00+00:00", "e"*64)
        self.bound = BoundAttempt(self.native, self.context)

    def test_intent_precedes_binding_and_same_alias_holds(self):
        with self.assertRaises(PayloadUnavailable):
            self.lane.bind_stashed(self.bound, self.payload)
        self.lane.reserve(self.context, self.native.token)
        with self.assertRaises(PayloadUnavailable):
            self.lane.reserve(self.context, "f"*32)
        self.lane.bind_stashed(self.bound, self.payload)
        reopened = FixtureLane(self.root, self.key)
        self.assertEqual(reopened.bound_attempt(self.native), self.bound)
        self.assertEqual(reopened.inspect(self.bound), self.payload)
        self.assertEqual(reopened.consume(self.bound, self.payload), self.payload)
        with self.assertRaises(PayloadUnavailable):
            reopened.consume(self.bound, self.payload)

    def test_payload_and_context_do_not_cross_bindings(self):
        self.lane.reserve(self.context, self.native.token)
        with self.assertRaises(PayloadUnavailable):
            self.lane.bind_stashed(self.bound, replace(self.payload, argv=(b"/bin/false",)))
        self.lane.bind_stashed(self.bound, self.payload)
        different_ctx = replace(self.context, manager_config="0"*64)
        with self.assertRaises(PayloadUnavailable):
            self.lane.inspect(BoundAttempt(self.native, different_ctx))
        with self.assertRaises(PayloadUnavailable):
            self.lane.bound_attempt(replace(self.native, task_id="2"))
        self.assertEqual(self.lane.inspect(self.bound), self.payload)

    def test_alias_stable_but_separate_key_domains_and_payload_changes(self):
        ctx = self.lane.context(b"test-request", replace(self.payload, cwd=b"/other"), "a"*64, "b"*64)
        self.assertEqual(ctx.request_alias, self.context.request_alias)
        self.assertNotEqual(ctx.payload_proof, self.context.payload_proof)
        self.assertNotEqual(ctx.payload_proof, self.context.request_alias)
        self.lane.reserve(self.context, self.native.token)
        with self.assertRaises(PayloadUnavailable):
            self.lane.reserve(ctx, "f"*32)

    def test_missing_release_or_invalidated_key_holds(self):
        self.lane.reserve(self.context, self.native.token)
        self.lane.bind_stashed(self.bound, self.payload)
        (self.root / (self.native.token + ".bound")).unlink()
        with self.assertRaises(PayloadUnavailable):
            self.lane.consume(self.bound, self.payload)
        other = FixtureLane(self.root, AESGCM.generate_key(bit_length=256))
        with self.assertRaises(PayloadUnavailable):
            other.inspect(self.bound)

    def test_fixture_scope_not_deploy_or_review_profile(self):
        for changed in ({"kind": "deploy"}, {"approval": "production"}, {"floor_gib": 5}):
            with self.subTest(), self.assertRaises(PayloadUnavailable):
                self.lane.reserve(replace(self.context, **changed), self.native.token)
        self.assertEqual(list(self.root.iterdir()), [])


    def test_malformed_alias_never_reaches_storage(self):
        bound = replace(self.bound, context=replace(self.context, request_alias="../outside"))
        with patch.object(self.lane, "_read_record") as read:
            with self.assertRaises(PayloadUnavailable):
                self.lane.check_intent(bound)
            read.assert_not_called()
        with patch("os.open") as open_file:
            with self.assertRaises(PayloadUnavailable):
                self.lane._read_record("../outside.intent")
            open_file.assert_not_called()

    def test_park_context_is_not_direct_authority(self):
        from resource_payload_fixture import PARK_APPROVAL
        ctx = self.lane.context(b"test-request", self.payload, "a"*64, "b"*64, approval=PARK_APPROVAL)
        self.assertNotEqual(ctx, self.context)
        self.lane.reserve(ctx, self.native.token)
        self.lane.bind_stashed(BoundAttempt(self.native, ctx), self.payload)
        with self.assertRaises(PayloadUnavailable):
            self.lane.inspect(self.bound)


    def test_native_group_and_approval_bound(self):
        actual = replace(self.context, native_group="build")
        self.lane.reserve(actual, self.native.token)
        self.lane.bind_stashed(BoundAttempt(self.native, actual), self.payload)
        with self.assertRaises(PayloadUnavailable):
            self.lane.inspect(self.bound)
        from resource_payload_fixture import PARK_APPROVAL
        with self.assertRaises(PayloadUnavailable):
            replace(actual, approval=PARK_APPROVAL).record()


    def test_bound_is_not_direct_release_authority(self):
        self.lane.reserve(self.context,self.native.token)
        self.lane.bind_stashed(self.bound,self.payload)
        with self.assertRaises(PayloadUnavailable):
            self.lane.verify_release(self.bound)
        self.lane.authorize_release(self.bound)
        self.lane.verify_release(self.bound)
        with self.assertRaises(PayloadUnavailable):
            self.lane.authorize_release(self.bound)
        (self.root/(self.native.token+".release")).write_text('{"schema":1,"tag":"invalid"}')
        with self.assertRaises(PayloadUnavailable):
            self.lane.verify_release(self.bound)

    def test_key_change_during_projection_is_held_before_claim(self):
        from resource_payload_fixture import SourceFixture, IsolatedKeyProvider
        from types import SimpleNamespace
        import hashlib
        fixture=SourceFixture.__new__(SourceFixture)
        fixture.managed=False
        fixture.root=self.root.parent
        vault=fixture.root/"vault";vault.mkdir(mode=0o700)
        keyfile=vault/"test-key";keyfile.write_bytes(self.key);keyfile.chmod(0o600)
        fixture.key_digest=hashlib.sha256(self.key).digest()
        fixture.provider=IsolatedKeyProvider(fixture._private,keyfile)
        fixture.rt=SimpleNamespace(ensure_current_config=lambda:None)
        fixture._policy_digest=lambda:self.context.policy
        fixture._validate_payload=lambda p,**kwargs:p
        fixture.bound=self.bound;fixture.ctx=self.context;fixture.prepared=self.payload
        fixture.payload=self.payload
        self.lane.reserve(self.context,self.native.token)
        self.lane.bind_stashed(self.bound,self.payload)
        self.lane.authorize_release(self.bound)
        fixture.project=lambda:keyfile.write_bytes(AESGCM.generate_key(bit_length=256))
        with self.assertRaises(PayloadUnavailable):
            fixture.claim()
        self.assertFalse((self.root/(self.native.token+".claimed")).exists())


    def test_request_contract_covers_label_estimates_key_version(self):
        modified=replace(self.payload,label=b"synthetic-label")
        other=self.lane.context(b"test-request",modified,"a"*64,"b"*64)
        self.assertNotEqual(self.context.payload_proof,other.payload_proof)
        self.assertNotEqual(self.lane.request_digest(self.context),
                            self.lane.request_digest(replace(self.context,disk_mib=self.context.disk_mib+1)))
        with self.assertRaises(PayloadUnavailable):
            replace(self.context,key_version=2).record()
        with self.assertRaises(PayloadUnavailable):
            self.lane.context(b"test-request",replace(modified,label=b"a\0b"),"a"*64,"b"*64)


    def test_route_authority_metadata_is_bound(self):
        from resource_payload_fixture import PARK_APPROVAL
        profile=replace(self.context,kind="review",native_group="cloud-review",review_profile="astra-readonly")
        profile.record()
        with self.assertRaises(PayloadUnavailable):
            replace(profile,approval=PARK_APPROVAL).record()
        deploy=replace(self.context,kind="deploy",cloud_ref_digest="c"*64)
        deploy.record()
        with self.assertRaises(PayloadUnavailable):
            replace(deploy,approval=PARK_APPROVAL).record()
        with self.assertRaises(PayloadUnavailable):
            replace(deploy,cloud_ref_digest="").record()
        self.assertNotEqual(self.lane.request_digest(deploy),
                            self.lane.request_digest(replace(deploy,cloud_ref_digest="d"*64)))


    def test_first_native_entry_is_fenced_and_authenticated(self):
        from resource_payload_fixture import attempt_record, _json
        first=("2026-12-25T11:00:01+00:00","2026-12-25T11:00:02+00:00")
        second=("2026-12-25T11:00:03+00:00","2026-12-25T11:00:04+00:00")
        self.lane.reserve(self.context,self.native.token)
        self.lane.bind_stashed(self.bound,self.payload)
        self.lane.authorize_release(self.bound)
        with self.lane.store._directory() as fd:
            self.lane.store._publish_record(fd,self.native.token+".attempt-observed",
                                            _json(attempt_record(self.native,first)))
        with self.assertRaises(PayloadUnavailable):
            self.lane.enter(self.bound,second)
        self.lane.enter(self.bound,first)
        self.lane.verify_entered(self.bound,first)
        with self.assertRaises(PayloadUnavailable):
            self.lane.enter(self.bound,first)
        with self.assertRaises(PayloadUnavailable):
            self.lane.verify_entered(self.bound,second)
        (self.root/(self.native.token+".entered")).unlink()
        with self.assertRaises(PayloadUnavailable):
            self.lane.verify_entered(self.bound,first)


class RotationTests(unittest.TestCase):
    setUp = DirectLaneTests.setUp
    # Keep the parent test fixture independent: only the rotation-specific
    # tests here use the two-generation mock provider.
    def test_generation_selection_and_old_request_identity(self):
        from resource_payload_fixture import IsolatedKeyProvider, Store, SourceFixture, _derive, _json
        import json
        vault=self.root.parent/"vault";vault.mkdir(mode=0o700)
        anchor=vault/"test-key";anchor.write_bytes(self.key);anchor.chmod(0o600)
        fixture=SourceFixture.__new__(SourceFixture)
        provider=IsolatedKeyProvider(fixture._private,anchor,self.root)
        lane=FixtureLane(self.root,self.key,provider)
        old=lane.select_key(self.context)
        lane.reserve(old,self.native.token)
        lane.bind_stashed(BoundAttempt(self.native,old),self.payload)
        lane.authorize_release(BoundAttempt(self.native,old))
        rotated=AESGCM.generate_key(bit_length=256)
        path=vault/"test-key-v2";path.write_bytes(rotated);path.chmod(0o600)
        witness=self.root/".key-v2-continuity"
        with lane.store._directory() as fd:
            lane.store._publish_record(fd,witness.name,_json(provider.rotation_witness(self.key,rotated)))
        manifest=vault/"rotation.json"
        valid={"schema":1,"current":2,"keys":[
            {"key_id":provider.key_id,"version":1,"status":"active"},
            {"key_id":provider.rotated_id,"version":2,"status":"active"}]}
        manifest.write_text(json.dumps(valid));manifest.chmod(0o600)
        self.assertEqual(provider.current_encrypt_key().version,2)
        self.assertEqual(lane.select_key(self.context),old)
        new=lane.select_key(lane.context(b"new-request",self.payload,"a"*64,"b"*64))
        self.assertEqual(new.key_version,2)
        self.assertNotEqual(new.request_alias,old.request_alias)
        native2=replace(self.native,token="f"*32,task_id="2")
        bound2=BoundAttempt(native2,new)
        lane.reserve(new,native2.token);lane.bind_stashed(bound2,self.payload)
        reopened=FixtureLane(self.root,self.key,provider)
        for bound in (BoundAttempt(self.native,old),bound2):
            self.assertEqual(reopened.inspect(bound),self.payload)
        with self.assertRaises(PayloadUnavailable):
            Store(self.root,_derive(self.key,b"envelope")).inspect(bound2)
        with self.assertRaises(PayloadUnavailable):
            Store(self.root,_derive(rotated,b"envelope")).inspect(BoundAttempt(self.native,old))
        for version,key_id in ((1,provider.key_id),(2,provider.rotated_id)):
            with self.assertRaises(PayloadUnavailable):provider.assert_retirable(key_id,version)
        for status in ("locked","revoked"):
            changed=json.loads(json.dumps(valid));changed["keys"][1]["status"]=status
            manifest.write_text(json.dumps(changed))
            with self.assertRaises(PayloadUnavailable):reopened.inspect(bound2)
            self.assertEqual(reopened.inspect(BoundAttempt(self.native,old)),self.payload)
        manifest.write_text('{"schema":1,"schema":1,"current":2,"keys":[]}')
        with self.assertRaises(PayloadUnavailable):provider.current_encrypt_key()
        manifest.write_text(json.dumps(valid))
        with self.assertRaises(PayloadUnavailable):provider.get_decrypt_key(provider.rotated_id,3)
        path.write_bytes(AESGCM.generate_key(bit_length=256))
        with self.assertRaises(PayloadUnavailable):reopened.inspect(bound2)
        path.write_bytes(rotated)
        self.assertEqual(reopened.consume(bound2,self.payload),self.payload)
        self.assertEqual(reopened.consume(BoundAttempt(self.native,old),self.payload),self.payload)
        for entry in (manifest,witness,path):entry.unlink()
        with self.assertRaises(PayloadUnavailable):
            provider.current_encrypt_key()  # existing v2 intent prevents fallback
        (self.root/(new.request_alias+".intent")).unlink()
        with self.assertRaises(PayloadUnavailable):
            provider.current_encrypt_key()  # surviving v2 bound, missing intent
        (self.root/(native2.token+".bound")).unlink()
        with self.assertRaises(PayloadUnavailable):
            provider.current_encrypt_key()  # orphan encrypted/claim evidence

    def test_invocation_fsync_uncertainty_holds(self):
        from resource_payload_fixture import SourceFixture
        import os
        fixture=SourceFixture.__new__(SourceFixture)
        fixture.root=self.root.parent
        fixture._authority=lambda:({"queue":"a"*32},"b"*64)
        original_fsync=os.fsync
        for number,fail_at in enumerate((1,2)):
            token=str(number)*32;calls=[]
            def fail_once(fd):
                calls.append(fd)
                if len(calls)==fail_at:raise OSError("synthetic fsync loss")
                return original_fsync(fd)
            spec=(token,"build",512,15.0,False)
            with patch("os.fsync",side_effect=fail_once):
                with self.assertRaises(PayloadUnavailable):fixture._invocation(spec)
            marker=self.root/(token+".invoked")
            self.assertTrue(marker.is_file())
            contents=marker.read_bytes()
            with self.assertRaises(PayloadUnavailable):fixture._invocation(spec)
            self.assertEqual(marker.read_bytes(),contents)
            self.assertFalse((self.root/(token+".attempt-observed")).exists())
            self.assertFalse((self.root/(token+".entered")).exists())
            self.assertFalse((self.root/(token+".claimed")).exists())

    def test_legacy_history_requires_exact_remaining_record_pairs(self):
        from resource_payload_fixture import IsolatedKeyProvider, SourceFixture
        import os
        vault=self.root.parent/"vault";vault.mkdir(mode=0o700)
        key=vault/"test-key";key.write_bytes(self.key);key.chmod(0o600)
        provider=IsolatedKeyProvider(SourceFixture.__new__(SourceFixture)._private,key,self.root)
        lane=FixtureLane(self.root,self.key,provider)
        self.assertEqual(provider.current_encrypt_key().version,1)
        lane.reserve(self.context,self.native.token)
        self.assertEqual(provider.current_encrypt_key().version,1)  # reserve-first
        lane.bind_stashed(self.bound,self.payload)
        self.assertEqual(provider.current_encrypt_key().version,1)
        intent=self.root/(self.context.request_alias+".intent")
        saved=intent.read_bytes();intent.unlink()
        with self.assertRaises(PayloadUnavailable):provider.current_encrypt_key()
        intent.write_bytes(saved);intent.chmod(0o600)
        self.assertEqual(provider.current_encrypt_key().version,1)
        with patch("os.listdir",side_effect=OSError("synthetic directory failure")):
            with self.assertRaises(PayloadUnavailable):provider.current_encrypt_key()
        unknown=self.root/"unknown-record";unknown.write_bytes(b"synthetic")
        with self.assertRaises(PayloadUnavailable):provider.current_encrypt_key()

    def test_raw_context_requires_all_explicit_fields(self):
        from resource_payload_fixture import decode_context,_json
        import json
        raw=self.context.record()
        self.assertEqual(decode_context(raw),self.context)
        for field in raw:
            with self.subTest(field=field),self.assertRaises(PayloadUnavailable):
                decode_context({k:v for k,v in raw.items() if k!=field})
        self.lane.reserve(self.context,self.native.token)
        self.lane.bind_stashed(self.bound,self.payload)
        intent=self.root/(self.context.request_alias+".intent")
        bound=self.root/(self.native.token+".bound")
        originals={p:p.read_bytes() for p in (intent,bound)}
        for paths in ((intent,),(bound,),(intent,bound)):
            for p in paths:
                record=json.loads(originals[p]);record["context"].pop("key_version")
                p.write_bytes(_json(record))
            with self.assertRaises(PayloadUnavailable):self.lane.bound_attempt(self.native)
            self.assertFalse((self.root/(self.native.token+".claimed")).exists())
            for p,data in originals.items():p.write_bytes(data)

    def test_typed_context_and_intent_cannot_use_numeric_equivalence(self):
        from resource_payload_fixture import _json
        import json
        self.lane.reserve(self.context,self.native.token)
        self.lane.bind_stashed(self.bound,self.payload)
        intent=self.root/(self.context.request_alias+".intent")
        bound=self.root/(self.native.token+".bound")
        saved=intent.read_bytes()
        for field,value in (("key_version",True),("disk_mib",float(self.context.disk_mib)),
                            ("floor_gib",float(self.context.floor_gib))):
            obj=json.loads(saved);obj["context"][field]=value;intent.write_bytes(_json(obj))
            with self.assertRaises(PayloadUnavailable):self.lane.bound_attempt(self.native)
        intent.write_bytes(saved)
        raw=bound.read_bytes();obj=json.loads(raw);obj["schema"]=2.0;bound.write_bytes(_json(obj))
        with self.assertRaises(PayloadUnavailable):self.lane.bound_attempt(self.native)
        bound.write_bytes(raw)
        self.assertEqual(self.lane.bound_attempt(self.native),self.bound)

    def test_diagnostic_key_continuity_and_orphan_history(self):
        from resource_payload_fixture import IsolatedKeyProvider,SourceFixture,_json
        from resource_payload_diagnostics import DiagnosticVault
        vault=self.root.parent/"vault";vault.mkdir(mode=0o700)
        diag=self.root.parent/"diagnostics";diag.mkdir(mode=0o700)
        key=vault/"test-key";key.write_bytes(self.key);key.chmod(0o600)
        fixture=SourceFixture.__new__(SourceFixture)
        provider=IsolatedKeyProvider(fixture._private,key,self.root)
        lane=FixtureLane(self.root,self.key,provider)
        with lane.store._directory() as fd:
            lane.store._publish_record(fd,".key-continuity",_json(provider.anchor_witness(self.key)))
        lane.reserve(self.context,self.native.token)
        lane.bind_stashed(self.bound,self.payload)
        attempt=("2026-12-25T11:00:01+00:00","2026-12-25T11:00:02+00:00")
        output=DiagnosticVault(diag,provider,self.bound,attempt)
        records={s:{"prefix":bytearray(b"synthetic"),"total":9,"complete":True} for s in ("stdout","stderr")}
        key.write_bytes(AESGCM.generate_key(bit_length=256))
        with self.assertRaises(PayloadUnavailable):output.publish(records)
        self.assertEqual(list(diag.iterdir()),[])
        key.write_bytes(self.key)
        self.assertEqual(output.publish(records),"complete")
        for path in self.root.iterdir():
            if path.name!=".key-continuity":path.unlink()
        with self.assertRaises(PayloadUnavailable):provider.current_encrypt_key()
