"""Opt-in synthetic tests for the versioned direct envelope lane."""
from dataclasses import replace
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload import Binding, Payload, PayloadUnavailable
from resource_payload import BoundAttempt, FixtureLane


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
        from resource_payload import PARK_APPROVAL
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
        from resource_payload import PARK_APPROVAL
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
        from resource_payload import SourceFixture, IsolatedKeyProvider
        from types import SimpleNamespace
        import hashlib
        fixture=SourceFixture.__new__(SourceFixture)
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
        from resource_payload import PARK_APPROVAL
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
        from resource_payload import attempt_record, _json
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
