"""Managed v4 core: disposable custody only, no host key or queue."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from dataclasses import replace

from resource_payload import (ManagedLane,ManagedBinding,ManagedAttempt,ManagedContext,CustodyScope,
    KeyMaterial,KeyRef,Payload,PayloadUnavailable,PrivateRecords,decode_managed_context,attempt_record,_json)
from resource_payload_fixture import MockCustody,Binding,Store as LegacyStore,FixtureLane,BoundAttempt


class Authority:
    allowed=True
    def release(self,bound): return self.allowed
    def claim(self,bound,attempt): return self.allowed


def private_read(path,limit):
    # Test caller only, explicit private files in disposable namespace.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        if st.st_uid!=os.geteuid() or st.st_mode&0o777!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=limit:
            raise PayloadUnavailable("held")
        return f.read(limit+1)


class ManagedTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix="pqenv-",dir=Path("/tmp").resolve())
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        self.vault=self.root/"vault";self.vault.mkdir(mode=0o700)
        self.history=self.root/"envelopes";self.history.mkdir(mode=0o700)
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","3"*32)
        self.writer=MockCustody(self.vault,self.scope,private_read,writer=True)
        self.writer.create(self.scope)
        self.custody=MockCustody(self.vault,self.scope,private_read)
        self.authority=Authority()
        self.lane=self.reopen();self.lane.initialize()
        self.payload=Payload((b"/synthetic/true",b"",b"\xff\nsynthetic", "日本語".encode()),
                             b"/synthetic \xfe",{b"EMPTY":b"",b"VALUE":b"\xfd\nsynthetic"},b"private-label")
        self.attempt=("2026-12-25T12:00:01Z","2026-12-25T12:00:02Z")

    def reopen(self,authority=None):
        return ManagedLane(self.history,self.scope,self.custody,self.authority if authority is None else authority)

    def context(self,request=b"synthetic-request",payload=None,**changes):
        args=dict(approval_context=b"accepted fixture approval",route="direct",kind="unit",disk=512,
                  floor=15.0,group="unit")
        args.update(changes)
        return self.lane.context(request,self.payload if payload is None else payload,"a"*64,"b"*64,**args)

    def binding(self,token="a"*32,task="1"):
        return ManagedBinding(self.scope.deployment,token,task,"2026-12-25T12:00:00Z","c"*64)

    def register(self,ctx=None,native=None):
        ctx=ctx or self.context();native=native or self.binding()
        bound=ManagedAttempt(native,ctx)
        self.lane.reserve(ctx,native.token)
        self.lane.bind_stashed(bound,self.payload)
        return bound

    def observe(self,bound):
        store=PrivateRecords(self.history)
        with store._directory() as fd:
            store._publish_record(fd,bound.token+".attempt-observed",_json(attempt_record(bound.native,self.attempt)))

    def claim(self,bound):
        self.lane.authorize_release(bound);self.observe(bound)
        rebuilt=self.reopen()
        rebuilt.enter(bound,self.attempt)
        return rebuilt.consume(bound,self.payload,self.attempt)

    def test_continuity_reads_are_bounded_per_scan(self):
        from unittest.mock import patch
        for i in range(1,6):
            self.register(self.context(str(i).encode()),self.binding(str(i)*32,str(i)))
        with patch.object(self.lane,"_continuity",wraps=self.lane._continuity) as reads:
            self.assertEqual(len(self.lane.current_projection()),5)
            self.assertEqual(reads.call_count,3)

    def test_nonprojecting_scan_rejects_in_place_drift(self):
        from unittest.mock import patch
        bound=self.register()
        path=self.history/(bound.token+".bound")
        pin=self.lane._history_pin
        calls=[]
        def mutate(names):
            calls.append(True)
            if len(calls)==2:path.write_bytes(b"corrupt")
            return pin(names)
        with patch.object(self.lane,"_history_pin",side_effect=mutate),self.assertRaises(PayloadUnavailable):
            self.lane._current()
        self.assertEqual(len(calls),2)

    def test_replaced_directory_after_scan_is_rejected(self):
        from unittest.mock import patch
        self.register()
        scan=self.lane._scan_generation
        def replace_dir(*args):
            result=scan(*args)
            self.history.rename(self.root/"previous")
            self.history.mkdir(mode=0o700)
            return result
        with patch.object(self.lane,"_scan_generation",side_effect=replace_dir),self.assertRaises(PayloadUnavailable):
            self.lane.current_projection()

    def test_bytes_native_scope_and_once(self):
        bound=self.register()
        self.assertEqual(self.reopen().inspect(bound),self.payload)
        self.assertEqual(self.claim(bound),self.payload)
        with self.assertRaises(PayloadUnavailable): self.reopen().consume(bound,self.payload,self.attempt)
        self.assertEqual(self.reopen().bound_attempt(bound.native),bound)
        for private in (b"synthetic-request",b"private-label",b"accepted fixture approval",b"/synthetic"):
            self.assertFalse(any(private in p.read_bytes() for p in self.history.iterdir() if p.is_file()))
        with self.assertRaises(PayloadUnavailable): self.reopen().bound_attempt(replace(bound.native,queue="4"*32))

    def test_authority_and_attempt_are_required(self):
        bound=self.register()
        self.authority.allowed=False
        with self.assertRaises(PayloadUnavailable): self.lane.authorize_release(bound)
        self.authority.allowed=True
        self.lane.authorize_release(bound)
        self.observe(bound)
        self.lane.enter(bound,self.attempt)
        self.authority.allowed=False
        with self.assertRaises(PayloadUnavailable): self.lane.consume(bound,self.payload,self.attempt)
        self.authority.allowed=True
        with self.assertRaises(PayloadUnavailable): self.lane.consume(bound,self.payload)
        with self.assertRaises(PayloadUnavailable): self.lane.consume(bound,self.payload,(self.attempt[0],self.attempt[0]))
        self.assertEqual(self.lane.consume(bound,self.payload,self.attempt),self.payload)

    def test_rotation_preserves_identity_and_old_request(self):
        old=self.register()
        ref=self.writer.rotate(self.scope)
        self.lane=self.reopen()
        same=self.context()
        self.assertEqual(same,old.context)
        changed=self.context(payload=replace(self.payload,argv=(b"/other",)))
        self.assertEqual(changed.request_alias,old.context.request_alias)
        self.assertNotEqual(changed.payload_proof,old.context.payload_proof)
        with self.assertRaises(PayloadUnavailable): self.lane.reserve(changed,"b"*32)
        newctx=self.context(b"new-request")
        self.assertEqual(KeyRef(newctx.key_id,newctx.key_version),ref)
        self.assertNotEqual(newctx.identity_key_id,newctx.key_id)
        new=self.register(newctx,self.binding("b"*32,"2"))
        self.assertEqual(self.claim(old),self.payload)
        self.assertEqual(self.claim(new),self.payload)
        with self.assertRaises(PayloadUnavailable): self.lane.assert_retirable(KeyRef(old.context.key_id,1))
        with self.assertRaises(PayloadUnavailable): self.writer.retire(self.scope,KeyRef(old.context.key_id,1))

    def test_surviving_generation_prevents_fallback(self):
        self.writer.rotate(self.scope)
        bound=self.register()
        self.assertEqual(bound.context.key_version,2)
        (self.vault/"mock-key2").unlink();(self.vault/"mock-rotation").unlink()
        with self.assertRaises(PayloadUnavailable): self.reopen().context(
            b"new",self.payload,"a"*64,"b"*64,approval_context=b"test",route="direct",
            kind="unit",disk=512,floor=15.0,group="unit")
        with self.assertRaises(PayloadUnavailable): self.reopen().inspect(bound)

    def test_replaced_key_and_identity_hold(self):
        bound=self.register()
        key=self.vault/"mock-key1";original=key.read_bytes()
        key.write_bytes(b"z"*32)
        with self.assertRaises(PayloadUnavailable): self.reopen().inspect(bound)
        key.write_bytes(original)
        self.assertEqual(self.reopen().inspect(bound),self.payload)
        identity=self.vault/"mock-identity";identity.write_bytes(b"x"*32)
        with self.assertRaises(PayloadUnavailable): self.reopen().initialize()
        with self.assertRaises(PayloadUnavailable): self.lane.inspect(bound)

    def test_no_implicit_provider_or_mutation(self):
        with self.assertRaises(PayloadUnavailable): ManagedLane(self.history,self.scope)
        with self.assertRaises(PayloadUnavailable): self.custody.create(self.scope)
        with self.assertRaises(PayloadUnavailable): self.custody.rotate(self.scope)
        with self.assertRaises(PayloadUnavailable): self.custody.current_encrypt_key(replace(self.scope,deployment="4"*32))
        bound=self.register()
        unavailable=ManagedLane(self.history,self.scope,self.custody)
        with self.assertRaises(PayloadUnavailable): unavailable.authorize_release(bound)

    def test_tamper_context_metadata_and_sealed(self):
        bound=self.register()
        intent=self.history/(bound.context.request_alias+".intent")
        original=intent.read_bytes()
        data=json.loads(original);data["data"]["context"]["floor_gib"]=15
        intent.write_text(json.dumps(data))
        with self.assertRaises(PayloadUnavailable): self.lane.inspect(bound)
        intent.write_bytes(original)
        sealed=self.history/(bound.token+".sealed");raw=sealed.read_bytes()
        sealed.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(PayloadUnavailable): self.lane.inspect(bound)
        self.assertFalse((self.history/(bound.token+".claimed")).exists())

    def test_strict_route_contexts(self):
        for route,extra in (("direct",{}),("park",{}),("legacy",{}),
                ("readonly",dict(kind="review",group="cloud-review",review_profile="astra-readonly")),
                ("deploy",dict(kind="deploy",group="heavy")),
                ("cloud-run",dict(kind="deploy",group="heavy",cloud_ref_digest="e"*64)),
                ("parallel",dict(kind="parallel",group="opportunistic",disk=0,
                                 primary_binding="d"*64,child_binding="e"*64,
                                 payload=replace(self.payload,route_options=(b"synthetic reason",b"128"))))):
            ctx=self.context(route=route,**extra)
            self.assertEqual(decode_managed_context(ctx.record()),ctx)
            for field,value in (("schema",True),("floor_gib",15),("key_version",True),("disk_mib",512.0),
                                ("owner",str(ctx.owner))):
                malformed={**ctx.record(),field:value}
                with self.assertRaises(PayloadUnavailable): decode_managed_context(malformed)
            missing=ctx.record();del missing["child_binding"]
            with self.assertRaises(PayloadUnavailable): decode_managed_context(missing)
        for bad in (dict(route="unknown"),dict(route="park",kind="deploy",group="heavy"),
                    dict(route="parallel",primary_binding="d"*64,child_binding="d"*64),
                    dict(route="readonly",kind="review",group="cloud-review",review_profile="arbitrary-user-value"),
                    dict(route="cloud-run",kind="deploy",group="heavy"),dict(review_profile="astra-readonly"),dict(floor=float("nan"))):
            with self.assertRaises(PayloadUnavailable): self.context(**bad)

    def test_legacy_codec_not_managed_authority(self):
        bound=self.register()
        legacy=Binding(bound.native.queue,bound.token,bound.native.task_id,bound.native.created_at,bound.native.config_digest)
        with self.assertRaises(PayloadUnavailable): self.lane.bound_attempt(legacy)
        with self.assertRaises(PayloadUnavailable): LegacyStore(self.history,b"k"*32).inspect(legacy)
        with self.assertRaises(PayloadUnavailable): FixtureLane(self.history,b"k"*32).bound_attempt(legacy)

    def test_unknown_or_locked_generation_holds_no_claim(self):
        old=self.register();self.writer.rotate(self.scope)
        (self.vault/"mock-key1.locked").touch(mode=0o600)
        with self.assertRaises(PayloadUnavailable): self.lane.inspect(old)
        with self.assertRaises(PayloadUnavailable): self.lane.context(
            b"synthetic-request",self.payload,"a"*64,"b"*64,approval_context=b"accepted fixture approval",
            route="direct",kind="unit",disk=512,floor=15.0,group="unit")
        self.assertFalse((self.history/(old.token+".claimed")).exists())


    def test_duplicate_native_token_and_partial_reservation(self):
        from unittest.mock import patch
        original=self.register()
        before={p.name:p.read_bytes() for p in self.history.iterdir()}
        new=self.context(b"other-alias")
        with self.assertRaises(PayloadUnavailable): self.lane.reserve(new,original.token)
        self.assertEqual({p.name:p.read_bytes() for p in self.history.iterdir()},before)
        token="b"*32
        publish=PrivateRecords._publish_record
        def interrupt(store,fd,name,value):
            if name==new.request_alias+".intent": raise OSError("synthetic lost publication")
            return publish(store,fd,name,value)
        with patch.object(PrivateRecords,"_publish_record",interrupt):
            with self.assertRaises(PayloadUnavailable): self.lane.reserve(new,token)
        self.assertTrue((self.history/(token+".reserved")).exists())
        self.assertFalse((self.history/(new.request_alias+".intent")).exists())
        after={p.name:p.read_bytes() for p in self.history.iterdir()}
        with self.assertRaises(PayloadUnavailable): self.lane.reserve(new,token)
        with self.assertRaises(PayloadUnavailable): self.lane.inspect(original)
        self.assertEqual({p.name:p.read_bytes() for p in self.history.iterdir()},after)

    def test_old_generation_not_authorized_on_provider_fallback(self):
        old=self.register()
        old_claim=self.register(self.context(b"old-entry"),self.binding("b"*32,"2"))
        self.lane.authorize_release(old_claim)
        self.observe(old_claim);self.lane.enter(old_claim,self.attempt)
        self.writer.rotate(self.scope)
        new=self.register(self.context(b"new-v2"),self.binding("c"*32,"3"))
        self.assertEqual(new.context.key_version,2)
        self.assertEqual(self.lane.inspect(old_claim),self.payload)
        (self.vault/"mock-key2").unlink();(self.vault/"mock-rotation").unlink()
        for fn in (lambda:self.reopen().inspect(old),
                   lambda:self.reopen().authorize_release(old),
                   lambda:self.reopen().consume(old_claim,self.payload,self.attempt)):
            with self.assertRaises(PayloadUnavailable):fn()
        self.assertFalse((self.history/(old.token+".release")).exists())
        self.assertFalse((self.history/(old_claim.token+".claimed")).exists())

    def test_strict_managed_timestamps_and_observation_types(self):
        for value in ("20261225T120000Z","2026-12-25T12:00:00","2026-12-25T12:00:00+0000",
                      "2026-12-25T12:00:00.1234567890Z","2026-02-31T12:00:00Z"):
            with self.assertRaises(PayloadUnavailable):replace(self.binding(),created_at=value).aad()
            with self.assertRaises(PayloadUnavailable):attempt_record(self.binding(),(value,self.attempt[1]))
        self.assertTrue(replace(self.binding(),created_at="2026-12-25T12:00:00.123456789+09:00").aad())
        bound=self.register()
        self.lane.authorize_release(bound)
        record=attempt_record(bound.native,self.attempt);record["schema"]=True
        store=PrivateRecords(self.history)
        with store._directory() as fd:store._publish_record(fd,bound.token+".attempt-observed",_json(record))
        with self.assertRaises(PayloadUnavailable):self.lane.enter(bound,self.attempt)
        self.assertFalse((self.history/(bound.token+".entered")).exists())
        self.assertFalse((self.history/(bound.token+".claimed")).exists())

    def test_managed_wire_bound_before_any_intent(self):
        from resource_payload import MAGIC,MAX_RECORD,NONCE_SIZE,_encode_payload
        empty=replace(self.payload,label=b"")
        overhead=len(_encode_payload(empty))
        cap=MAX_RECORD-len(MAGIC)-NONCE_SIZE-16
        approximate=(cap-overhead)*3//4
        boundary=None
        for size in range(max(0,approximate-8),approximate+12):
            candidate=replace(empty,label=b"x"*size)
            try:n=len(_encode_payload(candidate))
            except PayloadUnavailable:continue
            if n>cap:
                boundary=candidate;break
        self.assertIsNotNone(boundary)
        before={p.name:p.read_bytes() for p in self.history.iterdir()}
        with self.assertRaises(PayloadUnavailable):self.context(payload=boundary)
        self.assertEqual({p.name:p.read_bytes() for p in self.history.iterdir()},before)
        legacy=self.root/"legacy";legacy.mkdir(mode=0o700)
        binding=Binding("a"*32,"b"*32,"1","2026-12-25T12:00:00Z","c"*64)
        store=LegacyStore(legacy,b"k"*32)
        store.seal(binding,boundary)
        self.assertEqual(store.claim(binding),boundary)

if __name__=="__main__": unittest.main()
