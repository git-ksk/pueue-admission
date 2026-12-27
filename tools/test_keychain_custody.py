"""In-memory socketpair and store tests. Never open any actual Keychain."""

from dataclasses import replace
import hmac
import os
from pathlib import Path
import socket
import struct
import tempfile
import threading
import unittest
from unittest.mock import patch

import resource_keychain as wire
from resource_payload import CustodyScope, KeyRef, ManagedLane, Payload, PayloadUnavailable

_UID=struct.Struct("!I")
_ID=b"i"*16
_ID_KEY=b"I"*32
_FIRST=(b"a"*16,b"A"*32)
_SECOND=(b"b"*16,b"B"*32)
_DOMAIN=b"pueue-admission/keychain-epochs/v1\0"


class MockKeychain:
    """Test-only two-item model. Production has neither these keys nor setters."""

    def __init__(self,scope):
        self.scope=scope
        self.records={}
        self.locked=False
        self.authorized=True
        self.initialized=False
        # Separate fixture witness; *not* read from the epochs item.
        self.floor=0
        self.calls=[]
        self.lock=threading.Lock()

    def _tag(self, raw):
        return hmac.digest(_ID_KEY,_DOMAIN+_UID.pack(self.scope.owner)+bytes.fromhex(self.scope.deployment)+_ID+raw,"sha256")

    def _put(self,rows):
        raw=b"\1"+_UID.pack(len(rows))+b"".join(i+k for i,k in rows)
        self.records["epochs"]=raw+self._tag(raw)

    def initialize(self):
        with self.lock:
            if self.initialized or self.records or self.locked or not self.authorized:
                raise PayloadUnavailable("held")
            # This continuity witness is a mock. A real enrollment must prove it
            # is the first use and cannot silently replace lost historic keys.
            self.initialized=True
            self.records["identity"]=b"\1"+_ID+_ID_KEY
            self._put([_FIRST])
            self.floor=1

    def rotate(self):
        with self.lock:
            rows=self._snapshot()
            if len(rows)!=1:
                raise PayloadUnavailable("held")
            self._put(rows+[_SECOND])
            self.floor=2

    def _snapshot(self):
        if (self.locked or not self.authorized or not self.initialized
                or set(self.records)!={"identity","epochs"}
                or self.records["identity"]!=b"\1"+_ID+_ID_KEY):
            raise PayloadUnavailable("held")
        body=self.records["epochs"]
        if len(body)<85 or body[0]!=1:
            raise PayloadUnavailable("held")
        raw,tag=body[:-32],body[-32:]
        count=_UID.unpack_from(raw,1)[0]
        if (not 1<=self.floor<=count<=wire._EPOCH_LIMIT or len(raw)!=5+48*count
                or not hmac.compare_digest(self._tag(raw),tag)):
            raise PayloadUnavailable("held")
        rows=[(raw[i:i+16],raw[i+16:i+48]) for i in range(5,len(raw),48)]
        if (len({i for i,_ in rows})!=count or len({k for _,k in rows})!=count
                or any(i in (wire._ZERO_ID,_ID) or k in (wire._ZERO_KEY,_ID_KEY) for i,k in rows)):
            raise PayloadUnavailable("held")
        return rows

    def reply(self,request):
        magic,p,op,flags,owner,deployment,key_id,version,nonce=wire._REQUEST.unpack(request)
        with self.lock:
            self.calls.append(op)
            if (magic,p,flags,owner,deployment)!=(wire._MAGIC,wire._PROTOCOL,0,self.scope.owner,bytes.fromhex(self.scope.deployment)):
                return None
            try:
                rows=self._snapshot()
                if op==wire._IDENTITY and not version and key_id==wire._ZERO_ID:
                    i,k,v=_ID,_ID_KEY,1
                elif op==wire._CURRENT and not version and key_id==wire._ZERO_ID:
                    v=len(rows)
                    i,k=rows[-1]
                elif op==wire._DECRYPT and 1<=version<=len(rows) and key_id==rows[version-1][0]:
                    v=version
                    i,k=rows[v-1]
                else:
                    raise PayloadUnavailable("held")
                return wire._RESPONSE.pack(magic,p,0,0,nonce,i,v,k)
            except PayloadUnavailable:
                return wire._RESPONSE.pack(magic,p,1,0,nonce,wire._ZERO_ID,0,wire._ZERO_KEY)


def mock_serve(sock, reply):
    with sock:
        while True:
            frame=bytearray()
            while len(frame)<wire._REQUEST.size:
                more=sock.recv(wire._REQUEST.size-len(frame))
                if not more:
                    return
                frame.extend(more)
            response=reply(frame)
            if response is None:
                return
            try:
                sock.sendall(response)
            except OSError:
                return


@unittest.skipIf(os.geteuid()==0,"deployment custody requires a non-root owner")
class KeychainTests(unittest.TestCase):
    def setUp(self):
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","6"*32)
        self.store=MockKeychain(self.scope)

    def connect(self,reply=None):
        caller,helper=socket.socketpair()
        worker=threading.Thread(target=mock_serve,args=(helper,reply or self.store.reply),daemon=True)
        worker.start()
        self.addCleanup(worker.join,1)
        custody=wire.KeychainCustody(self.scope,caller)
        self.addCleanup(custody.close)
        return custody

    def test_wire_layout_matches_frozen_native_contract(self):
        request=wire._REQUEST.pack(b"RAK3",1,3,0,501,b"d"*16,b"k"*16,128,b"n"*16)
        self.assertEqual(request,b"RAK3\x01\x03\0\0\0\0\x01\xf5"+b"d"*16+b"k"*16+b"\0\0\0\x80"+b"n"*16)
        response=wire._RESPONSE.pack(b"RAK3",1,0,0,b"n"*16,b"k"*16,128,b"s"*32)
        self.assertEqual(response,b"RAK3\x01\0\0\0"+b"n"*16+b"k"*16+b"\0\0\0\x80"+b"s"*32)
        self.assertEqual((len(request),len(response),wire._EPOCH_LIMIT),(64,76,128))

    def test_locked_missing_and_acl_hold_without_mutation(self):
        missing=self.connect()
        with self.assertRaises(PayloadUnavailable): missing.identity(self.scope)
        self.assertEqual(self.store.records,{})
        self.store.initialize()
        self.store.locked=True
        locked=self.connect()
        with self.assertRaises(PayloadUnavailable): locked.current_encrypt_key(self.scope)
        self.store.locked=False
        self.store.authorized=False
        wrong_acl=self.connect()
        with self.assertRaises(PayloadUnavailable): wrong_acl.identity(self.scope)
        self.assertEqual(set(self.store.records),{"identity","epochs"})

    def test_no_implicit_create_rotate_or_retire(self):
        custody=self.connect()
        with self.assertRaises(PayloadUnavailable): custody.create(self.scope)
        with self.assertRaises(PayloadUnavailable): custody.rotate(self.scope)
        with self.assertRaises(PayloadUnavailable): custody.retire(self.scope,KeyRef(_FIRST[0].hex(),1))
        self.assertEqual(self.store.calls,[])
        self.assertEqual(self.store.records,{})

    def test_scope_and_argument_types(self):
        self.store.initialize()
        custody=self.connect()
        with self.assertRaises(PayloadUnavailable):
            custody.identity(replace(self.scope,deployment="8"*32))
        with self.assertRaises(PayloadUnavailable):
            custody.identity(replace(self.scope,owner=self.scope.owner+1))
        with self.assertRaises(PayloadUnavailable):
            custody.decrypt_key(self.scope,KeyRef(_FIRST[0].hex(),True))
        with self.assertRaises(PayloadUnavailable):
            custody.decrypt_key(self.scope,KeyRef("0"*32,1))
        with self.assertRaises(PayloadUnavailable):
            custody.decrypt_key(self.scope,KeyRef(_FIRST[0].hex(),wire._EPOCH_LIMIT+1))
        self.assertEqual(self.store.calls,[])
        self.assertEqual(custody.identity(self.scope).key_id,_ID.hex())

    def test_unconnected_and_inheritable_channels_rejected(self):
        caller,helper=socket.socketpair()
        with caller,helper:
            with patch.object(socket.socket,"getpeername",side_effect=OSError("not connected")):
                with self.assertRaises(PayloadUnavailable): wire.KeychainCustody(self.scope,caller)
            caller.set_inheritable(True)
            with self.assertRaises(PayloadUnavailable): wire.KeychainCustody(self.scope,caller)

    def test_process_change_discards_channel_without_using_it(self):
        self.store.initialize()
        custody=self.connect()
        with patch.object(wire.os,"getpid",return_value=custody._pid+1):
            with self.assertRaises(PayloadUnavailable): custody.identity(self.scope)
        self.assertEqual(self.store.calls,[])
        self.assertIsNone(custody._channel)

    def test_timed_out_exchange_closes_without_replay(self):
        self.store.initialize()
        began=threading.Event()
        release=threading.Event()
        self.addCleanup(release.set)
        def hold(request):
            began.set()
            release.wait(1)
            return self.store.reply(request)
        custody=self.connect(hold)
        try:
            with patch.object(wire,"_TIMEOUT",0.10):
                with self.assertRaises(PayloadUnavailable): custody.identity(self.scope)
                self.assertTrue(began.is_set())
                with self.assertRaises(PayloadUnavailable): custody.identity(self.scope)
            self.assertIsNone(custody._channel)
        finally:
            release.set()

    def test_rotation_preserves_identity_and_exact_old_ref(self):
        self.store.initialize()
        custody=self.connect()
        before=custody.identity(self.scope)
        first=custody.current_encrypt_key(self.scope)
        self.store.rotate()
        after=custody.identity(self.scope)
        second=custody.current_encrypt_key(self.scope)
        self.assertEqual(before,after)
        self.assertEqual((first.version,second.version),(1,2))
        self.assertNotEqual(first.key_id,second.key_id)
        self.assertEqual(custody.decrypt_key(self.scope,KeyRef(first.key_id,1)),first.key)
        with self.assertRaises(PayloadUnavailable):
            custody.decrypt_key(self.scope,KeyRef(first.key_id,2))

    def test_malformed_replayed_short_or_wrong_ref_response_closes(self):
        self.store.initialize()
        expected=KeyRef(_FIRST[0].hex(),1)
        def mutate(offset):
            def answer(request):
                response=bytearray(self.store.reply(request))
                response[offset]^=1
                return response
            return answer
        for case,answer in {"magic":mutate(0),"reserved":mutate(7),"nonce":mutate(8),
                            "id":mutate(24),"version":mutate(43),"epoch limit":mutate(42),
                            "closed":lambda _:None}.items():
            with self.subTest(case=case):
                custody=self.connect(answer)
                with self.assertRaises(PayloadUnavailable): custody.decrypt_key(self.scope,expected)
                self.assertIsNone(custody._channel)
        def short(request):
            return self.store.reply(request)[:13]
        caller,helper=socket.socketpair()
        def once():
            with helper:
                frame=b""
                while len(frame)<wire._REQUEST.size:
                    frame+=helper.recv(wire._REQUEST.size-len(frame))
                helper.sendall(short(frame))
        worker=threading.Thread(target=once,daemon=True)
        worker.start();self.addCleanup(worker.join,1)
        custody=wire.KeychainCustody(self.scope,caller);self.addCleanup(custody.close)
        with self.assertRaises(PayloadUnavailable): custody.identity(self.scope)

    def test_history_partial_duplicate_tamper_rollback_and_loss_hold(self):
        self.store.initialize()
        old=self.store.records["epochs"]
        self.store.rotate()
        valid=self.store.records.copy()
        corrupt=valid["epochs"][:-1]+bytes([valid["epochs"][-1]^1])
        cases=[{"identity":valid["identity"]},dict(valid,duplicate=valid["identity"]),
               dict(valid,epochs=corrupt),dict(valid,epochs=old),{}]
        for data in cases:
            with self.subTest(keys=set(data)):
                self.store.records=data
                custody=self.connect()
                with self.assertRaises(PayloadUnavailable): custody.identity(self.scope)
                with self.assertRaises(PayloadUnavailable): self.store.initialize()
        self.store.records=valid
        self.assertEqual(self.connect().current_encrypt_key(self.scope).version,2)

    def test_managed_lane_uses_stable_id_after_new_generation(self):
        self.store.initialize()
        custody=self.connect()
        with tempfile.TemporaryDirectory() as directory:
            lane=ManagedLane(Path(directory).resolve(),self.scope,custody)
            lane.initialize()
            original=Payload((b"/synthetic/true",),b"/synthetic",{b"VALUE":b"test"},b"private-label")
            def context(request):
                return lane.context(request,original,"a"*64,"b"*64,approval_context=b"mock-test",
                                    route="direct",kind="unit",disk=512,floor=15.0,group="unit")
            first=context(b"one")
            self.store.rotate()
            second=context(b"one")
            self.assertEqual(first.request_alias,second.request_alias)
            self.assertEqual(first.identity_key_id,second.identity_key_id)
            self.assertEqual((first.key_version,second.key_version),(1,2))
            self.assertEqual(lane._decrypt(first),_FIRST[1])


if __name__=="__main__":
    unittest.main()
