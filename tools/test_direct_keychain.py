"""Synthetic pipe and mocked dedicated helper only; no Keychain calls."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import resource_keychain as kc
from resource_payload import CustodyScope,KeyRef,ManagedLane,PayloadUnavailable

class DirectProviderTests(unittest.TestCase):
    def setUp(self):
        self.scope=CustodyScope(os.geteuid(),"pueue-admission","11"*16)
        self.current=1
        self.material=[(b"i"*16,b"I"*32),(b"a"*16,b"A"*32),(b"b"*16,b"B"*32)]
        self.calls=[]
        self.pin=patch.object(kc,"_helper_identity",return_value=(1,2));self.pin.start()
        self.addCleanup(self.pin.stop)
        self.sig=patch.object(subprocess,"run",return_value=subprocess.CompletedProcess([],0));self.sig.start()
        self.addCleanup(self.sig.stop)
        self.exchange=patch.object(kc,"_private_exchange",side_effect=self.reply);self.exchange.start()
        self.addCleanup(self.exchange.stop)

    def reply(self,command,packet):
        magic,version,op,flags,uid,deployment,key_id,epoch,nonce=kc._REQUEST.unpack(packet)
        self.calls.append((op,epoch))
        assert command==["/synthetic/private/helper"]
        assert (magic,version,flags,uid,deployment)==(kc._MAGIC,kc._PROTOCOL,0,self.scope.owner,bytes.fromhex(self.scope.deployment))
        if op==kc._DIRECT_ROTATE:
            if epoch!=self.current or key_id!=self.material[self.current][0]:raise kc.reject()
            self.current+=1
        generation=1 if op in (kc._IDENTITY,kc._DIRECT_CREATE) else epoch if op==kc._DECRYPT else self.current
        idx=0 if op==kc._IDENTITY else generation
        ident,key=self.material[idx]
        if op==kc._DECRYPT:assert ident==key_id
        return kc._RESPONSE.pack(kc._MAGIC,kc._PROTOCOL,0,0,nonce,ident,generation,key)

    def provider(self,maintenance=False):
        return kc.DirectKeychainCustody(self.scope,Path("/synthetic/private/helper"),"0"*64,
                                        maintenance=maintenance)

    def test_exact_scope_and_historical_generation(self):
        p=self.provider()
        self.assertEqual(p.identity(self.scope).key,b"I"*32)
        self.assertEqual(p.current_encrypt_key(self.scope).key,b"A"*32)
        self.assertEqual(p.decrypt_key(self.scope,KeyRef("61"*16,1)),b"A"*32)
        self.current=2
        self.assertEqual(p.current_encrypt_key(self.scope).key,b"B"*32)
        self.assertEqual(p.decrypt_key(self.scope,KeyRef("61"*16,1)),b"A"*32)
        count=len(self.calls)
        for scope in (CustodyScope(os.geteuid(),"pueue-admission","22"*16),object()):
            with self.assertRaises(PayloadUnavailable):p.identity(scope)
        for ref in (KeyRef("00"*16,1),KeyRef("61"*16,129),object()):
            with self.assertRaises(PayloadUnavailable):p.decrypt_key(self.scope,ref)
        self.assertEqual(len(self.calls),count)

    def test_mutation_is_explicit_and_retirement_unavailable(self):
        p=self.provider()
        for operation in (p.create,p.rotate):
            with self.assertRaises(PayloadUnavailable):operation(self.scope)
        self.assertEqual(self.calls,[])
        p=self.provider(maintenance=True)
        with tempfile.TemporaryDirectory() as root:
            dirs=[Path(root)/name for name in ("history","diagnostics","manager")]
            for directory in dirs:directory.mkdir(mode=0o700)
            args=dict(zip(("history","diagnostics","manager"),dirs))
            p.create(self.scope,**args)
            (dirs[0]/"old").touch()
            with self.assertRaises(PayloadUnavailable):p.create(self.scope,**args)
        old=KeyRef("61"*16,1)
        self.assertEqual(p.rotate(self.scope,expected=old),KeyRef("62"*16,2))
        with self.assertRaises(PayloadUnavailable):p.rotate(self.scope,expected=old)
        with self.assertRaises(PayloadUnavailable):p.rotate(self.scope)
        self.assertEqual(self.current,2)
        self.assertEqual(p.decrypt_key(self.scope,KeyRef("61"*16,1)),b"A"*32)
        with self.assertRaises(PayloadUnavailable):p.retire(self.scope,KeyRef("61"*16,1))

    def test_fixed_hold_for_missing_locked_malformed_and_wrong_generation(self):
        p=self.provider()
        good=self.reply
        for error in (OSError("synthetic secret-like diagnostic"),PayloadUnavailable("synthetic secret-like diagnostic")):
            self.exchange.stop()
            with patch.object(kc,"_private_exchange",side_effect=error):
                with self.assertRaisesRegex(PayloadUnavailable,"^protected delivery held$"):p.identity(self.scope)
            self.exchange.start()
        def changed(command,packet):
            result=bytearray(good(command,packet));result[40:44]=(2).to_bytes(4,"big")
            return bytes(result)
        self.exchange.stop()
        with patch.object(kc,"_private_exchange",side_effect=changed):
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
            with self.assertRaises(PayloadUnavailable):p.decrypt_key(self.scope,KeyRef("61"*16,1))
        for result in (b"",b"x"*77):
            with patch.object(kc,"_private_exchange",return_value=result):
                with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        self.exchange.start()

    def test_helper_identity_change_and_unsigned_hold(self):
        p=self.provider()
        with patch.object(kc,"_helper_identity",return_value=(9,9)):
            with self.assertRaises(PayloadUnavailable):p.identity(self.scope)
        with patch.object(subprocess,"run",return_value=subprocess.CompletedProcess([],1)):
            with self.assertRaises(PayloadUnavailable):self.provider()
        self.assertEqual(self.calls,[])

    def test_installed_can_defer_helper_verification_until_invocation_fence(self):
        with patch.object(kc,"_helper_identity",side_effect=OSError("synthetic missing helper")) as pin:
            p=kc.DirectKeychainCustody(self.scope,Path("/synthetic/private/helper"),"0"*64,
                                      defer_verify=True)
            pin.assert_not_called()
            with self.assertRaisesRegex(PayloadUnavailable,"^protected delivery held$"):
                p.identity(self.scope)
            pin.assert_called_once()
        self.assertEqual(self.calls,[])

    def test_managed_lane_uses_direct_identity_and_old_key(self):
        p=self.provider()
        with tempfile.TemporaryDirectory() as folder:
            lane=ManagedLane(Path(folder),self.scope,p)
            lane.initialize()
            self.assertEqual(lane._current().version,1)
            self.current=2
            self.assertEqual(lane._current().version,2)
            self.assertEqual(p.decrypt_key(self.scope,KeyRef("61"*16,1)),b"A"*32)

class PrivatePipeTests(unittest.TestCase):
    def test_exact_pipe_bounded_and_stderr_discard(self):
        # This child is only an inert synthetic byte producer, never an
        # actual signed helper or Security.framework call.
        command=[sys.executable,"-c",
            "import sys; assert sys.stdin.buffer.read()==b'SYNTHETIC'; "
            "sys.stderr.write('SYNTHETIC_SECRET_LOG'); sys.stdout.buffer.write(b'Q'*76)"]
        output=io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            self.assertEqual(kc._private_exchange(command,b"SYNTHETIC"),b"Q"*76)
        self.assertEqual(output.getvalue(),"")
        for code in ("print('X'*100)","raise SystemExit(75)","import time; time.sleep(2)"):
            with self.assertRaisesRegex(PayloadUnavailable,"^protected delivery held$"):
                kc._private_exchange([sys.executable,"-c",code],b"",timeout=.2)

if __name__=="__main__":unittest.main()
