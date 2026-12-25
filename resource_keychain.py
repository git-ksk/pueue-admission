"""Stage 3 source adapter; explicit private channel, no installed activation.

The dedicated signed host (a later integration gate) owns the socketpair and
must authenticate the exact native helper before passing this channel. This
module does not discover a helper, grant authority, start a process, access
Keychain directly, or enable protected delivery. No lookup creates an item.
"""
import hmac
import os
import socket
import struct
import threading
import time

from resource_payload import CustodyScope, KeyMaterial, KeyRef, reject

_MAGIC=b"RAK3"
_PROTOCOL=1
_IDENTITY=1
_CURRENT=2
_DECRYPT=3
_REQUEST=struct.Struct("!4sBBHI16s16sI16s")
_RESPONSE=struct.Struct("!4sBBH16s16sI32s")
_ZERO_ID=b"\0"*16
_ZERO_KEY=b"\0"*32
_TIMEOUT=4.0
_EPOCH_LIMIT=128


class KeychainCustody:
    """Own a connected private stream from a verified dedicated host only.

    The current lane needs the selected key in process memory. The channel
    never accepts arbitrary items and is never a CLI or service endpoint.
    The caller is responsible for exact helper attestation and FD ownership.
    """

    def __init__(self, scope, channel):
        if type(scope) is not CustodyScope or type(channel) is not socket.socket:
            raise reject()
        scope.record()
        if (scope.owner<=0 or scope.owner>=2**32 or scope.deployment=="0"*32
                or channel.family!=socket.AF_UNIX or channel.type!=socket.SOCK_STREAM
                or channel.get_inheritable()):
            raise reject()
        try:
            channel.getpeername()
            channel.settimeout(_TIMEOUT)
        except OSError:
            raise reject() from None
        self._scope=scope
        self._pid=os.getpid()
        self._channel=channel
        self._lock=threading.Lock()

    def close(self):
        if os.getpid()!=self._pid:
            # This is a forked copy; a vanished thread can own its lock.
            self._close()
            return
        with self._lock:
            self._close()

    def _close(self):
        channel,self._channel=self._channel,None
        if channel is not None:
            try:
                channel.close()
            except OSError:
                pass

    def _read(self, scope, op, ref=None):
        if os.getpid()!=self._pid:
            self._close()
            raise reject()
        if type(scope) is not CustodyScope or scope!=self._scope:
            raise reject()
        scope.record()
        if op==_DECRYPT:
            if type(ref) is not KeyRef:
                raise reject()
            ref.record()
            ident=bytes.fromhex(ref.key_id)
            if ident==_ZERO_ID or ref.version>_EPOCH_LIMIT:
                raise reject()
            version=ref.version
        elif op in (_IDENTITY,_CURRENT) and ref is None:
            ident,version=_ZERO_ID,0
        else:
            raise reject()
        nonce=os.urandom(16)
        packet=_REQUEST.pack(_MAGIC,_PROTOCOL,op,0,scope.owner,
                             bytes.fromhex(scope.deployment),ident,version,nonce)
        response=bytearray(_RESPONSE.size)
        received=memoryview(response)
        with self._lock:
            try:
                if self._channel is None:
                    raise reject()
                deadline=time.monotonic()+_TIMEOUT
                self._channel.settimeout(_TIMEOUT)
                self._channel.sendall(packet)
                total=0
                while total<len(received):
                    remaining=deadline-time.monotonic()
                    if remaining<=0:
                        raise reject()
                    self._channel.settimeout(remaining)
                    size=self._channel.recv_into(received[total:])
                    if size<=0:
                        raise reject()
                    total+=size
                magic,protocol,status,flags,echo,current_id,current_version,key=_RESPONSE.unpack(received)
                if (magic!=_MAGIC or protocol!=_PROTOCOL or status!=0 or flags!=0
                        or not hmac.compare_digest(echo,nonce) or current_id==_ZERO_ID
                        or key==_ZERO_KEY or not 1<=current_version<=_EPOCH_LIMIT
                        or op==_IDENTITY and current_version!=1
                        or op==_DECRYPT and (current_version!=version
                                                or not hmac.compare_digest(current_id,ident))):
                    raise reject()
                return KeyMaterial(current_id.hex(),current_version,key)
            except (OSError,RuntimeError,ValueError,TypeError,struct.error):
                self._close()
                raise reject() from None
            except (KeyboardInterrupt,SystemExit):
                self._close()
                raise
            finally:
                received[:]=bytes(len(response))
                received.release()

    def identity(self,scope):
        return self._read(scope,_IDENTITY)

    def current_encrypt_key(self,scope):
        return self._read(scope,_CURRENT)

    def decrypt_key(self,scope,ref):
        return self._read(scope,_DECRYPT,ref).key

    def create(self,scope):
        raise reject()

    def rotate(self,scope):
        raise reject()

    def retire(self,scope,ref):
        raise reject()
