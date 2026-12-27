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

# The direct provider is a separate, explicitly selected candidate from
# the earlier hosted socket experiment. The actual helper executable is
# signed once and pinned by its owner in a private deployment manifest.
# No private key material is passed as a command argument or environment.
_DIRECT_CREATE=4
_DIRECT_ROTATE=5


def _helper_identity(path,digest):
    import hashlib
    import re
    import stat
    from pathlib import Path
    path=Path(path)
    if (not path.is_absolute() or path.resolve()!=path
            or not isinstance(digest,str) or not re.fullmatch(r"[0-9a-f]{64}",digest)):
        raise reject()
    # Every directory under the explicitly selected private helper root
    # must be owner-controlled; parent is 0700, executable is 0700/0500.
    parent=path.parent.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid()
            or stat.S_IMODE(parent.st_mode)!=0o700):
        raise reject()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid()
                or stat.S_IMODE(before.st_mode) not in (0o500,0o700)
                or before.st_nlink!=1 or not 0<before.st_size<=8*1024*1024):
            raise reject()
        identity=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,
                           st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        raw=stream.read(8*1024*1024+1)
        if (len(raw)!=before.st_size or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),digest)
                or identity(os.fstat(stream.fileno()))!=identity(before)
                or identity(path.lstat())!=identity(before)):
            raise reject()
        return identity(before)


def _private_exchange(command,packet,timeout=_TIMEOUT):
    """One bounded private request, response, and exit. No stderr capture."""
    import selectors
    import subprocess
    deadline=time.monotonic()+timeout
    proc=None
    received=bytearray()
    try:
        proc=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,close_fds=True,
            env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},cwd="/")
        proc.stdin.write(packet)
        proc.stdin.close()
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout,selectors.EVENT_READ)
            while True:
                remaining=deadline-time.monotonic()
                if remaining<=0 or not selector.select(remaining):
                    raise reject()
                chunk=os.read(proc.stdout.fileno(),_RESPONSE.size+1-len(received))
                if not chunk:break
                received.extend(chunk)
                if len(received)>_RESPONSE.size:raise reject()
        remaining=deadline-time.monotonic()
        if remaining<=0 or proc.wait(timeout=remaining)!=0 or len(received)!=_RESPONSE.size:
            raise reject()
        return bytes(received)
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        raise reject() from None
    finally:
        received[:]=bytes(len(received))
        if proc is not None:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            proc.stdin.close()
            proc.stdout.close()


class DirectKeychainCustody:
    """Explicit fixed signed helper, pinned by file digest and identity.

    Only this private parent reads key bytes; the helper never receives
    arbitrary Keychain path/item names or command values. Owner operations
    are not part of routine delivery and must be selected separately.
    """

    def __init__(self,scope,helper,helper_digest,*,maintenance=False,defer_verify=False):
        from pathlib import Path
        if type(scope) is not CustodyScope or type(maintenance) is not bool or type(defer_verify) is not bool:
            raise reject()
        scope.record()
        if not 0<scope.owner<2**32 or scope.deployment=="0"*32:
            raise reject()
        self._scope=scope
        self._helper=Path(helper)
        self._digest=helper_digest
        self._maintenance=maintenance
        self._pid=os.getpid()
        self._lock=threading.Lock()
        self._pin=None if defer_verify else self._verify_helper()

    def _verify_helper(self):
        import subprocess
        try:
            pin=_helper_identity(self._helper,self._digest)
            result=subprocess.run(["/usr/bin/codesign","--verify","--strict",str(self._helper)],
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},close_fds=True,timeout=_TIMEOUT,cwd="/")
            if result.returncode or pin!=_helper_identity(self._helper,self._digest):
                raise reject()
            return pin
        except (OSError,ValueError,TypeError,subprocess.SubprocessError):
            raise reject() from None

    def _read(self,scope,op,ref=None):
        if os.getpid()!=self._pid or type(scope) is not CustodyScope or scope!=self._scope:
            raise reject()
        scope.record()
        if op in (_DECRYPT,_DIRECT_ROTATE):
            if op==_DIRECT_ROTATE and not self._maintenance:raise reject()
            if type(ref) is not KeyRef:raise reject()
            ref.record()
            ident=bytes.fromhex(ref.key_id)
            if ident==_ZERO_ID or ref.version>_EPOCH_LIMIT:raise reject()
            version=ref.version
        elif op in (_IDENTITY,_CURRENT,_DIRECT_CREATE) and ref is None:
            if op==_DIRECT_CREATE and not self._maintenance:raise reject()
            ident,version=_ZERO_ID,0
        else:raise reject()
        nonce=os.urandom(16)
        packet=_REQUEST.pack(_MAGIC,_PROTOCOL,op,0,scope.owner,
                            bytes.fromhex(scope.deployment),ident,version,nonce)
        with self._lock:
            try:
                if self._pin is None:self._pin=self._verify_helper()
                if self._pin!=_helper_identity(self._helper,self._digest):raise reject()
                raw=_private_exchange([str(self._helper)],packet)
                if self._pin!=_helper_identity(self._helper,self._digest):raise reject()
                magic,protocol,status,flags,echo,key_id,generation,key=_RESPONSE.unpack(raw)
                if (magic!=_MAGIC or protocol!=_PROTOCOL or status!=0 or flags!=0
                        or not hmac.compare_digest(echo,nonce) or key_id==_ZERO_ID
                        or key==_ZERO_KEY or not 1<=generation<=_EPOCH_LIMIT
                        or op in (_IDENTITY,_DIRECT_CREATE) and generation!=1
                        or op==_DECRYPT and (generation!=version or not hmac.compare_digest(key_id,ident))
                        or op==_DIRECT_ROTATE and (generation!=version+1 or hmac.compare_digest(key_id,ident))):
                    raise reject()
                return KeyMaterial(key_id.hex(),generation,key)
            except (OSError,RuntimeError,TypeError,ValueError,struct.error):
                raise reject() from None

    def identity(self,scope):return self._read(scope,_IDENTITY)
    def current_encrypt_key(self,scope):return self._read(scope,_CURRENT)
    def decrypt_key(self,scope,ref):return self._read(scope,_DECRYPT,ref).key

    def create(self,scope,*,history=None,diagnostics=None,manager=None):
        # No automatic creation. Explicit owner provisioning must establish
        # empty protected history and no surviving manager proof before
        # asking the helper to replace the exact enrolled placeholder.
        from pathlib import Path
        from resource_payload import PrivateRecords
        if not self._maintenance or any(p is None for p in (history,diagnostics,manager)):
            raise reject()
        for root in (history,diagnostics):
            with PrivateRecords(Path(root))._directory() as fd:
                if os.listdir(fd):raise reject()
        with PrivateRecords(Path(manager))._directory() as fd:
            if any(n.startswith(("resource-payload","resource-envelope","resource-diagnostics"))
                   for n in os.listdir(fd)):raise reject()
        self._read(scope,_DIRECT_CREATE)

    def rotate(self,scope,*,expected=None):
        # Require the caller's explicit previously observed generation.
        # An uncertain response is reconciled by read-only inspection;
        # retrying the same old reference can never advance twice.
        if not self._maintenance or type(expected) is not KeyRef:raise reject()
        result=self._read(scope,_DIRECT_ROTATE,expected)
        return KeyRef(result.key_id,result.version)

    def retire(self,scope,ref):
        # Never delete keys automatically; historical envelopes must remain
        # readable. Retirement and ACL recovery remain owner procedures.
        raise reject()
