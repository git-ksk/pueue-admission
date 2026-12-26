"""Process-isolated native wire provider for existing disposable source lane.

Not included in package. The input vault is the *existing synthetic* MockCustody
only. No operating-system key store lookup, real-key ingestion, signing, or
installed authorization. The native process sees a bounded initial snapshot.
Real custody must revalidate independently attested live state per request.
"""
import atexit
import hashlib
import hmac
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess

from resource_keychain import KeychainCustody
from resource_payload import KeyRef, reject

_DOMAIN=b"pueue-admission/keychain-epochs/v1\0"


def fixture_provider(endpoint, scope, mock):
    marker=endpoint.root/"fixture-custody-native-wire"
    if not os.path.lexists(marker):
        return mock
    endpoint.verify()
    if endpoint.private(marker,64)!=b"native-wire-v1\n":
        raise reject()
    broker=endpoint.root/"native-custody-broker"
    # Strictly an executable in the already verified isolated fixture root.
    st=broker.lstat()
    if (broker.resolve()!=broker or not stat.S_ISREG(st.st_mode)
            or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700 or st.st_nlink!=1
            or not 0<st.st_size<=1024*1024):
        raise reject()
    pin=endpoint.private(endpoint.root/"fixture-custody-broker-sha",64)
    if pin!=hashlib.sha256(broker.read_bytes()).hexdigest().encode("ascii"):
        raise reject()
    identity=mock.identity(scope)
    current=mock.current_encrypt_key(scope)
    if current.version not in (1,2):
        raise reject()
    rows=[(mock.key_id,mock.decrypt_key(scope,KeyRef(mock.key_id,1)))]
    if current.version==2:
        rows.append((current.key_id,current.key))
    identity_raw=b"\1"+bytes.fromhex(identity.key_id)+identity.key
    history=b"\1"+struct.pack("!I",len(rows))+b"".join(bytes.fromhex(i)+k for i,k in rows)
    history+=hmac.digest(identity.key,_DOMAIN+struct.pack("!I",scope.owner)+bytes.fromhex(scope.deployment)
                         +bytes.fromhex(identity.key_id)+history,"sha256")
    parent,child=socket.socketpair()
    proc=None
    succeeded=False
    try:
        # No args or env carrying key material. Only fd 0 of the exact
        # synthetic native broker is the peer stream; payload exec never
        # gets the parent's non-inheritable socket.
        proc=subprocess.Popen([str(broker)],cwd=endpoint.root,env={},stdin=child,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,close_fds=True)
        child.close()
        parent.settimeout(4)
        parent.sendall(bytes.fromhex(scope.deployment)+struct.pack("!II",len(rows),len(history))+identity_raw+history)
        provider=KeychainCustody(scope,parent)
        # Positive actual native exchange before substituting provider.
        if provider.identity(scope)!=identity or provider.current_encrypt_key(scope)!=current:
            raise reject()
        def finalize():
            provider.close()
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill();proc.wait(timeout=5)
        atexit.register(finalize)
        succeeded=True
        return provider
    except (OSError,RuntimeError,ValueError,TypeError):
        raise reject() from None
    finally:
        child.close()
        if not succeeded:
            parent.close()
            if proc is not None:
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill();proc.wait(timeout=5)
