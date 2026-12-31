"""Explicit owner-only file custody for the existing protected delivery lane.

No filesystem write or key generation during ordinary reads. This protects
private queue persistence against accidental disclosure, not code executing as
this owner. Missing or changed custody never falls back to plaintext.
"""
from contextlib import contextmanager
from functools import cache
import errno
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import sys

from resource_payload import CustodyScope, KeyMaterial, KeyRef, PrivateRecords, _json, _strict_json, reject

KEY_FILE = "keys-v1.json"
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_LIMIT = 2048


def _identity(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


@cache
def _acl_api():
    # Cache only immutable ctypes function signatures after configuration.
    # Each opened descriptor still gets a real ACL query and fresh errno.
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    get=libc.acl_get_fd_np
    get.argtypes=(ctypes.c_int,ctypes.c_int);get.restype=ctypes.c_void_p
    free=libc.acl_free
    free.argtypes=(ctypes.c_void_p,);free.restype=ctypes.c_int
    return get,free


def _no_acl(fd):
    # A macOS ACL can grant access even if the POSIX mode is 0600/0700.
    # The supported macOS package does not change or strip an existing ACL.
    if sys.platform != "darwin":
        raise reject()
    import ctypes
    get,free=_acl_api()
    ctypes.set_errno(0)
    acl=get(fd,0x00000100)  # ACL_TYPE_EXTENDED in Darwin sys/acl.h
    if acl:
        free(acl)
        raise reject()  # No ACL entries, including inherited/ambiguous grants, accepted.
    if ctypes.get_errno()!=errno.ENOENT:
        raise reject()


def _scope(scope):
    if type(scope) is not CustodyScope or not 0<scope.owner<2**32 or scope.deployment=="0"*32:
        raise reject()
    return scope.record()


@contextmanager
def _directory(root):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root:
        raise reject()
    before=root.lstat()
    with PrivateRecords(root)._directory() as fd:
        opened=os.fstat(fd)
        _no_acl(fd)
        if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):
            raise reject()
        yield fd
        after=root.lstat()
        if root.resolve(strict=True)!=root or (after.st_dev,after.st_ino,after.st_uid,after.st_mode)!=(opened.st_dev,opened.st_ino,opened.st_uid,opened.st_mode):
            raise reject()
        _no_acl(fd)


def _load(fd,scope,pin):
    if os.listdir(fd)!=[KEY_FILE]:
        raise reject()
    ident=os.stat(KEY_FILE,dir_fd=fd,follow_symlinks=False)
    handle=os.open(KEY_FILE,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
    with os.fdopen(handle,"rb") as stream:
        before=os.fstat(stream.fileno())
        if (_identity(before)!=_identity(ident) or not stat.S_ISREG(before.st_mode)
                or stat.S_IMODE(before.st_mode)!=0o600 or before.st_uid!=os.geteuid()
                or before.st_nlink!=1 or not 0<before.st_size<=_LIMIT):
            raise reject()
        _no_acl(stream.fileno())
        raw=stream.read(_LIMIT+1)
        if (len(raw)!=before.st_size or _identity(os.fstat(stream.fileno()))!=_identity(before)
                or _identity(os.stat(KEY_FILE,dir_fd=fd,follow_symlinks=False))!=_identity(before)
                or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),pin)):
            raise reject()
        _no_acl(stream.fileno())
    if os.listdir(fd)!=[KEY_FILE]:
        raise reject()
    obj=_strict_json(raw)
    if (type(obj) is not dict or set(obj)!={"schema","scope","identity","current"}
            or type(obj["schema"]) is not int or obj["schema"]!=1
            or _json(obj["scope"])!=_json(_scope(scope)) or _json(obj)!=raw):
        raise reject()
    def key(row):
        if (type(row) is not dict or set(row)!={"key_id","version","key"}
                or type(row["version"]) is not int or row["version"]!=1
                or type(row["key"]) is not str or not _HEX64.fullmatch(row["key"])):
            raise reject()
        KeyRef(row["key_id"],row["version"]).record()
        if row["key_id"]=="0"*32 or row["key"]=="0"*64:
            raise reject()
        return KeyMaterial(row["key_id"],row["version"],bytes.fromhex(row["key"]))
    identity,current=key(obj["identity"]),key(obj["current"])
    if identity.key_id==current.key_id or hmac.compare_digest(identity.key,current.key):
        raise reject()
    return identity,current


def initialize(root,scope):
    """Explicit one-time initialization of an already prepared empty directory.

    Return only the nonsecret SHA-256 commitment for the owner activation
    record. Caller must hold the existing manager gate; no history is adopted.
    No retry, repair or replacement of an existing/partial key file.
    """
    try:
        record=_scope(scope)
        with _directory(root) as fd:
            if os.listdir(fd):raise reject()
            def fresh():return {"key_id":secrets.token_hex(16),"version":1,"key":secrets.token_hex(32)}
            identity,current=fresh(),fresh()
            if identity["key_id"]==current["key_id"] or identity["key"]==current["key"]:
                raise reject()
            raw=_json({"schema":1,"scope":record,"identity":identity,"current":current})
            digest=hashlib.sha256(raw).hexdigest()
            PrivateRecords(root)._publish_record(fd,KEY_FILE,raw)
            _load(fd,scope,digest)
            return digest
    except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError,ImportError,OverflowError):
        raise reject() from None


class FileCustody:
    """Read-only provider bound to an explicit scope and owner-selected pin."""
    def __init__(self,scope,root,digest):
        _scope(scope)
        if type(digest) is not str or not _HEX64.fullmatch(digest):raise reject()
        self.scope,self.root,self.digest=scope,Path(root),digest

    def _read(self,scope):
        try:
            if type(scope) is not CustodyScope or scope!=self.scope:raise reject()
            with _directory(self.root) as fd:
                return _load(fd,scope,self.digest)
        except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError,ImportError,OverflowError):
            raise reject() from None

    def identity(self,scope):return self._read(scope)[0]
    def current_encrypt_key(self,scope):return self._read(scope)[1]
    def decrypt_key(self,scope,ref):
        if type(ref) is not KeyRef:raise reject()
        ref.record()
        material=self.current_encrypt_key(scope)
        if ref!=KeyRef(material.key_id,material.version):raise reject()
        return material.key
    def create(self,scope):raise reject()
    def rotate(self,scope):raise reject()
    def retire(self,scope,ref):raise reject()
