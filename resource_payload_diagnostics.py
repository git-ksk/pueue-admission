"""Source-fixture bounded output capture. Not installed or a public reader."""
import base64
import hashlib
import hmac
import math
import os
import selectors
import stat
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload_fixture import Store,_derive,_json,_strict_json,attempt_record,reject

PREFIX=16*1024
MAX_TOTAL=(1<<63)-1
TTL=900   # Synthetic read window only; not an approved retention policy.
_MAGIC=b"opaque-diagnostics-fixture-v1\0"
_STREAMS=("stdout","stderr")


class DiagnosticVault:
    def __init__(self,root,provider,bound,attempt,key_guard=None):
        self.root=root
        self.key_guard=key_guard
        self.key_pin=None
        self.provider=provider
        self.bound=bound
        self.attempt=attempt
        self.identity=attempt_record(bound.native,attempt)
        bound.aad()

    def _key(self):
        if self.key_guard is not None:self.key_guard()
        self.provider.verify_anchor()
        ctx=self.bound.context
        key=_derive(self.provider.get_decrypt_key(ctx.key_id,ctx.key_version),b"bounded-diagnostics-v1")
        # Capture pins the authenticated worker generation before child
        # start. A replacement same-ID key cannot seal output under new
        # material after actual child execution.
        if self.key_pin is not None and not hmac.compare_digest(hashlib.sha256(key).digest(),self.key_pin):
            raise reject()
        return key

    def _aad(self,channel):
        if channel not in (*_STREAMS,"index"):
            raise reject()
        return self.bound.aad()+b"\0"+_MAGIC+_json([self.identity,channel,0])

    def _name(self,channel):
        self._aad(channel)
        return self.bound.token+".diagnostic-"+channel

    def _seal(self,key,channel,record):
        nonce=os.urandom(12)
        return _MAGIC+nonce+AESGCM(key).encrypt(nonce,_json(record),self._aad(channel))

    def _read(self,store,channel):
        with store._directory() as fd:
            handle=os.open(self._name(channel),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(handle,"rb") as f:
                st=os.fstat(f.fileno())
                identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600
                        or st.st_nlink!=1 or not len(_MAGIC)+28<=st.st_size<=PREFIX*2+4096):
                    raise reject()
                raw=f.read(st.st_size+1)
                if len(raw)!=st.st_size or identity(os.fstat(f.fileno()))!=identity(st) or not raw.startswith(_MAGIC):
                    raise reject()
                return raw

    def _decrypt(self,key,channel,raw):
        start=len(_MAGIC)
        return _strict_json(AESGCM(key).decrypt(raw[start:start+12],raw[start+12:],self._aad(channel)))

    def publish(self,records,fail_publish=False):
        key=self._key()
        store=Store(self.root,key)
        expires=time.time()+TTL
        hashes={};statuses={}
        for channel in _STREAMS:
            rec=records[channel]
            data=bytes(rec["prefix"]);total=rec["total"];complete=rec["complete"]
            if len(data)>PREFIX or not len(data)<=total<=MAX_TOTAL or type(complete) is not bool:
                raise reject()
            status=("incomplete" if not complete else "truncated" if total>len(data) else "complete")
            record={"schema":1,"channel":channel,"sequence":0,"expires":expires,
                    "prefix":base64.b64encode(data).decode("ascii"),"observed_bytes":total,"status":status}
            raw=self._seal(key,channel,record)
            with store._directory() as fd:
                store._publish_record(fd,self._name(channel),raw)
            hashes[channel]=hashlib.sha256(raw).hexdigest()
            statuses[channel]=status
            if fail_publish:
                # Disposable fixture: an encrypted partial publication is
                # deliberately left without an authenticated readable index.
                raise reject()
        index={"schema":1,"sequence":0,"expires":expires,"hashes":hashes,"statuses":statuses}
        with store._directory() as fd:
            store._publish_record(fd,self._name("index"),self._seal(key,"index",index))
        return ("incomplete" if "incomplete" in statuses.values() else
                "truncated" if "truncated" in statuses.values() else "complete")

    def fixture_read(self,permit_reader,permit_file,*,now=None):
        """Owner-prepared, explicit fixture permit; no CLI or real ACL.

        Return authenticated data to a test caller in memory only. This is
        not a production viewer, and must never be put in ordinary logs.
        """
        now=time.time() if now is None else now
        try:
            if type(now) not in (int,float) or not math.isfinite(now):
                raise reject()
            # The only permit path is the exact private fixture diagnostics
            # directory. The source worker never creates an access permit.
            if permit_file!=self.root/(self.bound.token+".read-permit"):
                raise reject()
            permit=_strict_json(permit_reader(permit_file,4096))
            expected={"schema":1,"authority":"isolated-owner-read-v1","identity":self.identity,
                      "expires":permit.get("expires")}
            if (type(permit) is not dict or permit!=expected or
                    type(permit["schema"]) is not int or type(permit["identity"]) is not dict
                    or _json(permit["identity"])!=_json(self.identity)
                    or type(permit["expires"]) not in (int,float) or not math.isfinite(permit["expires"])
                    or not now<permit["expires"]):
                raise reject()
            key=self._key();store=Store(self.root,key)
            index=self._decrypt(key,"index",self._read(store,"index"))
            if (type(index) is not dict or set(index)!={"schema","sequence","expires","hashes","statuses"}
                    or type(index["schema"]) is not int or index["schema"]!=1 or type(index["sequence"]) is not int
                    or index["sequence"]!=0 or type(index["expires"]) not in (int,float)
                    or not math.isfinite(index["expires"]) or not now<index["expires"]
                    or permit["expires"]>index["expires"] or set(index["hashes"])!=set(_STREAMS)
                    or set(index["statuses"])!=set(_STREAMS)):
                raise reject()
            result={}
            for stream in _STREAMS:
                raw=self._read(store,stream)
                if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),index["hashes"][stream]):
                    raise reject()
                record=self._decrypt(key,stream,raw)
                if (type(record) is not dict or set(record)!={"schema","channel","sequence","expires","prefix","observed_bytes","status"}
                        or type(record["schema"]) is not int or record["schema"]!=1 or record["channel"]!=stream
                        or type(record["sequence"]) is not int or record["sequence"]!=0
                        or record["expires"]!=index["expires"] or record["status"]!=index["statuses"][stream]
                        or record["status"] not in ("complete","truncated","incomplete")
                        or type(record["observed_bytes"]) is not int or not 0<=record["observed_bytes"]<=MAX_TOTAL):
                    raise reject()
                prefix=base64.b64decode(record["prefix"],validate=True)
                if (len(prefix)>PREFIX or len(prefix)>record["observed_bytes"]
                        or (record["status"]=="complete" and len(prefix)!=record["observed_bytes"])
                        or (record["status"]=="truncated" and not len(prefix)==PREFIX<record["observed_bytes"])):
                    raise reject()
                result[stream]={"prefix":prefix,"observed_bytes":record["observed_bytes"],"status":record["status"]}
            return result
        except (OSError,ValueError,TypeError,KeyError,AttributeError,InvalidTag,RecursionError):
            raise reject() from None


from resource_diagnostics import CaptureCore


class Capture(CaptureCore):
    """Historical fixture writer/reader and fault injection only."""
    def __init__(self,root,provider,bound,attempt,fail_publish=False,key_guard=None,prepare_hook=None):
        super().__init__(DiagnosticVault(root,provider,bound,attempt,key_guard=key_guard))
        self.prepare_hook=prepare_hook
        self.fail_publish=fail_publish

    def _after_prepare(self):
        if self.prepare_hook is not None:self.prepare_hook()

    def _publish(self):
        return self.vault.publish(self.records,self.fail_publish)
