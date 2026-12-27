"""Bounded encrypted diagnostic writer. No reader or retention authorization."""
import base64
import hashlib
import hmac
import os
import selectors
import threading
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload import PrivateRecords,ManagedAttempt,attempt_record,_json,reject

PREFIX=16*1024
MAX_TOTAL=(1<<63)-1
TTL=900 # Candidate only. Real retention/viewer requires separate approval.
_MAGIC=b"protected-diagnostics-v4\0"
_STREAMS=("stdout","stderr")


class DiagnosticWriter:
    def __init__(self,root,lane_reader,bound,attempt,control=None):
        if type(bound) is not ManagedAttempt:raise reject()
        self.root=root
        self.lane_reader=lane_reader
        self.bound=bound
        self.attempt=attempt
        self.identity=attempt_record(bound.native,attempt)
        self.key_pin=None
        self.control=control

    def _key(self):
        lane=self.lane_reader()
        lane.verify_entered(self.bound,self.attempt)
        key=lane._derive(lane._decrypt(self.bound.context),b"bounded-diagnostics-v4")
        if self.key_pin is not None and not hmac.compare_digest(hashlib.sha256(key).digest(),self.key_pin):
            raise reject()
        return key

    def _aad(self,channel):
        if channel not in (*_STREAMS,"index"):raise reject()
        return self.bound.aad()+b"\0"+_MAGIC+_json([self.identity,channel,0])

    def _seal(self,key,channel,record):
        nonce=os.urandom(12)
        return _MAGIC+nonce+AESGCM(key).encrypt(nonce,_json(record),self._aad(channel))

    def publish(self,records):
        if self.control is not None:return self.control.publish_capture(self,records)
        key=self._key();store=PrivateRecords(self.root)
        expires=time.time()+TTL;hashes={};statuses={}
        for channel in _STREAMS:
            rec=records[channel]
            data=bytes(rec["prefix"]);total=rec["total"];complete=rec["complete"]
            if type(total) is not int or len(data)>PREFIX or not len(data)<=total<=MAX_TOTAL or type(complete) is not bool:
                raise reject()
            status=("incomplete" if not complete else "truncated" if total>len(data) else "complete")
            record={"schema":4,"channel":channel,"sequence":0,"expires":expires,
                    "prefix":base64.b64encode(data).decode("ascii"),"observed_bytes":total,"status":status}
            raw=self._seal(key,channel,record)
            with store._directory() as fd:
                store._publish_record(fd,self.bound.token+".diagnostic-"+channel,raw)
            hashes[channel]=hashlib.sha256(raw).hexdigest();statuses[channel]=status
        index={"schema":4,"sequence":0,"expires":expires,"hashes":hashes,"statuses":statuses}
        with store._directory() as fd:
            store._publish_record(fd,self.bound.token+".diagnostic-index",self._seal(key,"index",index))
        return ("incomplete" if "incomplete" in statuses.values() else
                "truncated" if "truncated" in statuses.values() else "complete")


class CaptureCore:
    """One drain thread, two nonblocking streams, bounded retained memory."""
    def __init__(self,vault):
        self.vault=vault
        self.vault.key_pin=hashlib.sha256(self.vault._key()).digest()
        self.readers={};self.writers={};self.thread=None;self.stop=threading.Event();self.ready=threading.Event()
        self.records={s:{"prefix":bytearray(),"total":0,"complete":False} for s in _STREAMS}
        self.failed=False

    def _after_prepare(self):
        pass

    def _publish(self):
        return self.vault.publish(self.records)

    def _close_writers(self):
        for fd in self.writers.values():
            try:os.close(fd)
            except OSError:self.failed=True
        self.writers.clear()

    def prepare(self):
        try:
            for stream in _STREAMS:
                r,w=os.pipe()
                self.readers[r]=stream;self.writers[stream]=w
                os.set_blocking(r,False)
            self.thread=threading.Thread(target=self._drain,daemon=True)
            self.thread.start()
            if not self.ready.wait(.5) or self.failed:
                raise reject()
            self._after_prepare()
            return dict(self.writers)
        except (OSError,RuntimeError,ValueError):
            self.abandon()
            raise reject() from None

    def _drain(self):
        try:
            with selectors.DefaultSelector() as select:
                for fd in self.readers:select.register(fd,selectors.EVENT_READ)
                self.ready.set()
                while self.readers and not self.stop.is_set():
                    for event,_ in select.select(timeout=.1):
                        fd=event.fd;stream=self.readers[fd];rec=self.records[stream]
                        try:data=os.read(fd,65536)
                        except BlockingIOError:continue
                        except OSError:
                            data=None
                        if not data:
                            rec["complete"]=(data==b"")
                            select.unregister(fd);os.close(fd);del self.readers[fd]
                            continue
                        remaining=PREFIX-len(rec["prefix"])
                        if remaining:
                            rec["prefix"].extend(data[:remaining])
                        rec["total"]=min(MAX_TOTAL,rec["total"]+len(data))
        except (OSError,ValueError,KeyError):
            # Never propagate thread exception text or untrusted bytes.
            self.failed=True
        finally:
            self.ready.set()
            for fd in list(self.readers):
                try:os.close(fd)
                except OSError:pass
                del self.readers[fd]

    def launched(self):
        self._close_writers()

    def abandon(self):
        self.failed=True
        self._close_writers()
        self.stop.set()
        if self.thread is not None and self.thread.ident is not None:
            self.thread.join(1)
        else:
            for fd in list(self.readers):
                try:os.close(fd)
                except OSError:pass
                del self.readers[fd]

    def finish(self,launched):
        self._close_writers()
        if self.thread is None or self.thread.ident is None:
            self.abandon()
            return "unavailable" if launched else "not-started"
        self.thread.join(1)
        if self.thread.is_alive():
            self.stop.set();self.thread.join(1)
        if not launched:
            return "not-started"
        if self.thread.is_alive() or self.failed:
            return "unavailable"
        try:return self._publish()
        except (OSError,RuntimeError,ValueError,TypeError,KeyError,InvalidTag):return "unavailable"


class ProtectedCapture(CaptureCore):
    def __init__(self,root,lane_reader,bound,attempt,control=None):
        super().__init__(DiagnosticWriter(root,lane_reader,bound,attempt,control))
