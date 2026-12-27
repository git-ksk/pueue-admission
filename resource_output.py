"""Explicit, terminal-bound protected diagnostic access and retention.
No installed custody/authorization provider is activated by this module.
"""
import base64
import contextlib
from dataclasses import dataclass
from datetime import datetime
import fcntl
import hashlib
import hmac
import math
import os
from pathlib import Path
import re
import secrets
import stat
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from resource_payload import PrivateRecords,_json,_strict_json,reject

VERSION=5
MAX_TTL=7*24*3600
MAX_BUDGET=32*1024*1024
PREFIX=16*1024
MAX_RECORD=32*1024
STREAMS=("stdout","stderr")
CHANNELS=(*STREAMS,"index")
MAGIC=b"protected-diagnostics-v5\0"
TOKEN=re.compile(r"[0-9a-f]{32}",re.ASCII)
HASH=re.compile(r"[0-9a-f]{64}",re.ASCII)
TASK=re.compile(r"(?:0|[1-9][0-9]{0,19})",re.ASCII)
BASENAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}",re.ASCII)
DIAGNOSTIC=re.compile(r"([0-9a-f]{32})\.diagnostic-(stdout|stderr|index)",re.ASCII)
MAX_EPOCH=2**42
MAX_GRANT=120


@dataclass(frozen=True)
class OutputPolicy:
    ttl:int=MAX_TTL
    budget:int=MAX_BUDGET
    def validate(self):
        if (type(self.ttl) is not int or not 1<=self.ttl<=MAX_TTL
                or type(self.budget) is not int or not 65536<=self.budget<=MAX_BUDGET):raise reject()
        return self

def stamp(v):
    if type(v) not in (int,float) or not 0<v<=MAX_EPOCH or not math.isfinite(v):raise reject()
    return int(v)

def strict_epoch(v):
    if type(v) is not int or not 0<v<=MAX_EPOCH:raise reject()
    return v

def ensure_dir(p):
    p=Path(p)
    if p.resolve()!=p:raise reject()
    with PrivateRecords(p)._directory():pass
    return p

def file_id(st):
    return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def read_at(fd,name,max_size=MAX_RECORD):
    PrivateRecords._basename(name)
    handle=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(handle,"rb") as src:
        st=os.fstat(src.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=max_size):
            raise reject()
        raw=src.read(max_size+1)
        if (len(raw)!=st.st_size or file_id(os.fstat(src.fileno()))!=file_id(st)
                or file_id(os.stat(name,dir_fd=fd,follow_symlinks=False))!=file_id(st)):raise reject()
        return raw,file_id(st)

def exists(fd,name):
    try:os.stat(name,dir_fd=fd,follow_symlinks=False);return True
    except FileNotFoundError:return False


class UnavailableControl:
    def publish_capture(self,writer,records):raise reject()


class OutputControl:
    """Owner-private explicit output namespace, independent of payload history."""
    def __init__(self,root,diagnostics,lane_reader,policy,clock=time.time,guard=lambda:None):
        self.root=ensure_dir(root)
        self.diagnostics=ensure_dir(diagnostics)
        self.lane_reader=lane_reader
        self.policy=policy.validate();self.clock=clock;self.guard=guard

    @contextlib.contextmanager
    def locked(self):
        with PrivateRecords(self.root)._directory() as fd:
            handle=os.open("access.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600,dir_fd=fd)
            try:
                st=os.fstat(handle)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                        or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1
                        or file_id(st)!=file_id(os.stat("access.lock",dir_fd=fd,follow_symlinks=False))):raise reject()
                fcntl.flock(handle,fcntl.LOCK_EX|fcntl.LOCK_NB)
                yield fd
            finally:os.close(handle)

    def signed(self,lane,fd,name):
        raw,_=read_at(fd,name,8192)
        return lane._decode_record("output-v5-"+name,raw)

    def publish(self,lane,fd,name,data):
        PrivateRecords(self.root)._publish_record(fd,name,lane._encode_record("output-v5-"+name,data))

    def now(self,lane,fd,*,initialize=False):
        current=stamp(self.clock())
        if any(x.startswith(".clock-pending-") for x in os.listdir(fd)):raise reject()
        name="clock.json"
        if not exists(fd,name):
            if not initialize or set(os.listdir(fd))!={"access.lock"}:raise reject()
            # Initial witness may only predate output v5 data. Existing
            # historical v4 files are not adopted, viewed or deleted.
            if os.listdir(self.diagnostics):raise reject()
            self.publish(lane,fd,name,{"schema":5,"epoch":current})
            return current
        raw,prior_id=read_at(fd,name,8192)
        old=lane._decode_record("output-v5-"+name,raw)
        if type(old) is not dict or set(old)!={"schema","epoch"} or type(old["schema"]) is not int or old["schema"]!=5:raise reject()
        last=strict_epoch(old["epoch"])
        if current<last:raise reject()
        if current>last:
            tmp=".clock-pending-"+secrets.token_hex(16)
            data=lane._encode_record("output-v5-"+name,{"schema":5,"epoch":current})
            PrivateRecords._write_private(PrivateRecords._open_new(fd,tmp),data)
            if file_id(os.stat(name,dir_fd=fd,follow_symlinks=False))!=prior_id:raise reject()
            os.replace(tmp,name,src_dir_fd=fd,dst_dir_fd=fd)
            os.fsync(fd)
        return current

    def budget(self,additional):
        # No eviction on pressure, corruption or unknown records.
        total=0
        with PrivateRecords(self.diagnostics)._directory() as fd:
            for name in os.listdir(fd):
                if not DIAGNOSTIC.fullmatch(name):raise reject()
                st=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                        or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=MAX_RECORD):raise reject()
                total+=st.st_size
        if total+additional>self.policy.budget:raise reject()

    def aad(self,writer,channel):
        return writer.bound.aad()+b"\0"+MAGIC+_json([writer.identity,channel,0])

    def seal(self,writer,key,channel,data):
        nonce=os.urandom(12)
        return MAGIC+nonce+AESGCM(key).encrypt(nonce,_json(data),self.aad(writer,channel))

    def publish_capture(self,writer,records):
        with self.locked() as ctl:
            self.guard()
            lane=self.lane_reader()
            key=writer._key();lane.verify_entered(writer.bound,writer.attempt)
            issued=self.now(lane,ctl,initialize=True)
            expires=issued+self.policy.ttl
            common={"schema":5,"sequence":0,"issued":issued,"expires":expires,
                    "ttl":self.policy.ttl,"key":{"id":writer.bound.context.key_id,"version":writer.bound.context.key_version}}
            raw={};status={};hashes={}
            for channel in STREAMS:
                rec=records[channel]
                prefix=bytes(rec["prefix"]);total=rec["total"];complete=rec["complete"]
                if (type(total) is not int or not len(prefix)<=total<2**63 or len(prefix)>PREFIX
                        or type(complete) is not bool):raise reject()
                state="incomplete" if not complete else ("truncated" if total>len(prefix) else "complete")
                raw[channel]=self.seal(writer,key,channel,{**common,"channel":channel,
                    "prefix":base64.b64encode(prefix).decode("ascii"),"observed_bytes":total,"status":state})
                hashes[channel]=hashlib.sha256(raw[channel]).hexdigest();status[channel]=state
            raw["index"]=self.seal(writer,key,"index",{**common,"hashes":hashes,"statuses":status})
            self.budget(sum(map(len,raw.values())))
            if exists(ctl,writer.bound.token+".prune-intent"):raise reject()
            with PrivateRecords(self.diagnostics)._directory() as fd:
                for channel in CHANNELS:
                    if exists(fd,writer.bound.token+".diagnostic-"+channel):raise reject()
                # One complete authenticated index appears last; partial capture never readable.
                for channel in CHANNELS:
                    self.guard()
                    PrivateRecords(self.diagnostics)._publish_record(fd,writer.bound.token+".diagnostic-"+channel,raw[channel])
            return "incomplete" if "incomplete" in status.values() else "truncated" if "truncated" in status.values() else "complete"

    def open_capture(self,writer,fd):
        key=writer._key();raw={};record={};ids={}
        for channel in CHANNELS:
            name=writer.bound.token+".diagnostic-"+channel
            raw[channel],ids[channel]=read_at(fd,name)
            if not raw[channel].startswith(MAGIC) or len(raw[channel])<len(MAGIC)+12+16:raise reject()
            i=len(MAGIC)
            record[channel]=_strict_json(AESGCM(key).decrypt(raw[channel][i:i+12],raw[channel][i+12:],self.aad(writer,channel)))
        common={"schema","sequence","issued","expires","ttl","key"}
        index=record["index"]
        if type(index) is not dict or set(index)!=common|{"hashes","statuses"}:raise reject()
        if (type(index["schema"]) is not int or index["schema"]!=5 or type(index["sequence"]) is not int or index["sequence"]!=0
                or type(index["ttl"]) is not int or not 1<=index["ttl"]<=MAX_TTL
                or strict_epoch(index["expires"])!=strict_epoch(index["issued"])+index["ttl"]
                or _json(index["key"])!=_json({"id":writer.bound.context.key_id,"version":writer.bound.context.key_version})
                or type(index["hashes"]) is not dict or set(index["hashes"])!=set(STREAMS)
                or type(index["statuses"]) is not dict or set(index["statuses"])!=set(STREAMS)):raise reject()
        data={}
        for channel in STREAMS:
            rec=record[channel]
            if (type(rec) is not dict or set(rec)!=common|{"channel","prefix","observed_bytes","status"}
                    or _json({k:rec[k] for k in common})!=_json({k:index[k] for k in common})
                    or rec["channel"]!=channel or type(rec["prefix"]) is not str
                    or type(rec["observed_bytes"]) is not int or not 0<=rec["observed_bytes"]<2**63
                    or rec["status"] not in ("complete","truncated") or index["statuses"][channel]!=rec["status"]
                    or index["hashes"][channel]!=hashlib.sha256(raw[channel]).hexdigest()):raise reject()
            prefix=base64.b64decode(rec["prefix"],validate=True)
            if (len(prefix)>PREFIX or base64.b64encode(prefix).decode("ascii")!=rec["prefix"]
                    or (rec["status"]=="complete" and rec["observed_bytes"]!=len(prefix))
                    or (rec["status"]=="truncated" and (len(prefix)!=PREFIX or rec["observed_bytes"]<=PREFIX))):raise reject()
            data[channel]=prefix
        return index,data,raw,ids


class OutputService:
    def __init__(self,delivery,policy,root,exports,clock=time.time,guard=lambda:None):
        self.delivery=delivery;self.guard=guard
        self.exports=ensure_dir(exports)
        self.control=OutputControl(root,delivery.diagnostic_root,delivery.lane,policy,clock,guard)

    @staticmethod
    def export_proof(lane,request,data):
        return hmac.new(lane._approval_key,b"output-export-v5\0"+_json(request)+b"\0"+data,hashlib.sha256).hexdigest()

    @staticmethod
    def export_identity(st):
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink not in (1,2):
            raise reject()
        return {"dev":st.st_dev,"ino":st.st_ino,"uid":st.st_uid,"mode":stat.S_IMODE(st.st_mode)}

    def checked_intent(self,lane,cfd,grant):
        ctl=self.control
        intent=ctl.signed(lane,cfd,grant+".export-intent")
        if (type(intent) is not dict or set(intent)!={"schema","grant","request","temp","length","proof"}
                or type(intent["schema"]) is not int or intent["schema"]!=5 or intent["grant"]!=grant
                or intent["temp"]!=".export-"+grant+".pending" or type(intent["length"]) is not int
                or not 0<=intent["length"]<=PREFIX or type(intent["proof"]) is not str or not HASH.fullmatch(intent["proof"])):
            raise reject()
        return intent

    def pending_exports(self,lane,cfd,efd):
        names=os.listdir(cfd);ctl=self.control
        records={}
        for name in names:
            if not name.endswith((".export-intent",".export-file",".exported",".export-reconciled")):continue
            match=re.fullmatch(r"([0-9a-f]{32})\.(export-intent|export-file|exported|export-reconciled)",name)
            if not match:raise reject()
            records.setdefault(match[1],set()).add(match[2])
        for grant,fields in records.items():
            if "export-intent" not in fields or len(fields&{"exported","export-reconciled"})!=1:raise reject()
            intent=self.checked_intent(lane,cfd,grant)
            if "exported" in fields:
                if "export-file" not in fields or _json(ctl.signed(lane,cfd,grant+".exported"))!=_json(intent):raise reject()
            else:
                value=ctl.signed(lane,cfd,grant+".export-reconciled")
                if _json(value) not in (_json({"intent":intent,"state":"ABORTED"}),_json({"intent":intent,"state":"PRESERVED"})):raise reject()
        if any(name.startswith(".export-") for name in os.listdir(efd)):raise reject()

    def publish_export(self,lane,cfd,efd,grant,request,data,permit,index):
        ctl=self.control
        name=request["name"]
        temp=".export-"+grant+".pending"
        if exists(efd,name) or exists(efd,temp):raise reject()
        intent={"schema":5,"grant":grant,"request":request,"temp":temp,"length":len(data),
                "proof":self.export_proof(lane,request,data)}
        def final_authority():
            self.guard()
            current=self.request(request["task"],(request["enqueue"],request["start"]),"read",request["channel"],name)
            now=ctl.now(lane,cfd)
            if _json(current)!=_json(request) or not permit["issued"]<=now<min(permit["expires"],index["expires"]):raise reject()
        final_authority()
        ctl.publish(lane,cfd,grant+".export-intent",intent)
        # Publish exact empty-file identity BEFORE any plaintext. A process
        # killed during write/link may leave only this authorized temp and
        # possibly its final basename. No later export/prune adopts it.
        handle=PrivateRecords._open_new(efd,temp)
        try:
            identity=self.export_identity(os.fstat(handle))
            if os.fstat(handle).st_size!=0 or os.fstat(handle).st_nlink!=1:raise reject()
            os.fsync(handle);os.fsync(efd)
            ctl.publish(lane,cfd,grant+".export-file",identity)
            final_authority()
            with os.fdopen(os.dup(handle),"wb") as stream:
                stream.write(data);stream.flush();os.fsync(stream.fileno())
            st=os.fstat(handle)
            if (self.export_identity(st)!=identity or st.st_nlink!=1 or st.st_size!=len(data)
                    or self.export_identity(os.stat(temp,dir_fd=efd,follow_symlinks=False))!=identity):raise reject()
            final_authority()
            os.link(temp,name,src_dir_fd=efd,dst_dir_fd=efd,follow_symlinks=False)
            if (self.export_identity(os.stat(name,dir_fd=efd,follow_symlinks=False))!=identity
                    or os.fstat(handle).st_nlink!=2):raise reject()
            os.fsync(efd)
            self.guard()
            os.unlink(temp,dir_fd=efd);os.fsync(efd)
            if os.fstat(handle).st_nlink!=1:raise reject()
            ctl.publish(lane,cfd,grant+".exported",intent)
        finally:os.close(handle)
        # A success marker is written only after fsync of the final basename
        # and temp removal. Any failure leaves the immutable used/intent.
        return "EXPORTED"

    def reconcile(self,task,attempt,channel,name,grant):
        # Explicit terminal identity + exact already-consumed grant;
        # no new plaintext creation or final-name deletion. A grant may have
        # expired since crash: reconciliation removes only its witnessed temp.
        if type(grant) is not str or not TOKEN.fullmatch(grant):raise reject()
        ctl=self.control
        with ctl.locked() as cfd:
            self.guard();lane=self.delivery.lane();ctl.now(lane,cfd)
            requested=self.request(task,attempt,"read",channel,name)
            used=ctl.signed(lane,cfd,grant+".used")
            permit=ctl.signed(lane,cfd,grant+".grant")
            intent=self.checked_intent(lane,cfd,grant)
            if (type(used) is not dict or set(used)!={"schema","request","epoch"} or type(used["schema"]) is not int or used["schema"]!=5
                    or type(permit) is not dict or set(permit)!={"request","issued","expires","grant"} or permit["grant"]!=grant
                    or not strict_epoch(permit["issued"])<=strict_epoch(used["epoch"])<strict_epoch(permit["expires"])
                    or not 1<=permit["expires"]-permit["issued"]<=MAX_GRANT
                    or _json(used["request"])!=_json(requested) or _json(permit["request"])!=_json(requested)
                    or _json(intent["request"])!=_json(requested) or exists(cfd,grant+".exported")
                    or exists(cfd,grant+".export-reconciled")):raise reject()
            temp=intent["temp"]
            with PrivateRecords(self.exports)._directory() as efd:
                pending=exists(efd,temp);final=exists(efd,name)
                witnessed=exists(cfd,grant+".export-file")
                if not witnessed and (pending or final):raise reject()
                identity=ctl.signed(lane,cfd,grant+".export-file") if witnessed else None
                if witnessed and (type(identity) is not dict or set(identity)!={"dev","ino","uid","mode"}
                        or any(type(v) is not int for v in identity.values()) or identity["uid"]!=os.geteuid()
                        or identity["mode"]!=0o600):raise reject()
                if pending:
                    st=os.stat(temp,dir_fd=efd,follow_symlinks=False)
                    if self.export_identity(st)!=identity or st.st_size>intent["length"] or st.st_nlink!=(2 if final else 1):raise reject()
                if final:
                    handle=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=efd)
                    with os.fdopen(handle,"rb") as src:
                        st=os.fstat(src.fileno());data=src.read(PREFIX+1)
                        if (self.export_identity(st)!=identity or st.st_nlink!=(2 if pending else 1)
                                or len(data)!=intent["length"] or st.st_size!=len(data)
                                or file_id(os.fstat(src.fileno()))!=file_id(st)
                                or file_id(os.stat(name,dir_fd=efd,follow_symlinks=False))!=file_id(st)
                                or self.export_proof(lane,requested,data)!=intent["proof"]):raise reject()
                elif not pending and witnessed:
                    # Both names missing despite a witnessed creation is
                    # operator uncertainty, not permission to reconstruct.
                    raise reject()
                self.guard()
                if _json(self.request(task,attempt,"read",channel,name))!=_json(requested):raise reject()
                if pending:
                    if self.export_identity(os.stat(temp,dir_fd=efd,follow_symlinks=False))!=identity:raise reject()
                    os.unlink(temp,dir_fd=efd)
                os.fsync(efd)
                state="PRESERVED" if final else "ABORTED"
                ctl.publish(lane,cfd,grant+".export-reconciled",{"intent":intent,"state":state})
                return state

    def terminal(self,task,attempt):
        import resource_waiting as waiting
        d=self.delivery;rt=d.rt
        if type(task) is not str or not TASK.fullmatch(task) or type(attempt) is not tuple or len(attempt)!=2 or not all(waiting._timestamp(x) for x in attempt):raise reject()
        rt.ensure_current_config();rt.check_emergency()
        raw=d.raw();d.token_inventory(raw)
        row=raw["tasks"].get(task)
        if (not row or set(row["status"])!={"Done"} or waiting.native_attempt(row["status"])!=attempt
                or not d.candidate(row)):raise reject()
        bound,_=d.inspect_row(task,row);lane=d.lane();lane.verify_entered(bound,attempt)
        with lane.store._directory() as fd:
            claim,_=read_at(fd,bound.token+".claimed",64)
            if claim!=b"claimed\n":raise reject()
        record=waiting.read_waiting_for_outcome(rt.S,bound.token)
        fields={"task","created_at","token","kind","generation","first_wait","owner_pid","native_enqueued_at","native_start","phase","reason","updated","result","auto_replay"}
        if (type(record) is not dict or set(record)!=fields or record["phase"]!="terminal" or record["reason"] is not None
                or record["generation"]!=waiting.GEN or type(record["result"]) is not int
                or stamp(record["updated"])<stamp(record["first_wait"])
                or record["updated"]<record["first_wait"]):raise reject()
        result=row["status"]["Done"]["result"]
        if result=="Success":wrapper=0
        elif type(result) is dict and set(result)=={"Failed"} and type(result["Failed"]) is int:wrapper=result["Failed"]
        else:raise reject()
        if record["result"]!=wrapper:raise reject()
        code=waiting.observe_payload_exit(rt.S,record,task=task,created=bound.native.created_at,token=bound.token,
                    kind=bound.context.kind,native=attempt,native_tasks=raw["tasks"])
        slot=rt.S/("resource-extra-lease.json" if bound.context.route=="parallel" else "resource-v2-"+bound.token+"-lease.json")
        if os.path.lexists(slot):
            if bound.context.route!="parallel" or waiting.extra_fence_relation(waiting._read(slot,waiting.LEASE_LIMIT),task,bound.native.created_at,raw["tasks"])!="other":raise reject()
        done=row["status"]["Done"]
        if not waiting._timestamp(done.get("end")):raise reject()
        from resource_diagnostics import DiagnosticWriter
        return DiagnosticWriter(d.diagnostic_root,d.lane,bound,attempt),stamp(datetime.fromisoformat(attempt[1]).timestamp()),stamp(datetime.fromisoformat(done["end"]).timestamp()),code

    def request(self,task,attempt,action,channel,name):
        if action=="read":
            if channel not in STREAMS or type(name) is not str or not BASENAME.fullmatch(name):raise reject()
        elif action=="prune":
            if channel!="" or name!="":raise reject()
        else:raise reject()
        writer,_,_,_=self.terminal(task,attempt)
        return {"schema":5,"scope":self.delivery.scope.record(),"task":task,"token":writer.bound.token,
                "created":writer.bound.native.created_at,"enqueue":attempt[0],"start":attempt[1],
                "binding":hashlib.sha256(writer.bound.aad()).hexdigest(),"action":action,"channel":channel,"name":name}

    def execute(self,task,attempt,action,channel,name,grant):
        if type(grant) is not str or not TOKEN.fullmatch(grant):raise reject()
        ctl=self.control
        with ctl.locked() as cfd:
            self.guard();lane=self.delivery.lane()
            with PrivateRecords(self.exports)._directory() as efd:
                self.pending_exports(lane,cfd,efd)
            now=ctl.now(lane,cfd)
            requested=self.request(task,attempt,action,channel,name)
            permit=ctl.signed(lane,cfd,grant+".grant")
            if (type(permit) is not dict or set(permit)!={"request","issued","expires","grant"}
                    or permit["grant"]!=grant or _json(permit["request"])!=_json(requested)
                    or not strict_epoch(permit["issued"])<=now<strict_epoch(permit["expires"])
                    or not 1<=permit["expires"]-permit["issued"]<=MAX_GRANT
                    or exists(cfd,grant+".used") or exists(cfd,requested["token"]+".prune-intent")):raise reject()
            writer,start,end,_=self.terminal(task,attempt)
            if writer.bound.token!=requested["token"]:raise reject()
            with PrivateRecords(ctl.diagnostics)._directory() as dfd:
                index,content,raw,ids=ctl.open_capture(writer,dfd)
                if not start<=index["issued"]<=end or (action=="read" and now>=index["expires"]) or (action=="prune" and now<index["expires"]):raise reject()
                # Last live native/config/custody/attempt check before committing
                # an explicit one-time access operation. Never authorizes execution.
                fresh=self.request(task,attempt,action,channel,name)
                if _json(fresh)!=_json(requested):raise reject()
                now=ctl.now(lane,cfd)
                if not permit["issued"]<=now<permit["expires"] or (action=="read" and now>=index["expires"]) or (action=="prune" and now<index["expires"]):raise reject()
                self.guard()
                if action=="read":
                    with PrivateRecords(self.exports)._directory() as efd:
                        if exists(efd,name):raise reject()
                        ctl.publish(lane,cfd,grant+".used",{"schema":5,"request":requested,"epoch":now})
                        return self.publish_export(lane,cfd,efd,grant,requested,content[channel],permit,index)
                ctl.publish(lane,cfd,grant+".used",{"schema":5,"request":requested,"epoch":now})
                token=writer.bound.token
                proof={"schema":5,"request":requested,"epoch":now,
                       "hashes":{ch:hashlib.sha256(raw[ch]).hexdigest() for ch in CHANNELS}}
                ctl.publish(lane,cfd,token+".prune-intent",proof)
                for ch in CHANNELS:
                    self.guard()
                    if _json(self.request(task,attempt,action,channel,name))!=_json(requested):raise reject()
                    current_time=ctl.now(lane,cfd)
                    if not permit["issued"]<=current_time<permit["expires"] or current_time<index["expires"]:raise reject()
                    filename=token+".diagnostic-"+ch
                    current,ident=read_at(dfd,filename)
                    if ident!=ids[ch] or current!=raw[ch]:raise reject()
                    os.unlink(filename,dir_fd=dfd);os.fsync(dfd)
                ctl.publish(lane,cfd,token+".pruned",proof)
                return "PRUNED"
