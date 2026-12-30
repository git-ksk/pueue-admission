"""Authenticated-root terminal projection and bounded immutable bucket custody.

Inputs are independently verified under the existing C1 root+anchor/registry
authority. SHA here binds bucket bytes to that authenticated root; it is not
an independent MAC, proof of a native exit or permission to archive/remove.
"""
import contextlib
import os
import stat
from dataclasses import astuple, asdict, dataclass
from datetime import datetime
import hashlib
import json
import math
import re
import resource_history_index as hi

DAY = 86400
RETENTION = 14 * DAY
LATEST = 8
# Experimental finite per-day cap, not a promised product capacity. A full
# day refuses another retirement before any write: retain the HOT candidate.
BUCKET_ROWS = 1024
BUCKET_BYTES = 512 * 1024
MAX_DAYS = 15
CLASSES = frozenset(("review","unit","build","heavy","emulator","simulator","deploy","parallel"))
ID = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)
HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
RESULTS = frozenset(("Success", "Failed", "Killed", "DependencyFailed", "Other"))

class Held(hi.HistoryHeld):
    pass

def need(ok):
    if not ok:
        raise Held("terminal projection unavailable; hold")

def timestamp(value):
    return type(value) in (int,float) and 0 < value < 253402300800 and math.isfinite(value)

def int32(value):
    return type(value) is int and -(2**31)<=value<2**31

def ident(value):
    return type(value) is str and ID.fullmatch(value) is not None

def hexdigest(value):
    return type(value) is str and HEX.fullmatch(value) is not None

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"), ensure_ascii=True, allow_nan=False).encode("ascii")

def job_key(task_id, birth):
    return sha((task_id+"|"+birth).encode())

@dataclass(frozen=True)
class Fact:
    task_id: str
    key: str
    created: float
    kind: str
    repo_hash: str
    command_hash: str
    enqueued: float | None
    started: float | None
    ended: float
    result: str
    exit_code: int | None
    # Numeric ordering uses an authenticated registry-created time, NOT
    # native birth, terminal time, enqueue time or the age at retirement.
    registry_created: float | None
    # Native Done.start may be a reported placeholder on verified no-start.
    # Keep that SQLite observation separate from evidence of actual start.
    reported_start: float | None = None


def fact_fields(f):
    value=asdict(validate_fact(f))
    if f.reported_start is None:del value["reported_start"]
    return value


def _fact_wire(f):
    values=astuple(f)
    return values[:-1] if f.reported_start is None else values

def validate_fact(f):
    need(type(f) is Fact and ident(f.task_id) and hexdigest(f.key)
         and timestamp(f.created) and timestamp(f.ended)
         and type(f.kind) is str and f.kind in CLASSES and hexdigest(f.repo_hash) and hexdigest(f.command_hash)
         and all(v is None or timestamp(v) for v in (f.enqueued,f.started,f.registry_created,f.reported_start))
         and ((f.started is not None and f.enqueued is not None) if f.reported_start is None
              else f.started is None and f.result in ("DependencyFailed","Other")
                   and f.created<=f.reported_start<=f.ended
                   and (f.enqueued is None or f.enqueued<=f.reported_start))
         and f.ended>=f.created
         and all(a is None or b is None or a<=b for a,b in ((f.created,f.enqueued),(f.enqueued,f.started),
                    (f.enqueued,f.ended),(f.started,f.ended)))
         and type(f.result) is str and f.result in RESULTS
         and ((int32(f.exit_code) and f.exit_code!=0)
              if f.result=="Failed" else f.exit_code is None))
    return f

def from_verified_inventory(fact, binding, terminal, *, proof_kind, registry_created=None):
    """Adapt existing inventory() tuple, independently proven binding/receipt.
    Does not itself establish STARTED_EXIT / VERIFIED_NO_START source proof.
    Malformed source remains HOT; ABORTED must never be supplied as a Done fact.
    """
    try:
        task_id,birth,created,key,info,fields=fact
        kind,_,repo_hash,command_hash=info
        status,enq,start,end,result,code=fields
        need(type(terminal) is dict and set(terminal)=={"epoch","task_id","native_state","wrapper_result",
             "wrapper_code","payload_state","payload_exit_code","cleanup_fence"})
        need(type(birth) is str and len(birth)<=128 and binding["task_id"]==task_id
             and binding["created_at"]==birth and key==job_key(task_id,birth)
             and datetime.fromisoformat(birth).utcoffset() is not None
             and datetime.fromisoformat(birth).timestamp()==created
             and terminal["epoch"]=="protected" and terminal["task_id"]==task_id and terminal["native_state"]=="Done"
             and terminal["cleanup_fence"]=="NO_FENCE_OBSERVED" and status=="Done")
        wrapper=terminal["wrapper_result"]
        expected=wrapper if wrapper in ("Success","Failed","Killed","DependencyFailed") else "Other"
        need(wrapper in ("Success","Failed","Killed","DependencyFailed","Errored","FailedToSpawn")
             and result==expected and code==terminal["wrapper_code"]
             and ((int32(terminal["wrapper_code"]) and terminal["wrapper_code"]!=0 and int32(code))
                  if wrapper=="Failed" else terminal["wrapper_code"] is None and code is None))
        reported=None
        if proof_kind=="STARTED_EXIT":
            need(wrapper not in ("DependencyFailed","FailedToSpawn") and terminal["payload_state"]=="EXIT_OBSERVED"
                 and int32(terminal["payload_exit_code"])
                 and (wrapper!="Success" or terminal["payload_exit_code"]==0))
        elif proof_kind=="VERIFIED_NO_START":
            need(wrapper in ("DependencyFailed","FailedToSpawn") and terminal["payload_state"]=="UNKNOWN"
                 and terminal["payload_exit_code"] is None and timestamp(start))
            reported,start=start,None
        else:
            raise Held("terminal projection unavailable; hold")
        return validate_fact(Fact(task_id,key,created,kind,repo_hash,command_hash,enq,start,end,result,code,registry_created,reported))
    except (ValueError,TypeError,KeyError,OverflowError,AttributeError):
        raise Held("terminal projection unavailable; hold") from None

def order(f):
    return None if f.registry_created is None else (f.registry_created,int(f.task_id))

def valid_order(v):
    return type(v) is tuple and len(v)==2 and timestamp(v[0]) and type(v[1]) is int and 0<=v[1]<10**20

def newest8(values):
    # Only bootstrap sees all old dispatched registry facts. Routine archive
    # passes the previous <=8 plus exactly one verified transition.
    result=()
    for v in values:
        need(valid_order(v) and v not in result)
        result=tuple(sorted((*result,v))[-LATEST:])
    return result

def younger_count(latest, pending, hot_count=0):
    need(type(latest) is tuple and len(latest)<=LATEST and all(valid_order(v) for v in latest)
         and newest8(latest)==latest and len({v[1] for v in latest})==len(latest) and valid_order(pending)
         and type(hot_count) is int and hot_count>=0)
    return min(LATEST,hot_count+sum(v>pending for v in latest))

@dataclass(frozen=True)
class Descriptor:
    day: int
    count: int
    size: int
    digest: str
    max_end: float

@dataclass(frozen=True)
class Summary:
    # Latest8 remains exact across eligibility/time-bucket expiration.
    latest: tuple
    days: tuple
    watermark: float
    omitted_max: float | None

def rows_for_day(day, rows):
    need(type(day) is int and day>=0 and type(rows) is tuple and 0<len(rows)<=BUCKET_ROWS)
    need(all(validate_fact(f).ended//DAY==day for f in rows)
         and len({f.key for f in rows})==len(rows) and len({f.task_id for f in rows})==len(rows)
         and tuple(sorted(rows,key=lambda f:f.key))==rows)
    data=canon([_fact_wire(f) for f in rows])
    need(len(data)<=BUCKET_BYTES)
    return Descriptor(day,len(rows),len(data),sha(data),max(f.ended for f in rows))

def valid_summary(s,now):
    need(type(s) is Summary and timestamp(now) and timestamp(s.watermark) and now>=s.watermark
         and (s.omitted_max is None or timestamp(s.omitted_max) and s.omitted_max<s.watermark-RETENTION)
         and type(s.latest) is tuple and len(s.latest)<=LATEST and newest8(s.latest)==s.latest
         and len({v[1] for v in s.latest})==len(s.latest)
         and type(s.days) is tuple and len(s.days)<=MAX_DAYS
         and all(type(d) is Descriptor and type(d.day) is int and d.day>=0
                 and type(d.count) is int and 0<d.count<=BUCKET_ROWS
                 and type(d.size) is int and 0<d.size<=BUCKET_BYTES and hexdigest(d.digest)
                 and timestamp(d.max_end) and d.max_end//DAY==d.day
                 and s.watermark-RETENTION<=d.max_end<=s.watermark for d in s.days)
         and tuple(sorted({d.day for d in s.days}))==tuple(d.day for d in s.days))
    return s

def bootstrap(now, *, dispatched_orders=(), omitted_end_max=None):
    """One-time migration input ONLY, from fully validated old archive rows."""
    return valid_summary(Summary(newest8(dispatched_orders),(),now,omitted_end_max),now)

def append_terminal(s,fact,now,*,target_rows=None):
    """Pure C1 writer plan; no file reads, writes, deletes or release authority.
    Caller supplies the one authenticated target bucket iff present, plus
    once-only HOT→ARCHIVED proof. Old descriptors may be logically retired;
    physical reclamation belongs to the separate C1 transaction/recovery.
    """
    valid_summary(s,now);validate_fact(fact);need(fact.ended<=now)
    # An already omitted old terminal contributes ordering only.
    cutoff=now-RETENTION
    omitted=s.omitted_max
    days={}
    for d in s.days:
        if d.max_end < cutoff:
            omitted=max(d.max_end,omitted) if omitted is not None else d.max_end
        else:days[d.day]=d
    fact_order=order(fact)
    need(fact_order is None or all(v[1]!=fact_order[1] for v in s.latest))
    latest=newest8((*s.latest,fact_order)) if fact_order is not None else s.latest
    if fact.ended < cutoff:
        need(target_rows is None)
        omitted=max(fact.ended,omitted) if omitted is not None else fact.ended
        return valid_summary(Summary(latest,tuple(days.values()),now,omitted),now),None
    day=int(fact.ended//DAY)
    if day in days:
        need(target_rows is not None and rows_for_day(day,target_rows)==days[day])
    else:
        need(target_rows is None);target_rows=()
    # Retain all facts in a partially live UTC bucket. C1 can then
    # validate a single exact append by count+1; only whole days whose
    # authenticated max_end is below cutoff are retired. Read filters the
    # expired members, and capacity remains a pre-write HOLD.
    need(all(row.key!=fact.key and row.task_id!=fact.task_id for row in target_rows))
    rows=tuple(sorted((*target_rows,fact),key=lambda f:f.key))
    days[day]=rows_for_day(day,rows)
    new=Summary(latest,tuple(days[d] for d in sorted(days)),now,omitted)
    return valid_summary(new,now),(day,rows)

def wanted_days(s,now):
    valid_summary(s,now)
    return tuple(d.day for d in s.days if d.max_end>=now-RETENTION)

def telemetry_jobs(s,now,buckets,hot_jobs=()):
    """Read only active UTC buckets (<=15), authenticate supplied bytes
    against root descriptors; no archive decrypt or native lookup.
    `hot_jobs` contains the existing prepare() SQLite tuples, same sample time.
    """
    need(type(buckets) is dict and set(buckets)==set(wanted_days(s,now)))
    need(type(hot_jobs) is tuple and all(type(r) is tuple and len(r)==14 and r[-1]==now for r in hot_jobs))
    seen_keys={r[0] for r in hot_jobs}; seen_ids={r[1] for r in hot_jobs}
    need(len(seen_keys)==len(seen_ids)==len(hot_jobs))
    jobs=list(hot_jobs)
    for d in s.days:
        if d.day not in buckets:continue
        rows=buckets[d.day];need(rows_for_day(d.day,rows)==d)
        for f in rows:
            need(f.key not in seen_keys and f.task_id not in seen_ids)
            seen_keys.add(f.key);seen_ids.add(f.task_id)
            if f.ended<now-RETENTION:continue
            # Exact existing telemetry Done row; payload_first=None is
            # intentional: SQLite COALESCE preserves prior Running sample.
            jobs.append((f.key,f.task_id,f.created,f.kind,f.repo_hash,f.command_hash,
                         "Done",f.enqueued,f.reported_start if f.reported_start is not None else f.started,f.ended,f.result,f.exit_code,None,now))
    return tuple(jobs)


def summary(value,now):
    hi._projection(value)
    try:
        return valid_summary(Summary(tuple(tuple(v) for v in value["latest"]),
            tuple(Descriptor(**d) for d in value["days"]),value["watermark"],value["omitted_max"]),now)
    except (TypeError,ValueError,KeyError,OverflowError):
        raise Held("terminal projection unavailable; hold") from None


def serialized(s):
    value={"latest":[list(v) for v in s.latest],"days":[asdict(d) for d in s.days],
           "watermark":s.watermark,"omitted_max":s.omitted_max}
    hi._projection(value)
    return value


def _name(d):
    need(type(d) is Descriptor and type(d.day) is int and d.day>=0 and hexdigest(d.digest))
    return f"bucket-{d.day}-{d.digest}.json"


@contextlib.contextmanager
def _directory(history):
    root=history.root/"projection"
    try:
        need(root.is_absolute() and root.resolve(strict=True)==root)
        st=root.lstat();pin=hi._dir_pin(st)
        need(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700)
        fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            need(hi._dir_pin(os.fstat(fd))==pin)
            yield fd
            need(hi._dir_pin(os.fstat(fd))==pin and hi._dir_pin(root.lstat())==pin)
        finally:os.close(fd)
    except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError):
        raise Held("terminal projection unavailable; hold") from None


def _read_rows(fd,d,*,with_pin=False):
    raw,pin=hi._read(fd,_name(d),d.size)
    need(len(raw)==d.size and len(raw)<=BUCKET_BYTES and sha(raw)==d.digest)
    try:
        values=hi._parse(raw)
        need(type(values) is list and len(values)==d.count and all(type(v) is list and len(v) in (12,13) for v in values))
        rows=tuple(Fact(*v) for v in values)
        need(rows_for_day(d.day,rows)==d and canon([_fact_wire(f) for f in rows])==raw)
        return (rows,pin) if with_pin else rows
    except (ValueError,TypeError,KeyError,OverflowError,RecursionError):
        raise Held("terminal projection unavailable; hold") from None


@dataclass(frozen=True)
class Prepared:
    history: object
    prior: bytes
    after: bytes
    bucket: Descriptor|None
    raw: bytes|None

    @property
    def projection_after(self):
        return hi._parse(self.after)


def prepare_append(history,root_descriptor,terminal_facts,now):
    """Exact C1-authorized terminal facts, authenticated prior root required.

    Does not publish, retry an uncertain transition, or authorize retirement.
    Only newly selected day's authenticated prior file is read.
    """
    s=summary(root_descriptor,now)
    need(type(terminal_facts) is dict and terminal_facts.get("proof_kind") in ("STARTED_EXIT","VERIFIED_NO_START"))
    try:f=validate_fact(Fact(**terminal_facts["telemetry"]))
    except (TypeError,ValueError,KeyError,OverflowError):
        raise Held("terminal projection unavailable; hold") from None
    need((f.reported_start is not None)==(terminal_facts["proof_kind"]=="VERIFIED_NO_START"))
    target=None;day=int(f.ended//DAY)
    d=next((d for d in s.days if d.day==day and d.max_end>=now-RETENTION),None) if f.ended>=now-RETENTION else None
    with _directory(history) as fd:
        if d is not None:target=_read_rows(fd,d)
    after,replacement=append_terminal(s,f,now,target_rows=target)
    descriptor=raw=None
    if replacement is not None:
        descriptor=rows_for_day(*replacement)
        raw=canon([_fact_wire(v) for v in replacement[1]])
        with _directory(history) as fd:need(hi._absent(fd,_name(descriptor)))
    # Existing C1 independently checks the exact append descriptor.
    hi._projection_advance(root_descriptor,serialized(after),terminal_facts["telemetry"])
    return Prepared(history,canon(root_descriptor),canon(serialized(after)),descriptor,raw)


def publish(prepared,check_plan):
    """Publish only after C1 has durably fenced this exact plan."""
    need(type(prepared) is Prepared and check_plan() is True)
    if prepared.bucket is not None:
        d=prepared.bucket;raw=prepared.raw
        need(asdict(d) in prepared.projection_after["days"])
        need(type(raw) is bytes and len(raw)==d.size and sha(raw)==d.digest)
        with _directory(prepared.history) as fd:
            need(check_plan() is True)
            hi._publish_new(fd,_name(d),raw)
            need(_read_rows(fd,d) and check_plan() is True)
    need(check_plan() is True)


def verify(prepared,expected_projection):
    """Fresh exact readback against the C1-pinned post-transition descriptor."""
    need(type(prepared) is Prepared and canon(expected_projection)==prepared.after)
    hi._projection(expected_projection)
    if prepared.bucket is not None:
        need(asdict(prepared.bucket) in expected_projection["days"])
        with _directory(prepared.history) as fd:_read_rows(fd,prepared.bucket)
    return True


def reclaim_obsolete(prepared,expected_projection,check_committed):
    """Postcommit cleanup under the caller's continuously held EX/START fence.

    C1's authenticated archive_committed marker must bind this exact plan
    and new descriptor. No scan, no unknown-file removal, no read fallback.
    A partial/missing/uncertain deletion raises HOLD; caller must retain the
    existing retirement journal rather than publish an unfenced success.
    """
    need(type(prepared) is Prepared and check_committed() is True
         and canon(expected_projection)==prepared.after)
    prior=hi._parse(prepared.prior);before=summary(prior,prior["watermark"])
    after=summary(expected_projection,expected_projection["watermark"])
    need(after.watermark>=before.watermark)
    live={_name(d):d for d in after.days}
    days={d.day:d for d in after.days}
    obsolete=[]
    for d in before.days:
        if _name(d) in live:
            need(live[_name(d)]==d)
            continue
        if d.max_end>=after.watermark-RETENTION:
            # Non-expired bucket may only disappear via the one exact
            # replacement already authenticated by C1's append transition.
            nxt=days.get(d.day)
            need(nxt is not None and nxt==prepared.bucket and
                 nxt.count==d.count+1 and nxt.size>d.size and nxt.max_end>=d.max_end)
        obsolete.append(d)
    need(len(obsolete)<=MAX_DAYS and all(_name(d) not in live for d in obsolete))
    need(verify(prepared,expected_projection) is True and check_committed() is True)
    if not obsolete:return True
    with _directory(prepared.history) as fd:
        pins=[]
        # Authenticate all selected old bytes before the first deletion,
        # retaining exact owner-only file identities, not file contents.
        for d in obsolete:
            _,pin=_read_rows(fd,d,with_pin=True)
            pins.append((_name(d),pin))
        for name,pin in pins:
            need(name not in live and check_committed() is True)
            hi._same_file(fd,name,pin)
            os.unlink(name,dir_fd=fd)
            need(hi._absent(fd,name))
            os.fsync(fd)
        need(check_committed() is True)
    need(verify(prepared,expected_projection) is True and check_committed() is True)
    return True


def read_facts(history,descriptor,now):
    """Read at most 15 authenticated buckets, only those intersecting cutoff."""
    s=summary(descriptor,now);wanted=set(wanted_days(s,now));buckets={}
    if wanted:
        with _directory(history) as fd:
            for d in s.days:
                if d.day in wanted:buckets[d.day]=_read_rows(fd,d)
    jobs=telemetry_jobs(s,now,buckets)
    return jobs


def merge_inventory(history,descriptor,now,observed):
    """Retired Done rows flow through unchanged existing SQLite prepare()."""
    active,queued,facts=observed
    ids={f[0] for f in facts};keys={f[3] for f in facts}
    need(len(ids)==len(keys)==len(facts))
    result=list(facts)
    for key,i,created,kind,repo,command,status,enq,start,end,code_result,code,_,sample in read_facts(history,descriptor,now):
        need(i not in ids and key not in keys and sample==now)
        ids.add(i);keys.add(key)
        result.append((i,None,created,key,(kind,None,repo,command),(status,enq,start,end,code_result,code)))
    return active,queued,result


def archive_bootstrap(now, facts):
    """One-time exact old migration; its eligibility excludes recent ends."""
    facts=tuple(validate_fact(f) for f in facts)
    need(all(f.ended<now-RETENTION for f in facts))
    need(len({f.key for f in facts})==len({f.task_id for f in facts})==len(facts))
    return serialized(bootstrap(now,dispatched_orders=(order(f) for f in facts if order(f) is not None),
        omitted_end_max=max((f.ended for f in facts),default=None)))
