"""Opt-in stashed queue planner; no live daemon/automatic replay in this candidate.
An externally authorized record identifies exactly one never-started Pueue task.
Dispatch uncertainty is terminal for automation, never a reason to retry enqueue.
"""

import hashlib,json,math,os,re,stat,time
from pathlib import Path

import resource_admission as ad,resource_runtime as rt

# Existing admission reason vocabulary. Only exact fixed strings are mapped;
# unknown exceptions, including their arguments, never enter parked evidence.
REASONS={'readonly overlap requires configured headroom':'READONLY_OVERLAP_HEADROOM','readonly overlap requires green memory, stable swap and 20GiB projected reserve':'READONLY_OVERLAP_HEADROOM','second build requires configured headroom':'BUILD_HEADROOM','exclusive or unclassified workload active':'EXCLUSIVE_WORKLOAD','repository/worktree or working directory conflict':'REPOSITORY_CONFLICT','critical resource pressure':'CRITICAL_RESOURCE_PRESSURE','local resource headroom insufficient':'LOCAL_HEADROOM','projected disk reserve insufficient':'DISK_RESERVE','build capacity reached':'BUILD_CAPACITY','class capacity reached':'CLASS_CAPACITY','expanded unit workload active; let units drain':'UNIT_DRAIN','two builds active; let them drain':'BUILD_DRAIN','second build requires green memory, stable swap and 20GiB projected reserve':'BUILD_HEADROOM','expanded local workload with unstable swap':'SWAP_UNSTABLE','fourth review requires stable headroom':'REVIEW_HEADROOM','extra unit requires green memory and stable headroom':'UNIT_HEADROOM','memory warning with insufficient stable headroom':'MEMORY_WARNING','waiting for old generation to drain':'GENERATION_DRAIN'}
PARK_REASON_CODES=frozenset(REASONS.values()) | {'GROUP_RESERVED','PARKED_OBSERVATION_UNAVAILABLE','BYPASS_LIMIT'}
PARK_DECISION_LIMIT=33
PARK_DECISION_BYTES=32*1024
PARK_DECISION_FILE='resource-park-defer.json'
PARK_DECISION_LOCK='resource-park-defer.lock'
_ID=re.compile(r'(?:0|[1-9][0-9]{0,19})',re.ASCII)
_HASH=re.compile(r'[0-9a-f]{64}',re.ASCII)
_TOKEN=re.compile(r'[0-9a-f]{32}',re.ASCII)


def _matches(pattern,value):return type(value) is str and pattern.fullmatch(value) is not None


def _observation_time(value):
    # Explicit valid, finite Unix seconds, never bool, NaN, negative or future
    # calendar overflow. Future relative to the reader is checked separately.
    return type(value) in (int,float) and 0<value<253402300800


def _hash_fields(value):
    return hashlib.sha256(json.dumps(value,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode('ascii')).hexdigest()


def _decision_generation():
    # No path or custody secret is persisted. Immutable installed package
    # generation, effective config and protected queue deployment all bind
    # these advisory observations. Source fixtures have no package generation.
    package=Path(__file__).resolve().parent.name if rt.INSTALLED else 'source'
    config=rt.CONFIG.identity_digest
    scope=getattr(rt.SOURCE_DELIVERY,'scope',None)
    deployment=getattr(scope,'deployment',None)
    if not _matches(_HASH,config) or (rt.INSTALLED and not _matches(_TOKEN,package)) or (deployment is not None and not _matches(_TOKEN,deployment)):
        raise ValueError('parked observation generation unavailable')
    return _hash_fields([package,config,deployment])


def decision_identity(ident,record,generation):
    birth=record.get('task_created_at');token=record.get('token');fingerprint=record.get('fingerprint')
    if (not _matches(_ID,ident) or record.get('id')!=ident or record.get('phase')!='parked'
            or record.get('authorized') is not True or record.get('version')!=2
            or not _matches(_TOKEN,token) or not _matches(_HASH,fingerprint)
            or type(birth) is not str or not 0<len(birth)<=128):return None
    return _hash_fields([generation,ident,birth,token,fingerprint])


def read_parked_decisions():
    from resource_package import private_file,strict_json
    path=rt.S/PARK_DECISION_FILE
    try:path.lstat()
    except FileNotFoundError:return None
    data=strict_json(private_file(path,PARK_DECISION_BYTES,mode=0o600))
    if (type(data) is not dict or set(data)!={'schema','generation','observed_at','jobs'}
            or type(data['schema']) is not int or data['schema']!=1 or not _matches(_HASH,data['generation'])
            or not _observation_time(data['observed_at']) or type(data['jobs']) is not dict
            or len(data['jobs'])>PARK_DECISION_LIMIT):raise ValueError('invalid parked observation')
    for i,row in data['jobs'].items():
        if (not _matches(_ID,i) or type(row) is not dict or set(row)!={'identity','reason','observed_at'}
                or not _matches(_HASH,row['identity']) or not _observation_time(row['observed_at'])
                or row['observed_at']>data['observed_at'] or type(row['reason']) is not str
                or row['reason'] not in PARK_REASON_CODES):raise ValueError('invalid parked observation')
    return data


class ParkedDecisions:
    """Optional, bounded observations. Never supplies an admission decision."""
    def __init__(self):self.generation=None;self.live=None;self.events={}

    def bind(self,records):
        try:
            generation=_decision_generation();live={}
            for ident,record in records.items():
                identity=decision_identity(ident,record,generation)
                if identity is not None:live[ident]=identity
                if len(live)>PARK_DECISION_LIMIT:raise ValueError('parked observation capacity')
            self.generation=generation;self.live=live
        except (OSError,ValueError,TypeError,RuntimeError,AttributeError,OverflowError):self.live=None

    def note(self,ident,record,task,reason):
        # Called strictly after an existing verified eligibility+admission
        # result; additionally pin original native birth and registry identity.
        if self.live is None or ident not in self.live:return
        try:
            if (record.get('task_created_at')!=task.get('created_at') or
                    ('id' in task and (type(task['id']) is not int or str(task['id'])!=ident)) or
                    decision_identity(ident,record,self.generation)!=self.live[ident]):return
            now=time.time()
            if _observation_time(now):self.events[ident]=(reason,now)
        except (OSError,ValueError,TypeError,RuntimeError,AttributeError,OverflowError):pass

    def publish(self,selected,deadline,observed_at):
        # Independent optional writer, *after* the scheduler/controller/Gate
        # and its alarm have exited. Never wait for another diagnostic writer.
        # It is not hard real-time FS I/O; the original admission budget and
        # result remain entirely independent of this publication.
        if self.live is None or not self.events:return
        try:
            if deadline-time.monotonic()<1:return
            now=observed_at
            if not _observation_time(now) or _decision_generation()!=self.generation:return
            lock=rt.S/PARK_DECISION_LOCK
            with rt.lock(lock) as fd:
                st=os.fstat(fd)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1
                        or stat.S_IMODE(st.st_mode)!=0o600 or rt.observation_identity(st)!=rt.observation_identity(lock.lstat())):return
                old=read_parked_decisions()
                # A delayed older writer must neither overwrite newer reasons
                # nor resurrect pruned records. The timestamp belongs to the
                # completed authority pass, not to the eventual fsync.
                if old is not None and old['observed_at']>=now:return
                jobs={} if old is None or old['generation']!=self.generation else {
                    ident:row for ident,row in old['jobs'].items() if self.live.get(ident)==row['identity']}
                for ident,(reason,observed) in self.events.items():
                    if observed>now:return
                    if reason is None:jobs.pop(ident,None)
                    else:jobs[ident]={'identity':self.live[ident],'reason':reason,'observed_at':observed}
                jobs.pop(selected,None)
                if old is None and not jobs:return
                data={'schema':1,'generation':self.generation,'observed_at':now,'jobs':jobs}
                if deadline-time.monotonic()<1 or len(json.dumps(data).encode('ascii'))>PARK_DECISION_BYTES:return
                rt.write_lease(rt.S/PARK_DECISION_FILE,data)
        except (OSError,ValueError,TypeError,RuntimeError,AttributeError,OverflowError,rt.Deferred):pass


def parked_reason(data,ident,record,task,now):
    if data is None:return 'ADMISSION_NOT_YET_OBSERVED',None,None
    try:
        generation=_decision_generation()
        row=data['jobs'].get(ident)
        if (data['generation']!=generation or row is None or row['identity']!=decision_identity(ident,record,generation)
                or record.get('task_created_at')!=task.get('created_at')
                or ('id' in task and (type(task['id']) is not int or str(task['id'])!=ident))):
            return 'ADMISSION_NOT_YET_OBSERVED',None,None
        observed=row['observed_at'];reason=row['reason']
        if observed>now or data['observed_at']>now:return 'PARKED_OBSERVATION_UNAVAILABLE',None,None
        if now-observed>90:return 'STALE_PARKED_OBSERVATION',reason,observed
        return reason,reason,observed
    except (OSError,ValueError,TypeError,RuntimeError,AttributeError,OverflowError):
        return 'PARKED_OBSERVATION_UNAVAILABLE',None,None


def fingerprint(task):
    if rt.SOURCE_DELIVERY is not None:return rt.SOURCE_DELIVERY.fingerprint(task)
    return ad.command_digest(task)

def record_state(rec,t,*,digest=None):
    digest=digest or fingerprint
    if rec.get('phase')!='parked' or rec.get('version')!=2 or not rt.identity(t) or rec.get('fingerprint')!=digest(t):return 'changed'
    status=t.get('status',{});words=rt.words(t)
    try:
        idx=words.index('--'); opts=words[2:idx]; opt=opts.index('--parked')
        marked=opt%2==0 and opts.count('--parked')==1 and opts[opt+1:opt+2]==['v2']
    except ValueError:return 'changed'
    # Exact saved fingerprint and stash shape are checked separately from the
    # current configuration. Restoring the exact prior generation is reversible.
    info=ad.fields(words,current=False) if len(words)>=2 and words[0].startswith('/') and words[0].endswith('/resource-submit') and words[1]=='v2-run' else None
    if not (marked and info and info[0] in ad.DURABLE and t.get('group')==ad.GROUP[info[0]]
            and info[1]==rec.get('token') and rec.get('authorized') is True
            and isinstance(status,dict) and set(status)=={'Stashed'}
            and isinstance(status['Stashed'],dict) and not status['Stashed'].get('enqueue_at')):
        return 'changed'
    if not rt.config_options_current(opts):return 'stale'
    return 'eligible' if ad.task_info(t) else 'changed'

def eligible_record(rec,t,*,digest=None):
    return (record_state(rec,t) if digest is None else record_state(rec,t,digest=digest))=='eligible'

def choose(s,records,active,sample,blocked_groups=(),report=lambda reason:None,*,digest=None,decisions=None,cold_latest=()):
    """Select one eligible task per scan. Admission is repeated by its worker.
    A queued or starting task consumes its group reservation. Age ordering provides
    opportunistic backfill, not a promised start time or starvation freedom.
    """
    def none(reason):
        report(reason);return None
    if not ad.group_ok(s):raise rt.Deferred('queue topology mismatch')
    # A lost enqueue acknowledgement is an unresolved reservation even
    # if the snapshot still shows Stashed. Never release it by age.
    for key,record in records.items():
        if record.get('phase')=='dispatching':return none('authority-hold')
        if record.get('phase')=='dispatched':
            task=s['tasks'].get(key)
            if not task or record.get('fingerprint')!=(digest or fingerprint)(task):return none('authority-hold')
            status=task.get('status')
            if (not isinstance(status,dict) or len(status)!=1
                    or not set(status)<= {'Queued','Running','Done'}):return none('authority-hold')
    tasks=s['tasks']; counts={g:0 for g in ad.CAP}
    # A queued/starting job may start before the next scan: do not overbook slots.
    for t in tasks.values():
        if any(x in t['status'] for x in ('Queued','Running','Paused')):
            if t.get('group') in counts:counts[t['group']]+=1
    ordered=sorted(records.items(),key=lambda x:(x[1].get('created',0),int(x[0])))
    # Retained intents count even when the enqueue response was lost.
    younger=sum(r.get('phase') in ('dispatching','dispatched') for _,r in ordered)
    postponed=False
    for i,rec in ordered:
        younger-=rec.get('phase') in ('dispatching','dispatched')
        t=tasks.get(i)
        if not t or not (eligible_record(rec,t) if digest is None else eligible_record(rec,t,digest=digest)):continue
        kind,token,disk,floor=ad.task_info(t);g=t['group']
        try:
            if g in blocked_groups or counts[g]>=s['groups'][g]['parallel_tasks']:
                raise ad.RetryAdmission('group reserved')
            ad.evaluate(kind,disk,floor,t['path'],active,sample)
        except ad.RetryAdmission as exc:
            if decisions is not None:
                reason=exc.args[0] if len(exc.args)==1 and type(exc.args[0]) is str else None
                code='GROUP_RESERVED' if reason=='group reserved' else REASONS.get(reason,'PARKED_OBSERVATION_UNAVAILABLE')
                decisions.note(i,rec,t,code)
            postponed=True
            if cold_latest:
                from resource_history_projection import younger_count
                saturated=younger_count(cold_latest,(rec["created"],int(i)),younger)
            else:saturated=younger
            if saturated>=8:
                if decisions is not None:
                    # Policy suppressed these followers. Do not imply each
                    # failed its own resource check or has a start permit.
                    for peer,other in ordered:
                        if (other["created"],int(peer))<=(rec["created"],int(i)):continue
                        row=tasks.get(peer)
                        if row and other.get("phase")=="parked" and other.get("authorized") is True:
                            decisions.note(peer,other,row,"BYPASS_LIMIT")
                return none('resource-postpone')
            continue
        if decisions is not None:decisions.note(i,rec,t,None)
        return i
    return none('resource-postpone' if postponed else 'no-authorized-candidate')

def dispatch_once(s,records,active,sample,persist,enqueue,refresh=None,blocked_groups=(),refresh_blocked=None,fence=None,recheck=None,report=lambda reason:None,*,decisions=None):
    # Caller must hold the shared admission gate and single-controller lock.
    i=choose(s,records,active,sample,blocked_groups,report=report,decisions=decisions)
    if i is None:return None
    if refresh is not None:
        fresh=refresh(); t=fresh['tasks'].get(i)
        state=record_state(records[i],t) if t else 'changed'
        if state=='stale':report('authority-hold');return None
        if state=='changed':
            persist(i,{**records[i],'phase':'held','reason':'identity or stash changed'});report('authority-hold');return None
        if not ad.group_ok(fresh):report('authority-hold');return None
        if recheck is not None and recheck(fresh)!=i:report('admission-changed');return None
        g=t['group']
        if (refresh_blocked is not None and g in refresh_blocked(fresh) or
                sum(x.get('group')==g and any(k in x['status'] for k in ('Queued','Running','Paused')) for x in fresh['tasks'].values())>=fresh['groups'][g]['parallel_tasks']):
            if decisions is not None:decisions.note(i,records[i],t,'GROUP_RESERVED')
            report('resource-postpone');return None
    if fence is not None:fence()
    original={**records[i]}
    rec={**original,'phase':'dispatching'}
    persist(i,rec) # durable BEFORE the external action
    if fence is not None:
        try:fence()
        except rt.Deferred:
            # No native enqueue has been attempted; only this branch can undo
            # the unattempted intent. Any failed rollback re-establishes a hold
            # when storage permits. An attempted enqueue is never replayed.
            try:persist(i,original)
            except OSError:
                try:persist(i,rec)
                except OSError:pass
                raise rt.Deferred('dispatch intent rollback unavailable; reconcile') from None
            raise
    # If response is lost, dispatching remains and is never selected again.
    enqueue(i)
    persist(i,{**rec,'phase':'dispatched'})
    return i
