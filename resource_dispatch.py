"""Opt-in stashed queue planner; no live daemon/automatic replay in this candidate.
An externally authorized record identifies exactly one never-started Pueue task.
Dispatch uncertainty is terminal for automation, never a reason to retry enqueue.
"""

import resource_admission as ad,resource_runtime as rt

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

def choose(s,records,active,sample,blocked_groups=(),report=lambda reason:None,*,digest=None):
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
        except ad.RetryAdmission:
            postponed=True
            if younger>=8:return none('resource-postpone')
            continue
        return i
    return none('resource-postpone' if postponed else 'no-authorized-candidate')

def dispatch_once(s,records,active,sample,persist,enqueue,refresh=None,blocked_groups=(),refresh_blocked=None,fence=None,recheck=None,report=lambda reason:None):
    # Caller must hold the shared admission gate and single-controller lock.
    i=choose(s,records,active,sample,blocked_groups,report=report)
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
        if refresh_blocked is not None and g in refresh_blocked(fresh):report('resource-postpone');return None
        if sum(x.get('group')==g and any(k in x['status'] for k in ('Queued','Running','Paused')) for x in fresh['tasks'].values())>=fresh['groups'][g]['parallel_tasks']:report('resource-postpone');return None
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
