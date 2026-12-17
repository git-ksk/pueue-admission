"""Opt-in stashed queue planner; no live daemon/automatic replay in this candidate.
An externally authorized record identifies exactly one never-started Pueue task.
Dispatch uncertainty is terminal for automation, never a reason to retry enqueue.
"""
import hashlib,json,math,datetime
import resource_admission as ad,resource_runtime as rt

def fingerprint(t):
    return hashlib.sha256(json.dumps([rt.identity(t),t.get('group'),t.get('path'),t.get('command')],separators=(',',':')).encode()).hexdigest()

def eligible_record(rec,t):
    if rec.get('phase')!='parked' or rec.get('version')!=2 or not rt.identity(t) or rec.get('fingerprint')!=fingerprint(t):return False
    status=t.get('status',{}); info=ad.task_info(t);words=rt.words(t)
    try:
        idx=words.index('--'); opt=words.index('--parked'); marked=opt+1<idx and words[opt+1]=='v2'
    except ValueError:marked=False
    if not marked:return False
    # An ordinary manual stash, a delayed task or a task that already ran is not ours.
    return bool(info and info[0] in ('review','unit') and info[1]==rec.get('token') and isinstance(status,dict) and set(status)=={'Stashed'} and isinstance(status['Stashed'],dict) and not status['Stashed'].get('enqueue_at') and rec.get('authorized') is True)

def choose(s,records,active,sample,blocked_groups=()):
    """Select one eligible task per scan. Admission is repeated by its worker.
    A queued or starting task consumes its group reservation. Age ordering provides
    opportunistic backfill, not a promised start time or starvation freedom.
    """
    if not ad.group_ok(s):raise rt.Deferred('queue topology mismatch')
    tasks=s['tasks']; counts={g:0 for g in ad.CAP}
    # A queued/starting job may start before the next scan: do not overbook slots.
    for t in tasks.values():
        if any(x in t['status'] for x in ('Queued','Running','Paused')):
            if t.get('group') in counts:counts[t['group']]+=1
    for i,rec in sorted(records.items(),key=lambda x:(x[1].get('created',0),int(x[0]))):
        t=tasks.get(i)
        if not t or not eligible_record(rec,t):continue
        kind,token,disk,floor=ad.task_info(t);g=t['group']
        if g in blocked_groups or counts[g]>=s['groups'][g]['parallel_tasks']:continue
        try:ad.evaluate(kind,disk,floor,t['path'],active,sample)
        except ad.RetryAdmission:continue
        return i
    return None

def dispatch_once(s,records,active,sample,persist,enqueue,refresh=None,blocked_groups=(),refresh_blocked=None):
    # Caller must hold the shared admission gate and single-controller lock.
    i=choose(s,records,active,sample,blocked_groups)
    if i is None:return None
    if refresh is not None:
        fresh=refresh(); t=fresh['tasks'].get(i)
        if not t or not eligible_record(records[i],t):
            persist(i,{**records[i],'phase':'held','reason':'identity or stash changed'});return None
        if not ad.group_ok(fresh):return None
        g=t['group']
        if refresh_blocked is not None and g in refresh_blocked(fresh):return None
        if sum(x.get('group')==g and any(k in x['status'] for k in ('Queued','Running','Paused')) for x in fresh['tasks'].values())>=fresh['groups'][g]['parallel_tasks']:return None
    rec={**records[i],'phase':'dispatching'}
    persist(i,rec) # durable BEFORE the external action
    # If response is lost, dispatching remains and is never selected again.
    enqueue(i)
    persist(i,{**rec,'phase':'dispatched'})
    return i
