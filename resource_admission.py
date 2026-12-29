"""v2 admission: cooperative per-job leases, explicit workload classes."""
import pathlib, os, subprocess, re, json, sqlite3, stat, time, math, datetime, hashlib
import resource_runtime as rt
import resource_markers as markers
from resource_platform import MacOSPlatform, ProbeError

HOST = MacOSPlatform(disk_path=rt.CONFIG.paths.disk_volume)

GROUP = {'review':'cloud-review','unit':'unit','build':'heavy','heavy':'heavy',
         'emulator':'heavy','simulator':'heavy','deploy':'heavy'}
DURABLE = frozenset(GROUP) - {"deploy"}
CAP = {'cloud-review':4,'unit':4,'heavy':1,'default':1,'opportunistic':1,'build':2}
BASE_CAP = {**CAP,'cloud-review':3,'unit':2}
# Legacy GROUP mapping remains valid for old submitters. The new route is fenced.
BUILD_GROUP = 'build'
CUTOVER_AT = 0.0  # fresh installation baseline; migration support is not yet packaged

POLICY = rt.CONFIG.policy
THRESHOLDS = POLICY.thresholds
DEFAULT_DISK = POLICY.disk_mib
DEFAULT_FLOOR = POLICY.free_floor_gib

def valid_estimates(kind,disk,floor):
    return (kind in GROUP and type(disk) is int and POLICY.minimum_disk_mib[kind]<=disk<=1024*100
            and type(floor) in (int,float) and POLICY.minimum_floor_gib[kind]<=floor<10000)
EXCLUSIVE = {'heavy','emulator','simulator','deploy'}
OVERLAP_CLASSES={'emulator','simulator'}
OVERLAP_MARKER=rt.S/'resource-readonly-overlap-enabled'
REVIEW_PROFILE=POLICY.review_profile.name
def readonly_command(cmd):
    # Deliberately narrow cooperative contract: no arbitrary shell wrappers,
    # output files, override flags, or alternate executable. Prompt is one arg.
    profile=POLICY.review_profile
    if not profile.enabled:return False
    prefix=[str(rt.B/'codex'),'exec','--skip-git-repo-check','-m',profile.model,'-c',
            f'model_reasoning_effort="{profile.reasoning_effort}"','-s','read-only','--json','--']
    return len(cmd)==len(prefix)+1 and list(cmd[:-1])==prefix and bool(cmd[-1].strip()) and cmd[-1].strip()!='-'
def command_digest(t):
    if rt.SOURCE_DELIVERY is not None and t.get("_source_opaque"):
        return rt.SOURCE_DELIVERY.fingerprint(t)
    return hashlib.sha256(json.dumps([rt.identity(t),t.get('group'),t.get('path'),t.get('command')],separators=(',',':')).encode()).hexdigest()
def review_profile(t):
    w=rt.words(t)
    try:i=w.index('--');opts=w[2:i];pos=opts.index('--review-profile')
    except ValueError:return None
    info=task_info(t)
    if not info or info[0]!='review' or pos%2 or opts.count('--review-profile')!=1 or opts[pos+1:pos+2]!=[REVIEW_PROFILE] or not readonly_command(w[i+1:]):return None
    return REVIEW_PROFILE
class RetryAdmission(rt.Deferred):pass

TOKEN = re.compile(r'^[0-9a-f]{32}$')
def fields(words, *, current=True):
    try:
        i=words.index('--')
        opts=words[2:i]
        if len(opts)%2:return None
        d=dict(zip(opts[::2],opts[1::2]))
        if len(d)!=len(opts)//2 or any(k.startswith('--config-digest=') for k in d):return None
        digest=d.get('--config-digest')
        if current:
            if digest!=rt.config_digest():return None
        elif digest is not None and not re.fullmatch('[0-9a-f]{64}',digest):return None
        k=d['--class']; token=d['--token']; disk=int(d['--disk-mib']); floor=float(d['--min-free-gib'])
        if k not in GROUP or not TOKEN.fullmatch(token) or disk<0 or not 5<=floor<10000:return None
        # Preserve parsing of historic default records, but require every
        # configured job to obey the policy under which it is admitted.
        if current and not rt.CONFIG.is_default and not valid_estimates(k,disk,floor):return None
        return (k,token,disk,floor)
    except (ValueError,KeyError,IndexError):return None
def task_info(t):
    w=rt.words(t)
    if w[:2]!=[str(rt.B/'resource-submit'),'v2-run']:return None
    f=fields(w)
    return f if f and t.get('group') in allowed_groups(f[0]) else None
def allowed_groups(kind):
    return ('heavy',BUILD_GROUP) if kind=='build' else (GROUP[kind],)
def build_route_ready(s,own_id=None):
    if time.time()<=CUTOVER_AT:return False
    # Old already-running Python workers cannot recognize the new build route.
    # During migration keep routing to the old single-slot heavy group.
    for i,t in s['tasks'].items():
        if str(i)==str(own_id) or not rt.active(t):continue
        try:
            ts=datetime.datetime.fromisoformat(t['status']['Running']['start']).timestamp()
            if not math.isfinite(ts) or ts<=CUTOVER_AT:return False
        except (ValueError,TypeError,KeyError,OverflowError):return False
    return True
def submit_group(kind,s):
    if kind!='build':return GROUP[kind]
    return BUILD_GROUP if not markers.present(rt.S/'resource-build-route-frozen') and build_route_ready(s) else 'heavy'
def group_ok(s):
    return all(s.get('groups',{}).get(g,{}).get('parallel_tasks') in (BASE_CAP[g],n) for g,n in CAP.items())
def own(s,kind,token):
    if not group_ok(s) or os.environ.get('PUEUE_GROUP') not in allowed_groups(kind):
        raise rt.Deferred('v2 group configuration/identity mismatch')
    matches=[(str(i),t) for i,t in s['tasks'].items() if 'Running' in t['status'] and task_info(t) and task_info(t)[:2]==(kind,token)]
    if len(matches)!=1 or matches[0][1].get('group')!=os.environ.get('PUEUE_GROUP'):raise rt.Deferred('cannot identify v2 task')
    return matches[0]
def snapshot():
    if rt.SOURCE_DELIVERY is not None:return rt.SOURCE_DELIVERY.sample()
    return native_sample()
def native_sample():
    try:
        pressure=HOST.pressure()
        return HOST.disk_free_bytes()/2**30,pressure,HOST.load_averages()[:2]
    except ProbeError as e:
        raise rt.Deferred(str(e)) from e
def swap_window_ok(rows,current,now):
    """Reject stale/incomplete/red telemetry or any >=512 MiB rise in the window."""
    try:
        q=THRESHOLDS
        if not q.swap_min_samples<=len(rows)<32 or not math.isfinite(now):return False
        if not all(math.isfinite(t) and math.isfinite(v) and v>=0 and p in (1,2) and t<=now for t,p,v in rows):return False
        if now-rows[-1][0]>q.swap_max_age_seconds or rows[-1][0]-rows[0][0]<q.swap_min_span_seconds or any(not 0<b[0]-a[0]<=q.swap_max_gap_seconds for a,b in zip(rows,rows[1:])):return False
        vals=[r[2] for r in rows]+[current]; low=vals[0]
        for v in vals:
            if not math.isfinite(v) or v<0 or v-low>=q.swap_rise_limit_mib:return False
            low=min(low,v)
        return True
    except (ValueError,TypeError,IndexError,OverflowError):return False

def stable_swap(*,require_green=False):
    """Read only a small recent host window and a fresh native swap sample; fail closed."""
    root=rt.S/'resource-telemetry'; db=root/'metrics.sqlite3'; now=time.time()
    try:
        boot=HOST.boot_time()
        if not 0<boot<=now:return False
        for p,kind in ((root,stat.S_ISDIR),(db,stat.S_ISREG)):
            st=p.lstat()
            if not kind(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077 or (p==db and st.st_nlink!=1):return False
        with sqlite3.connect(db.as_uri()+'?mode=ro',uri=True,timeout=0.5) as c:
            rows=c.execute('SELECT ts,pressure,swap_mib FROM host WHERE ts>=? ORDER BY ts LIMIT 32',(max(now-330,boot),)).fetchall()
        current=HOST.swap_mib(timeout=3)
        pressure=HOST.pressure(timeout=3)
        if pressure not in ((1,) if require_green else (1,2)):return False
        return swap_window_ok(rows,current,now)
    except (OSError,ValueError,TypeError,sqlite3.Error,subprocess.SubprocessError):return False

def evaluate(kind,disk,floor,path,active,sample,profile=None):
    free,pressure,load=sample
    if pressure not in (1,2,4):raise rt.Deferred('unknown memory pressure')
    q=THRESHOLDS
    if pressure==4 or free<q.critical_free_gib:raise RetryAdmission('critical resource pressure')
    builds=sum(a[0]=='build' for a in active)
    units=sum(a[0]=='unit' for a in active)
    if kind!='review' and (free<q.local_free_gib or min(load)>q.local_load_max):
        raise RetryAdmission('local resource headroom insufficient')
    reserve=q.review_reserve_gib if kind=='review' and all(a[0]=='review' for a in active) else q.shared_reserve_gib
    # Apply the strongest reserve to the entire proposed workload, not arrival order.
    after_builds=builds+(kind=='build'); after_units=units+(kind=='unit')
    if after_builds>=2:reserve=max(reserve,q.second_build_reserve_gib)
    if after_units>=3:reserve=max(reserve,q.extra_unit_reserve_gib)
    projected=free-(disk+sum(a[1] for a in active))/1024
    if free<floor or projected<reserve:
        raise RetryAdmission('projected disk reserve insufficient')
    if active and (kind in EXCLUSIVE or any(a[0] in EXCLUSIVE for a in active)):
        # Symmetric, opt-in, at most one qualified review plus one exclusive
        # workload. Other review/unit/build/deploy paths remain unchanged.
        pair=len(active)==1 and ((kind=='review' and profile==REVIEW_PROFILE and active[0][0] in OVERLAP_CLASSES) or (kind in OVERLAP_CLASSES and active[0][0]=='review' and len(active[0])>3 and active[0][3]==REVIEW_PROFILE))
        if not pair or not markers.present(OVERLAP_MARKER):raise RetryAdmission('exclusive or unclassified workload active')
        if pressure!=1 or projected<q.overlap_reserve_gib or min(load)>q.expansion_load_max or not stable_swap(require_green=True):
            raise RetryAdmission('readonly overlap requires green memory, stable swap and 20GiB projected reserve' if q.overlap_reserve_gib==20 else 'readonly overlap requires configured headroom')
    reviews=sum(a[0]=='review' for a in active)
    if kind=='build':
        if builds>=POLICY.class_caps[kind]:raise RetryAdmission('build capacity reached')
    elif sum(a[0]!='build' and GROUP[a[0]]==GROUP[kind] for a in active)>=POLICY.class_caps[kind]:
        raise RetryAdmission('class capacity reached')
    for a in active:
        if not rt.compatible(path,a[2]):raise RetryAdmission('repository/worktree or working directory conflict')
    if kind=='build' and units>=3:
        raise RetryAdmission('expanded unit workload active; let units drain')
    if kind=='unit' and builds>=2:
        raise RetryAdmission('two builds active; let them drain')
    if kind=='build' and builds:
        if pressure!=1 or units or projected<q.second_build_reserve_gib or not stable_swap(require_green=True):
            raise RetryAdmission('second build requires green memory, stable swap and 20GiB projected reserve' if q.second_build_reserve_gib==20 else 'second build requires configured headroom')
    if kind=='review' and pressure==2 and (builds>=2 or units>=3) and not stable_swap():
        raise RetryAdmission('expanded local workload with unstable swap')
    if kind=='review' and reviews>=3:
        if projected<q.extra_review_reserve_gib or min(load)>q.expansion_load_max or not stable_swap():
            raise RetryAdmission('fourth review requires stable headroom')
    if kind=='unit' and units>=2:
        if pressure!=1 or builds or projected<q.extra_unit_reserve_gib or min(load)>q.expansion_load_max or not stable_swap(require_green=True):
            raise RetryAdmission('extra unit requires green memory and stable headroom')
    if kind!='review' and pressure==2:
        if kind not in ('unit','build') or builds+units or not stable_swap():
            raise RetryAdmission('memory warning with insufficient stable headroom')
def active_jobs(s,own_id,admitted_leases=None,*,digest=None):
    # Called under global start gate: pending managed tasks cannot launch children.
    rt.check_emergency()
    for old in ('heavy','extra'):
        rt.check_lease(old, legacy_only=True)
    active={str(i):t for i,t in s['tasks'].items() if rt.active(t) and str(i)!=own_id}
    if any('Queued' in t['status'] and not task_info(t) for t in s['tasks'].values()):
        raise rt.Deferred('legacy queued workload; migrate first')
    for i,t in active.items():
        if not task_info(t):raise rt.Deferred('legacy or unclassified active task '+i)
        if 'Paused' in t['status']:raise rt.Deferred('paused task requires reconciliation')
    leases={}
    rows=rt.proc_table()
    for name in sorted(rt.lease_names(v2_only=True)):
        p=rt.S/name
        try:
            l=json.loads(p.read_text()); i=str(l['task']); t=active[i]; info=task_info(t)
            supervisor=rows.get(l['supervisor'])
            if (p!=rt.lease_path('v2-'+info[1]) or i in leases or l.get('phase')!='running'
                or l.get('created_at')!=rt.identity(t) or not supervisor
                or supervisor[2]!=l.get('supervisor_birth') or supervisor[3].startswith('Z')):
                raise ValueError('identity mismatch')
            profile=review_profile(t)
            if l.get('review_profile') is not None:
                if l['review_profile']!=REVIEW_PROFILE or profile!=REVIEW_PROFILE or l.get('command_digest')!=(digest or command_digest)(t):raise ValueError('review launch identity changed')
            else:profile=None # legacy leases cannot qualify
            leases[i]=(info[0],info[2],t.get('path'),profile) if profile else (info[0],info[2],t.get('path'))
            if admitted_leases is not None:admitted_leases.add(name)
        except (OSError,ValueError,KeyError,TypeError) as e:
            raise rt.Deferred('unresolved v2 lease: '+p.name) from e
    return list(leases.values())
