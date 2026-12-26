"""Explicit pilot intake and one-shot dispatcher for cooperative Pueue jobs.
No restart command, no queue reset, no automatically adopted manual stashes.
"""
import os,json,stat,pathlib,subprocess,uuid,time,sys,math,re,hashlib,signal,contextlib
import resource_runtime as rt, resource_admission as ad, resource_dispatch as dispatch
import resource_markers as markers
import resource_recovery as recovery
AUTO_INTAKE=rt.S/'resource-auto-intake-enabled'; MAX_PARKED=32
REGISTRATION=rt.S/'resource-park-registration.json'
ROOT=rt.S/'resource-parked'; JOURNAL=rt.S/'resource-park-reconcile.json'; FREEZE=rt.S/'resource-park-dispatch-frozen'; P=rt.P
ENV={k:v for k,v in os.environ.items() if k in ('HOME','USER','LOGNAME','PATH','SHELL','TMPDIR','LANG','LC_ALL','LC_CTYPE','TERM')}
INDEX=rt.S/'resource-registration-index.json'
def registration_index(records):
 # Phase changes must not erase an accepted identity.
 return {i:[r.get(k) for k in ('token','fingerprint','request_id','request_hash','created')] for i,r in records.items()}

def root():
 if not rt.INSTALLED:ROOT.mkdir(mode=0o700,exist_ok=True)
 s=ROOT.lstat()
 if not stat.S_ISDIR(s.st_mode) or s.st_uid!=os.getuid() or s.st_mode&0o077:raise rt.Deferred('unsafe parked registry')
def save(i,record):
 if not str(i).isdigit():raise ValueError('invalid id')
 root();p=ROOT/(str(i)+'.json');rt.write_lease(p,record)
 fd=os.open(ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)
def read():
 root();records={}
 for name in os.listdir(ROOT):
  if not name.endswith('.json'):continue
  p=ROOT/name
  if not p.stem.isdigit():raise rt.Deferred('invalid parked registry name')
  s=p.lstat()
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_mode&0o077:raise rt.Deferred('unsafe parked registry record')
  r=json.loads(p.read_text())
  if r.get('id')!=p.stem or r.get('phase') not in ('parked','dispatching','dispatched','held','revoked') or not isinstance(r.get('created'),(int,float)) or not math.isfinite(r['created']):raise rt.Deferred('invalid parked record')
  records[p.stem]=r
 if rt.INSTALLED:
  st=INDEX.lstat()
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:
   raise rt.Deferred('unsafe registration index')
  if json.loads(INDEX.read_text())!=registration_index(records):
   raise rt.Deferred('registration history changed; reconcile offline')
 return records
def register(kind,label,disk,floor,cmd):
 if not rt.source_legacy_available():raise rt.Deferred('protected submission with request-id required')
 if kind not in ('review','unit'):raise ValueError('unsupported parked job')
 disk=ad.DEFAULT_DISK[kind] if disk is None else disk
 if floor is None:floor=10 if rt.CONFIG.is_default else max(10,ad.DEFAULT_FLOOR[kind])
 if not cmd or not ad.valid_estimates(kind,disk,floor):raise ValueError('unsupported parked job')
 # Match the existing submitter credential filter; keep argv out of registry.
 if any(re.search(r'(?i)(?:--?(?:api[-_]?key|access[-_]?token|token|password|secret|authorization)(?:=|$)|(?:api[-_]?key|access[-_]?token|token|password|secret|authorization)\s*[:=]|https?://[^/\s]+:[^/\s]+@|\bBearer\s+\S+|\bsk-[A-Za-z0-9_-]{12,})',x) for x in [label,*cmd]):raise ValueError('credential-like argument')
 cwd=pathlib.Path.cwd().resolve()
 if cwd in (pathlib.Path('/'),rt.H):raise ValueError('dedicated cwd required')
 with rt.Gate(wait=30):
  return register_locked(kind,label,disk,floor,cmd,cwd,rt.state(),read())

def write_registration_intent(intent):
 fd=os.open(REGISTRATION,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:
  json.dump(intent,f);f.flush();os.fsync(f.fileno())
  return registration_identity(os.fstat(f.fileno()))

def registration_identity(st):
 return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink)

def rollback_unattempted_registration(intent,owned):
 # This is under the shared start gate and before any native call, never a
 # generic lost-reply recovery. Do not remove a replaced/different intent.
 if registration_identity(REGISTRATION.lstat())!=owned:
  raise rt.Deferred('registration intent changed; reconcile')
 REGISTRATION.unlink()
 try:sync_state()
 except OSError:
  # An unsynced unlink could be reversed by a reboot. Restore the conservative
  # fence now when possible and never touch another file planted at this path.
  try:write_registration_intent(intent)
  except OSError:pass
  raise

def register_locked(kind,label,disk,floor,cmd,cwd,s,records,request_id=None):
 # Caller already holds start gate. Never create another stash on ambiguity.
 rt.ensure_current_config()
 if kind not in ad.DURABLE:raise rt.Deferred("deploy requires direct approval")
 if not ad.valid_estimates(kind,disk,floor):raise rt.Deferred('invalid disk estimate or threshold')
 if not ad.group_ok(s):raise rt.Deferred('group mismatch')
 if request_id is not None:
  existing=request_outcome(request_id,kind,label,disk,floor,cmd,cwd,s,records)
  if existing is not None:return existing
 if sum(r['phase']=='parked' for r in records.values())>=MAX_PARKED:raise rt.Deferred('parked capacity reached; no task registered')
 if rt.exists_strict(REGISTRATION):raise rt.Deferred('uncertain registration; reconcile before retry')
 transport=rt.SOURCE_DELIVERY
 protected=transport is not None and hasattr(transport,'preflight_token') and getattr(transport,'ctx',None) is not None
 if rt.INSTALLED and not protected:raise rt.Deferred('protected submission required')
 token=transport.new_token() if protected else uuid.uuid4().hex
 if protected:transport.preflight_token(token)
 elif transport is not None and hasattr(transport,'legacy_preflight'):transport.legacy_preflight(kind,label,cmd,cwd,token)
 argv=[str(rt.B/'resource-submit'),'v2-run','--class',kind,'--token',token,'--disk-mib',str(disk),'--min-free-gib',str(floor),'--parked','v2',*rt.config_worker_args(),'--',*cmd]
 # Persist intent before the non-idempotent external action. A crash, lost
 # response or failed registry sync leaves the journal to block dispatch.
 intent={'phase':'registering','token':token,'class':kind,'group':ad.GROUP[kind],'created':time.time(),'payload_hash':(rt.SOURCE_DELIVERY.request_hash(kind,label,disk,floor,cmd,cwd) if rt.SOURCE_DELIVERY is not None else hashlib.sha256(json.dumps(argv,separators=(',',':')).encode()).hexdigest()),'request_id':request_id}
 owned=write_registration_intent(intent)
 sync_state()
 try:rt.ensure_current_config()
 except rt.Deferred:
  try:rollback_unattempted_registration(intent,owned)
  except (OSError,rt.Deferred):raise rt.Deferred('registration intent rollback unavailable; reconcile') from None
  raise
 try:
  if rt.SOURCE_DELIVERY is not None:
   i=rt.SOURCE_DELIVERY.add_parked(token,kind,label,disk,floor,cmd,cwd,argv)
  else:
   i=subprocess.check_output([P,'add','-s','-g',ad.GROUP[kind],'-p','-l',label,'-e','--',*argv],env=ENV,text=True,timeout=3).strip()
  if not i.isdigit() or i in records:raise rt.Deferred('ambiguous parked registration')
  t=rt.state()['tasks'][i];rec={'id':i,'version':2,'phase':'parked','authorized':True,'fingerprint':dispatch.fingerprint(t),'token':token,'created':time.time(),'task_created_at':rt.identity(t)}
  if rt.words(t)!=argv or t.get('path')!=str(cwd) or not dispatch.eligible_record(rec,t):raise rt.Deferred('parked identity mismatch')
  if request_id is not None:rec.update(request_id=request_id,request_hash=request_hash(kind,label,disk,floor,cmd,cwd))
  save(i,rec)
  if rt.INSTALLED:
   rt.write_lease(INDEX,registration_index({**records,i:rec}))
   sync_state()
  # Once the record is durable and journal removal succeeds, return the ID.
  # Failure of the final directory sync can only resurrect the hold on reboot;
  # it must not tell a caller to resubmit a committed registration.
  REGISTRATION.unlink()
 except (Exception,KeyboardInterrupt) as e:
  raise rt.Deferred('registration uncertain; do not retry; reconcile journal') from e
 try:sync_state()
 except OSError:pass # durable record already exists; retry same request ID if acknowledgment lost
 return i

def intake_enabled():
 # Deliberate freeze returns ordinary submissions to the old route. Unknown
 # marker state is an error, never an implicit route change.
 return markers.present(AUTO_INTAKE) and not markers.present(FREEZE)

def should_park(kind,disk,floor,cwd,s,records):
 # Preserve low latency for immediately admissible jobs. Older parked work
 # has priority over new review/unit intake, regardless of class.
 if any(r['phase']=='parked' for r in records.values()):return True
 group=ad.GROUP[kind]
 if group in pending_groups(s):return True
 if sum(t.get('group')==group and any(x in t['status'] for x in ('Queued','Running','Paused')) for t in s['tasks'].values())>=s['groups'][group]['parallel_tasks']:return True
 try:ad.evaluate(kind,disk,floor,str(cwd),ad.active_jobs(s,'-1'),ad.snapshot())
 except ad.RetryAdmission:return True
 # A non-retryable storage or identity fault is not an admission decision.
 return False

def request_hash(kind,label,disk,floor,cmd,cwd):
 if rt.SOURCE_DELIVERY is not None:return rt.SOURCE_DELIVERY.request_hash(kind,label,disk,floor,cmd,cwd)
 return hashlib.sha256(json.dumps([kind,label,int(disk),float(floor),list(cmd),str(cwd)],separators=(',',':')).encode()).hexdigest()

def request_outcome(request_id,kind,label,disk,floor,cmd,cwd,s,records):
 if not re.fullmatch(r'[A-Za-z0-9._-]{1,128}',request_id):raise ValueError('invalid request id')
 # Only the legacy raw source compatibility path has this historical filter.
 if rt.SOURCE_DELIVERY is None and not rt.INSTALLED and re.search(r'(?i)^(?:sk-|ghp_|github_pat_|xox[baprs]-|AKIA|ASIA)',request_id):raise ValueError('invalid request id')
 matches=[(i,rec) for i,rec in records.items() if rec.get('request_id')==request_id]
 if not matches:return None
 if len(matches)!=1:raise rt.Deferred('ambiguous request id; reconcile')
 i,rec=matches[0];task=s['tasks'].get(i)
 if rec.get('request_hash')!=request_hash(kind,label,disk,floor,cmd,cwd):raise rt.Deferred('request id reused with different arguments')
 if not task or rec.get('fingerprint')!=dispatch.fingerprint(task):raise rt.Deferred('previous request identity unavailable; do not replay')
 return i

def auto_intake(kind,label,disk,floor,cmd,cwd,s,request_id=None):
 # Idempotent rollout requires a caller-provided stable request ID. Legacy
 # unkeyed submissions retain the direct route until callers are migrated.
 if rt.exists_strict(REGISTRATION):raise rt.Deferred('uncertain registration; reconcile before retry')
 if request_id is None:return None
 records=read()
 for native_id,task in s['tasks'].items():
  words=rt.words(task)
  if (words[:2]==[str(rt.B/'resource-submit'),'v2-run'] and '--' in words
      and '--parked' in words[:words.index('--')] and str(native_id) not in records):
   raise rt.Deferred('missing registration history; reconcile offline')
 existing=request_outcome(request_id,kind,label,disk,floor,cmd,cwd,s,records)
 if existing is not None:return existing
 if not intake_enabled():raise rt.Deferred('keyed intake disabled or frozen; no new registration')
 if journal_exists():raise rt.Deferred('interrupted reconciliation; reconcile before intake')
 # Keyed requests always take the durable path, including idle cases. A
 # separate timer can dispatch promptly; never trade acknowledgement safety
 # for a direct add without an idempotency record.
 return register_locked(kind,label,disk,floor,cmd,cwd,s,records,request_id=request_id)

def worker_authorized(i,t,cmd,kind,token):
 # The worker calls this under the global gate before child launch.
 # Direct manual start of a registered, still-parked job is not authorized.
 rec=read().get(str(i));words=rt.words(t)
 opts=words[:words.index('--')] if '--' in words else []
 if opts.count('--parked')!=1 or opts[opts.index('--parked')+1:opts.index('--parked')+2]!=['v2']:raise rt.Deferred('registered parked marker missing or changed')
 if not rec or rec.get('version')!=2 or rec.get('phase') not in ('dispatching','dispatched') or rec.get('authorized') is not True or rec.get('token')!=token or rec.get('fingerprint')!=dispatch.fingerprint(t):
  raise rt.Deferred('parked authorization unavailable or changed')
 info=ad.task_info(t)
 if not info or info[:2]!=(kind,token) or '--' not in words or words[words.index('--')+1:]!=cmd:
  raise rt.Deferred('parked payload identity mismatch')
 return True

def registered(i,token,created_at=None):
 # Check both numeric ID + token; a reused numeric ID with a different token
 # is not adopted. A registered token cannot bypass authorization by editing argv.
 try:ROOT.lstat()
 except FileNotFoundError:return False
 return any(r.get('token')==token or (str(i)==rid and (not r.get('task_created_at') or r.get('task_created_at')==created_at)) for rid,r in read().items())

class TickExpired(Exception):pass

@contextlib.contextmanager
def tick_budget(seconds=8):
 def expired(*_):raise TickExpired('dispatch tick budget exhausted')
 old=signal.signal(signal.SIGALRM,expired);signal.setitimer(signal.ITIMER_REAL,seconds)
 try:yield
 finally:signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,old)

def reconcile(s,records):
 for i,r in records.items():
  if r['phase']!='parked':continue
  task=s['tasks'].get(i)
  state=dispatch.record_state(r,task) if task else 'changed'
  if state=='changed':
   r['phase']='held';r['reason']='identity or stash changed';save(i,r);continue
  token=r.get('token','')
  if not re.fullmatch('[0-9a-f]{32}',token):raise rt.Deferred('invalid parked token')
  if rt.exists_strict(rt.S/'resource-waiting'/(token+'.json')) or rt.exists_strict(rt.lease_path('v2-'+token)):
   r['phase']='held';r['reason']='previous execution evidence';save(i,r)

def sync_state():
 fd=os.open(rt.S,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 try:os.fsync(fd)
 finally:os.close(fd)

def journal_exists():
 try:JOURNAL.lstat();return True
 except FileNotFoundError:return False

def reconciled_snapshot(records):
 # Intent is durable before observing potentially changed queue state.
 # On any timeout, crash or write failure leave it in place. No auto-clear.
 if journal_exists():raise rt.Deferred('interrupted reconciliation; manual review required')
 fd=os.open(JOURNAL,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:
  json.dump({'phase':'reconciling','ids':[i for i,r in records.items() if r['phase']=='parked'],'time':time.time()},f);f.flush();os.fsync(f.fileno())
 sync_state()
 s=rt.state();reconcile(s,records)
 JOURNAL.unlink();sync_state()
 return s

def tick(report=lambda reason:None):
 def none(reason):
  report(reason);return None
 with rt.lock(rt.S/'resource-park-controller.lock'),tick_budget():
  # Avoid a native snapshot or start-gate acquisition on idle, lease-free
  # ticks. An orphan may remain even when there is no parked work to dispatch.
  if markers.present(FREEZE):return none("frozen")
  if rt.exists_strict(REGISTRATION):raise rt.Deferred('uncertain registration; manual review required')
  if journal_exists():raise rt.Deferred('interrupted reconciliation; manual review required')
  records=read()
  if not any(r['phase']=='parked' for r in records.values()) and not rt.lease_names(v2_only=True):return none("idle")
  with rt.Gate(wait=1) as gate:
   rt.ensure_current_config()
   if markers.present(FREEZE):return none("frozen")
   if rt.exists_strict(REGISTRATION):raise rt.Deferred('uncertain registration; manual review required')
   if journal_exists():raise rt.Deferred('interrupted reconciliation; manual review required')
   records=read()
   parked=sum(r['phase']=='parked' for r in records.values())
   if parked>MAX_PARKED:raise rt.Deferred('pilot parked capacity exceeded')
   # Recovery/archive is a separate mutation authority, not read-only
   # dispatch inspection. Keep its independent custody observations fresh.
   recovery.recover_locked()
   # With no registered work, do not reconcile the registry or enqueue a
   # native task. Recovery remains the same bounded, cooperative check.
   if not parked:return none("idle")
   scope=getattr(rt.SOURCE_DELIVERY,'dispatch_read_scope',None)
   with scope(gate) if scope is not None else contextlib.nullcontext():
    s=reconciled_snapshot(records)
    eligible=[i for i,r in records.items() if i in s['tasks'] and dispatch.eligible_record(r,s['tasks'][i])]
    if not eligible:return none("no-authorized-candidate")
    blocked=pending_groups(s)
    if all(s['tasks'][i].get('group') in blocked for i in eligible):return none("resource-postpone")
    active=ad.active_jobs(s,'-1')
    def enqueue(i):
     if rt.SOURCE_DELIVERY is not None:return rt.SOURCE_DELIVERY.enqueue_parked(i)
     subprocess.run([P,'enqueue',i],check=True,env=ENV,timeout=3,capture_output=True)
    def refresh():
     fresh=reconciled_snapshot(records)
     return fresh
    sample=ad.snapshot()
    return dispatch.dispatch_once(s,records,active,sample,save,enqueue,refresh=refresh,blocked_groups=blocked,refresh_blocked=pending_groups,recheck=lambda fresh:dispatch.choose(fresh,records,ad.active_jobs(fresh,'-1'),ad.snapshot(),pending_groups(fresh),report=report),fence=rt.ensure_current_config,report=report)

def pending_groups(s):
 # Ordinary waiting wrappers reserve their own class, not every class.
 # A pending exclusive workload gets drain priority; unclassified work
 # remains a global hold. Running leased work is evaluated by admission.
 blocked=set();all_groups=set(ad.CAP)
 for t in s['tasks'].values():
  status=t['status'];info=ad.task_info(t)
  if 'Queued' not in status and 'Running' not in status and 'Paused' not in status:continue
  if not info or 'Paused' in status:return all_groups
  if 'Running' in status and rt.exists_strict(rt.lease_path('v2-'+info[1])):continue
  if info[0] in ad.EXCLUSIVE or '--parked' in rt.words(t)[:rt.words(t).index('--')]:return all_groups
  blocked.add(t['group'])
 return blocked

def pending(s):return bool(pending_groups(s))

def main():
 import argparse
 class FixedParser(argparse.ArgumentParser):
  def error(self,message):
   if rt.INSTALLED:raise rt.Deferred('invalid protected arguments')
   return super().error(message)
 ap=FixedParser();sp=ap.add_subparsers(dest='action',required=True);sp.add_parser('tick');sp.add_parser('service-tick');sp.add_parser('status');sp.add_parser('freeze');q=sp.add_parser('revoke');q.add_argument('id');p=sp.add_parser('park');p.add_argument('kind',choices=['unit','review']);p.add_argument('--label',required=True);p.add_argument('--disk-mib',type=int,default=None);p.add_argument('--min-free-gib',type=float);argv=sys.argv[1:];i=argv.index('--') if '--' in argv else len(argv);a=ap.parse_args(argv[:i]);cmd=argv[i+1:]
 # Deny-only controls remain available while custody is locked or
 # unavailable. No observation/release authorization is granted here.
 if a.action not in ('freeze','revoke'):
  try:rt.activate_protected_fixture_observer()
  except rt.Deferred:
   if a.action=='service-tick':print('DISPATCH HOLD authority',file=sys.stderr,flush=True)
   raise
 if a.action=='park':print(register(a.kind,a.label,a.disk_mib,a.min_free_gib,cmd))
 elif a.action=='tick':print('dispatch',tick())
 elif a.action=='service-tick':
  reason=[]
  def diagnostic(category):
   # Fixed categories only, never exception text, native args, or key data.
   try:partial=journal_exists()
   except OSError:partial=True
   print('DISPATCH '+category+(' partial-reconciliation' if partial else ''),file=sys.stderr,flush=True)
  try:
   i=tick(reason.append)
   if i is not None:print('DISPATCH '+i,flush=True)
   else:diagnostic('WAIT '+(reason[-1] if reason else 'idle'))
  except rt.LockBusy:diagnostic('WAIT lock-busy')
  except ad.RetryAdmission:diagnostic('WAIT resource-postpone')
  except TickExpired:diagnostic('HOLD tick-budget')
  except (OSError,subprocess.SubprocessError):diagnostic('HOLD io')
  except (rt.Deferred,RuntimeError,ValueError,TypeError,KeyError,AttributeError):diagnostic('HOLD authority')
 elif a.action=='revoke':
  with rt.Gate(wait=30):
   records=read();r=records[a.id]
   if r['phase']!='parked':raise rt.Deferred('only an undispatched registration can be revoked')
   save(a.id,{**r,'phase':'revoked','authorized':False})
  print('Automation authorization revoked; queue unchanged')
 elif a.action=='freeze':
  try:
   with rt.Gate(wait=30):
    markers.ensure_frozen(FREEZE, 'frozen\n')
  except rt.Deferred as exc:
   raise SystemExit(rt.refuse(exc)) from None
  print('Parked dispatch frozen; existing jobs untouched')
 else:
  with rt.Gate(wait=10):
   s=rt.state();print(json.dumps([{'id':i,'phase':r['phase'],'age_seconds':round(time.time()-r['created']),'request_id':r.get('request_id'),'queue_state':list(s['tasks'].get(i,{}).get('status',{}))} for i,r in read().items()]))
if __name__=='__main__':
 try:main()
 except rt.Deferred as exc:raise SystemExit(rt.refuse(exc)) from None
 except (OSError,ValueError,KeyError,subprocess.SubprocessError):raise SystemExit(rt.refuse('parked operation unavailable')) from None
