"""Explicit pilot intake and one-shot dispatcher for cooperative Pueue jobs.
No restart command, no queue reset, no automatically adopted manual stashes.
"""
import os,json,stat,pathlib,subprocess,uuid,time,sys,math,re,hashlib,signal,contextlib,threading,datetime,base64
import resource_runtime as rt, resource_admission as ad, resource_dispatch as dispatch
import resource_markers as markers
import resource_recovery as recovery
AUTO_INTAKE=rt.S/'resource-auto-intake-enabled'; MAX_PARKED=32
REGISTRATION=rt.S/'resource-park-registration.json'
ROOT=rt.S/'resource-parked'; JOURNAL=rt.S/'resource-park-reconcile.json'; FREEZE=rt.S/'resource-park-dispatch-frozen'; P=rt.P
ENV={k:v for k,v in os.environ.items() if k in ('HOME','USER','LOGNAME','PATH','SHELL','TMPDIR','LANG','LC_ALL','LC_CTYPE','TERM')}
INDEX=rt.S/'resource-registration-index.json'
# Match the existing install/legacy migration index budget. A larger already
# accepted history is readable only against its exact validated registry.
REGISTRATION_INDEX_LIMIT=4*1024*1024
_INDEX_ID=re.compile(r'(?:0|[1-9][0-9]{0,19})',re.ASCII)
_INDEX_TOKEN=re.compile(r'[0-9a-f]{32}',re.ASCII)
_INDEX_HASH=re.compile(r'[0-9a-f]{64}',re.ASCII)
_INDEX_REQUEST=re.compile(r'[A-Za-z0-9._-]{1,128}',re.ASCII)
# CPython JSON's longest finite binary64 spelling (incl. sign and exponent).
_MAX_CREATED_JSON_BYTES=24
def registration_index(records):
 # Phase changes must not erase an accepted identity.
 return {i:[r.get(k) for k in ('token','fingerprint','request_id','request_hash','created')] for i,r in records.items()}

def _index_matches(pattern,value):
 return type(value) is str and pattern.fullmatch(value) is not None

def _validate_index(index):
 # Validate before deriving a historical read bound. No arbitrary extension
 # from the index's own untrusted file size, and no numeric bool equivalence.
 if type(index) is not dict:raise rt.Deferred('invalid registration index')
 for ident,entry in index.items():
  if (not _index_matches(_INDEX_ID,ident) or type(entry) is not list or len(entry)!=5
      or not _index_matches(_INDEX_TOKEN,entry[0]) or not _index_matches(_INDEX_HASH,entry[1])
      or not ((entry[2] is None and entry[3] is None) or
              (_index_matches(_INDEX_REQUEST,entry[2]) and _index_matches(_INDEX_HASH,entry[3])))
      or type(entry[4]) not in (int,float) or entry[4]<=0):
   raise rt.Deferred('invalid registration index entry')
  try:finite=math.isfinite(entry[4])
  except OverflowError:finite=False
  if not finite:raise rt.Deferred('invalid registration index creation')
 return index

def _index_size(index):
 # Same JSON encoder/default spacing as rt.write_lease; ordering does not
 # affect byte length. Validated text fields consist entirely of ASCII.
 return len(json.dumps(index,ensure_ascii=True,allow_nan=False).encode('ascii'))

def _exact_index(a,b):
 return a==b and all(type(a[i][4]) is type(b[i][4]) for i in b)

def _read_index(expected,*,recovery=False):
 from resource_package import private_file,strict_json
 # Never use the observed file's length as authority. Only previously
 # validated registry entries can extend the finite read budget, including
 # during recovery when the published index may omit the candidate record.
 limit=REGISTRATION_INDEX_LIMIT
 if INDEX.lstat().st_size>limit:limit=max(limit,_index_size(expected))
 try:
  return _validate_index(strict_json(private_file(INDEX,limit,mode=0o600 if recovery else None)))
 except (OSError,ValueError,TypeError,RecursionError):
  raise rt.Deferred('registration index unavailable') from None

def _check_index_capacity(records,request_id,*,count=1):
 index=_validate_index(registration_index(records))
 if request_id is not None and not _index_matches(_INDEX_REQUEST,request_id):
  raise rt.Deferred('invalid registration request identity')
 # Independent member contribution, not a fake key inserted into the old
 # dict (a collision could hide the size increment). A native ID has at most
 # 20 ASCII digits; the actual request ID length is already known.
 # -1.7976931348623157e+308 is the conservative finite float example.
 maximum={'9'*20:['f'*32,'f'*64,request_id,'f'*64 if request_id is not None else None,
                  -1.7976931348623157e+308]}
 member=_index_size(maximum)-2
 # The example occupies 24 bytes on CPython; do not rely on a shorter
 # implementation spelling if the encoder changes.
 member+=max(0,_MAX_CREATED_JSON_BYTES-len(json.dumps(maximum['9'*20][4])))
 if count<1 or _index_size(index)+count*(member+2)-(0 if index else 2)>REGISTRATION_INDEX_LIMIT:
  raise rt.Deferred('registration index capacity reached; no task registered')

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
def _read_records(private=None):
 root();records={}
 for name in os.listdir(ROOT):
  if not name.endswith('.json'):continue
  p=ROOT/name
  if not p.stem.isdigit():raise rt.Deferred('invalid parked registry name')
  s=p.lstat()
  if not stat.S_ISREG(s.st_mode) or s.st_uid!=os.getuid() or s.st_nlink!=1 or s.st_mode&0o077:raise rt.Deferred('unsafe parked registry record')
  if private is not None:r=private(p)
  elif rt.INSTALLED:
   from resource_package import strict_json
   try:r=strict_json(p.read_text())
   except (ValueError,TypeError,RecursionError):raise rt.Deferred('invalid parked record') from None
  else:r=json.loads(p.read_text())
  if type(r) is not dict or r.get('id')!=p.stem or r.get('phase') not in ('parked','dispatching','dispatched','held','revoked') or not isinstance(r.get('created'),(int,float)):raise rt.Deferred('invalid parked record')
  try:finite=math.isfinite(r['created'])
  except OverflowError:finite=False
  if not finite:raise rt.Deferred('invalid parked record')
  records[p.stem]=r
 return records
def read():
 records=_read_records()
 if rt.INSTALLED:
  expected=_validate_index(registration_index(records))
  if not _exact_index(_read_index(expected),expected):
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

def _reserved_stashes(records):
 # Both phases can still occupy a native stash. A dispatching record does
 # not free capacity until its enqueue acknowledgement has committed.
 return {i:r for i,r in records.items() if r['phase'] in ('parked','dispatching')}

def _require_no_dispatch_owner(records):
 if any(r['phase']=='dispatching' for r in records.values()):
  raise rt.Deferred('dispatch recovery required before registration')

def register_locked(kind,label,disk,floor,cmd,cwd,s,records,request_id=None,*,claim=None,gate=None,deadline=None):
 # Caller already holds start gate. Never create another stash on ambiguity.
 rt.ensure_current_config()
 if kind not in ad.DURABLE:raise rt.Deferred("deploy requires direct approval")
 if not ad.valid_estimates(kind,disk,floor):raise rt.Deferred('invalid disk estimate or threshold')
 if not ad.group_ok(s):raise rt.Deferred('group mismatch')
 if request_id is not None:
  existing=request_outcome(request_id,kind,label,disk,floor,cmd,cwd,s,records)
  if existing is not None:return existing
 if len(_reserved_stashes(records))>=MAX_PARKED:raise rt.Deferred('parked capacity reached; no task registered')
 if rt.exists_strict(REGISTRATION) or journal_exists():raise rt.Deferred('uncertain registration; reconcile before retry')
 if rt.INSTALLED:_require_no_dispatch_owner(records)
 transport=rt.SOURCE_DELIVERY
 protected=transport is not None and hasattr(transport,'preflight_token') and getattr(transport,'ctx',None) is not None
 if rt.INSTALLED and not protected:raise rt.Deferred('protected submission required')
 if rt.INSTALLED:_check_index_capacity(records,request_id)
 token=claim.token if claim is not None else transport.new_token() if protected else uuid.uuid4().hex
 if protected:
  transport.preflight_token(token)
  if getattr(transport,'history_runtime',None) is not None:
   transport.history_runtime.check_pending_order(records,time.time())
   if claim is not None or not getattr(transport,'durable_ack',False):
    transport.history_preflight_capacity(token)
 elif transport is not None and hasattr(transport,'legacy_preflight'):transport.legacy_preflight(kind,label,cmd,cwd,token)
 argv=[str(rt.B/'resource-submit'),'v2-run','--class',kind,'--token',token,'--disk-mib',str(disk),'--min-free-gib',str(floor),'--parked','v2',*rt.config_worker_args(),'--',*cmd]
 stage=getattr(transport,'intake_stage',None) if protected else None
 if stage is not None:stage('registration-journal')
 # Persist intent before the non-idempotent external action. A crash, lost
 # response or failed registry sync leaves the journal to block dispatch.
 intent={'phase':'registering','token':token,'class':kind,'group':ad.GROUP[kind],'created':time.time(),'payload_hash':(rt.SOURCE_DELIVERY.request_hash(kind,label,disk,floor,cmd,cwd) if rt.SOURCE_DELIVERY is not None else hashlib.sha256(json.dumps(argv,separators=(',',':')).encode()).hexdigest()),'request_id':request_id}
 if protected and getattr(transport,'history_runtime',None) is not None:
  transport.history_runtime.check_pending_order(records,intent['created'])
  transport.require_commit_budget()
 if claim is not None:
  import resource_intake
  if claim.phase!='ACCEPTED' or claim.context!=transport.ctx or claim.payload!=transport.payload:
   raise rt.Deferred('pending identity changed')
  if deadline-time.monotonic()<3:raise rt.Deferred('insufficient tick budget')
 elif protected and getattr(transport,'durable_ack',False):
  import resource_intake
  resource_intake.accept(transport,transport._intake_observation[0],token)
  return resource_intake.PENDING
 if rt.INSTALLED:
  _require_no_dispatch_owner(read())
  if protected and getattr(transport,'history_runtime',None) is not None:
   transport.require_commit_budget()
  if claim is not None and deadline-time.monotonic()<3:raise rt.Deferred('insufficient tick budget')
 owned=write_registration_intent(intent)
 sync_state()
 try:
  rt.ensure_current_config()
  if claim is not None and deadline-time.monotonic()<3:raise rt.Deferred('insufficient tick budget')
 except rt.Deferred:
  try:rollback_unattempted_registration(intent,owned)
  except (OSError,rt.Deferred):raise rt.Deferred('registration intent rollback unavailable; reconcile') from None
  raise
 try:
  if rt.SOURCE_DELIVERY is not None:
   i=rt.SOURCE_DELIVERY.add_parked(token,kind,label,disk,floor,cmd,cwd,argv)
  else:
   i=subprocess.check_output([P,'add','-s','-g',ad.GROUP[kind],'-p','-l',label,'-e','--',*argv],env=ENV,text=True,timeout=3).strip()
  if not i.isdigit() or i in records or (rt.INSTALLED and not _index_matches(_INDEX_ID,i)):raise rt.Deferred('ambiguous parked registration')
  if stage is not None:stage('post-bind-snapshot')
  capture=transport.capture_parked_intake(i,token,intent,owned) if protected else None
  if capture is None:
   t=rt.state()['tasks'][i];digest=dispatch.fingerprint(t)
   fingerprint=None
  else:
   t,digest,contract=capture
   def fingerprint(row):
    if row is not t:raise rt.Deferred('parked identity mismatch')
    return digest
  rec={'id':i,'version':2,'phase':'parked','authorized':True,'fingerprint':digest,'token':token,'created':time.time(),'task_created_at':rt.identity(t)}
  if rt.words(t)!=argv or t.get('path')!=str(cwd) or not dispatch.eligible_record(rec,t,digest=fingerprint):raise rt.Deferred('parked identity mismatch')
  if request_id is not None:rec.update(request_id=request_id,request_hash=(request_hash(kind,label,disk,floor,cmd,cwd) if capture is None else contract))
  if rt.INSTALLED:
   index=_validate_index(registration_index({**records,i:rec}))
   # If this contradicts the proven prospective bound, never publish a
   # record/index or retire the journal after an ambiguous external add.
   if _index_size(index)>REGISTRATION_INDEX_LIMIT:
    raise rt.Deferred('registration index size exceeds reserved capacity')
  if protected and getattr(transport,'history_runtime',None) is not None:
   transport.history_runtime.check_pending_order(records,rec['created'])
  if stage is not None:stage('registry-commit')
  save(i,rec)
  if rt.INSTALLED:
   if stage is not None:stage('index-commit')
   rt.write_lease(INDEX,index)
   sync_state()
  if protected:
   if stage is not None:stage('commit-confirmation')
   transport.confirm_parked_commit(i,rec,t)
  # Once the record is durable and journal removal succeeds, return the ID.
  # Failure of the final directory sync can only resurrect the hold on reboot;
  # it must not tell a caller to resubmit a committed registration.
  if stage is not None:stage('journal-retire')
  REGISTRATION.unlink()
 except (Exception,KeyboardInterrupt) as e:
  raise rt.Deferred('registration uncertain; do not retry; reconcile journal') from e
 try:sync_state()
 except OSError:pass # durable record already exists; retry same request ID if acknowledgment lost
 return i

def _registration_recovery_available(request_id):
 return rt.INSTALLED and rt.SOURCE_DELIVERY is not None and isinstance(request_id,str) and _INDEX_REQUEST.fullmatch(request_id)

def reconcile_registration(request_id):
 # Explicit operator action, not an automatic recovery or a second submit.
 if not _registration_recovery_available(request_id):
  raise rt.Deferred('protected registration recovery unavailable')
 try:
  with rt.Gate(wait=30) as gate,tick_budget(seconds=15):
   return _reconcile_registration_locked(request_id,gate)
 except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError,TickExpired,subprocess.SubprocessError):
  # Do not surface raw native rows, payloads or exceptions.
  raise rt.Deferred('protected registration recovery held') from None

def _reconcile_registration_locked(request_id,gate,*,closed=None):
 # Recovery can only record an already sealed, bound, never-released stash.
 # The installed compatible child verifies its borrowed gate and extra
 # authority before calling this helper. Never reacquire or unlock that OFD.
 from resource_payload import _strict_json
 from resource_delivery import _dispatch_digest
 transport=rt.SOURCE_DELIVERY
 if (not _registration_recovery_available(request_id) or gate.fd is None
     or (closed and (getattr(transport,'history_runtime',None) is not None or transport.ctx is not None
                     or transport.payload is not None))):
  raise rt.Deferred('protected registration recovery unavailable')
 def fence():
  if closed:
   closed.check()
   rt.check_emergency()
   if rt.lease_names():raise rt.Deferred('closed recovery lease changed')
 def read_native():
  return closed.raw() if closed else transport.raw()
 fence()
 rt.ensure_current_config()
 if journal_exists():raise rt.Deferred('interrupted reconciliation')
 rt.check_emergency()
 def private(path,limit=1024*1024):
  return _strict_json(transport.endpoint.private(path,limit))
 owned=registration_identity(REGISTRATION.lstat())
 def intent_bytes():
  data=transport.endpoint.private(REGISTRATION,4096)
  if closed and hashlib.sha256(data).hexdigest()!=closed.journal_sha256:
   raise rt.Deferred('registration intent changed')
  return data
 intent=_strict_json(intent_bytes())
 expected={'phase','token','class','group','created','payload_hash','request_id'}
 if (type(intent) is not dict or set(intent)!=expected or intent['phase']!='registering'
     or not isinstance(intent['token'],str) or not re.fullmatch('[0-9a-f]{32}',intent['token'])
     or intent['class'] not in ad.DURABLE or intent['group']!=ad.GROUP[intent['class']]
     or type(intent['created']) not in (int,float) or not math.isfinite(intent['created'])
     or intent['created']<=0 or intent['created']>time.time()
     or any(type(intent[k]) is not str or not re.fullmatch('[0-9a-f]{64}',intent[k])
            for k in ('payload_hash','request_id'))):
  raise rt.Deferred('invalid registration intent')
 records=_read_records(private)
 expected_index=_validate_index(registration_index(records))
 index=_read_index(expected_index,recovery=True)
 with transport.dispatch_read_scope(gate):
  i,rec,raw=transport.registration_recovery_proof(intent,request_id,records)
  if closed and (i!=closed.task or i in records
                 or _dispatch_digest(raw)!=closed.target_digest):
   raise rt.Deferred('closed recovery task changed')
  # Only the candidate's own write may be missing from the index.
  # An index-only entry implies record loss, not a possible write order.
  # Never repair an unrelated index discrepancy or replace any record.
  previous=records.get(i)
  if previous is not None:
   if (set(previous)!=set(rec) or any(type(previous[k]) is not type(rec[k]) or previous[k]!=rec[k]
                   for k in rec if k!='created')
        or type(previous['created']) not in (int,float) or not math.isfinite(previous['created'])
        or not intent['created']<=previous['created']<=time.time()):
    raise rt.Deferred('registration record changed')
   rec=previous
  others={k:v for k,v in records.items() if k!=i}
  candidate={**others,i:rec}
  def exact(a,b):return json.dumps(a,sort_keys=True,allow_nan=False)==json.dumps(b,sort_keys=True,allow_nan=False)
  previous_index=_validate_index(registration_index(others))
  candidate_index=_validate_index(registration_index(candidate))
  if (not _exact_index(index,previous_index) and
      (previous is None or not _exact_index(index,candidate_index))):
   raise rt.Deferred('registration index changed')
  if sum(r['phase']=='parked' for r in others.values())>=MAX_PARKED:
   raise rt.Deferred('parked capacity reached')
  transport._reconfirm_dispatch()
  def unchanged():
   fence()
   rt.ensure_current_config()
   fresh=read_native()
   if (registration_identity(REGISTRATION.lstat())!=owned or _strict_json(intent_bytes())!=intent
       or (closed and _dispatch_digest(fresh)!=closed.native_digest)
       or fresh['tasks'].get(i)!=raw or journal_exists()
       or transport.token_inventory(fresh).get(intent['token'])!=[(i,rec['task_created_at'],True)]):
    raise rt.Deferred('registration recovery evidence changed')
   rt.check_emergency()
   transport.assert_unreleased_registration(intent['token'])
  unchanged()
  if previous is None:
   fence()
   save(i,rec)
  # Existing record may reflect an interrupted directory fsync.
  rt.sync_directory(ROOT)
  if not _exact_index(index,candidate_index):
   if closed:
    unchanged()
    if not exact(_read_records(private),candidate) or not _exact_index(_read_index(expected_index,recovery=True),index):
     raise rt.Deferred('closed recovery registry changed')
    fence()
   rt.write_lease(INDEX,candidate_index)
  sync_state()
  if not exact(_read_records(private),candidate) or not _exact_index(_read_index(candidate_index,recovery=True),candidate_index):
   raise rt.Deferred('registration recovery verification failed')
  transport._reconfirm_dispatch()
  unchanged()
  # Only now can the existing dispatcher observe a normal parked record.
  fence()
  REGISTRATION.unlink()
  if closed:
   sync_state()
   fence()
   if (markers.present(REGISTRATION) or _dispatch_digest(read_native())!=closed.native_digest
       or not exact(_read_records(private),candidate)
       or not _exact_index(_read_index(candidate_index,recovery=True),candidate_index)):
    raise rt.Deferred('closed recovery verification failed')
   transport.assert_unreleased_registration(intent['token'])
  else:
   try:sync_state()
   except OSError:pass # durable registry/index, possible reboot re-fence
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

# Protected dispatch uses two independent full reads, then only target and
# authority witnesses. The existing eight-second alarm remains authoritative.
DISPATCH_SECONDS=8
DISPATCH_COMMIT_RESERVE=2

def _exact_dispatch(value):
 return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)

def dispatch_lock_pin(gate,controller):
 def lock_identity(path,fd):
  if type(fd) is not int:raise rt.Deferred('dispatch lock unavailable')
  st=os.fstat(fd);pin=registration_identity(st)
  if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1
      or st.st_mode&0o077 or registration_identity(path.lstat())!=pin):
   raise rt.Deferred('dispatch lock changed')
  return pin
 return (id(gate),gate.fd,controller,lock_identity(rt.START,gate.fd),
         lock_identity(rt.S/'resource-park-controller.lock',controller))

def _dispatch_witness(*,leases=True):
 # Privately pin the registry filenames, inodes and contents by metadata,
 # plus the immutable index and lease inventory. The canonical record read
 # below also checks every record and the exact accepted identity index.
 def file(path):
  st=path.lstat()
  if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:
   raise rt.Deferred('dispatch registry witness unavailable')
  return (*registration_identity(st),st.st_size,st.st_mtime_ns,st.st_ctime_ns)
 root()
 directory=registration_identity(ROOT.lstat())
 names=tuple(sorted((name,file(ROOT/name)) for name in os.listdir(ROOT)))
 if registration_identity(ROOT.lstat())!=directory:raise rt.Deferred('dispatch registry changed')
 try:index=file(INDEX)
 except FileNotFoundError:
  if rt.INSTALLED:raise
  index=None
 lease_pin=tuple(sorted((name,file(rt.S/name)) for name in rt.lease_names())) if leases else None
 return directory,names,index,lease_pin

def _dispatch_registry(expected=None,*,leases=True):
 first=_dispatch_witness(leases=leases)
 current=read()
 if _dispatch_witness(leases=leases)!=first or expected is not None and _exact_dispatch(current)!=_exact_dispatch(expected):
  raise rt.Deferred('dispatch registry changed')
 return current,first

def _dispatch_fence():
 rt.ensure_current_config();rt.check_emergency()
 if markers.present(FREEZE) or rt.exists_strict(REGISTRATION) or journal_exists():
  raise rt.Deferred('dispatch authority changed')

def _phase_witness(previous,current,ident):
 # The target file can be atomically replaced; all other entries, index
 # and lease authority must stay exact. Never infer commit from a path.
 name=ident+'.json'
 def without(pin):
  if sum(entry[0]==name for entry in pin[1])!=1:raise rt.Deferred('dispatch target missing')
  return (pin[0],tuple(entry for entry in pin[1] if entry[0]!=name),*pin[2:])
 if without(previous)!=without(current):raise rt.Deferred('dispatch registry phase drift')

def _held_plan(s,records,digest):
 changes={}
 for ident,record in records.items():
  if record['phase']!='parked':continue
  task=s['tasks'].get(ident)
  state=dispatch.record_state(record,task,digest=digest) if task else 'changed'
  if state=='changed':
   changes[ident]={**record,'phase':'held','reason':'identity or stash changed'};continue
  token=record.get('token','')
  if not re.fullmatch('[0-9a-f]{32}',token):raise rt.Deferred('invalid parked token')
  if rt.exists_strict(rt.S/'resource-waiting'/(token+'.json')) or rt.exists_strict(rt.lease_path('v2-'+token)):
   changes[ident]={**record,'phase':'held','reason':'previous execution evidence'}
 return changes

def _persist_held_plan(records,pin,changes):
 # No read-only custody view survives this mutation. Retain the existing
 # durable reconciliation journal contract only when writing held records.
 _dispatch_fence()
 if _dispatch_registry(records)[1]!=pin:raise rt.Deferred('dispatch registry changed')
 fd=os.open(JOURNAL,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:
  json.dump({'phase':'reconciling','ids':[i for i,r in records.items() if r['phase']=='parked'],'time':time.time()},f)
  f.flush();os.fsync(f.fileno())
 sync_state()
 for ident,record in changes.items():save(ident,record)
 if _exact_dispatch(read())!=_exact_dispatch({**records,**changes}):raise rt.Deferred('dispatch reconciliation changed')
 JOURNAL.unlink();sync_state()

def _private_registration_witness(path,limit):
 from resource_package import private_file,strict_json
 pin=rt.observation_identity(path.lstat())
 raw=private_file(path,limit,mode=0o600)
 if rt.observation_identity(path.lstat())!=pin:raise rt.Deferred('registration evidence changed')
 return strict_json(raw),raw,pin

def _validate_registration_intent(intent):
 now=time.time()
 if (type(intent) is not dict or set(intent)!={'phase','token','class','group','created','payload_hash','request_id'}
     or intent['phase']!='registering' or not _index_matches(_INDEX_TOKEN,intent['token'])
     or type(intent['class']) is not str or intent['class'] not in ad.DURABLE
     or intent['group']!=ad.GROUP[intent['class']]
     or type(intent['created']) not in (int,float) or not 0<intent['created']<=now
     or not all(_index_matches(_INDEX_HASH,intent[k]) for k in ('payload_hash','request_id'))):
  raise rt.Deferred('invalid registration intent')
 return intent

def _registration_witness(transport=None):
 intent,raw,pin=_private_registration_witness(REGISTRATION,4096)
 return _validate_registration_intent(intent),raw,pin

_RETIRING='retiring-registration-v1'
def _retirement_digest(value):
 return hashlib.sha256(_exact_dispatch(value).encode('ascii')).hexdigest()

def _retirement_marker(witness=None):
 value,raw,pin=_private_registration_witness(JOURNAL,8192) if witness is None else witness
 if (type(value) is not dict or set(value)!={'phase','intent','journal_bytes','journal_sha256','id','birth','record','registry','index','configuration'}
     or value['phase']!=_RETIRING or not _index_matches(_INDEX_ID,value['id'])
     or type(value['birth']) is not str or not 0<len(value['birth'])<=128
     or not all(_index_matches(_INDEX_HASH,value[k]) for k in ('journal_sha256','record','registry','index','configuration'))):
  raise rt.Deferred('invalid retirement marker')
 _validate_registration_intent(value['intent'])
 from resource_package import strict_json
 if type(value['journal_bytes']) is not str or len(value['journal_bytes'])>5464:
  raise rt.Deferred('invalid retirement marker journal')
 original=base64.b64decode(value['journal_bytes'],validate=True)
 if (len(original)>4096 or base64.b64encode(original).decode('ascii')!=value['journal_bytes']
     or hashlib.sha256(original).hexdigest()!=value['journal_sha256']
     or _exact_dispatch(_validate_registration_intent(strict_json(original)))!=_exact_dispatch(value['intent'])):
  raise rt.Deferred('retirement marker journal changed')
 return value,raw,pin

def _retirement_value(transport,intent,original,ident,record,records):
 return {'phase':_RETIRING,'intent':intent,'journal_bytes':base64.b64encode(original).decode('ascii'),
         'journal_sha256':hashlib.sha256(original).hexdigest(),'id':ident,
         'birth':record['task_created_at'],'record':_retirement_digest(record),
         'registry':_retirement_digest(records),'index':_retirement_digest(registration_index(records)),
         'configuration':_retirement_digest([rt.CONFIG.identity_digest,transport.policy_digest(),
                                             transport.endpoint.queue,transport.endpoint.config_digest,
                                             transport.scope.record()])}

def _registration_recovery_fence(*,retiring=False):
 # No unrelated lease recovery, dispatch intent or ordinary reconciliation.
 rt.ensure_current_config();rt.check_emergency()
 if not rt.INSTALLED or markers.present(FREEZE) or journal_exists()!=retiring or rt.lease_names():
  raise rt.Deferred('registration recovery authority held')

def _committed_registration_record(intent,records):
 if any(r['phase']=='dispatching' for r in records.values()):raise rt.Deferred('registration recovery authority held')
 matches=[(i,r) for i,r in records.items() if r.get('token')==intent['token'] or r.get('request_id')==intent['request_id']]
 if len(matches)!=1:raise rt.Deferred('registration record not uniquely committed')
 i,record=matches[0]
 if (record.get('phase')!='parked' or record.get('token')!=intent['token']
     or record.get('request_id')!=intent['request_id'] or record.get('request_hash')!=intent['payload_hash']
     or type(record.get('created')) not in (int,float) or not intent['created']<=record['created']<=time.time()):
  raise rt.Deferred('registration record not committed')
 return i,record

def _committed_registration_context(intent,record,bound):
 ctx=bound.context
 birth=datetime.datetime.fromisoformat(bound.native.created_at).timestamp()
 if (ctx.route!='park' or ctx.kind!=intent['class'] or ctx.native_group!=intent['group']
     or ctx.request_alias!=intent['request_id'] or bound.token!=intent['token']
     or not intent['created']<=birth<=time.time()
     or not ((type(record['created']) is type(intent['created']) and record['created']==intent['created'])
             or birth<=record['created']<=time.time())):
  raise rt.Deferred('registration intent binding changed')

def _registration_queue_proof(s,records,digest):
 if not ad.group_ok(s):raise rt.Deferred('queue topology mismatch')
 _check_registered_park_routes(s['tasks'],records)
 if any('Stashed' in row['status'] and i not in records for i,row in s['tasks'].items()):
  raise rt.Deferred('unregistered parked task')
 for i,record in records.items():
  row=s['tasks'].get(i)
  if record['phase']=='parked':
   if not row or not dispatch.eligible_record(record,row,digest=digest):raise rt.Deferred('parked registration changed')
  elif record['phase']=='dispatched':
   if (not row or digest(row)!=record['fingerprint'] or len(row['status'])!=1
       or not set(row['status'])<={'Queued','Running','Done'}):raise rt.Deferred('dispatch history changed')

def pending_registration_summary(transport=None,state=None,evidence=None,digest=None,deadline=None):
 # Advisory status only. The default reader can report a bounded journal
 # age but never guesses a native ID. A protected global snapshot may pass
 # its already-authenticated exact row evidence under the existing SH gate.
 summary={'state':'PENDING_UNVERIFIED','age_seconds':None,'native_id':None}
 try:
  if not rt.exists_strict(REGISTRATION):
   if not journal_exists():return None
   witness=_private_registration_witness(JOURNAL,8192);value=witness[0]
   if (type(value) is dict and set(value)=={'phase','ids','time'} and value['phase']=='reconciling'
       and type(value['ids']) is list and all(_index_matches(_INDEX_ID,i) for i in value['ids'])
       and type(value['time']) in (int,float) and 0<value['time']<=time.time()):return None
   marker=_retirement_marker(witness)
   age=time.time()-marker[0]['intent']['created']
   if math.isfinite(age) and age>=0:summary['age_seconds']=int(age)
   return summary
  intent,raw,pin=_registration_witness(transport)
  age=time.time()-intent['created']
  if math.isfinite(age) and age>=0:summary['age_seconds']=int(age)
  if state is None or evidence is None or digest is None or deadline is None or deadline-time.monotonic()<.25:
   return summary
  _registration_recovery_fence()
  records,registry_pin=_dispatch_registry()
  ident,record=_committed_registration_record(intent,records)
  from resource_delivery import _verified_park_record
  row=state['tasks'][ident];bound,fingerprint,contract,_=evidence['rows'][ident]
  if (digest(row)!=fingerprint or bound.native.task_id!=ident
      or not _verified_park_record(ident,record,'parked',row,bound,fingerprint,contract)):
   return summary
  _committed_registration_context(intent,record,bound)
  _registration_queue_proof(state,records,digest)
  transport.assert_unreleased_registration(intent['token'])
  _registration_recovery_fence()
  if (_registration_witness(transport)!=(intent,raw,pin) or _dispatch_registry(records)[1]!=registry_pin
      or transport._snapshot_metadata_pin()!=evidence['metadata']):return summary
  transport._reconfirm_dispatch()
  summary.update(state='PENDING_COMMITTED_OBSERVED',native_id=ident)
 except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,RuntimeError,OverflowError,rt.Deferred):pass
 return summary

def _sync_retirement_marker(witness):
 # Resume even after a previous file/directory fsync failed, only with
 # the exact verified inode and bytes. Never create a new fence after a
 # timeout or attempt compensating restoration in an expired tick.
 fd=os.open(JOURNAL,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 try:
  if rt.observation_identity(os.fstat(fd))!=witness[2]:raise rt.Deferred('retirement marker changed')
  os.fsync(fd)
 finally:os.close(fd)
 sync_state()
 if _retirement_marker()!=witness:raise rt.Deferred('retirement marker changed')

def _recover_committed_registration(transport,gate,controller,deadline,report):
 # Retirement has its own durable denial fence using the existing
 # reconciliation path. Older readers, malformed markers and unrelated
 # reconciliation stay HOLD. Neither phase authorizes execution.
 marker=_retirement_marker() if journal_exists() else None
 original=_registration_witness(transport) if rt.exists_strict(REGISTRATION) else None
 if not marker and not original:raise rt.Deferred('registration evidence unavailable')
 intent=original[0] if original else marker[0]['intent']
 original_bytes=original[1] if original else base64.b64decode(marker[0]['journal_bytes'],validate=True)
 _registration_recovery_fence(retiring=marker is not None)
 records,registry_pin=_dispatch_registry()
 ident,record=_committed_registration_record(intent,records)
 expected=_retirement_value(transport,intent,original_bytes,ident,record,records)
 if marker and _exact_dispatch(marker[0])!=_exact_dispatch(expected):
  raise rt.Deferred('retirement marker evidence changed')
 def unchanged():
  _registration_recovery_fence(retiring=marker is not None)
  if ((_registration_witness(transport) if rt.exists_strict(REGISTRATION) else None)!=original
      or (_retirement_marker() if marker is not None else None)!=marker
      or _dispatch_registry(records)[1]!=registry_pin):
   raise rt.Deferred('registration recovery evidence changed')
 report('protected-registration-read')
 obs=transport.capture_dispatch(gate,controller)
 _registration_queue_proof(obs.state,records,obs.fingerprint)
 target=obs.target(ident,record,'parked')
 _committed_registration_context(intent,record,target.bound)
 transport.assert_unreleased_registration(intent['token'])
 del obs
 unchanged()
 if not _remaining_dispatch(deadline,report):return None
 # The exact already-existing record/index must be durable before forming
 # the fence. No registry/index write or unrelated recovery is permitted.
 rt.sync_directory(ROOT);sync_state()
 if marker is not None:_sync_retirement_marker(marker)
 target.take()
 transport.recheck_dispatch_target(target)
 unchanged()
 transport.assert_unreleased_registration(intent['token'])
 target.check()
 if marker is None:
  if not _remaining_dispatch(deadline,report):return None
  report('protected-registration-prepare')
  fd=os.open(JOURNAL,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
  with os.fdopen(fd,'wb') as stream:
   stream.write(_exact_dispatch(expected).encode('ascii'));stream.flush();os.fsync(stream.fileno())
  marker=_retirement_marker()
  if _exact_dispatch(marker[0])!=_exact_dispatch(expected):raise rt.Deferred('retirement marker changed')
  _sync_retirement_marker(marker)
  unchanged()
  # File creation can alter APFS manager-directory metadata. Nothing
  # authorizes removal on this pre-creation snapshot. A new tick must
  # independently authenticate the original and marker before removal.
  report('retirement-prepared');return None
 if not _remaining_dispatch(deadline,report):return None
 report('protected-registration-retire')
 if original is not None:REGISTRATION.unlink()
 # Even on marker-only restart prove the original absence durable before
 # retiring the fence. Any error/timeout leaves the marker in place.
 sync_state()
 if rt.exists_strict(REGISTRATION) or _retirement_marker()!=marker:
  raise rt.Deferred('retirement evidence changed')
 _registration_recovery_fence(retiring=True)
 target.check()
 if not _remaining_dispatch(deadline,report):return None
 JOURNAL.unlink()
 # If this last fsync fails, original absence was already durable. A
 # resurrected marker still demands a fresh unstarted exact proof.
 sync_state()
 report('committed-registration-recovered');return None

def _protected_read(transport,gate,controller,expected):
 _dispatch_fence()
 records,pin=_dispatch_registry(expected)
 if getattr(transport,'history_runtime',None) is not None:transport.history_runtime.check_pending_order(records)
 observation=transport.capture_dispatch(gate,controller)
 if _dispatch_registry(records)[1]!=pin:raise rt.Deferred('dispatch registry changed')
 _dispatch_fence()
 return observation,pin

def _choose_protected(observation,records,report,*,decisions=None):
 s=observation.state;digest=observation.fingerprint
 if not ad.group_ok(s):raise rt.Deferred('queue topology mismatch')
 eligible=[i for i,r in records.items() if i in s['tasks']
           and dispatch.eligible_record(r,s['tasks'][i],digest=digest)]
 if not eligible:report('no-authorized-candidate');return None
 blocked=pending_groups(s)
 if all(s['tasks'][i].get('group') in blocked for i in eligible):
  if decisions is not None:
   for i in eligible:decisions.note(i,records[i],s['tasks'][i],'GROUP_RESERVED')
  report('resource-postpone');return None
 active=ad.active_jobs(s,'-1',digest=digest)
 return dispatch.choose(s,records,active,ad.snapshot(),blocked,report=report,digest=digest,decisions=decisions,
                        cold_latest=getattr(observation,"evidence",{}).get("history_latest",()))

def _remaining_dispatch(deadline,report):
 if deadline-time.monotonic()<=DISPATCH_COMMIT_RESERVE:
  report('budget-before-phase');return False
 return True

def _assert_overflow_unreleased(transport,tokens):
 for token in tokens:transport.assert_unreleased_registration(token)

def _check_registered_park_routes(tasks,records):
 for i,row in tasks.items():
  if i in records:continue
  words=rt.words(row);options=words[:words.index('--')] if '--' in words else []
  if row.get('_protected_route')=='park' or '--parked' in options:
   raise rt.Deferred('unregistered parked task')

def _overflow_stash_proof(transport,obs,records):
 # The old producer could admit an extra stash behind its sole dispatch
 # intent. After its phase-only repair (even across restart), the same
 # exact 33 unscheduled protected stashes may drain, but not admit more.
 pending=_reserved_stashes(records)
 tasks=obs.state['tasks']
 stashed={i for i,row in tasks.items() if 'Stashed' in row['status']}
 if len(pending)!=MAX_PARKED+1 or stashed!=set(pending):
  raise rt.Deferred('overflow stash inventory changed')
 _check_registered_park_routes(tasks,records)
 tokens=set();requests=set()
 for i,r in pending.items():
  target=obs.target(i,r,r['phase'])
  if not dispatch.eligible_record({**r,'phase':'parked'},tasks[i],digest=obs.fingerprint):
   raise rt.Deferred('overflow stash identity changed')
  tokens.add(target.bound.token);requests.add(r['request_id'])
 if (len(tokens)!=len(pending) or len(requests)!=len(pending)
     or any(i not in pending and (r.get('token') in tokens or r.get('request_id') in requests)
            for i,r in records.items())):
  raise rt.Deferred('overflow stash identity ambiguous')
 _assert_overflow_unreleased(transport,tokens)
 return tokens

def _recover_dispatch_intent(transport,gate,controller,records,deadline,report,*,overflow=False):
 intents=[i for i,r in records.items() if r['phase']=='dispatching']
 if len(intents)!=1:
  report('authority-hold');return None
 ident=intents[0];original=records[ident]
 try:
  witnesses=[];overflow_tokens=()
  for _ in range(2):
   report('protected-recovery-read')
   obs,pin=_protected_read(transport,gate,controller,records)
   # Never turn an unknown, released, manually scheduled or reused native
   # row into a new admission. Other unresolved registered rows still HOLD.
   if not ad.group_ok(obs.state):raise rt.Deferred('queue topology mismatch')
   if overflow:overflow_tokens=_overflow_stash_proof(transport,obs,records)
   else:_check_registered_park_routes(obs.state['tasks'],records)
   for key,record in records.items():
    if record['phase']!='dispatched':continue
    row=obs.state['tasks'].get(key)
    if (not row or obs.fingerprint(row)!=record['fingerprint']
        or len(row['status'])!=1 or not set(row['status'])<={'Queued','Running','Done'}):
     raise rt.Deferred('dispatch history changed')
   target=obs.target(ident,original,'dispatching')
   if not dispatch.eligible_record({**original,'phase':'parked'},obs.state['tasks'][ident],digest=obs.fingerprint):
    raise rt.Deferred('dispatch identity changed')
   transport.assert_unreleased_registration(target.bound.token)
   witnesses.append((target,pin));del obs
  first,pin=witnesses[0];second,fresh_pin=witnesses[1]
  if (first.bound!=second.bound or first.pin!=second.pin or pin!=fresh_pin
      or first.record!=second.record):raise rt.Deferred('dispatch recovery evidence changed')
  second.take()
  _dispatch_fence()
  if _dispatch_registry(records)[1]!=pin:raise rt.Deferred('dispatch registry changed')
  _assert_overflow_unreleased(transport,overflow_tokens)
  transport.recheck_dispatch_target(second)
  if not _remaining_dispatch(deadline,report):return None
  report('protected-recovery-phase')
  replacement={**original,'phase':'parked'}
  save(ident,replacement)
  expected={**records,ident:replacement}
  _,after=_dispatch_registry(expected);_phase_witness(pin,after,ident)
  _dispatch_fence()
  # Never enqueue or add in the recovery tick. The next normal tick must
  # independently select this same accepted native ID under fresh admission.
  report('pre-release-intent-recovered');return None
 except (rt.Deferred,RuntimeError,ValueError,TypeError,KeyError,AttributeError):
  # Only proof failure is downgraded to a finite fixed reason: the durable
  # state write, if attempted, remains uncertain on an I/O/deadline failure.
  report('authority-hold');return None

def _protected_tick(transport,gate,controller,records,deadline,report,*,overflow=False,decisions=None):
 if any(r['phase']=='dispatching' for r in records.values()):
  return _recover_dispatch_intent(transport,gate,controller,records,deadline,report,overflow=overflow)
 report('protected-initial-read')
 obs,pin=_protected_read(transport,gate,controller,records)
 if overflow:_overflow_stash_proof(transport,obs,records)
 changes={} if overflow else _held_plan(obs.state,records,obs.fingerprint)
 if changes:
  del obs;_persist_held_plan(records,pin,changes);report('authority-hold');return None
 ident=_choose_protected(obs,records,report,decisions=decisions)
 if ident is None:return None
 raw_route=not obs.state['tasks'][ident].get('_protected_delivery')
 del obs
 report('protected-fresh-read')
 obs,pin=_protected_read(transport,gate,controller,records)
 overflow_tokens=_overflow_stash_proof(transport,obs,records) if overflow else set()
 changes={} if overflow else _held_plan(obs.state,records,obs.fingerprint)
 if changes:
  del obs;_persist_held_plan(records,pin,changes);report('authority-hold');return None
 if _choose_protected(obs,records,report,decisions=decisions)!=ident:
  report('admission-changed');return None
 original=records[ident];lock_pin=obs.evidence['lock'];owner=obs.owner
 if raw_route!= (not obs.state['tasks'][ident].get('_protected_delivery')):
  report('admission-changed');return None
 if raw_route:
  # Mixed endpoint raw candidate: ordinary existing exact raw authorization
  # is unchanged; never provide a protected recovery permit for raw work.
  raw_pin=obs.evidence['raw'];target=None
 else:
  target=obs.target(ident,original,'parked')
  transport.assert_unreleased_registration(target.bound.token)
 del obs
 _dispatch_fence()
 if _dispatch_registry(records)[1]!=pin:raise rt.Deferred('dispatch registry changed')
 if not _remaining_dispatch(deadline,report):return None
 _assert_overflow_unreleased(transport,overflow_tokens)
 if target is not None:transport.recheck_dispatch_target(target)
 else:transport.recheck_raw_dispatch(ident,raw_pin)
 if not _remaining_dispatch(deadline,report):return None
 _dispatch_fence()
 if _dispatch_registry(records)[1]!=pin:raise rt.Deferred('dispatch registry changed')
 if not _remaining_dispatch(deadline,report):return None
 report('protected-phase-write')
 intent={**original,'phase':'dispatching'}
 save(ident,intent)
 expected={**records,ident:intent}
 _,after=_dispatch_registry(expected);_phase_witness(pin,after,ident)
 # Only the target may gain a release witness during this transaction.
 if overflow:overflow_tokens.remove(original['token'])
 def registry_fence():
  _dispatch_fence()
  if _dispatch_registry(expected)[1]!=after:raise rt.Deferred('dispatch registry changed')
  _assert_overflow_unreleased(transport,overflow_tokens)
 registry_fence()
 ack_expected=_dispatch_registry(expected,leases=False)[1]
 if ack_expected[:3]!=after[:3]:raise rt.Deferred('dispatch registry changed')
 report('protected-release')
 if target is not None:transport.release_dispatch_target(target,intent,registry_fence)
 else:
  transport.recheck_raw_dispatch(ident,raw_pin)
  with transport.dispatch_read_scope(gate):
   transport.enqueue_parked(ident)
 # Native acknowledgement was successful. A naturally starting/ending
 # unrelated worker can now change leases, native status or emergency
 # state; those are future-admission fences, not grounds to erase a known
 # enqueue acknowledgement. Still require our exact registry and locks.
 rt.ensure_current_config();transport.endpoint.verify()
 if (owner!=(os.getpid(),threading.get_ident()) or dispatch_lock_pin(gate,controller)!=lock_pin
     or _dispatch_registry(expected,leases=False)[1]!=ack_expected):
  raise rt.Deferred('dispatch acknowledgement registry changed')
 # Successful native acknowledgement only; failed publication leaves the
 # existing dispatching fence if it has not durably committed.
 completed={**intent,'phase':'dispatched'}
 save(ident,completed)
 _,committed=_dispatch_registry({**records,ident:completed},leases=False)
 _phase_witness(ack_expected,committed,ident)
 return ident

def _legacy_dispatch_tick(gate,records,report,*,decisions=None):
 def none(reason):
  report(reason);return None
 scope=getattr(rt.SOURCE_DELIVERY,'dispatch_read_scope',None)
 with scope(gate) if scope is not None else contextlib.nullcontext():
  s=reconciled_snapshot(records)
  eligible=[i for i,r in records.items() if i in s['tasks'] and dispatch.eligible_record(r,s['tasks'][i])]
  if not eligible:return none("no-authorized-candidate")
  blocked=pending_groups(s)
  if all(s['tasks'][i].get('group') in blocked for i in eligible):
   if decisions is not None:
    for i in eligible:decisions.note(i,records[i],s['tasks'][i],'GROUP_RESERVED')
   return none("resource-postpone")
  active=ad.active_jobs(s,'-1')
  def enqueue(i):
   if rt.SOURCE_DELIVERY is not None:return rt.SOURCE_DELIVERY.enqueue_parked(i)
   subprocess.run([P,'enqueue',i],check=True,env=ENV,timeout=3,capture_output=True)
  def refresh():return reconciled_snapshot(records)
  sample=ad.snapshot()
  return dispatch.dispatch_once(s,records,active,sample,save,enqueue,refresh=refresh,blocked_groups=blocked,refresh_blocked=pending_groups,recheck=lambda fresh:dispatch.choose(fresh,records,ad.active_jobs(fresh,'-1'),ad.snapshot(),pending_groups(fresh),report=report,decisions=decisions),fence=rt.ensure_current_config,report=report,decisions=decisions)

_REGISTER_PENDING=object()

def _register_pending():
 # The controller remains held. Revalidate after acquiring a new gate.
 # This pass may publish one stash but never releases a worker.
 import resource_intake
 from resource_delivery import PROTECTED_INTAKE_BUDGET_SECONDS
 with rt.Gate(wait=1) as gate,tick_budget(seconds=PROTECTED_INTAKE_BUDGET_SECONDS):
  deadline=time.monotonic()+PROTECTED_INTAKE_BUDGET_SECONDS
  rt.ensure_current_config()
  if markers.present(FREEZE):raise rt.Deferred('dispatch frozen')
  if rt.exists_strict(REGISTRATION) or journal_exists():raise rt.Deferred('registration changed')
  _require_no_dispatch_owner(read())
  return resource_intake.reconcile(rt.SOURCE_DELIVERY,gate,deadline)

def _tick_locked(controller,deadline,report,decisions,*,after_registration=False,reason=None):
 def none(reason):
  report(reason);return None
 protected=False
 if rt.SOURCE_DELIVERY is not None:
  from resource_delivery import NativeDelivery
  protected=isinstance(rt.SOURCE_DELIVERY,NativeDelivery)
 # Avoid a native snapshot or start-gate acquisition on idle, lease-free
 # ticks. An orphan may remain even when there is no parked work to dispatch.
 if markers.present(FREEZE):return none("frozen")
 pending_registration=rt.exists_strict(REGISTRATION) or journal_exists()
 if pending_registration and not protected:raise rt.Deferred('uncertain registration; manual review required')
 queued=False
 if protected:
  import resource_intake
  queued=resource_intake.read(rt.SOURCE_DELIVERY) is not None
 if not pending_registration and not queued:
  records=read()
  if not any(r['phase']=='parked' or protected and r['phase']=='dispatching' for r in records.values()) and not rt.lease_names(v2_only=True):return none("idle")
 with rt.Gate(wait=1) as gate:
  rt.ensure_current_config()
  if markers.present(FREEZE):return none("frozen")
  if rt.exists_strict(REGISTRATION) or journal_exists():
   if not protected:raise rt.Deferred('uncertain registration; manual review required')
   if any(r["phase"]=="dispatching" for r in read().values()):return none("compound-recovery-hold")
   claim=resource_intake.read(rt.SOURCE_DELIVERY)
   if claim and claim.phase=='ACCEPTED':
    # A missing working directory may have caused a later claim to be selected.
    intent,_,_=_registration_witness()
    claim=resource_intake.select(resource_intake.inventory(rt.SOURCE_DELIVERY)[0],intent["request_id"])
    if claim is None:raise rt.Deferred("unknown pending registration")
    resource_intake.recover_prepared(rt.SOURCE_DELIVERY,gate,claim)
    return none("pending-preparation-recovered")
   return _recover_committed_registration(rt.SOURCE_DELIVERY,gate,controller,deadline,report)
  records=read()
  pending=_reserved_stashes(records)
  # Finish an outstanding dispatch before opening any new journal.
  if queued and not after_registration and not any(r['phase']=='dispatching' for r in pending.values()):
   return _REGISTER_PENDING
  overflow=len(pending)>MAX_PARKED
  if overflow and not (protected and len(pending)==MAX_PARKED+1):
   raise rt.Deferred('pilot parked capacity exceeded')
  # Recovery/archive is a separate mutation authority. An overflow tick
  # has only exact stash-drain authority; do not change unrelated state.
  recovery_only=overflow and any(r['phase']=='dispatching' for r in pending.values())
  if not recovery_only:decisions.bind(records)
  if not overflow:recovery.recover_locked(gate)
  if protected and pending:
   selected=_protected_tick(rt.SOURCE_DELIVERY,gate,controller,records,deadline,report,overflow=overflow,decisions=decisions)
   # Historical overflow recovery or a pass that never reached a verified
   # per-job evaluation cannot refresh or prune optional diagnostic evidence.
   if overflow and not decisions.events:decisions.live=None
   return selected
  if not any(r['phase']=='parked' for r in pending.values()):
   return none(reason or "idle")
  return _legacy_dispatch_tick(gate,records,report,decisions=decisions)

def tick(report=lambda reason:None,*,wake=False):
 decisions=dispatch.ParkedDecisions()
 deadline=time.monotonic()+DISPATCH_SECONDS
 completed_at=None
 with rt.lock(rt.S/'resource-park-controller.lock') as controller:
  if wake:
   import resource_intake
   if rt.SOURCE_DELIVERY is None:raise rt.Deferred('wake unavailable')
   resource_intake.standalone_wake(rt.SOURCE_DELIVERY)
  with tick_budget():
   selected=_tick_locked(controller,deadline,report,decisions)
  if selected is _REGISTER_PENDING:
   reason=_register_pending()
   # Never spend registration time from the release budget. Reacquire
   # the gate and take independent dispatch samples, even after a fast add.
   deadline=time.monotonic()+DISPATCH_SECONDS
   with tick_budget():
    selected=_tick_locked(controller,deadline,report,decisions,after_registration=True,reason=reason)
  # Preserve pass ordering while the controller is still owned, but never
  # let an optional wall-clock observation replace the scheduling result.
  if decisions.live is not None and decisions.events:
   try:completed_at=time.time()
   except (AttributeError,OSError,ValueError,TypeError,RuntimeError,OverflowError):pass
 # Nothing diagnostic may hold scheduler authority, change its result or
 # intercept an actual tick timeout. Optional writer has its own lock.
 if completed_at is not None:decisions.publish(selected,deadline,completed_at)
 return selected

def recovery_status(transport,gate):
 # Read-only advisory summary. No token, command, path or replay permit.
 import resource_intake
 def journals():
  return tuple(_private_registration_witness(p,limit)[2] if rt.exists_strict(p) else None
               for p,limit in ((REGISTRATION,8192),(JOURNAL,8192)))
 if gate.fd is None:raise rt.Deferred("missing observation gate")
 pins=journals()
 try:records,witness=_dispatch_registry(leases=False)
 except (rt.Deferred,FileNotFoundError):
  if journals()!=pins or gate.fd is None:raise rt.Deferred("recovery evidence changed")
  return {"schema":1,"phase":"REGISTRY_UNVERIFIED","dispatching":None,
          "registration_journal":any(pins),"oldest_registration_age_seconds":None,
          "pending":None,"scope":"SHARED","next_check":"INSPECT_REGISTRY_AND_INDEX"}
 owners=[r for r in records.values() if r["phase"]=="dispatching"]
 backlog=(resource_intake.backlog(transport,gate) if resource_intake.enabled(transport)
          else {"pending":None,"phase":"UNAVAILABLE","scope":"UNKNOWN","next_check":"CHECK_QUEUE"})
 if journals()!=pins or _dispatch_witness(leases=False)!=witness or gate.fd is None:
  raise rt.Deferred("recovery evidence changed")
 phase=("COMPOUND_HOLD" if owners and any(pins) else "DISPATCH_UNCERTAIN" if owners
        else "REGISTRATION_UNCERTAIN" if any(pins) else backlog["phase"])
 age=None
 if owners:
  elapsed=time.time()-min(o["created"] for o in owners)
  if elapsed>=0:age=int(elapsed)
 return {"schema":1,"phase":phase,"dispatching":len(owners),"registration_journal":any(pins),
         "oldest_registration_age_seconds":age,"pending":backlog["pending"],
         "scope":"SHARED" if owners or any(pins) else backlog["scope"],
         "next_check":"INSPECT_BOTH_OWNERS" if owners and any(pins) else
                      "INSPECT_RELEASE_AND_OUTCOME" if owners else
                      "INSPECT_REGISTRATION" if any(pins) else backlog["next_check"]}

def pending_groups(s):
 # Ordinary waiting wrappers reserve their own class, not every class.
 # A pending exclusive workload gets drain priority; unclassified work
 # remains a global hold. Running leased work is evaluated by admission.
 blocked=set();all_groups=set(ad.CAP)
 for t in s['tasks'].values():
  status=t['status']
  # Only unambiguous native inactive states bypass wrapper parsing. Keep
  # the old path for unknown, mixed or malformed status/command shapes.
  if (type(status) is dict and len(status)==1
      and (('Done' in status and type(status['Done']) is dict)
           or ('Stashed' in status and type(status['Stashed']) is dict))
      and type(t.get('command','')) is str):continue
  info=ad.task_info(t)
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
 ap=FixedParser();sp=ap.add_subparsers(dest='action',required=True);sp.add_parser('wake-plist');sp.add_parser('wake-tick');sp.add_parser('pending-status');sp.add_parser('recovery-status');sp.add_parser('cancel-acceptance').add_argument('request_id');sp.add_parser('tick');sp.add_parser('service-tick');sp.add_parser('status');r=sp.add_parser('reconcile-registration');r.add_argument('request_id');sp.add_parser('freeze');q=sp.add_parser('revoke');q.add_argument('id');p=sp.add_parser('park');p.add_argument('kind',choices=['unit','review']);p.add_argument('--label',required=True);p.add_argument('--disk-mib',type=int,default=None);p.add_argument('--min-free-gib',type=float);argv=sys.argv[1:];i=argv.index('--') if '--' in argv else len(argv);a=ap.parse_args(argv[:i]);cmd=argv[i+1:]
 # Deny-only controls remain available while custody is locked or
 # unavailable. No observation/release authorization is granted here.
 if a.action not in ('freeze','revoke'):
  try:rt.activate_protected_fixture_observer()
  except rt.Deferred:
   if a.action=='service-tick':print('DISPATCH HOLD authority',file=sys.stderr,flush=True)
   raise
 if a.action in ('wake-plist','pending-status','recovery-status'):
  if cmd or not rt.INSTALLED or rt.SOURCE_DELIVERY is None:raise rt.Deferred('protected intake unavailable')
  try:
   import resource_intake
   with rt.observation_gate() as gate:
    if a.action=='wake-plist':output=resource_intake.wake_declaration(rt.SOURCE_DELIVERY)
    else:output=(json.dumps((recovery_status if a.action=="recovery-status" else resource_intake.backlog)(rt.SOURCE_DELIVERY,gate))+"\n").encode()
   sys.stdout.buffer.write(output)
  except (RuntimeError,ValueError,OSError,TypeError,KeyError,AttributeError):
   raise rt.Deferred('protected intake unavailable') from None
 elif a.action=='park':print(register(a.kind,a.label,a.disk_mib,a.min_free_gib,cmd))
 elif a.action=='reconcile-registration':
  if cmd:raise rt.Deferred('invalid protected arguments')
  print(reconcile_registration(a.request_id))
 elif a.action=='cancel-acceptance':
  import resource_intake
  if cmd or not rt.INSTALLED or not re.fullmatch(r'[a-zA-Z0-9._-]{1,128}',a.request_id):
   raise rt.Deferred('invalid cancellation request')
  try:
   with rt.lock(rt.S/'resource-park-controller.lock'),rt.Gate(wait=1) as gate,tick_budget():
    resource_intake.cancel(rt.SOURCE_DELIVERY,gate,a.request_id)
  except (RuntimeError,ValueError,OSError,KeyError,TypeError,AttributeError,TickExpired,subprocess.SubprocessError):
   raise rt.Deferred('cancellation held') from None
  print('CANCELLED')
 elif a.action=='tick':print('dispatch',tick())
 elif a.action in ('service-tick','wake-tick'):
  reason=[]
  def diagnostic(category):
   # Fixed categories only, never exception text, native args, or key data.
   try:partial=journal_exists()
   except OSError:partial=True
   print('DISPATCH '+category+(' partial-reconciliation' if partial else ''),file=sys.stderr,flush=True)
  try:
   i=tick(reason.append,wake=True) if a.action=='wake-tick' else tick(reason.append)
   if i is not None:print('DISPATCH '+i,flush=True)
   else:diagnostic('WAIT '+(reason[-1] if reason else 'idle'))
  except rt.LockBusy:diagnostic('WAIT lock-busy')
  except ad.RetryAdmission:diagnostic('WAIT resource-postpone')
  except TickExpired:
   stage=next((value for value in reversed(reason) if value in ('protected-initial-read','protected-fresh-read','protected-phase-write','protected-release','protected-recovery-read','protected-recovery-phase','protected-registration-read','protected-registration-prepare','protected-registration-retire')),None)
   diagnostic('HOLD tick-budget'+(' stage='+stage if stage else ''))
  except (OSError,subprocess.SubprocessError):diagnostic('HOLD io')
  except (rt.Deferred,RuntimeError,ValueError,TypeError,KeyError,AttributeError):diagnostic('HOLD authority')
 elif a.action=='revoke':
  with rt.Gate(wait=30):
   if rt.INSTALLED:
    from types import SimpleNamespace
    from resource_history_runtime import preselect
    from resource_protected import ENDPOINT
    # Denial remains available in verified legacy-disabled mode. An
    # expected active history must select/authenticate the shadow or HOLD;
    # never report revocation against preserved pre-adoption registry.
    try:
     from resource_protected import FRESH_INTENT,InstalledEndpoint
     endpoint=(InstalledEndpoint(rt,ad) if rt.exists_strict(rt.S/FRESH_INTENT)
               else SimpleNamespace(root=rt.S/ENDPOINT))
     if preselect(SimpleNamespace(rt=rt,endpoint=endpoint)):
      rt.activate_protected_fixture_observer()
      if getattr(rt.SOURCE_DELIVERY,'history_runtime',None) is None:raise rt.Deferred('history revocation unavailable')
    except (RuntimeError,ValueError,TypeError,KeyError,OSError,AttributeError,ImportError):
     raise rt.Deferred('history revocation unavailable') from None
   records=read();r=records[a.id]
   if r['phase']!='parked':raise rt.Deferred('only an undispatched registration can be revoked')
   revoked={**r,'phase':'revoked','authorized':False}
   save(a.id,revoked)
   if read().get(a.id)!=revoked:raise rt.Deferred('registration revocation unavailable')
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
 # Canonical module holds the runtime-selected registry and index. Direct
 # execution and runpy must not create a second default-path authority.
 from resource_park import main as canonical_main
 try:canonical_main()
 except rt.Deferred as exc:raise SystemExit(rt.refuse(exc)) from None
 except (OSError,ValueError,KeyError,subprocess.SubprocessError):raise SystemExit(rt.refuse('parked operation unavailable')) from None
