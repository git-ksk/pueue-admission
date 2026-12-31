"""Local cooperative admission and supervised job lifetime. No project dependency."""
import contextlib,fcntl,json,os,pathlib,signal,subprocess,time,shlex,stat,sys,uuid
import threading
from types import SimpleNamespace
import resource_config as rc
from resource_platform import MacOSPlatform, ProbeError

H=pathlib.Path.home()
INSTALLED=pathlib.Path(__file__).resolve().parent.parent.name=="admission-versions"
def runtime_config():
    config=rc.load_config(H)
    generation=pathlib.Path(__file__).resolve().parent
    if INSTALLED:
        expected=generation.parent.parent.parent
        if (H!=expected or config.is_default or config.paths.pueue!=H/'private-client'
                or config.paths.bin_dir!=H/'.local/bin'
                or config.paths.bin_dir.resolve()!=generation):
            raise rc.invalid()
    return config

try:
    CONFIG=runtime_config()
except rc.ConfigError:
    print('BLOCK: resource configuration invalid or unavailable',file=sys.stderr)
    raise SystemExit(75) from None
B=CONFIG.paths.bin_dir; S=CONFIG.paths.state_dir; P=str(CONFIG.paths.pueue)
HOST = MacOSPlatform(disk_path=CONFIG.paths.disk_volume)
START=S/'resource-start.lock'; HEAVY=S/'resource-heavy-slot.lock'; EXTRA=S/'resource-extra-slot.lock'
GROUPS=('heavy','default','opportunistic')
class Deferred(Exception):pass
class LockBusy(Deferred):pass
class AtomicStateWriteHeld(OSError):pass

# Explicit activation: source fixture or owner-selected installed endpoint.
SOURCE_DELIVERY=None
def activate_source_delivery(delivery):
    global SOURCE_DELIVERY
    if INSTALLED or SOURCE_DELIVERY is not None:raise Deferred('source delivery unavailable')
    SOURCE_DELIVERY=delivery

def activate_installed_delivery(delivery):
    global SOURCE_DELIVERY
    if not INSTALLED or SOURCE_DELIVERY is not None:raise Deferred('protected delivery unavailable')
    from resource_protected import InstalledTransport
    if type(delivery) is not InstalledTransport:raise Deferred('protected delivery unavailable')
    SOURCE_DELIVERY=delivery

def installed_protection_selected():
    # No crypto import just to check marker/residue; legacy read-only
    # observation remains available on installations without protected state.
    if not INSTALLED:return False
    try:
        if any(os.path.lexists(S/name) for name in ("resource-protected-delivery-v1.json","resource-protected-v1",
                "resource-history-fresh-required-v1.json","resource-history-active-v1.json","resource-history-anchor-v1")) or os.path.lexists(H/".local/resource-history-required-v1.json"):
            return True
        if not os.path.lexists(S):return False
        fd=os.open(S,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd)
            if st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700:raise Deferred('protected observation unavailable')
            return any(n.startswith(("resource-payload","resource-envelope","resource-diagnostics")) for n in os.listdir(fd))
        finally:os.close(fd)
    except OSError:raise Deferred('protected observation unavailable') from None

def source_legacy_available():
    # Old raw source API remains test/compatibility-only in isolated HOME.
    # A source checkout in the real owner's HOME is not a raw live endpoint.
    import pwd
    return not INSTALLED and H.resolve()!=pathlib.Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve()

def protected_fixture_needs_observer():
    if INSTALLED:return False
    root=H.parent
    if root.parent!=pathlib.Path("/tmp").resolve() or not root.name.startswith("pqenv-"):return False
    marker=root/"fixture-protected-v4"
    def names(path):
        try:fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        except FileNotFoundError:return set()
        try:
            st=os.fstat(fd)
            if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700 or path.resolve()!=path:
                raise Deferred('protected fixture activation unavailable')
            return set(os.listdir(fd))
        finally:os.close(fd)
    try:
        names(root)
        if H!=root/"home":raise Deferred('protected fixture activation unavailable')
        if os.path.lexists(marker):
            if S!=H/".local/state":raise Deferred('protected fixture activation unavailable')
            return True
        entries=names(root/"home/.local/state")
        if "resource-payload-delivery-identity.json" in entries or any(n.startswith("resource-payload-token-") for n in entries):
            raise Deferred('protected fixture activation unavailable')
        stored=names(root/"envelopes");output=names(root/"diagnostics")
        if any(n.endswith(".direct-returned") for n in stored):raise Deferred('protected fixture activation unavailable')
        # Historical source fixture v3 and earlier v4 research have their
        # own exact local activation/continuity evidence, no manager proof.
        old_v4=root/"fixture-managed-v4";historical_v4=False
        if os.path.lexists(old_v4):
            fd=os.open(old_v4,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as stream:
                st=os.fstat(stream.fileno())
                historical_v4=(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
                               and stat.S_IMODE(st.st_mode)==0o600 and stream.read(32)==b"managed-v4\n")
            if not historical_v4:raise Deferred('protected fixture activation unavailable')
        historical_v3=".key-continuity" in stored and ".identity-v4" not in stored
        managed_residue=any(n.startswith(".generation-") or n.endswith(".reserved") for n in stored)
        if (".identity-v4" in stored or output or managed_residue) and not (historical_v3 or historical_v4):
            raise Deferred('protected fixture activation unavailable')
    except OSError:raise Deferred('protected fixture activation unavailable') from None
    return False

def activate_protected_fixture_observer():
    if SOURCE_DELIVERY is not None:return
    if INSTALLED:
        if installed_protection_selected():
            try:
                import resource_admission as ad
                from resource_protected import activate
                activate(sys.modules[__name__],ad)
            except (RuntimeError,ValueError,TypeError,KeyError,OSError,AttributeError,ImportError):
                raise Deferred('protected observation unavailable') from None
        return
    if protected_fixture_needs_observer():
        try:
            import resource_admission as ad
            from resource_payload_fixture import protected_fixture_observer
            protected_fixture_observer(sys.modules[__name__],ad)
        except (RuntimeError,ValueError,TypeError,KeyError,OSError,AttributeError,ImportError):
            raise Deferred('protected observation unavailable') from None

def ensure_current_config():
    # A process uses one validated generation. Never reload its policy/paths
    # in place: old pending work must be drained with the original settings.
    try:current=runtime_config()
    except rc.ConfigError:raise Deferred('resource configuration invalid or unavailable') from None
    if current.identity_digest!=CONFIG.identity_digest:
        raise Deferred('resource configuration changed; reconcile before retry')

def config_digest():
    return None if CONFIG.is_default else CONFIG.identity_digest

def config_worker_args():
    value=config_digest()
    return ['--config-digest',value] if value is not None else []

def config_options_current(opts):
    # The wire form is exactly one option pair (or no flag for no config).
    if any(x.startswith('--config-digest=') for x in opts):return False
    count=opts.count('--config-digest')
    if count==0:return config_digest() is None
    if count!=1:return False
    i=opts.index('--config-digest')
    return i+1<len(opts) and opts[i+1]==config_digest()

def observation_identity(st):
 return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)

@contextlib.contextmanager
def observation_gate(*,clock=time):
 # Shared observation only. Never create a lock, acquire admission authority,
 # or wait indefinitely. Bind the existing lock and state-directory identity.
 parent=os.open(S,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
 fd=None
 gate=None
 try:
  root=os.fstat(parent)
  root_id=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_mode)
  if (START.parent!=S or root.st_uid!=os.getuid() or
      stat.S_IMODE(root.st_mode)!=0o700 or root_id(root)!=root_id(S.lstat())):
   raise Deferred("protected observation unavailable")
  fd=os.open(START.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
  st=os.fstat(fd);pin=observation_identity(st)
  if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or
      stat.S_IMODE(st.st_mode)!=0o600 or st.st_size!=0):
   raise Deferred("protected observation unavailable")
  deadline=clock.monotonic()+.25
  while True:
   try:
    fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB);break
   except BlockingIOError:
    remaining=deadline-clock.monotonic()
    if remaining<=0:raise Deferred("protected observation unavailable") from None
    clock.sleep(min(.025,remaining))
  def stable():
   if (root_id(os.fstat(parent))!=root_id(root) or root_id(S.lstat())!=root_id(root) or
       observation_identity(os.fstat(fd))!=pin or
       observation_identity(os.stat(START.name,dir_fd=parent,follow_symlinks=False))!=pin):
    raise Deferred("protected observation unavailable")
  stable()
  gate=SimpleNamespace(fd=fd)
  yield gate
  stable()
 finally:
  if gate is not None:gate.fd=None
  if fd is not None:os.close(fd)
  os.close(parent)


class ObservationExpired(BaseException):
 # Escape optional read-error handlers, then let main report unavailable.
 pass

def observation_alarm_owner():
 # CLI main thread only. Never replace an active signal owner or its timer.
 if (threading.current_thread() is not threading.main_thread()
     or signal.getitimer(signal.ITIMER_REAL)!=(0.0,0.0)):
  raise Deferred("protected observation unavailable")
 previous=signal.getsignal(signal.SIGALRM)
 if previous!=signal.SIG_DFL:raise Deferred("protected observation unavailable")
 return previous

@contextlib.contextmanager
def observation_budget(deadline,*,clock=time):
 previous=observation_alarm_owner()
 def expired(*_):raise ObservationExpired
 signal.signal(signal.SIGALRM,expired)
 try:
  remaining=deadline-clock.monotonic()
  if remaining<=0:raise ObservationExpired
  signal.setitimer(signal.ITIMER_REAL,remaining)
  yield
 finally:
  # Restoration still runs if an already-pending alarm interrupts disarm.
  try:signal.setitimer(signal.ITIMER_REAL,0)
  finally:signal.signal(signal.SIGALRM,previous)

@contextlib.contextmanager
def lock(path):
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise LockBusy('slot or start gate busy')
        yield fd
    finally:os.close(fd)
def state(*,env=None,timeout=10):
    if SOURCE_DELIVERY is not None:
        try:return SOURCE_DELIVERY.snapshot()
        except (RuntimeError,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.SubprocessError):
            raise Deferred('protected queue observation unavailable') from None
    if installed_protection_selected() or protected_fixture_needs_observer():
        raise Deferred('private protected observer activation required')
    result=json.loads(subprocess.check_output([P,'status','-j'],env=env,text=True,timeout=timeout))
    if not isinstance(result,dict) or not isinstance(result.get('tasks'),dict):
        raise Deferred('invalid native queue snapshot')
    return result
def state_locked(gate):
    # Reuse the existing protected scope for ONE Gate-held worker read.
    # The view closes before returning, including on any observation error.
    transport=SOURCE_DELIVERY;scope=getattr(transport,'dispatch_read_scope',None)
    if scope is None:
        if INSTALLED and transport is not None:raise Deferred('protected queue observation unavailable')
        return state()
    if gate is None or getattr(gate,'fd',None) is None:raise Deferred('protected queue observation unavailable')
    try:
        with scope(gate):return state()
    except (RuntimeError,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.SubprocessError):
        raise Deferred('protected queue observation unavailable') from None
def active(t):return any(x in t['status'] for x in ('Running','Paused'))
def valid(s):return all(s.get('groups',{}).get(g,{}).get('parallel_tasks')==1 for g in GROUPS)
def words(t):
    try:return shlex.split(t.get('command',''))
    except ValueError:return []
def route(t):
    w=words(t); g=t.get('group')
    if not w:return 'unknown'
    exe=w[0]; name=pathlib.Path(exe).name
    if exe==str(B/'resource-submit') and len(w)>1:
        if w[1]=='v2-run':
            import resource_admission as admission
            return 'v2' if admission.task_info(t) else 'unknown'
        opts=w[2:w.index('--')] if '--' in w else w[2:]
        return g if {'heavy-run':'heavy','review-run':'default'}.get(w[1])==g and config_options_current(opts) else 'unknown'
    if exe==str(B/'resource-parallel') and g=='opportunistic':
        opts=w[1:w.index('--')] if '--' in w else w[1:]
        if config_options_current(opts):return 'opportunistic'
    if exe==str(B/'disk-maintenance') and w[1:2]==['clean'] and g=='heavy':return 'maintenance'
    return 'unknown'
def own(s,group,token=None,maintenance=False):
    if not valid(s):raise Deferred('group concurrency changed')
    if os.environ.get('PUEUE_GROUP')!=group:raise Deferred('wrong Pueue group')
    matches=[(str(k),t) for k,t in s['tasks'].items() if t.get('group')==group and 'Running' in t['status']]
    if len(matches)!=1:raise Deferred('cannot identify sole running task')
    k,t=matches[0]; w=words(t)
    if maintenance:
        if route(t)!='maintenance':raise Deferred('not maintenance task')
    elif token is None or '--token' not in w or w[w.index('--token')+1:w.index('--token')+2]!=[token] or route(t)!=group:
        raise Deferred('task identity mismatch')
    return k,t
def other(s,k):return [(str(i),t) for i,t in s['tasks'].items() if str(i)!=str(k) and active(t)]
def identity(t):return str(t.get('created_at') or '')
def legacy_queued(s):
    return any('Queued' in t['status'] and t.get('group')=='heavy' and route(t) not in ('heavy','maintenance','v2') for t in s['tasks'].values())
def managed_pending_review(t):
    w=words(t)
    return route(t)=='default' and '--token' in w and bool(w[w.index('--token')+1:w.index('--token')+2]) and 'Paused' not in t['status']

def repo(path):
    p=pathlib.Path(path).resolve(strict=True)
    if not p.is_dir():raise Deferred('working directory unavailable')
    # Git failure must not silently mean "independent repository".
    r=subprocess.run(['/usr/bin/git','-C',str(p),'rev-parse','--path-format=absolute','--git-common-dir'],capture_output=True,text=True,timeout=5,env={**os.environ,'LC_ALL':'C'})
    if r.returncode==0 and r.stdout.strip():
        return pathlib.Path(r.stdout.strip()).resolve(strict=True)
    if r.returncode==128 and 'not a git repository' in r.stderr.lower():return None
    raise Deferred('Git repository identity unavailable')

def compatible(a,b):
    if not a or not b:return False
    try:
        x,y=pathlib.Path(a).resolve(strict=True),pathlib.Path(b).resolve(strict=True)
        if x==y or x in y.parents or y in x.parents:return False
        rx,ry=repo(x),repo(y)
        return not(rx is not None and rx==ry)
    except (OSError,ValueError,subprocess.SubprocessError,Deferred):return False

def primary(s,k,created,cwd):
    if not valid(s):raise Deferred('group configuration invalid')
    t=s['tasks'].get(str(k))
    if not created or not t or t.get('group')!='heavy' or 'Running' not in t['status'] or identity(t)!=created:raise Deferred('approved primary changed')
    if route(t)!='heavy':raise Deferred('primary not using managed heavy-run; parallel not admitted')
    try:
        lease=json.loads(lease_path('heavy').read_text())
        if lease.get('phase')!='running' or lease.get('task')!=str(k) or lease.get('created_at')!=created:raise Deferred('primary execution not established')
    except (OSError,ValueError):raise Deferred('primary lease unavailable')
    rows=proc_table()
    supervisor=rows.get(lease.get('supervisor'))
    leader=rows.get(lease.get('pgid'))
    if not supervisor or supervisor[2]!=lease.get('supervisor_birth') or supervisor[3].startswith('Z'):
        raise Deferred('primary supervisor no longer live')
    if not leader or leader[2]!=lease.get('leader_birth') or leader[3].startswith('Z'):
        raise Deferred('primary child no longer live')
    if not compatible(cwd,t.get('path')):raise Deferred('same repository or overlapping working directory')
    return t
def refuse(msg):
    print('RESULT DEFERRED: '+str(msg),flush=True);return 75
def lease_path(slot):return S/('resource-'+slot+'-lease.json')
def _state_file_id(st):
    return st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink

def _state_file_version(st):
    return (*_state_file_id(st),st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def _state_file_safe(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
            and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in (0o400,0o600))

def write_lease(path,obj):
    """Publish owner state atomically; never truncate or adopt a stale temp."""
    path=pathlib.Path(path)
    parent=fd=None;temp=None;owned=None;published=False
    try:
        parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        st=os.fstat(parent)
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid()
                or st.st_mode&0o022):
            raise AtomicStateWriteHeld('atomic state directory unavailable')
        directory=(st.st_dev,st.st_ino,st.st_uid,st.st_mode)
        def check_directory():
            st=path.parent.lstat()
            if (st.st_dev,st.st_ino,st.st_uid,st.st_mode)!=directory:
                raise AtomicStateWriteHeld('atomic state directory changed')
        def named(name):
            return os.stat(name,dir_fd=parent,follow_symlinks=False)
        def destination():
            try:current=named(path.name)
            except FileNotFoundError:return None
            if not _state_file_safe(current):
                raise AtomicStateWriteHeld('atomic state destination unavailable')
            return _state_file_version(current)
        check_directory();old=destination()
        temp='.resource-state-write-'+uuid.uuid4().hex+'.tmp'
        # The existing filename (including historical fixed .tmp files) is
        # never adopted. A collision fails instead of selecting or truncating
        # an unknown inode.
        fd=os.open(temp,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_WRONLY,
                   0o600,dir_fd=parent)
        st=os.fstat(fd)
        if not _state_file_safe(st) or stat.S_IMODE(st.st_mode)!=0o600:
            raise AtomicStateWriteHeld('atomic state temporary unavailable')
        owned=_state_file_id(st)
        if _state_file_id(named(temp))!=owned:
            raise AtomicStateWriteHeld('atomic state temporary changed')
        with os.fdopen(fd,'w',closefd=False) as stream:
            json.dump(obj,stream);stream.flush();os.fsync(stream.fileno())
            st=os.fstat(stream.fileno())
            if (_state_file_id(st)!=owned or _state_file_version(named(temp))!=_state_file_version(st)):
                raise AtomicStateWriteHeld('atomic state temporary changed')
            check_directory()
            if destination()!=old:
                raise AtomicStateWriteHeld('atomic state destination changed')
            # All publication is relative to the same held directory.
            # Cooperating writers retain their existing serialization gates.
            os.replace(temp,path.name,src_dir_fd=parent,dst_dir_fd=parent)
            published=True
            os.fsync(parent)
            current=named(path.name)
            # Rename may update ctime; preserve inode, mode, size and mtime.
            if (_state_file_id(current)!=owned or current.st_size!=st.st_size
                    or current.st_mtime_ns!=st.st_mtime_ns):
                raise AtomicStateWriteHeld('atomic state publication uncertain')
            check_directory()
    except (OSError,ValueError,TypeError,RecursionError,KeyboardInterrupt):
        # A failure after replace may be a committed record with uncertain
        # durability; never restore an old image or report successful commit.
        raise AtomicStateWriteHeld('atomic state write unavailable; inspect before retry') from None
    finally:
        if parent is not None and owned is not None and not published:
            # Only this call's exact newly-created inode is eligible for
            # cleanup. Do not remove a replacement, hardlink or stale entry.
            try:
                if _state_file_id(os.stat(temp,dir_fd=parent,follow_symlinks=False))==owned:
                    os.unlink(temp,dir_fd=parent)
                    # An unlinked unique temporary need not be durable: if
                    # resurrected on reboot it is never adopted as a record.
                    # Do not add a blocking sync after a failed/timed-out write.
            except OSError:pass
        for handle in (fd,parent):
            if handle is not None:
                try:os.close(handle)
                except OSError:pass
def sync_directory(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def transition_lease(path,obj,held_gate=None,wait=30):
    """Serialize non-running lease transitions with admission and child launch."""
    if held_gate is not None and held_gate.fd is not None:
        write_lease(path,obj)
    else:
        with Gate(wait=wait):
            write_lease(path,obj)
def exists_strict(path):
    """A missing directory entry is the only permissible negative result."""
    try:pathlib.Path(path).lstat();return True
    except FileNotFoundError:return False

def check_lease(slot, legacy_only=False):
    if exists_strict(lease_path(slot)):raise Deferred('unresolved '+slot+' process lease; inspect before recovery')
    if slot in ('heavy','extra') and not legacy_only and lease_names(v2_only=True):
        raise Deferred('v2 process lease active or unresolved; inspect before legacy work')
def proc_table():
    try:return HOST.process_rows()
    except ProbeError as e:raise Deferred(str(e)) from e

def tracked(rows,pgid,known,known_groups=()):
    # Observe zombies for ancestry only; they are not executable residual work.
    found={p for p,(pp,g,b,st) in rows.items() if g==pgid or g in known_groups or known.get(p)==b}
    while True:
        more={p for p,(pp,g,b,st) in rows.items() if pp in found}
        if more<=found:break
        found|=more
    return {p:rows[p][2] for p in found if not rows[p][3].startswith('Z')}

def owned_snapshot(rows,pgid,known,known_groups,leader_birth=None):
    # Verified identities and ancestry inform the lease and recovery checks.
    # A process snapshot is never authorization to signal a numeric PID/PGID.
    roots={pid for pid,birth in known.items() if pid in rows and rows[pid][2]==birth}
    if leader_birth and pgid in rows and rows[pgid][2]==leader_birth:roots.add(pgid)
    while True:
        more={pid for pid,row in rows.items() if row[0] in roots}
        if more<=roots:break
        roots|=more
    for pid in roots:
        known[pid]=rows[pid][2]
        if rows[pid][1]>1:known_groups.add(rows[pid][1])
    return tracked(rows,pgid,known,known_groups)

def cleanup_owned(child,known,known_groups,leader_birth=None,on_reap=None,on_observe=None):
    """Bounded cleanup of the unreaped direct child; all other survivors fence."""
    def record(code):
        if code is not None and on_reap is not None:on_reap(code)
        return code
    def poll():return record(child.poll())
    def sample():
        rows=proc_table()
        live=owned_snapshot(rows,child.pid,known,known_groups,leader_birth)
        if on_observe is not None:on_observe(rows)
        return live
    for sig,seconds in ((signal.SIGTERM,3),(signal.SIGKILL,3)):
        try:sample()
        except (OSError,ValueError,subprocess.SubprocessError,Deferred):pass
        # No numeric PID/PGID from a process snapshot carries atomic signal
        # authority. Only this supervisor reaps its actual Popen child.
        if poll() is None:
            try:child.send_signal(sig)
            except OSError:pass
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            try:
                live=sample()
                if poll() is not None and not live:return True
            except (OSError,ValueError,subprocess.SubprocessError,Deferred):pass
            time.sleep(.2)
    try:record(child.wait(timeout=1))
    except subprocess.TimeoutExpired:pass
    try:return poll() is not None and not sample()
    except (OSError,ValueError,subprocess.SubprocessError,Deferred):return False

def state_names():
    # os.listdir propagates directory errors (unlike Path.glob).
    return os.listdir(S)

def lease_names(v2_only=False,names=None):
    prefix='resource-v2-' if v2_only else 'resource-'
    return {n for n in (state_names() if names is None else names) if n.startswith(prefix) and n.endswith('-lease.json')}

def check_emergency():
    if any(n.startswith('resource-') and n.endswith('-emergency.json') for n in state_names()):
        raise Deferred('emergency supervision fence; reconcile before new starts')

def health_path(slot):return S/('resource-'+slot+'-health.lock')

def health_open(slot):
    # A kernel-held lock is independent of successful emergency file writes.
    # Never pass this fd to the child. A dead or failing supervisor releases it.
    fd=os.open(health_path(slot),os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise Deferred('unsafe health lock')
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        return fd
    except BaseException:os.close(fd);raise

def health_live(slot):
    fd=os.open(health_path(slot),os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise Deferred('unsafe health lock')
        try:fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except BlockingIOError:return True
        return False
    finally:os.close(fd)

def final_admission(own,admitted_leases=None):
    """Called under launch_serial, while start gate is held. Strict final fence.
    A prior authorized spawn may finish before an emergency acquires serial;
    no later authorization may miss a released health lock or durable fence.
    """
    names=state_names()
    if any(n.startswith('resource-') and n.endswith('-emergency.json') for n in names):raise Deferred('emergency supervision fence')
    current=lease_names(names=names)-{own.name}
    if admitted_leases is not None and current!=set(admitted_leases):raise Deferred('admitted lease set changed before spawn')
    rows=proc_table()
    for name in current:
        path=S/name
        data=json.loads(path.read_text());slot=name[len('resource-'):-len('-lease.json')]
        row=rows.get(data.get('supervisor'))
        if data.get('phase')!='running' or not row or row[2]!=data.get('supervisor_birth') or row[3].startswith('Z') or data.get('health_protocol')!=1 or not health_live(slot):
            raise Deferred('unhealthy or unresolved supervisor at spawn boundary')
    return rows

@contextlib.contextmanager
def launch_serial(wait=2):
    deadline=time.monotonic()+wait
    while True:
        cm=lock(S/'resource-launch-serial.lock')
        try:fd=cm.__enter__();break
        except LockBusy:
            if time.monotonic()>=deadline:raise
            time.sleep(.02)
    try:yield fd
    finally:cm.__exit__(None,None,None)

def emergency_path(slot):return S/('resource-'+slot+'-emergency.json')
def cleanup_path(slot):return emergency_path(slot+'-cleanup')

@contextlib.contextmanager
def cleanup_fence(slot,evidence):
    """Keep the old lease unrecoverable until cleanup observations are durable."""
    pending=cleanup_path(slot)
    fd=os.open(pending,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:
        json.dump(evidence,stream)
        stream.flush()
        os.fsync(fd)
        sync_directory(S)
        original=os.fstat(fd)
        yield
        # Never clear on exceptions, replacement, or a failed lease sync.
        sync_directory(S)
        if not os.path.samestat(original,pending.lstat()):
            raise Deferred('cleanup journal changed')
        pending.unlink()
        sync_directory(S)

def emergency_fence(slot,base):
    # Independent of the global gate. Keep on uncertainty for manual reconciliation.
    with launch_serial():
        write_lease(emergency_path(slot),base)
    sync_directory(S)

def supervise(cmd,slot,fd,gate,monitor=None,task=None,created=None,final_check=None,admitted_leases=None,review_profile=None,command_digest=None,exec_env=None,quiet_child=False,payload_identity=None,verify_payload_identity=None,recheck_payload_identity=None,diagnostic_capture=None,protected_parallel=False):
    """Foreground-only workload contract. A durable lease fences abnormal exits."""
    if diagnostic_capture is not None:
        checker=getattr(SOURCE_DELIVERY,'diagnostics_authorized',None)
        if SOURCE_DELIVERY is None or not quiet_child or (checker is not None and checker(diagnostic_capture) is not True) or (INSTALLED and checker is None):
            raise Deferred('protected diagnostic capture unavailable')
    if protected_parallel and (slot!='extra' or payload_identity is None or payload_identity.get('kind')!='parallel'
            or SOURCE_DELIVERY is None or diagnostic_capture is None or not quiet_child):
        raise Deferred('invalid protected extra-slot supervision')
    import resource_owned_helper as helper_protocol
    split_helper=helper_protocol.split(cmd,B/"resource-owned-helper")
    helper_command=None;helper_kind=helper_protocol.PROTOCOL
    if split_helper is not None:
        if (SOURCE_DELIVERY is None or payload_identity is None or exec_env is None
                or not slot.startswith("v2-") or protected_parallel or review_profile is not None
                or not callable(recheck_payload_identity) or admitted_leases is None):
            raise Deferred("owned helper requires protected v2 supervision")
        helper_command,cmd,helper_kind=split_helper
    path=lease_path(slot);check_lease(slot)
    interrupted=[None];old={}
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        old[sig]=signal.signal(sig,lambda s,f:interrupted.__setitem__(0,s))
    child=None;known={};known_groups=set();saved={};phase='running';health_fd=None
    attempt=None;recorded_exit=None;outcome_failed=False
    guardian=None;helper_intent=False;start=None
    def unhealthy():
        nonlocal health_fd
        if health_fd is not None:
            os.close(health_fd);health_fd=None
    base={'supervisor':os.getpid(),'supervisor_birth':proc_table()[os.getpid()][2],'phase':'starting','time':time.time(),'task':task,'created_at':created,'health_protocol':1}
    if review_profile is not None:
        base.update(review_profile=review_profile,command_digest=command_digest)
    def record_reap(code):
        nonlocal recorded_exit,outcome_failed
        if attempt is None or code is None or outcome_failed:return
        if recorded_exit is not None:
            if recorded_exit!=code:outcome_failed=True
            return
        try:
            import resource_waiting as outcome
            outcome.record_payload_exit(S,attempt,child.pid,code)
            recorded_exit=code
        except (OSError,ValueError,TypeError,KeyError,RecursionError,Deferred):
            outcome_failed=True
    def poll_payload():
        code=child.poll()
        record_reap(code)
        if code is not None and guardian is not None:
            guardian.close()
        if outcome_failed:raise Deferred('payload outcome persistence uncertain')
        return code

    def mark_scope(rows):
        if (helper_kind==helper_protocol.COOPERATIVE_PROTOCOL and start is not None
                and helper_protocol.unexpected_scope(start,rows)):
            base['cooperative_scope_uncertain']=True
        return base.get('cooperative_scope_uncertain') is True

    def observe():
        if guardian is not None:guardian.poll()
        groups_before=len(known_groups)
        rows=proc_table();live=owned_snapshot(rows,child.pid,known,known_groups,base.get('leader_birth'))
        if mark_scope(rows):
            write_lease(path,{**base,'phase':'unresolved','pgid':child.pid,'remaining':live,
                              'known':known,'known_groups':sorted(known_groups)})
            sync_directory(path.parent)
            raise Deferred('cooperative worker scope uncertain')
        if live!=saved or len(known_groups)!=groups_before:
            saved.clear();saved.update(live)
            write_lease(path,{**base,'phase':phase,'pgid':child.pid,'observed':live,'known':known,'known_groups':sorted(known_groups)})
        return live
    try:
        health_fd=health_open(slot)
        write_lease(path,base)
        # A file fsync does not make its new directory entry durable. Do not
        # authorize Popen while a power loss could lose the only launch fence.
        sync_directory(path.parent)
        if interrupted[0]:path.unlink();return refuse('interrupted before start')
        # Gate still excludes other starts. Do slow preparation and the native
        # round trip without blocking another supervisor's health withdrawal.
        ensure_current_config()
        final_admission(path,admitted_leases)
        if interrupted[0]:path.unlink();return refuse('interrupted before start')
        child_options={'stdin':subprocess.DEVNULL} if review_profile is not None else {}
        if quiet_child:
            # Keep actual child streams out of the queue log from the
            # moment of spawn, not by redacting persisted output later.
            child_options.update(stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        if exec_env is not None:child_options['env']=exec_env
        ensure_current_config()
        if interrupted[0]:path.unlink();return refuse('interrupted before start')
        if payload_identity is not None:
            import resource_waiting as outcome
            attempt=outcome.begin_outcome(S,payload_identity,base['supervisor_birth'],slot=slot,task=task,created=created,
                                          protected_parallel=protected_parallel)
            base['launch_id']=attempt['launch_id']
            # Persist the identity before spawn; keep existing launch fence.
            write_lease(path,base);sync_directory(path.parent)
            if diagnostic_capture is not None:
                try:child_options.update(diagnostic_capture.prepare())
                except (OSError,RuntimeError,ValueError,TypeError):
                    # The existing quiet-child DEVNULL policy remains safe.
                    diagnostic_capture.abandon()
                if interrupted[0]:path.unlink();return refuse('interrupted before start')
            # Preparation can block or observe a new signal/fence. Keep
            # the existing identity/config/health check nearest spawn.
            if verify_payload_identity is not None:verify_payload_identity()
        if helper_command is not None:
            # Intent and authority are durable before any sidecar may run.
            # Slow control transport/readiness stays outside launch_serial;
            # the guardian takes that same serial lock for actual helper spawn.
            with launch_serial():
                ensure_current_config()
                final_admission(path,admitted_leases)
                if interrupted[0]:path.unlink();return refuse('interrupted before start')
                base['owned_helper_protocol']=helper_kind
                helper_intent=True
                write_lease(path,base);sync_directory(path.parent)
                helper_protocol.prepare(S,attempt,helper_kind)
            guardian=helper_protocol.Guardian(S,attempt,helper_kind)
            def before_helper():
                if interrupted[0]:raise Deferred('interrupted before helper start')
                recheck_payload_identity()
                if interrupted[0]:raise Deferred('interrupted before helper start')
            start=guardian.launch(helper_command,exec_env,CONFIG.identity_digest,admitted_leases,before_helper)
            known.update({start['guardian_pid']:start['guardian_birth'],
                          start['child_pid']:start['child_birth']})
            known_groups.update((start['guardian_pid'],start['child_pgid']))
            if helper_kind==helper_protocol.COOPERATIVE_PROTOCOL:
                known[start['worker_pid']]=start['worker_birth']
                known_groups.add(start['worker_pgid'])
            write_lease(path,{**base,'known':known,'known_groups':sorted(known_groups)})
            sync_directory(path.parent)
            # Same managed attempt, never a second claim. This potentially
            # slow native observation must not stop another health withdrawal.
            recheck_payload_identity()
        with launch_serial():
            ensure_current_config()
            rows=final_admission(path,admitted_leases)
            if helper_intent:
                if mark_scope(rows):
                    write_lease(path,{**base,'known':known,'known_groups':sorted(known_groups)})
                    sync_directory(path.parent)
                    raise Deferred('cooperative worker scope uncertain before payload')
                if interrupted[0] or not guardian.alive(start,rows):
                    raise Deferred('owned helper no longer live before payload start')
            elif interrupted[0]:path.unlink();return refuse('interrupted before start')
            child=subprocess.Popen(cmd,start_new_session=True,pass_fds=(fd,),**child_options)
            if diagnostic_capture is not None:diagnostic_capture.launched()
        rows=proc_table();row=rows.get(child.pid);base['leader_birth']=row[2] if row else None
        live=owned_snapshot(rows,child.pid,known,known_groups,base.get('leader_birth'));saved.update(live)
        if mark_scope(rows):
            write_lease(path,{**base,'phase':'unresolved','pgid':child.pid,'remaining':live,
                              'known':known,'known_groups':sorted(known_groups)})
            sync_directory(path.parent)
            raise Deferred('cooperative worker scope uncertain after payload spawn')
        write_lease(path,{**base,'phase':'running','pgid':child.pid,'observed':live,'known':known,'known_groups':sorted(known_groups)})
        gate.close()
        reason=None;code=None;last=0
        while True:
            live=observe()
            code=poll_payload()
            if interrupted[0]:reason='signal '+str(interrupted[0]);break
            if code is not None:
                # Allow orderly CLI/helper shutdown rather than killing it immediately.
                deadline=time.monotonic()+5
                live=observe()
                while live and time.monotonic()<deadline and not interrupted[0]:
                    time.sleep(.25);live=observe()
                if interrupted[0]:reason='signal '+str(interrupted[0])
                elif live:reason='leader exited with persistent descendants'
                break
            if monitor and time.monotonic()-last>=5:
                last=time.monotonic();reason=monitor()
                if reason:break
            time.sleep(.5)
        if reason:
            phase='stopping'
            # Release the health lock before any potentially failing write.
            with launch_serial():unhealthy()
            # Cleanup may discover a new group after its parent was last
            # sampled. Fence recovery before reaping, even if Gate is busy.
            stopping={**base,'phase':phase,'pgid':child.pid,'observed':saved,
                      'known':known,'known_groups':sorted(known_groups)}
            with cleanup_fence(slot,stopping):
                if guardian is not None:guardian.close()
                clean=cleanup_owned(child,known,known_groups,base.get('leader_birth'),on_reap=record_reap,
                                    on_observe=mark_scope if helper_kind==helper_protocol.COOPERATIVE_PROTOCOL else None)
                if guardian is not None and guardian.completed() is None:clean=False
                if base.get('cooperative_scope_uncertain'):clean=False
                transition_lease(path,{**stopping,**base,'phase':'stopping' if clean and not outcome_failed else 'unresolved',
                                       'remaining':known,'known_groups':sorted(known_groups)},gate)
            if not clean or outcome_failed:
                print('RESULT INTERRUPTED: cleanup uncertain; lease retained',flush=True);return 75
        live=observe()
        if live or poll_payload() is None or (guardian is not None and guardian.completed() is None):
            transition_lease(path,{**base,'pgid':child.pid,'remaining':live,'known':known,'known_groups':sorted(known_groups),'phase':'unresolved'},gate)
            print('RESULT INTERRUPTED: managed descendants remain; lease retained',flush=True);return 75
        with Gate(wait=30):
            if helper_kind==helper_protocol.COOPERATIVE_PROTOCOL:
                ids=set(known)|{child.pid,start['guardian_pid'],start['child_pid'],start['worker_pid']}
                groups=set(known_groups)|ids
                def absent():
                    rows=proc_table()
                    return not mark_scope(rows) and bool(rows) and not any(pid in ids or row[0] in ids or row[1] in groups
                                                  for pid,row in rows.items())
                if not absent() or not absent():
                    write_lease(path,{**base,'phase':'unresolved','pgid':child.pid,'remaining':known,
                                      'known':known,'known_groups':sorted(known_groups)})
                    sync_directory(path.parent)
                    print('RESULT INTERRUPTED: cooperative absence uncertain; lease retained',flush=True)
                    return 75
            if not reason and final_check:reason=final_check()
            if interrupted[0] and not reason:reason='signal '+str(interrupted[0])
            path.unlink()
        if reason:
            print('RESULT INTERRUPTED: '+str(reason),flush=True);return 75
        rc=child.returncode
        print('RESULT '+('COMPLETED' if rc==0 else 'FAILED')+' child_exit='+str(rc),flush=True)
        return rc if rc>=0 else 128-rc
    except BaseException as exc:
        if child is None:
            if isinstance(exc,AtomicStateWriteHeld):
                print('RESULT INTERRUPTED: state write uncertain; lease retained if present',flush=True)
                return 75
            if helper_intent:
                # Guardian may have been spawned; retain the durable starting
                # fence and intent even if the subsequent payload never began.
                if guardian is not None:print('OWNED_HELPER_HOLD: '+guardian.failure_stage(),flush=True)
                print('RESULT INTERRUPTED: owned helper launch uncertain; lease retained',flush=True)
                return 75
            try:path.unlink()
            except FileNotFoundError:pass
        else:
            # Existing starting/running lease stays fenced. Cleanup first: a busy
            # gate or failed lease write must not prevent terminating our child.
            # If serial is occupied, invalidate the pre-existing kernel health
            # lock immediately. Any later final admission observes the release.
            unhealthy()
            evidence={**base,'pgid':child.pid,'known':known,'known_groups':sorted(known_groups)}
            try:emergency_fence(slot,evidence)
            except (OSError,ValueError,Deferred):
                # Fall back to atomically marking the existing lease unresolved.
                try:
                    with launch_serial():write_lease(path,{**evidence,'phase':'unresolved'})
                except (OSError,Deferred):pass
            gate.close()
            if guardian is not None:guardian.close()
            clean=cleanup_owned(child,known,known_groups,base.get('leader_birth'),on_reap=record_reap,
                                    on_observe=mark_scope if helper_kind==helper_protocol.COOPERATIVE_PROTOCOL else None)
            if guardian is not None and guardian.completed() is None:clean=False
            if base.get('cooperative_scope_uncertain'):clean=False
            try:emergency_fence(slot,{**base,'pgid':child.pid,'known':known,'known_groups':sorted(known_groups),'cleanup_observed':clean})
            except (OSError,ValueError,Deferred):pass
            try:
                with Gate(wait=2):
                    write_lease(path,{**base,'pgid':child.pid,'remaining':known,'known':known,'known_groups':sorted(known_groups),'phase':'unresolved','cleanup_observed':clean})
            except (OSError,subprocess.SubprocessError,Deferred):pass
            print('RESULT INTERRUPTED: supervision failed; lease retained; cleanup_observed='+str(clean),flush=True)
            return 75
        raise
    finally:
        if guardian is not None:
            guardian.close()
            guardian.wait_closed()
        unhealthy()
        gate.close()
        if diagnostic_capture is not None:
            try:
                status=diagnostic_capture.finish(child is not None)
            except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError):
                status='unavailable'
            # Never place exception text, raw output, paths or credentials
            # into native logs. Diagnostic failure cannot change #40 result.
            try:print('DIAGNOSTICS '+status,flush=True)
            except OSError:pass
        for sig,handler in old.items():signal.signal(sig,handler)
class Gate:
    def __init__(self,wait=0):
        deadline=time.monotonic()+wait
        while True:
            self.cm=lock(START)
            try:self.fd=self.cm.__enter__();break
            except LockBusy:
                if time.monotonic()>=deadline:raise
                time.sleep(.05)
    def close(self):
        if self.fd is not None:self.cm.__exit__(None,None,None);self.fd=None
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
