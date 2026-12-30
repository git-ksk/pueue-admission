"""Shared lock, output and read-only inspection helpers. No package switch authority."""
import contextlib, errno, fcntl, hashlib, json, os, plistlib, re, resource, runpy, stat, subprocess, sys, tempfile, time, uuid
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace

TIMERS={"disk-poll":(["maintenance","poll"],300),"telemetry":(["telemetry","collect"],30),
        "dispatch":(["tick"],30),"storage-poll":(["maintenance","poll"],21600)}
SHIMS={"disk-maintenance":"maintenance","resource-guard":"guard","resource-migration-route":"route",
       "resource-parallel":"deny","resource-status":"status","resource-submit":"submit","resource-telemetry":"telemetry",
       **{n:"deny" for n in ("resource_admission.py","resource_cloud_run.py","resource_config.py","resource_dispatch.py",
          "resource_ledger.py","resource_m1_dispatch.py","resource_markers.py","resource_platform.py",
          "resource_recovery.py","resource_runtime.py","resource_waiting.py")},"resource_park.py":"park"}
PROGRESS="compatible-upgrade-pending.json"
HEX=r"[0-9a-f]{64}"
GEN=r"[0-9a-f]{32}"
REV=r"[0-9a-f]{40}"
REQUEST=r"[A-Za-z0-9._-]{1,128}"
TASK=r"(?:0|[1-9][0-9]{0,19})"
# The exact historical slot/health locks must stay open together. In
# addition to the worker set, allow the package/start/controller/output
# descriptors plus a fixed cushion for read-only inventories, Popen pipes
# and immutable publication. This is a process FD budget, not a task limit.
MIGRATION_FD_RESERVE=64
MIGRATION_FIXED_FDS=4


def need(ok):
    if not ok:raise ValueError("compatible protected update held")


class FinalizationHeld(ValueError):
    """Activation attempt stopped; CLOSED and durable progress verified."""


class FinalizationUncertain(ValueError):
    """Activation state cannot be verified; operator fence must remain."""


class MigrationDescriptorHeld(ValueError):
    """Insufficient or unsupported process descriptor budget; no retry."""


def matches(pattern,x):return type(x) is str and re.fullmatch(pattern,x,re.ASCII) is not None


def sha(raw):return hashlib.sha256(raw).hexdigest()


def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def pin(st):return (st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def private_file(path,limit=65536,mode=0o600):
    need(path.is_absolute() and path.resolve(strict=True)==path)
    before=path.lstat()
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(pin(before)==pin(st) and stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
             and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==mode and 0<=st.st_size<=limit)
        raw=f.read(limit+1);need(len(raw)==st.st_size and pin(st)==pin(os.fstat(f.fileno()))==pin(path.lstat()))
    return raw


def shim_bytes(generation,role):
    need(role in SHIMS.values() and "'" not in str(generation) and "\n" not in str(generation))
    return ("""#!/opt/homebrew/bin/python3 -I
import os,sys
if __name__!="__main__":raise ImportError("legacy module held")
role='%s'
if role=="deny":raise SystemExit(75)
args=sys.argv[1:]
if role=="park":
    if args==["service-tick"]:args=["tick"]
    elif args==["status"]:args=["park-status"]
    else:raise SystemExit(75)
elif role!="route":args=[role,*args]
env={k:v for k,v in os.environ.items() if k in ("HOME","USER","LOGNAME","PATH","SHELL","TMPDIR","LANG","LC_ALL","LC_CTYPE","TERM")}
os.execve('/opt/homebrew/bin/python3',['/opt/homebrew/bin/python3',"-B",'%s/resource-migration-route',*args],env)
"""%(role,generation)).encode()


def lock_pin(path,fd,*,empty=True):
    # Full initial pin, not only the inode or a later observed replacement.
    need(type(fd) is int and fd>2 and path.is_absolute() and path.resolve(strict=True)==path)
    st=os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
         and stat.S_IMODE(st.st_mode)==0o600 and (not empty or st.st_size==0)
         and pin(st)==pin(path.lstat()))
    return pin(st)


def inherited_exclusive(path,fd,expected):
    need(lock_pin(path,fd)==expected)
    # Denial-only independent descriptor: an unheld/shared lock must NOT be
    # silently acquired as EX by the child. It never replaces the inherited
    # authority FD. The trusted parent holds EX continuously through reap.
    contender=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        need(lock_pin(path,contender)==expected)
        try:fcntl.flock(contender,fcntl.LOCK_SH|fcntl.LOCK_NB)
        except OSError as exc:need(exc.errno in (errno.EWOULDBLOCK,errno.EAGAIN))
        else:raise ValueError("compatible protected update held")
        need(lock_pin(path,contender)==expected)
    finally:os.close(contender)
    # Reaffirm only on the inherited same open file description; never unlock.
    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
    need(lock_pin(path,fd)==expected)


def lock_paths(root,home):
    import resource_package as pkg
    # The synthetic native fixture has its own login; the trusted parent
    # supplies its exact host route root, not a caller-selected lock pathname.
    need(root.name=="pueue-admission-route" and root.parent.name==".local"
         and root.resolve(strict=True)==root)
    pkg.private_dir(root,0o700)
    state=home/".local/state";pkg.private_dir(state,0o700)
    return (root/"handoff.lock",state/"resource-start.lock",state/"resource-park-controller.lock")


def lock_witness(root,home,host_fd,gate_fd,controller_fd):
    fds=(host_fd,gate_fd,controller_fd);need(len(set(fds))==3)
    return {"parent":os.getpid(),"root":str(root),"fds":list(fds),
            "pins":[list(lock_pin(path,fd)) for path,fd in zip(lock_paths(root,home),fds)]}


def lock_proof_root(witness):
    """Validate the existing full witness before any path is consumed."""
    need(type(witness) is dict and set(witness)=={"parent","root","fds","pins"}
         and type(witness["parent"]) is int and witness["parent"]==os.getppid()
         and type(witness["root"]) is str and type(witness["fds"]) is list
         and len(witness["fds"])==3 and all(type(fd) is int and fd>2 for fd in witness["fds"])
         and len(set(witness["fds"]))==3 and type(witness["pins"]) is list and len(witness["pins"])==3)
    root=Path(witness["root"])
    need(root.is_absolute() and root.name=="pueue-admission-route" and root.parent.name==".local"
         and all(type(value) is list and len(value)==8 and all(type(x) is int for x in value) for value in witness["pins"]))
    return root


def borrowed_locks(witness,home):
    paths=lock_paths(lock_proof_root(witness),home)
    fds=witness["fds"];pins=witness["pins"]
    def check():
        for path,fd,expected in zip(paths,fds,pins):
            inherited_exclusive(path,fd,tuple(expected))
    check()
    return SimpleNamespace(fd=fds[1]),fds[2],check


# Output control is not a payload execution authority. Its existing EX lock
# must nevertheless span compatible history adoption, including publication
# of ACTIVE. Observations never create directories, lock files or grants.
_OUTPUT_NAMES={"output-control","output-exports","diagnostics"}
_OUTPUT_LIMIT=16384


def output_snapshot(root):
    def directory(path):
        try:st=path.lstat()
        except FileNotFoundError:return None
        need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode)
             and st.st_uid==os.getuid() and stat.S_IMODE(st.st_mode)==0o700)
        return list(pin(st))
    def listing(path,kind):
        d=directory(path)
        if d is None:return None
        handle=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            need(list(pin(os.fstat(handle)))==d)
            entries=[];names=sorted(os.listdir(handle));need(len(names)<=_OUTPUT_LIMIT)
            for name in names:
                st=os.stat(name,dir_fd=handle,follow_symlinks=False)
                need(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                     and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1)
                if kind=="output-control":
                    need(name in ("access.lock","clock.json") or re.fullmatch(
                        r"[0-9a-f]{32}\.(grant|used|export-intent|export-file|exported|export-reconciled|prune-intent|pruned)",name))
                    need(st.st_size==0 if name=="access.lock" else 0<st.st_size<=8192)
                elif kind=="output-exports":
                    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}",name) and 0<=st.st_size<=16384)
                else:
                    need(re.fullmatch(r"[0-9a-f]{32}\.diagnostic-(stdout|stderr|index)",name) and 0<st.st_size<=32*1024)
                entries.append([name,list(pin(st))])
            need(list(pin(os.fstat(handle)))==d and directory(path)==d and sorted(os.listdir(handle))==names)
        finally:os.close(handle)
        return [d,entries]
    parent=directory(root);need(parent is not None)
    snap={kind:listing(root/kind,kind) for kind in sorted(_OUTPUT_NAMES)}
    need(directory(root)[:4]==parent[:4] and snap["diagnostics"] is not None)
    control,exports,diagnostics=snap["output-control"],snap["output-exports"],snap["diagnostics"]
    # An interrupted capture before its index is not a complete diagnostic
    # transaction. An exact completed prune has removed all three channels.
    channels={}
    for name,_ in diagnostics[1]:
        token,channel=name.split(".diagnostic-",1)
        channels.setdefault(token,set()).add(channel)
    need(all(parts=={"stdout","stderr","index"} for parts in channels.values()))
    need((control is None)==(exports is None))
    if control is None:
        need(not diagnostics[1])
    else:
        names={e[0] for e in control[1]}
        if "access.lock" not in names or "clock.json" not in names:
            # No actual grant/diagnostic can be present in an uninitialized
            # namespace. Existing START/worker locks exclude capture; a
            # direct read-only output client cannot initialize the clock.
            need(names<= {"access.lock"} and not exports[1] and not diagnostics[1])
        else:
            for name in names:
                if name.endswith(".export-intent"):
                    prefix=name.removesuffix(".export-intent")
                    need(sum(prefix+x in names for x in (".exported",".export-reconciled"))==1)
                if name.endswith(".prune-intent"):
                    need(name.removesuffix(".prune-intent")+".pruned" in names)
    return {"root":str(root),"parent":parent[:4],"dirs":snap}


@contextlib.contextmanager
def migration_output_fence(root):
    snapshot=output_snapshot(root);fd=None;path=root/"output-control/access.lock"
    try:
        entries=snapshot["dirs"]["output-control"]
        lock=next((p for n,p in entries[1] if n=="access.lock"),None) if entries is not None else None
        if lock is not None:
            fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
            need(lock_pin(path,fd)==tuple(lock));fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        proof={"parent":os.getpid(),"fd":fd,"root":str(root),"digest":sha(canonical(snapshot)),"lock":lock}
        completed=False
        def check():
            need(output_snapshot(root)==snapshot)
            if fd is not None:inherited_exclusive(path,fd,tuple(lock))
            return sha(canonical(snapshot))
        def complete():
            # Exact last check belongs inside the ACTIVE publication
            # transaction. Keep the lock until scope exit, but do not turn
            # an already committed activation into an unclassified failure
            # with a redundant afterwards observation. Without a lock the
            # fenced namespace has no clock/grant/diagnostic authority.
            nonlocal completed
            need(not completed);check();completed=True
        check.complete=complete
        check();yield check,proof
        if not completed:check()
    finally:
        if fd is not None:os.close(fd)


def borrowed_output_fence(proof,root):
    need(type(proof) is dict and set(proof)=={"parent","fd","root","digest","lock"}
         and type(proof["parent"]) is int and proof["parent"]==os.getppid()
         and proof["root"]==str(root) and matches(HEX,proof["digest"]))
    fd=proof["fd"];path=root/"output-control/access.lock"
    def check():
        snapshot=output_snapshot(root);digest=sha(canonical(snapshot));need(digest==proof["digest"])
        entries=snapshot["dirs"]["output-control"]
        lock=next((p for n,p in entries[1] if n=="access.lock"),None) if entries is not None else None
        need(lock==proof["lock"])
        if lock is None:need(fd is None)
        else:inherited_exclusive(path,fd,tuple(lock))
        return digest
    check();return check


def verify_output_quiescent(transport,check):
    """Authenticate read-only existing controls; no clock update/reconcile."""
    from resource_output import OutputService,OutputPolicy,strict_epoch,STREAMS,CHANNELS,MAX_GRANT,BASENAME,TASK,TOKEN,HASH
    import resource_waiting as waiting
    root=transport.endpoint.root;before=check();snapshot=output_snapshot(root)
    control=snapshot["dirs"]["output-control"]
    names={} if control is None else dict(control[1])
    if "clock.json" not in names:
        need(check()==before);return before
    service=OutputService(transport,OutputPolicy(),root/"output-control",root/"output-exports")
    ctl=service.control;lane=transport.lane()
    from resource_payload import PrivateRecords,_json
    def request(value):
        need(type(value) is dict and set(value)=={"schema","scope","task","token","created","enqueue","start","binding","action","channel","name"}
             and type(value["schema"]) is int and value["schema"]==5 and _json(value["scope"])==_json(transport.scope.record())
             and type(value["task"]) is str and TASK.fullmatch(value["task"])
             and type(value["token"]) is str and TOKEN.fullmatch(value["token"])
             and type(value["binding"]) is str and HASH.fullmatch(value["binding"])
             and all(waiting._timestamp(value[k]) for k in ("created","enqueue","start")))
        need(value["action"]=="read" and value["channel"] in STREAMS and type(value["name"]) is str and BASENAME.fullmatch(value["name"])
             or value["action"]=="prune" and value["channel"]==value["name"]=="")
    with PrivateRecords(root/"output-control")._directory() as cfd,PrivateRecords(root/"output-exports")._directory() as efd:
        # Existing signed receipt/link validator, without invoking execute,
        # reconcile, output lock creation or the mutable clock function.
        service.pending_exports(lane,cfd,efd)
        clock=ctl.signed(lane,cfd,"clock.json")
        need(type(clock) is dict and set(clock)=={"schema","epoch"} and type(clock["schema"]) is int and clock["schema"]==5)
        epoch=strict_epoch(clock["epoch"]);seen={"access.lock","clock.json"}
        for name in sorted(names):
            if not name.endswith(".grant"):continue
            grant=name.removesuffix(".grant");permit=ctl.signed(lane,cfd,name);seen.add(name)
            need(type(permit) is dict and set(permit)=={"request","issued","expires","grant"} and permit["grant"]==grant)
            req=permit["request"];request(req)
            issued=strict_epoch(permit["issued"]);expires=strict_epoch(permit["expires"])
            need(1<=expires-issued<=MAX_GRANT and issued<=epoch)
            usedname=grant+".used"
            if usedname not in names:
                # With no consumed witness, only an irrevocably expired
                # permit is inert. Wall clock alone cannot prove rollback safety.
                need(expires<=epoch);continue
            used=ctl.signed(lane,cfd,usedname);seen.add(usedname)
            need(type(used) is dict and set(used)=={"schema","request","epoch"} and type(used["schema"]) is int and used["schema"]==5
                 and _json(used["request"])==_json(req) and issued<=strict_epoch(used["epoch"])<expires and used["epoch"]<=epoch)
            if req["action"]=="read":
                intent=service.checked_intent(lane,cfd,grant);need(_json(intent["request"])==_json(req));seen.add(grant+".export-intent")
                markers=[grant+x for x in (".exported",".export-reconciled") if grant+x in names];need(len(markers)==1);seen.update(markers)
                file=grant+".export-file"
                if file in names:
                    ident=ctl.signed(lane,cfd,file);seen.add(file)
                    need(type(ident) is dict and set(ident)=={"dev","ino","uid","mode"} and all(type(v) is int for v in ident.values())
                         and ident["uid"]==os.getuid() and ident["mode"]==0o600)
                else:need(markers==[grant+".export-reconciled"] and ctl.signed(lane,cfd,markers[0])["state"]=="ABORTED")
            else:
                token=req["token"];intentname=token+".prune-intent";donename=token+".pruned"
                need(intentname not in seen and donename not in seen)
                intent=ctl.signed(lane,cfd,intentname);done=ctl.signed(lane,cfd,donename)
                need(type(intent) is dict and set(intent)=={"schema","request","epoch","hashes"} and type(intent["schema"]) is int and intent["schema"]==5
                     and _json(intent)==_json(done) and _json(intent["request"])==_json(req) and type(intent["epoch"]) is int and intent["epoch"]==used["epoch"]
                     and type(intent["hashes"]) is dict and set(intent["hashes"])==set(CHANNELS)
                     and all(type(v) is str and HASH.fullmatch(v) for v in intent["hashes"].values()))
                need(not any(os.path.lexists(root/"diagnostics"/(token+".diagnostic-"+ch)) for ch in CHANNELS));seen.update((intentname,donename))
        need(seen==set(names))
    need(check()==before);return before


def migration_worker_locks(home):
    from install import _worker_locks
    state=home/".local/state"
    before=state.lstat()
    need(state.is_absolute() and state.resolve(strict=True)==state
         and stat.S_ISDIR(before.st_mode) and before.st_uid==os.getuid()
         and stat.S_IMODE(before.st_mode)==0o700)
    fd=os.open(state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        need(pin(os.fstat(fd))==pin(before))
        locks=frozenset(_worker_locks(os.listdir(fd)))
        need(pin(os.fstat(fd))==pin(state.lstat())==pin(before))
        return locks
    finally:os.close(fd)


@contextlib.contextmanager
def migration_fd_budget(home):
    """One trusted installer process; no launchd/global limit mutation.

    Call inside the original host EX and before package publication. The
    reserved worker set must match each subsequent real manager fence.
    Child observers inherit this soft limit, never a new lock or authority.
    """
    locks=migration_worker_locks(home)
    # /dev/fd includes the temporary directory descriptor used to enumerate
    # it; counting its highest number is a conservative upper bound even for
    # sparse inherited descriptors. No caller-selected paths or FD names.
    names=os.listdir("/dev/fd")
    need(bool(names) and all(type(n) is str and re.fullmatch(r"[0-9]+",n,re.ASCII) for n in names))
    high=max(map(int,names))
    required=high+1+len(locks)+MIGRATION_FIXED_FDS+MIGRATION_FD_RESERVE
    soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
    infinity=resource.RLIM_INFINITY
    need(all(type(n) is int and (n>=0 or n==infinity) for n in (soft,hard))
         and (hard==infinity or soft!=infinity and soft<=hard))
    effective=soft if soft==infinity else max(soft,required)
    def printable(n):return "unlimited" if n==infinity else str(n)
    def held(stage):
        return MigrationDescriptorHeld("compatible update descriptor budget held; stage="+stage+
            " required="+str(required)+" soft="+printable(soft)+" hard="+printable(hard)+
            " worker_locks="+str(len(locks)))
    if hard!=infinity and required>hard:raise held("hard-limit")
    changed=effective!=soft
    def check():
        if resource.getrlimit(resource.RLIMIT_NOFILE)!=(effective,hard):raise held("limit-drift")
    try:
        if changed:
            try:resource.setrlimit(resource.RLIMIT_NOFILE,(effective,hard))
            except (OSError,ValueError,OverflowError):raise held("raise-soft") from None
        check()
        yield SimpleNamespace(locks=locks,check=check,required=required,soft=soft,hard=hard,
                              effective=effective,highest_fd=high)
    finally:
        if changed:
            try:
                now,current_hard=resource.getrlimit(resource.RLIMIT_NOFILE)
                # Never change the hard limit, even on unexpected drift.
                if current_hard!=hard:raise ValueError("descriptor hard limit drift")
                if now!=soft:resource.setrlimit(resource.RLIMIT_NOFILE,(soft,hard))
                if resource.getrlimit(resource.RLIMIT_NOFILE)!=(soft,hard):raise ValueError("descriptor restore unavailable")
            except (OSError,ValueError,OverflowError):
                # The CLI process is one-shot; its limit disappears on exit.
                # Do not hide an earlier failure or falsely turn a completed
                # ACTIVE publication into an activation HOLD.
                try:print("WARN: compatible update process descriptor limit restoration unavailable",file=sys.stderr)
                except (OSError,ValueError):pass


@contextlib.contextmanager
def manager_fence(home,*,history=False,budget=None):
    from install import _worker_locks
    state=home/".local/state";locks=_worker_locks(os.listdir(state));held=[]
    if budget is not None:
        budget.check();need(locks==budget.locks)
    try:
        for name in ("resource-park-controller.lock","resource-start.lock",*sorted(locks)):
            path=state/name;before=path.lstat();fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
            empty=name in ("resource-start.lock","resource-park-controller.lock")
            held.append((path,fd,pin(before),empty))
            need(lock_pin(path,fd,empty=empty)==pin(before))
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        scope=migration_output_fence(state/"resource-protected-v1") if history else contextlib.nullcontext((lambda:None,None))
        with scope as (output_check,output_proof):
            completed=False
            def check_workers():
                if budget is not None:budget.check()
                need(_worker_locks(os.listdir(state))==locks)
                for path,fd,expected,empty in held:need(lock_pin(path,fd,empty=empty)==expected)
            def check():
                check_workers();output_check()
            def complete():
                nonlocal completed
                need(history and not completed)
                check_workers();output_check.complete();completed=True
            check.output_proof=output_proof;check.complete=complete
            check()
            try:yield check,held[1][1],held[0][1]
            except (FinalizationHeld,FinalizationUncertain):
                # Restoration was already attempted under these held
                # descriptors. Preserve the explicit classified history outcome;
                # schema1 retains its previous manager-fence final check.
                if not history:check()
                raise
            except BaseException:
                check();raise
            else:
                if not completed:check()
    finally:
        for _,fd,_,_ in reversed(held):os.close(fd)


def group_digest(ad,raw):
    # Exact accepted topology, including cap alternatives and group pause
    # state. Do not silently accept a different alternate allowed cap.
    need(ad.group_ok(raw))
    groups=raw.get("groups")
    need(type(groups) is dict and set(groups)=={*ad.CAP,"default"})
    for name,group in groups.items():
        need(type(group) is dict and set(group)=={"parallel_tasks","status"}
             and type(group["parallel_tasks"]) is int and group["parallel_tasks"]>0
             and group["status"]=="Running")
    need(groups["default"]["parallel_tasks"]==1)
    return sha(canonical(groups))


def probe(args,*,history=False,preflight=False):
    """Read-only child under outer EX/controller/start/worker fences."""
    generation=Path(args[0]);helper=Path(args[1]);pending=json.loads(args[2]);ignore=args[3] or None
    lock_proof=json.loads(args[4]);output_proof=json.loads(args[5]) if history else None
    sys.path.insert(0,str(generation))
    import resource_runtime as rt
    import resource_park as park
    import resource_dispatch as dispatch
    from resource_protected import InstalledTransport
    from resource_payload import _strict_json,KeyRef
    from resource_delivery import _dispatch_digest
    need(rt.INSTALLED and Path(rt.__file__).resolve()==generation/"resource_runtime.py")
    root=lock_proof_root(lock_proof)
    gate,controller,check=borrowed_locks(lock_proof,rt.H)
    if (generation/"resource_history_runtime.py").is_file():
        from resource_history_runtime import closed_observation
        with closed_observation(root,rt.H,generation,gate,controller,check):
            rt.activate_protected_fixture_observer()
    else:rt.activate_protected_fixture_observer()
    t=rt.SOURCE_DELIVERY
    need(type(t) is InstalledTransport and t.ctx is None and t.payload is None)
    output_check=borrowed_output_fence(output_proof,t.endpoint.root) if history else None
    output_digest=verify_output_quiescent(t,output_check) if history else None
    rt.ensure_current_config();rt.check_emergency()
    need(not rt.lease_names() and not park.journal_exists() and os.path.lexists(park.REGISTRATION)==(pending is not None))
    records=park.read() # exact index; only a before-record pending journal may carry across
    raw=t.raw();topology=group_digest(t.ad,raw)
    obs=t.capture_dispatch(gate,controller);s=obs.state
    need(_dispatch_digest(raw)==obs.evidence["raw"])
    t.unfinished_direct();target=None
    witness=runpy.run_path(str(helper))
    if pending is not None:
        journal=t.endpoint.private(park.REGISTRATION,4096);need(sha(journal)==pending["journal_sha256"])
        intent=_strict_json(journal)
        need(type(intent) is dict and set(intent)=={"phase","token","class","group","created","payload_hash","request_id"}
             and intent["phase"]=="registering" and pending["task_id"] not in records)
        target,_,target_raw=witness["registration_recovery_proof"](t,intent,pending["request_id"],records)
        need(target==pending["task_id"] and _dispatch_digest(target_raw)==_dispatch_digest(raw["tasks"][target]))
    maintenance_ids=set()
    if history:
        maintenance_ids,maintenance_digest=history_maintenance(t,raw)
    for i,row in s["tasks"].items():
        need(set(row["status"]) in ({"Done"},{"Stashed"}))
        rec=records.get(i)
        if row.get("_protected_delivery") is None:
            need(history)
            if i in maintenance_ids:need(rec is None and set(row["status"])=={"Done"})
            elif rec is not None:
                need(rec.get("task_created_at")==rt.identity(row) and rec.get("fingerprint")==obs.fingerprint(row)
                     and rec.get("authorized") is True)
                if "Stashed" in row["status"]:need(rec["phase"]=="parked" and dispatch.eligible_record(rec,row,digest=obs.fingerprint))
                else:need(rec["phase"]=="dispatched")
            else:need(set(row["status"])=={"Done"})
            continue
        if row["_protected_route"]=="park":
            if i==target:continue
            need(rec is not None and rec.get("token")==row["_protected_delivery"] and rec.get("task_created_at")==rt.identity(row)
                 and rec.get("fingerprint")==obs.fingerprint(row) and rec.get("authorized") is True)
            if set(row["status"])=={"Stashed"}:
                need(rec["phase"]=="parked" and dispatch.eligible_record(rec,row,digest=obs.fingerprint))
                witness["assert_unreleased_registration"](t,rec["token"])
            else:need(rec["phase"]=="dispatched")
        else:need(rec is None and set(row["status"])=={"Done"})
    need(set(records)<=set(s["tasks"]))
    native=[(i,r["created_at"],r["status"],obs.fingerprint(r)) for i,r in sorted(s["tasks"].items())]
    endpoint=t.endpoint;endpoint.verify()
    authority=[rt.CONFIG.identity_digest,sha(endpoint.private(endpoint.marker,4096)),
               endpoint.queue,endpoint.config_digest,endpoint.authority_snapshot]
    def directory_digest(root,modes=(0o600,)):
        values=[]
        for path in sorted(root.iterdir()):
            st=path.lstat();mode=stat.S_IMODE(st.st_mode)
            need(mode in modes)
            values.append((path.name,sha(private_file(path,32*1024*1024,mode))))
        return sha(canonical(values))
    histories={k:directory_digest(path) for k,path in (("envelopes",t.history),("diagnostics",t.diagnostic_root))}
    # Existing outcomes/wait receipts and manager authentication witnesses
    # remain unchanged across a compatible switch and registry-only recovery.
    for kind in ("resource-outcomes","resource-waiting"):
        path=rt.S/kind
        histories[kind]=directory_digest(path,(0o400,0o600)) if os.path.lexists(path) else sha(b"absent")
    maintenance=rt.S/"resource-maintenance-v1"
    if history:histories["maintenance_policy"]=maintenance_digest
    elif os.path.lexists(maintenance):
        # Raw maintenance history/partial receipts are outside this narrow
        # compatibility path. Preserve policy bytes, never load or run it.
        from resource_payload import PrivateRecords
        with PrivateRecords(maintenance)._directory() as fd:need(set(os.listdir(fd))=={"policy.py","policy.json"})
        histories["maintenance_policy"]=directory_digest(maintenance)
    else:histories["maintenance_policy"]=sha(b"absent")
    witnesses=[]
    for path in sorted(rt.S.iterdir()):
        if path.name=="resource-payload-delivery-identity.json" or path.name.startswith("resource-payload-token-"):
            witnesses.append((path.name,sha(private_file(path,4096))))
    histories["manager_witnesses"]=sha(canonical(witnesses))
    if history:histories["output_quiescence"]=output_digest
    # Final independently fresh pins after all existing read-only checks.
    # The capture closed its lane already; reconfirm exact custody witness
    # in a new bounded key view without retaining any key or release permit.
    with t.dispatch_read_scope(gate):
        view=t._dispatch_custody;expected=obs.evidence["custody"]
        view.identity(t.scope)
        if expected[1] is not None:view.current_encrypt_key(t.scope)
        for key_id,version,_ in expected[2]:view.decrypt_key(t.scope,KeyRef(key_id,version))
        need(view.witness()==expected)
    rt.ensure_current_config();t.endpoint.verify();rt.check_emergency()
    need(_dispatch_digest(t.raw())==obs.evidence["raw"]
         and canonical(park.read())==canonical(records)
         and t._snapshot_metadata_pin()==obs.evidence["metadata"])
    need(not rt.lease_names() and not park.journal_exists()
         and os.path.lexists(park.REGISTRATION)==(pending is not None))
    if pending is not None:need(sha(t.endpoint.private(park.REGISTRATION,4096))==pending["journal_sha256"])
    need([(i,r["created_at"],r["status"],obs.fingerprint(r)) for i,r in sorted(s["tasks"].items())]==native)
    if history:need(verify_output_quiescent(t,output_check)==output_digest)
    obs.check();check()
    # Authenticated metadata and ciphertext digests only; no raw/secrets.
    value={"native":sha(canonical(native)),"native_count":len(native),"manager":sha(canonical(authority)),"groups":topology,
        "histories":histories,"registry":sha(canonical({i:r for i,r in records.items() if i!=ignore})),
        "record_count":len(records),"pending":pending is not None,"target_registered":ignore in records}
    if preflight:
        # Run the verified candidate planner without replacing old runtime,
        # payload, Pueue or custody imports used to authenticate the source.
        proof=json.loads(args[6])
        need(type(proof) is dict and set(proof) in ({"cutoff","selector","revision","artifact"},
                                                   {"cutoff","selector","revision","artifact","scratch"})
             and matches(HEX,proof["selector"]) and matches(REV,proof["revision"])
             and matches(HEX,proof["artifact"]) and type(proof["cutoff"]) is int
             and 0<proof["cutoff"]<=time.time()<2**53 and pending is None and ignore is None)
        candidate=helper.parent
        need(helper==candidate/"resource_registration_recovery.py"
             and candidate!=generation and candidate.resolve(strict=True)==candidate and matches(GEN,candidate.name))
        if "scratch" in proof:
            scratch=Path(proof["scratch"]);st=scratch.lstat()
            need(candidate.parent==scratch and scratch.resolve(strict=True)==scratch
                 and scratch.name.startswith("pueue-preflight-") and stat.S_ISDIR(st.st_mode)
                 and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
                 and scratch!=generation.parent and not scratch.is_relative_to(rt.H))
        else:need(candidate.parent==generation.parent)
        pkg=runpy.run_path(str(candidate/"resource_package.py"))
        manifest=pkg["verify_generation"](candidate)
        need(manifest["version"]=="0.1.6" and manifest["revision"]==proof["revision"]
             and manifest["artifact_sha256"]==proof["artifact"])
        selector=private_file(root/"selector.json",16384)
        selected=pkg["strict_json"](selector)
        need(sha(selector)==proof["selector"] and selected["state"]=="PROTECTED_ACTIVE"
             and selected["generation"]==generation.name and matches(REV,selected["revision"]))
        def active():
            check()
            need(private_file(root/"selector.json",16384)==selector
                 and not os.path.lexists(root/PROGRESS) and (rt.H/".local/bin").resolve()==generation)
            return True
        modules=("resource_history_index","resource_history_lookup","resource_history_cold","resource_history_projection","resource_history_retirement","resource_history_runtime")
        need(all(name not in sys.modules for name in modules) and active())
        try:
            for name in modules:
                path=candidate/(name+".py")
                need(path.name in manifest["files"])
                spec=spec_from_file_location(name,path);need(spec is not None and spec.loader is not None)
                module=module_from_spec(spec);sys.modules[name]=module
                spec.loader.exec_module(module)
            plan=sys.modules["resource_history_runtime"].migration_preflight(
                t,gate,controller,selected["revision"],active,cutoff=proof["cutoff"],
                output_snapshot=lambda:verify_output_quiescent(t,output_check))
        finally:
            for name in reversed(modules):sys.modules.pop(name,None)
        need(active() and verify_output_quiescent(t,output_check)==output_digest
             and _dispatch_digest(t.raw())==obs.evidence["raw"])
        value={"before":value,"preflight":plan}
    print(json.dumps(value,separators=(",",":")))


def history_maintenance(t,raw):
    """Read only exact existing fixed maintenance completed receipts."""
    from resource_maintenance import FixedMaintenance,STEPS,LABEL,canonical as mc
    from resource_waiting import native_attempt
    from resource_payload import PrivateRecords
    root=t.rt.S/"resource-maintenance-v1";ids=set();values=[]
    candidates={i for i,r in raw["tasks"].items() if r.get("label")==LABEL}
    if not os.path.lexists(root):
        need(not candidates);return ids,sha(b"absent")
    maintenance=FixedMaintenance(t.rt,t)
    with PrivateRecords(root)._directory() as fd:names=set(os.listdir(fd))
    need({"policy.py","policy.json"}<=names)
    for name in ("policy.py","policy.json"):
        values.append((name,sha(private_file(root/name,256*1024))))
    for name in sorted(names-{"policy.py","policy.json"}):
        need(name=="current" or re.fullmatch(r"completed-[0-9a-f]{32}",name))
        maintenance.current=root/name
        need(maintenance.stages()==len(STEPS))
        token=maintenance.reserved();ident,created=maintenance.bound(token)
        need(name in ("current","completed-"+token) and ident not in ids)
        row=maintenance.row(raw["tasks"],token,ident,created)
        claim,result=maintenance.read("claimed"),maintenance.read("result");code=result.get("code")
        need(maintenance.read("returned")=={"queued":True} and type(claim) is dict and set(claim)=={"attempt"}
             and result=={**claim,"code":code} and type(code) is int and 0<=code<=255
             and tuple(claim["attempt"])==native_attempt(row["status"]) and set(row["status"])=={"Done"}
             and row["status"]["Done"]["result"]==("Success" if code==0 else {"Failed":code}))
        ids.add(ident)
        values.extend((name+"/"+step,sha(private_file(root/name/step,4096))) for step in STEPS)
    need(ids==candidates and maintenance.policy()==(maintenance.pin,maintenance.program))
    return ids,sha(canonical(values))


if __name__=="__main__":
    print("HOLD: compatible update observation unavailable",file=sys.stderr)
    raise SystemExit(75)
