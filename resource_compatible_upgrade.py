"""Explicit, owner-planned compatible protected update; no daemon or payload actions."""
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


def load_plan(path,digest,login,home):
    import resource_package as pkg
    raw=private_file(path,1024*1024);need(sha(raw)==digest)
    p=pkg.strict_json(raw)
    fields={"schema","old_generation","old_revision","old_artifact_sha256","new_revision",
         "new_artifact_sha256","selector_sha256","manager_home","manager_config","activation_digest","legacy_digest",
         "shim_dir","shims","timers","pending"}
    need(type(p) is dict and type(p.get("schema")) is int and p["schema"] in (1,2)
         and set(p)==(fields|({"history_migration"} if p["schema"]==2 else set()))
         and p["manager_home"]==str(home) and matches(GEN,p["old_generation"])
         and matches(REV,p["old_revision"]) and matches(REV,p["new_revision"])
         and p["old_revision"]!=p["new_revision"]
         and all(matches(HEX,p[k]) for k in ("old_artifact_sha256","new_artifact_sha256","selector_sha256",
              "manager_config","activation_digest","legacy_digest")) and p["old_artifact_sha256"]!=p["new_artifact_sha256"])
    if p["schema"]==2:
        need(p["history_migration"]=={"kind":"authenticated-history-index-v1","source_version":"0.1.5","target_version":"0.1.6"}
             and p["pending"] is None)
    q=p["pending"]
    need(q is None or type(q) is dict and set(q)=={"request_id","task_id","journal_sha256"} and
         matches(REQUEST,q["request_id"]) and matches(TASK,q["task_id"]) and matches(HEX,q["journal_sha256"]))
    shim=Path(p["shim_dir"]);need(shim.resolve(strict=True)==shim and shim.is_relative_to(login/".local") and shim!=login/".local/bin")
    pkg.private_dir(shim,0o700)
    need(type(p["shims"]) is dict and set(p["shims"])==set(SHIMS))
    for v in p["shims"].values():need(type(v) is dict and set(v)=={"sha256","mode"} and matches(HEX,v["sha256"])
        and type(v["mode"]) is int and v["mode"] in (0o400,0o500,0o600,0o700))
    need(type(p["timers"]) is dict and set(p["timers"])==set(TIMERS))
    for role,v in p["timers"].items():
        need(type(v) is dict and set(v)=={"label","sha256"} and matches(REQUEST,v["label"])
             and v["label"].endswith("."+role) and matches(HEX,v["sha256"]))
    prefixes={v["label"][:-(len(k)+1)] for k,v in p["timers"].items()}
    need(len(prefixes)==1 and all(prefixes));return p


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


def actor_files(login,p,old,new,updated=False):
    result={};links={}
    directory=Path(p["shim_dir"]);need(set(os.listdir(directory))==set(SHIMS))
    for name,role in SHIMS.items():
        path=directory/name;m=p["shims"][name]["mode"]
        prior=shim_bytes(old,role);replacement=shim_bytes(new,role)
        need(sha(prior)==p["shims"][name]["sha256"])
        raw=private_file(path,mode=m);need(raw==(replacement if updated else prior))
        link=login/".local/bin"/name;st=link.lstat()
        need(stat.S_ISLNK(st.st_mode) and st.st_uid==os.getuid() and link.resolve(strict=True)==path)
        links[name]=(str(os.readlink(link)),pin(st));result[path]=(raw,replacement,m,pin(path.lstat()))
    for role,(args,interval) in TIMERS.items():
        item=p["timers"][role];path=login/"Library/LaunchAgents"/(item["label"]+".plist")
        raw=private_file(path);v=plistlib.loads(raw)
        source=str(old/"resource-migration-route");dest=str(new/"resource-migration-route")
        need(v.get("Label")==item["label"] and v.get("RunAtLoad") is True and type(v.get("StartInterval")) is int
             and v["StartInterval"]==interval and v.get("ProgramArguments")==[dest if updated else source,*args])
        token=(dest if updated else source).encode();need(raw.count(token)==1)
        prior=raw.replace(token,source.encode(),1);replacement=raw.replace(token,dest.encode(),1)
        before=plistlib.loads(prior);after=plistlib.loads(replacement)
        need(sha(prior)==item["sha256"] and before["ProgramArguments"]==[source,*args]
             and after["ProgramArguments"]==[dest,*args] and {**before,"ProgramArguments":[dest,*args]}==after)
        result[path]=(raw,replacement,0o600,pin(path.lstat()))
    return result,sha(canonical(links))


def actor_state(login,p,generation,loaded):
    # Exact service observation only. Owner's separate reviewed helper
    # disarms/reboots these services; this code never mutates launchd.
    for role in TIMERS:
        label=p["timers"][role]["label"]
        result=subprocess.run(["/bin/launchctl","print","gui/"+str(os.getuid())+"/"+label],capture_output=True,timeout=5)
        if not loaded:
            need(result.returncode!=0 and b"Could not find service" in result.stderr and label.encode() in result.stderr)
        else:
            need(result.returncode==0 and not result.stderr)
            lines={s.strip() for s in result.stdout.decode().splitlines()}
            program=str(generation/"resource-migration-route")
            need("path = "+str(login/"Library/LaunchAgents"/(label+".plist")) in lines and "program = "+program in lines)
            args_block=re.findall(r"(?m)^\s*arguments = \{[ \t]*\n(.*?)^\s*\}",result.stdout.decode(),re.S|re.M)
            need(len(args_block)==1 and [line.strip() for line in args_block[0].splitlines() if line.strip()]==[program,*TIMERS[role][0]])


def replace_file(path,raw,mode):
    import resource_package as pkg
    temp=path.parent/(".compatible-"+uuid.uuid4().hex)
    pkg.write_file(temp,raw,mode);temp.replace(path);pkg.sync_dir(path.parent)


@contextlib.contextmanager
def exclusive(route,login):
    with route.select_lock(login) as (root,lock,stable,fd):
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);stable()
        # Our authorized progress/completion entries change directory mtime
        # and, on APFS, nlink. Pin directory dev/inode/owner/mode and the
        # full existing lock-file identity, not mutable directory metadata.
        rpin=pin(root.lstat())[:4];lpin=pin(lock)
        def check():
            need(pin(root.lstat())[:4]==rpin and pin(os.fstat(fd))==lpin and pin((root/"handoff.lock").lstat())==lpin)
        check();yield root,lock,check,fd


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


def env_for(route,home):
    env={k:v for k,v in os.environb.items() if k in route.ENV_NAMES};env[b"HOME"]=os.fsencode(home)
    return env


def valid_history_plan(value):
    return (type(value) is dict and set(value)=={"cutoff","hot","archive","archive_bytes","shard_bytes","sha256"}
            and type(value["cutoff"]) is int and 0<value["cutoff"]<=time.time()<2**53
            and matches(HEX,value["sha256"])
            and all(type(value[k]) is int and value[k]>=0 for k in ("hot","archive","archive_bytes","shard_bytes")))


def observe(route,home,generation,helper,pending,ignore,root,fd,gate_fd,controller_fd,*,history=False,output_proof=None,preflight=None):
    proof=lock_witness(root,home,fd,gate_fd,controller_fd)
    def check():
        need(lock_witness(root,home,fd,gate_fd,controller_fd)==proof)
        for path,borrowed,expected in zip(lock_paths(root,home),proof["fds"],proof["pins"]):
            inherited_exclusive(path,borrowed,tuple(expected))
    check();extra=[];output_fds=()
    if history:
        need(output_proof is not None);extra=[json.dumps(output_proof,separators=(",",":"))]
        if output_proof["fd"] is not None:output_fds=(output_proof["fd"],)
    else:need(output_proof is None)
    if preflight is not None:
        need(history and pending is None and ignore is None);extra.append(json.dumps(preflight,separators=(",",":")))
    mode="--probe-history-preflight" if preflight is not None else "--probe-history-old" if history else "--probe"
    try:
        result=subprocess.run([str(route.fixed_python()),"-I","-B",str(helper.parent/"resource_compatible_upgrade.py"),
            mode,str(generation),str(helper),json.dumps(pending,separators=(",",":")),ignore or "",json.dumps(proof,separators=(",",":")),*extra],
            env=env_for(route,home),stdin=subprocess.DEVNULL,capture_output=True,cwd=generation,
            pass_fds=(fd,gate_fd,controller_fd,*output_fds),timeout=90)
    finally:
        # subprocess.run reaps even on timeout; the parent still owns the
        # same lock descriptors until this proof and its outer fences finish.
        check()
    need(result.returncode==0 and not result.stderr)
    value=json.loads(result.stdout)
    plan=None
    if preflight is not None:
        need(type(value) is dict and set(value)=={"before","preflight"} and valid_history_plan(value["preflight"])
             and value["preflight"]["cutoff"]==preflight["cutoff"])
        plan,value=value["preflight"],value["before"]
    need(type(value) is dict and set(value)=={"native","native_count","manager","groups","histories","registry","record_count","pending","target_registered"}
         and all(matches(HEX,value[k]) for k in ("native","manager","registry","groups"))
         and set(value["histories"])==({"envelopes","diagnostics","resource-outcomes","resource-waiting","manager_witnesses","maintenance_policy"}|({"output_quiescence"} if history else set())) and all(matches(HEX,x) for x in value["histories"].values())
         and all(type(value[k]) is int and value[k]>=0 for k in ("native_count","record_count"))
         and all(type(value[k]) is bool for k in ("pending","target_registered")))
    return (value,plan) if preflight is not None else value


def history_child(args):
    generation,source,root=map(Path,args[:3]);phase=args[3];before=json.loads(args[4]);proof=json.loads(args[5])
    # The selector/progress root must be the same canonical root whose
    # existing handoff lock is actually borrowed from the trusted parent.
    need(phase in ("build","verify") and root==lock_proof_root(proof))
    output_proof=json.loads(args[6])
    sys.path.insert(0,str(generation))
    import resource_runtime as rt
    import resource_park as park
    from resource_history_runtime import migrate_shadow,verify_migrated
    import resource_package as pkg
    need(rt.INSTALLED and Path(rt.__file__).resolve()==generation/"resource_runtime.py")
    gate,controller,check=borrowed_locks(proof,rt.H)
    selector=private_file(root/"selector.json",16384);selected=pkg.strict_json(selector)
    progress_raw=private_file(root/PROGRESS,128*1024);progress=pkg.strict_json(progress_raw)
    need(selected["state"]=="CLOSED" and selected["generation"]==source.name
         and (rt.H/".local/bin").resolve()==generation and progress["new_generation"]==generation.name
         and progress["before"]==before and valid_history_plan(progress.get("history_plan"))
         and progress["phase"] in ("HISTORY_BUILDING_CLOSED","HISTORY_READY_CLOSED"))
    def closed():
        check()
        need(private_file(root/"selector.json",16384)==selector and private_file(root/PROGRESS,128*1024)==progress_raw
             and (rt.H/".local/bin").resolve()==generation)
        return True
    from resource_history_runtime import closed_observation
    with closed_observation(root,rt.H,generation,gate,controller,check,expect_history=(phase=="verify")):
        rt.activate_protected_fixture_observer()
    t=rt.SOURCE_DELIVERY
    need(t is not None and closed())
    output_check=borrowed_output_fence(output_proof,t.endpoint.root)
    need(verify_output_quiescent(t,output_check)==before["histories"]["output_quiescence"])
    if phase=="build":
        need(progress["phase"]=="HISTORY_BUILDING_CLOSED" and t.history_runtime is None)
        history,value=migrate_shadow(t,gate,controller,pkg.verify_generation(source)["revision"],closed,host_root=root,output_check=output_check,preflight=progress["history_plan"],before=before)
        history.activate();t.history_runtime=history
        need(verify_migrated(t,gate,controller,before,closed,output_check=output_check)==value)
    else:
        need(phase=="verify" and t.history_runtime is not None)
        value=verify_migrated(t,gate,controller,before,closed,output_check=output_check)
    need(closed())
    print(json.dumps(value,separators=(",",":")))


def history_observe(route,home,generation,source,before,phase,root,fd,gate_fd,controller_fd,*,output_proof):
    proof=lock_witness(root,home,fd,gate_fd,controller_fd)
    def check():
        need(lock_witness(root,home,fd,gate_fd,controller_fd)==proof)
        for path,borrowed,expected in zip(lock_paths(root,home),proof["fds"],proof["pins"]):
            inherited_exclusive(path,borrowed,tuple(expected))
    check();need(output_proof is not None);output_fds=() if output_proof["fd"] is None else (output_proof["fd"],)
    try:
        result=subprocess.run([str(route.fixed_python()),"-I","-B",str(generation/"resource_compatible_upgrade.py"),
            "--history",str(generation),str(source),str(root),phase,json.dumps(before,separators=(",",":")),
            json.dumps(proof,separators=(",",":")),json.dumps(output_proof,separators=(",",":"))],env=env_for(route,home),stdin=subprocess.DEVNULL,
            capture_output=True,cwd=generation,pass_fds=(fd,gate_fd,controller_fd,*output_fds),timeout=600)
    finally:check()
    need(result.returncode==0 and not result.stderr)
    value=json.loads(result.stdout)
    need(type(value) is dict and set(value)=={"root","epoch","seq","native_count","cold_count","hot_count","registry_count","manifest","marker_sha256"}
         and matches(HEX,value["root"]) and matches(HEX,value["manifest"]) and matches(HEX,value["marker_sha256"]) and matches(GEN,value["epoch"])
         and all(type(value[k]) is int and value[k]>=0 for k in ("seq","native_count","cold_count","hot_count","registry_count"))
         and value["seq"]==0 and value["native_count"]==before["native_count"])
    return value


def old_pins(p,data):
    need(all(data[k]==p["old_"+k] for k in ("generation","revision","artifact_sha256"))
         and all(data[k]==p[k] for k in ("manager_config","activation_digest","legacy_digest","manager_home")))


def closed_state(route,root,lock,stable,login,home,p,progress):
    import resource_package as pkg
    old=home/".local/admission-versions"/p["old_generation"]
    new=home/".local/admission-versions"/progress["new_generation"]
    original=bytes.fromhex(progress["old_selector_hex"]);need(sha(original)==p["selector_sha256"])
    prior=pkg.strict_json(original);old_pins(p,prior)
    closed={**prior,"state":"CLOSED"};need(prior["state"]=="PROTECTED_ACTIVE" and closed["lock"]==[lock.st_dev,lock.st_ino]
        and private_file(root/"selector.json")==canonical(closed))
    route.frozen_view(root,login,closed)
    old_manifest=pkg.verify_generation(old);new_manifest=pkg.verify_generation(new)
    need(old_manifest["version"]==pkg.PREVIOUS_VERSION and old_manifest["artifact_sha256"]==p["old_artifact_sha256"]
         and old_manifest["revision"]==p["old_revision"] and "resource-migration-route" in old_manifest["files"]
         and new_manifest["version"]==pkg.VERSION and new_manifest["artifact_sha256"]==p["new_artifact_sha256"]
         and new_manifest["revision"]==p["new_revision"])
    active={**closed,"state":"PROTECTED_ACTIVE","generation":new.name,"revision":p["new_revision"],"artifact_sha256":p["new_artifact_sha256"]}
    if p["schema"]==2 and "history" in progress:
        value=progress["history"]["parity"]
        active.update(schema=2,history={k:value[k] for k in ("epoch","manifest","marker_sha256")})
    route.verify_manager(home,new,active)
    _,links=actor_files(login,p,old,new,updated=True);need(links==progress["shim_links"])
    stable();return old,new,active


def closed_registration_child(args):
    """One registry-only recovery under the parent's exact CLOSED fences."""
    generation,explicit_root,plan_path=map(Path,args[:3])
    plan_sha,progress_sha,proof_raw=args[3:]
    proof=json.loads(proof_raw);root=lock_proof_root(proof)
    need(root==explicit_root and matches(HEX,plan_sha) and matches(HEX,progress_sha)
         and generation.is_absolute() and generation.resolve(strict=True)==generation
         and Path(__file__).resolve()==generation/"resource_compatible_upgrade.py"
         and Path.cwd()==generation)
    home=Path.home()
    need(generation==home/".local/admission-versions"/generation.name and matches(GEN,generation.name))
    sys.path.insert(0,str(generation))
    gate,controller,borrowed=borrowed_locks(proof,home)
    import resource_package as pkg
    import resource_migration_route as route
    login=route.safe_home(root.parent.parent,private=False)
    need(home==route.safe_home(home,private=True) and home!=login and home not in login.parents
         and not home.is_relative_to(login/".local/state") and not home.is_relative_to(root))
    raw=private_file(root/PROGRESS,128*1024)
    need(sha(raw)==progress_sha)
    progress=pkg.strict_json(raw)
    fields={"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links"}
    need(type(progress) is dict and set(progress)==fields and type(progress["schema"]) is int
         and progress["schema"]==1 and progress["phase"]=="RECOVERY_IN_PROGRESS"
         and progress["plan_sha256"]==plan_sha and progress["new_generation"]==generation.name)
    p=load_plan(plan_path,plan_sha,login,home)
    pending=p["pending"];before=progress["before"]
    need(p["schema"]==1 and pending is not None and type(before) is dict
         and before.get("pending") is True and before.get("target_registered") is False)
    root_pin=pin(root.lstat())[:4]
    lock=os.fstat(proof["fds"][0])
    selector=private_file(root/"selector.json",16384)
    previous=pkg.strict_json(bytes.fromhex(progress["old_selector_hex"]))
    need(previous["schema"]==1 and selector==canonical({**previous,"state":"CLOSED"}))

    def pinned():
        borrowed()
        need(os.getppid()==proof["parent"] and pin(root.lstat())[:4]==root_pin
             and private_file(root/"selector.json",16384)==selector
             and private_file(root/PROGRESS,128*1024)==raw
             and sha(private_file(plan_path,1024*1024))==plan_sha
             and (home/".local/bin").resolve(strict=True)==generation)

    old,new,_=closed_state(route,root,lock,pinned,login,home,p,progress)
    need(new==generation and old!=new)
    import resource_runtime as rt
    import resource_park as park
    from resource_delivery import _dispatch_digest
    from resource_history_runtime import _migration_raw,closed_observation
    from resource_protected import InstalledTransport
    need(rt.INSTALLED and rt.H==home and Path(rt.__file__).resolve()==generation/"resource_runtime.py")
    with closed_observation(root,home,generation,gate,controller,pinned,expect_history=False):
        with park.tick_budget(seconds=15):
            rt.activate_protected_fixture_observer()
            t=rt.SOURCE_DELIVERY
            need(type(t) is InstalledTransport and t.history_runtime is None and t.ctx is None and t.payload is None)
            snapshot=_migration_raw(t)
            need(group_digest(t.ad,snapshot)==before["groups"] and len(snapshot["tasks"])==before["native_count"]
                 and pending["task_id"] in snapshot["tasks"])
            whole=_dispatch_digest(snapshot);target=_dispatch_digest(snapshot["tasks"][pending["task_id"]])
            authority=SimpleNamespace(check=pinned,task=pending["task_id"],journal_sha256=pending["journal_sha256"],
                                      native_digest=whole,target_digest=target,raw=lambda:_migration_raw(t))
            recovered=park._reconcile_registration_locked(pending["request_id"],gate,closed=authority)
            need(recovered==pending["task_id"])
        pinned()
    print(recovered)


def preflight_active(route,pkg,home,login,root,lock,stable,fd,budget,p,plan_path,plan_sha,
                     artifact,artifact_sha256,revision):
    """Read-only old-installation planning; candidate extraction is temporary."""
    need(p["schema"]==2 and artifact is not None and artifact_sha256==p["new_artifact_sha256"]
         and revision==p["new_revision"] and not os.path.lexists(root/PROGRESS))
    raw,selected,manager,old=route.read_active(root,lock,login)
    need(manager==home and sha(raw)==p["selector_sha256"]);old_pins(p,selected)
    old_manifest=pkg.verify_generation(old)
    need(old_manifest["version"]==pkg.PREVIOUS_VERSION and "resource-migration-route" in old_manifest["files"])
    route.frozen_view(root,login,selected)
    raw_artifact=private_file(artifact,pkg.MAX_ARCHIVE,0o400)
    metadata,_=pkg.parse_artifact(raw_artifact,artifact_sha256,revision)
    need(metadata["version"]==pkg.VERSION)
    with tempfile.TemporaryDirectory(prefix="pueue-preflight-") as folder:
        scratch=Path(folder).resolve(strict=True)
        need(not scratch.is_relative_to(home) and not scratch.is_relative_to(login))
        candidate=scratch/uuid.uuid4().hex;candidate.mkdir(mode=0o700)
        pkg.populate(candidate,raw_artifact,artifact_sha256,revision)
        pkg.package_selfcheck(candidate,home)
        verified=pkg.verify_generation(candidate)
        need(verified["version"]==pkg.VERSION and verified["artifact_sha256"]==artifact_sha256
             and verified["revision"]==revision)
        helper=candidate/"resource_registration_recovery.py"
        with manager_fence(home,history=True,budget=budget) as (check,gate_fd,controller_fd):
            # Current timers may be loaded, but route EX and manager fences
            # refuse any concurrent active job or incomplete worker evidence.
            actor_state(login,p,old,True);actors,links=actor_files(login,p,old,candidate)
            proof={"cutoff":int(time.time()),"selector":p["selector_sha256"],"revision":revision,
                   "artifact":artifact_sha256,"scratch":str(scratch)}
            before,history_plan=observe(route,home,old,helper,None,None,root,fd,gate_fd,controller_fd,
                history=True,output_proof=check.output_proof,preflight=proof)
            need(valid_history_plan(history_plan) and pkg.verify_generation(old)==old_manifest
                 and pkg.verify_generation(candidate)==verified)
            check();stable();route.verify_manager(home,old,selected)
            need(private_file(root/"selector.json")==raw and load_plan(plan_path,plan_sha,login,home)==p
                 and not os.path.lexists(root/PROGRESS) and (home/".local/bin").resolve()==old
                 and actor_files(login,p,old,candidate)==(actors,links))
            actor_state(login,p,old,True)
            usage=os.statvfs(home/".local/state/resource-protected-v1")
            needed=history_plan["archive_bytes"]+history_plan["shard_bytes"]
            need(needed<=usage.f_bavail*usage.f_frsize);check()
    # No internal paths, command or keyed proof are emitted. Actual switch
    # always recomputes preflight under the existing stopped-actor fences.
    print(json.dumps({"state":"PREFLIGHT_OK","native_count":before["native_count"],
        "hot":history_plan["hot"],"archive":history_plan["archive"],
        "archive_bytes":history_plan["archive_bytes"],"shard_bytes":history_plan["shard_bytes"],
        "disk_lower_bound_bytes":needed},separators=(",",":")))


def manage(home,artifact,artifact_sha256,revision,plan_path,plan_sha,phase,confirm_recover=False):
    import resource_package as pkg
    import resource_migration_route as route
    need(matches(HEX,plan_sha) and phase in ("preflight","switch","recover","finalize"))
    login=route.login_home();need(Path.home()==login and home.resolve()==home and home!=login)
    p=load_plan(plan_path,plan_sha,login,home)
    local=home/".local";packages=local/"admission-versions";pkg.private_dir(packages,0o700)
    with exclusive(route,login) as (root,lock,stable,fd),migration_fd_budget(home) as budget:
        progress_path=root/PROGRESS
        package_fd=os.open(packages,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fcntl.flock(package_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def record(progress):replace_file(progress_path,canonical(progress),0o600)
            if phase=="preflight":
                need(not confirm_recover and not os.path.lexists(local/".package-switch-pending")
                     and not any(n.startswith((".switch-",".compatible-link-")) for n in os.listdir(local))
                     and not any(n.startswith(".pending-") for n in os.listdir(packages)))
                return preflight_active(route,pkg,home,login,root,lock,stable,fd,budget,p,plan_path,plan_sha,
                    artifact,artifact_sha256,revision)
            if phase=="switch":
                need(not os.path.lexists(local/".package-switch-pending")
                     and not any(n.startswith((".switch-",".compatible-link-")) for n in os.listdir(local))
                     and not any(n.startswith(".pending-") for n in os.listdir(packages)))
                need(not confirm_recover and not os.path.lexists(progress_path) and artifact is not None and
                     artifact_sha256==p["new_artifact_sha256"] and revision==p["new_revision"])
                raw,selected,manager,old=route.read_active(root,lock,login)
                need(manager==home and sha(raw)==p["selector_sha256"]);old_pins(p,selected)
                manifest=pkg.verify_generation(old)
                need(manifest["version"]==pkg.PREVIOUS_VERSION and "resource-migration-route" in manifest["files"])
                view,_=route.frozen_view(root,login,selected)
                if p["pending"] is not None:need(not any(r.request_id==p["pending"]["request_id"] for r in view.registry.records))
                # Only prepare the exact new immutable generation; the
                # ordinary protected-state upgrade/rollback stays denied.
                raw_artifact=private_file(artifact,pkg.MAX_ARCHIVE,0o400)
                meta,_=pkg.parse_artifact(raw_artifact,artifact_sha256,revision);need(meta["version"]==pkg.VERSION)
                new=packages/uuid.uuid4().hex;staging=packages/(".pending-"+new.name);staging.mkdir(mode=0o700)
                pkg.populate(staging,raw_artifact,artifact_sha256,revision);pkg.package_selfcheck(staging,home)
                pkg.publish_generation(package_fd,staging,new,artifact_sha256,revision)
                verified=pkg.verify_generation(new)
                need(verified["version"]==pkg.VERSION and verified["artifact_sha256"]==artifact_sha256 and verified["revision"]==revision)
                helper=new/"resource_registration_recovery.py"
                with manager_fence(home,history=p["schema"]==2,budget=budget) as (check,gate_fd,controller_fd):
                    actor_state(login,p,old,False);actors,links=actor_files(login,p,old,new)
                    history_plan=None
                    if p["schema"]==2:
                        proof={"cutoff":int(time.time()),"selector":p["selector_sha256"],
                               "revision":revision,"artifact":artifact_sha256}
                        before,history_plan=observe(route,home,old,helper,None,None,root,fd,gate_fd,controller_fd,
                            history=True,output_proof=check.output_proof,preflight=proof)
                        need(valid_history_plan(history_plan) and pkg.verify_generation(old)==manifest
                             and pkg.verify_generation(new)==verified)
                    else:
                        before=observe(route,home,old,helper,p["pending"],None,root,fd,gate_fd,controller_fd)
                    check();stable();route.verify_manager(home,old,selected)
                    need(private_file(root/"selector.json")==raw and load_plan(plan_path,plan_sha,login,home)==p)
                    actor_state(login,p,old,False)
                    if history_plan is not None:
                        # A fresh check at the actual switch boundary. The
                        # child measured exact archive/shard bytes only; not a promise
                        # that other copied files or filesystem overhead fit.
                        disk=os.statvfs(home/".local/state/resource-protected-v1")
                        need(history_plan["archive_bytes"]+history_plan["shard_bytes"]<=disk.f_bavail*disk.f_frsize)
                    closed={**selected,"state":"CLOSED"}
                    # No changed link/actor before durable CLOSED.
                    replace_file(root/"selector.json",canonical(closed),0o600)
                    need(private_file(root/"selector.json")==canonical(closed))
                    progress={"schema":1,"plan_sha256":plan_sha,"phase":"CLOSED","new_generation":new.name,
                              "old_selector_hex":raw.hex(),"before":before,"shim_links":links}
                    if history_plan is not None:progress["history_plan"]=history_plan
                    record(progress)
                    temp=local/(".compatible-link-"+uuid.uuid4().hex)
                    temp.symlink_to(new.relative_to(local));temp.replace(local/"bin");pkg.sync_dir(local)
                    need((local/"bin").resolve()==new)
                    progress["phase"]="BIN_SWITCHED";record(progress)
                    for path,(original,replacement,mode,identity) in actors.items():
                        need(private_file(path,mode=mode)==original and pin(path.lstat())==identity)
                        replace_file(path,replacement,mode)
                        need(private_file(path,mode=mode)==replacement)
                    progress["phase"]="ACTORS_REPINNED";record(progress)
                    _,verified,_=closed_state(route,root,lock,stable,login,home,p,progress)
                    need(observe(route,home,verified,helper,p["pending"],None,root,fd,gate_fd,controller_fd,**({"history":True,"output_proof":check.output_proof} if p["schema"]==2 else {}))==before);check()
                    if p["schema"]==2:
                        progress["phase"]="HISTORY_BUILDING_CLOSED";record(progress)
                        value=history_observe(route,home,verified,old,before,"build",root,fd,gate_fd,controller_fd,output_proof=check.output_proof)
                        progress["history"]={"schema":1,"old_revision":p["old_revision"],"new_revision":p["new_revision"],
                            "old_artifact":p["old_artifact_sha256"],"new_artifact":p["new_artifact_sha256"],
                            "before_sha256":sha(canonical(before)),"parity":value}
                        progress["phase"]="HISTORY_READY_CLOSED";record(progress)
                        need(history_observe(route,home,verified,old,before,"verify",root,fd,gate_fd,controller_fd,output_proof=check.output_proof)==value)
                    else:progress["phase"]="READY_CLOSED";record(progress)
                    print("READY_CLOSED; no daemon or payload action")
                return
            need(artifact is None and artifact_sha256 is None and revision is None)
            progress=pkg.strict_json(private_file(progress_path,128*1024))
            need(type(progress) is dict and set(progress) in ({"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links"},
                 {"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links","recovered"},
                 {"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links","history","history_plan"})
                 and (valid_history_plan(progress.get("history_plan")) if p["schema"]==2 else "history_plan" not in progress)
                 and progress.get("schema")==1 and progress.get("plan_sha256")==plan_sha
                 and progress.get("phase") in ("READY_CLOSED","RECOVERED_CLOSED","HISTORY_READY_CLOSED") and matches(GEN,progress.get("new_generation")))
            old,new,active=closed_state(route,root,lock,stable,login,home,p,progress)
            helper=new/"resource_registration_recovery.py";pending=p["pending"]
            if phase=="recover":
                need(pending is not None and confirm_recover and progress["phase"]=="READY_CLOSED")
                actor_state(login,p,new,False)
                with manager_fence(home,budget=budget) as (check,gate_fd,controller_fd):
                    need(observe(route,home,new,helper,pending,None,root,fd,gate_fd,controller_fd)==progress["before"])
                    check();stable()
                    # An uncertain outcome leaves CLOSED, with no automatic
                    # replay. Start/controller and worker fences never drop.
                    progress["phase"]="RECOVERY_IN_PROGRESS";record(progress)
                    progress_raw=canonical(progress)
                    need(private_file(progress_path,128*1024)==progress_raw)
                    proof=lock_witness(root,home,fd,gate_fd,controller_fd)
                    try:
                        result=subprocess.run([str(route.fixed_python()),"-I","-B",str(new/"resource_compatible_upgrade.py"),
                            "--recover-registration-closed",str(new),str(root),str(plan_path),plan_sha,sha(progress_raw),
                            canonical(proof).decode("ascii")],env=env_for(route,home),stdin=subprocess.DEVNULL,
                            cwd=new,capture_output=True,pass_fds=(fd,gate_fd,controller_fd),timeout=90)
                    finally:
                        check();stable()
                    need(result.returncode==0 and result.stdout==pending["task_id"].encode()+b"\n" and not result.stderr
                         and private_file(progress_path,128*1024)==progress_raw)
                    after=observe(route,home,new,helper,None,pending["task_id"],root,fd,gate_fd,controller_fd);before=progress["before"]
                    need(all(after[k]==before[k] for k in ("native","native_count","manager","groups","histories","registry"))
                         and after["record_count"]==before["record_count"]+1 and not after["pending"] and after["target_registered"])
                    check();stable()
                    _,_,verified=closed_state(route,root,lock,stable,login,home,p,progress);need(verified==active)
                    progress["phase"]="RECOVERED_CLOSED";progress["recovered"]=after;record(progress)
                    need(private_file(progress_path,128*1024)==canonical(progress))
                print("RECOVERED_CLOSED; dispatcher remains held");return
            need(not confirm_recover and ((pending is None and progress["phase"]==("HISTORY_READY_CLOSED" if p["schema"]==2 else "READY_CLOSED")) or
                 (pending is not None and progress["phase"]=="RECOVERED_CLOSED")))
            actor_state(login,p,new,True)
            with manager_fence(home,history=p["schema"]==2,budget=budget) as (check,gate_fd,controller_fd):
                expected=progress["recovered"] if pending is not None else progress["before"]
                if p["schema"]==2:
                    value=history_observe(route,home,new,old,expected,"verify",root,fd,gate_fd,controller_fd,output_proof=check.output_proof)
                    need(progress.get("history")=={"schema":1,"old_revision":p["old_revision"],"new_revision":p["new_revision"],
                        "old_artifact":p["old_artifact_sha256"],"new_artifact":p["new_artifact_sha256"],
                        "before_sha256":sha(canonical(expected)),"parity":value})
                else:need(observe(route,home,new,helper,None,pending["task_id"] if pending else None,root,fd,gate_fd,controller_fd)==expected)
                actor_state(login,p,new,True);check()
                _,_,verified=closed_state(route,root,lock,stable,login,home,p,progress);need(verified==active)
                # Preserve the proof and keep the intake blocker until ACTIVE
                # itself has been durably published and independently read back.
                # A process death before retirement leaves FINALIZING blocked;
                # after retirement the ACTIVE selector was already verified.
                pkg.write_file(root/("compatible-upgrade-complete-"+new.name+".json"),canonical(progress),0o600);pkg.sync_dir(root)
                progress={**progress,"phase":"FINALIZING"}
                record(progress);need(private_file(progress_path)==canonical(progress))
                closed=canonical({**pkg.strict_json(bytes.fromhex(progress["old_selector_hex"])),"state":"CLOSED"})
                active_bytes=canonical(active)
                try:
                    replace_file(root/"selector.json",active_bytes,0o600)
                    need(private_file(root/"selector.json")==active_bytes);stable();check()
                    progress_path.unlink();pkg.sync_dir(root)
                    need(not os.path.lexists(progress_path) and private_file(root/"selector.json")==active_bytes)
                    stable()
                    if p["schema"]==2:check.complete()
                    else:check()
                except (Exception,KeyboardInterrupt):
                    # The rename or unlink may have succeeded before failure.
                    # Under the still-held EX fence restore and verify CLOSED;
                    # preserve a non-resumable progress marker even if the
                    # original blocker was already unlinked. No blind retry.
                    try:
                        replace_file(root/"selector.json",closed,0o600)
                        need(private_file(root/"selector.json")==closed)
                        progress={**progress,"phase":"FINALIZATION_HELD"}
                        record(progress)
                        need(private_file(progress_path)==canonical(progress));stable();check()
                    except (Exception,KeyboardInterrupt):
                        raise FinalizationUncertain("activation state UNKNOWN; retain operator fence and complete proof") from None
                    raise FinalizationHeld("activation interrupted; CLOSED verified, retain progress") from None
                print("PROTECTED_ACTIVE")
        finally:os.close(package_fd)


if __name__=="__main__":
    try:
        need(sys.flags.isolated and sys.dont_write_bytecode)
        if sys.argv[1:2]==["--recover-registration-closed"]:
            need(len(sys.argv)==8);closed_registration_child(sys.argv[2:])
        elif sys.argv[1:2]==["--history"]:
            need(len(sys.argv)==9);history_child(sys.argv[2:])
        else:
            modes={"--probe":7,"--probe-history-old":8,"--probe-history-preflight":9}
            need(len(sys.argv)>1 and len(sys.argv)==modes.get(sys.argv[1]))
            probe(sys.argv[2:],history=sys.argv[1]!="--probe",preflight=sys.argv[1]=="--probe-history-preflight")
    except (Exception,KeyboardInterrupt):
        print("HOLD: compatible update observation unavailable",file=sys.stderr);raise SystemExit(75)
