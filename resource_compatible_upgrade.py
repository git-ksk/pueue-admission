"""Explicit, owner-planned compatible protected update; no daemon or payload actions."""
import contextlib, errno, fcntl, hashlib, json, os, plistlib, re, runpy, stat, subprocess, sys, uuid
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


def need(ok):
    if not ok:raise ValueError("compatible protected update held")


class FinalizationHeld(ValueError):
    """Activation attempt stopped; CLOSED and durable progress verified."""


class FinalizationUncertain(ValueError):
    """Activation state cannot be verified; operator fence must remain."""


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
    need(type(p) is dict and set(p)=={"schema","old_generation","old_revision","old_artifact_sha256","new_revision",
         "new_artifact_sha256","selector_sha256","manager_home","manager_config","activation_digest","legacy_digest",
         "shim_dir","shims","timers","pending"} and type(p["schema"]) is int and p["schema"]==1
         and p["manager_home"]==str(home) and matches(GEN,p["old_generation"])
         and matches(REV,p["old_revision"]) and matches(REV,p["new_revision"])
         and p["old_revision"]!=p["new_revision"]
         and all(matches(HEX,p[k]) for k in ("old_artifact_sha256","new_artifact_sha256","selector_sha256",
              "manager_config","activation_digest","legacy_digest")) and p["old_artifact_sha256"]!=p["new_artifact_sha256"])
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


def borrowed_locks(witness,home):
    need(type(witness) is dict and set(witness)=={"parent","root","fds","pins"}
         and type(witness["parent"]) is int and witness["parent"]==os.getppid()
         and type(witness["root"]) is str and type(witness["fds"]) is list
         and len(witness["fds"])==3 and all(type(fd) is int and fd>2 for fd in witness["fds"])
         and len(set(witness["fds"]))==3 and type(witness["pins"]) is list and len(witness["pins"])==3)
    paths=lock_paths(Path(witness["root"]),home)
    fds=witness["fds"];pins=witness["pins"]
    need(all(type(value) is list and len(value)==8 and all(type(x) is int for x in value) for value in pins))
    def check():
        for path,fd,expected in zip(paths,fds,pins):
            inherited_exclusive(path,fd,tuple(expected))
    check()
    return SimpleNamespace(fd=fds[1]),fds[2],check


@contextlib.contextmanager
def manager_fence(home):
    from install import _worker_locks
    state=home/".local/state";locks=_worker_locks(os.listdir(state));held=[]
    try:
        for name in ("resource-park-controller.lock","resource-start.lock",*sorted(locks)):
            path=state/name;before=path.lstat();fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
            empty=name in ("resource-start.lock","resource-park-controller.lock")
            held.append((path,fd,pin(before),empty))
            need(lock_pin(path,fd,empty=empty)==pin(before))
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        def check():
            need(_worker_locks(os.listdir(state))==locks)
            for path,fd,expected,empty in held:need(lock_pin(path,fd,empty=empty)==expected)
        check()
        try:yield check,held[1][1],held[0][1]
        finally:check()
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


def probe(args):
    """Read-only child under outer EX/controller/start/worker fences."""
    generation=Path(args[0]);helper=Path(args[1]);pending=json.loads(args[2]);ignore=args[3] or None
    lock_proof=json.loads(args[4])
    sys.path.insert(0,str(generation))
    import resource_runtime as rt
    import resource_park as park
    import resource_dispatch as dispatch
    from resource_protected import InstalledTransport
    from resource_payload import _strict_json,KeyRef
    from resource_delivery import _dispatch_digest
    need(rt.INSTALLED and Path(rt.__file__).resolve()==generation/"resource_runtime.py")
    gate,controller,check=borrowed_locks(lock_proof,rt.H)
    rt.activate_protected_fixture_observer();t=rt.SOURCE_DELIVERY
    need(type(t) is InstalledTransport and t.ctx is None and t.payload is None)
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
    for i,row in s["tasks"].items():
        need(row.get("_protected_delivery") is not None and set(row["status"]) in ({"Done"},{"Stashed"}))
        rec=records.get(i)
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
    if os.path.lexists(maintenance):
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
    obs.check();check()
    # Authenticated metadata and ciphertext digests only; no raw/secrets.
    print(json.dumps({"native":sha(canonical(native)),"native_count":len(native),"manager":sha(canonical(authority)),"groups":topology,
        "histories":histories,"registry":sha(canonical({i:r for i,r in records.items() if i!=ignore})),
        "record_count":len(records),"pending":pending is not None,"target_registered":ignore in records},separators=(",",":")))


def env_for(route,home):
    env={k:v for k,v in os.environb.items() if k in route.ENV_NAMES};env[b"HOME"]=os.fsencode(home)
    return env


def observe(route,home,generation,helper,pending,ignore,root,fd,gate_fd,controller_fd):
    proof=lock_witness(root,home,fd,gate_fd,controller_fd)
    def check():
        need(lock_witness(root,home,fd,gate_fd,controller_fd)==proof)
        for path,borrowed,expected in zip(lock_paths(root,home),proof["fds"],proof["pins"]):
            inherited_exclusive(path,borrowed,tuple(expected))
    check()
    try:
        result=subprocess.run([str(route.fixed_python()),"-I","-B",str(helper.parent/"resource_compatible_upgrade.py"),
            "--probe",str(generation),str(helper),json.dumps(pending,separators=(",",":")),ignore or "",json.dumps(proof,separators=(",",":"))],
            env=env_for(route,home),stdin=subprocess.DEVNULL,capture_output=True,cwd=generation,
            pass_fds=(fd,gate_fd,controller_fd),timeout=90)
    finally:
        # subprocess.run reaps even on timeout; the parent still owns the
        # same lock descriptors until this proof and its outer fences finish.
        check()
    need(result.returncode==0 and not result.stderr)
    value=json.loads(result.stdout)
    need(type(value) is dict and set(value)=={"native","native_count","manager","groups","histories","registry","record_count","pending","target_registered"}
         and all(matches(HEX,value[k]) for k in ("native","manager","registry","groups"))
         and set(value["histories"])=={"envelopes","diagnostics","resource-outcomes","resource-waiting","manager_witnesses","maintenance_policy"} and all(matches(HEX,x) for x in value["histories"].values())
         and all(type(value[k]) is int and value[k]>=0 for k in ("native_count","record_count"))
         and all(type(value[k]) is bool for k in ("pending","target_registered")))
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
    route.verify_manager(home,new,active)
    _,links=actor_files(login,p,old,new,updated=True);need(links==progress["shim_links"])
    stable();return old,new,active


def manage(home,artifact,artifact_sha256,revision,plan_path,plan_sha,phase,confirm_recover=False):
    import resource_package as pkg
    import resource_migration_route as route
    need(matches(HEX,plan_sha) and phase in ("switch","recover","finalize"))
    login=route.login_home();need(Path.home()==login and home.resolve()==home and home!=login)
    p=load_plan(plan_path,plan_sha,login,home)
    local=home/".local";packages=local/"admission-versions";pkg.private_dir(packages,0o700)
    with exclusive(route,login) as (root,lock,stable,fd):
        progress_path=root/PROGRESS
        package_fd=os.open(packages,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fcntl.flock(package_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            def record(progress):replace_file(progress_path,canonical(progress),0o600)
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
                with manager_fence(home) as (check,gate_fd,controller_fd):
                    actor_state(login,p,old,False);actors,links=actor_files(login,p,old,new)
                    before=observe(route,home,old,helper,p["pending"],None,root,fd,gate_fd,controller_fd)
                    check();stable();route.verify_manager(home,old,selected)
                    need(private_file(root/"selector.json")==raw and load_plan(plan_path,plan_sha,login,home)==p)
                    actor_state(login,p,old,False)
                    closed={**selected,"state":"CLOSED"}
                    # No changed link/actor before durable CLOSED.
                    replace_file(root/"selector.json",canonical(closed),0o600)
                    need(private_file(root/"selector.json")==canonical(closed))
                    progress={"schema":1,"plan_sha256":plan_sha,"phase":"CLOSED","new_generation":new.name,
                              "old_selector_hex":raw.hex(),"before":before,"shim_links":links}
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
                    need(observe(route,home,verified,helper,p["pending"],None,root,fd,gate_fd,controller_fd)==before);check()
                    progress["phase"]="READY_CLOSED";record(progress)
                    print("READY_CLOSED; no daemon or payload action")
                return
            need(artifact is None and artifact_sha256 is None and revision is None)
            progress=pkg.strict_json(private_file(progress_path,128*1024))
            need(type(progress) is dict and set(progress) in ({"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links"},
                 {"schema","plan_sha256","phase","new_generation","old_selector_hex","before","shim_links","recovered"})
                 and progress.get("schema")==1 and progress.get("plan_sha256")==plan_sha
                 and progress.get("phase") in ("READY_CLOSED","RECOVERED_CLOSED") and matches(GEN,progress.get("new_generation")))
            old,new,active=closed_state(route,root,lock,stable,login,home,p,progress)
            helper=new/"resource_registration_recovery.py";pending=p["pending"]
            if phase=="recover":
                need(pending is not None and confirm_recover and progress["phase"]=="READY_CLOSED")
                actor_state(login,p,new,False)
                with manager_fence(home) as (check,gate_fd,controller_fd):
                    need(observe(route,home,new,helper,pending,None,root,fd,gate_fd,controller_fd)==progress["before"])
                # Old start/controller fences released only while EX/CLOSED;
                # the new normal reconciliation acquires its own Gate.
                # Mark attempt first: a lost response never auto-retries.
                progress["phase"]="RECOVERY_IN_PROGRESS";record(progress)
                code="import sys,runpy; from pathlib import Path; g=Path(sys.argv.pop(1)); sys.path.insert(0,str(g)); sys.argv[0]=str(g/'resource_park.py'); runpy.run_path(sys.argv[0],run_name='__main__')"
                result=subprocess.run([str(route.fixed_python()),"-I","-B","-c",code,str(new),
                    "reconcile-registration",pending["request_id"]],env=env_for(route,home),stdin=subprocess.DEVNULL,
                    cwd=new,capture_output=True,pass_fds=(fd,),timeout=90)
                need(result.returncode==0 and result.stdout==pending["task_id"].encode()+b"\n" and not result.stderr)
                with manager_fence(home) as (check,gate_fd,controller_fd):
                    after=observe(route,home,new,helper,None,pending["task_id"],root,fd,gate_fd,controller_fd);before=progress["before"]
                    need(all(after[k]==before[k] for k in ("native","native_count","manager","groups","histories","registry"))
                         and after["record_count"]==before["record_count"]+1 and not after["pending"] and after["target_registered"])
                    progress["phase"]="RECOVERED_CLOSED";progress["recovered"]=after;record(progress)
                print("RECOVERED_CLOSED; dispatcher remains held");return
            need(not confirm_recover and ((pending is None and progress["phase"]=="READY_CLOSED") or
                 (pending is not None and progress["phase"]=="RECOVERED_CLOSED")))
            actor_state(login,p,new,True)
            with manager_fence(home) as (check,gate_fd,controller_fd):
                expected=progress["recovered"] if pending is not None else progress["before"]
                need(observe(route,home,new,helper,None,pending["task_id"] if pending else None,root,fd,gate_fd,controller_fd)==expected)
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
                    stable();check()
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
        need(sys.argv[1:2]==["--probe"] and len(sys.argv)==7 and sys.flags.isolated and sys.dont_write_bytecode)
        probe(sys.argv[2:])
    except (Exception,KeyboardInterrupt):
        print("HOLD: compatible update observation unavailable",file=sys.stderr);raise SystemExit(75)
