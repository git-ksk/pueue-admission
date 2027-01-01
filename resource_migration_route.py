"""Bounded source-only host routing facade; never creates or changes a selector."""
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import time

import resource_config as config
import resource_legacy_routing as legacy
import resource_package as package

ROOT_NAME = "pueue-admission-route"
ENV_NAMES = frozenset(b"HOME USER LOGNAME PATH SHELL TMPDIR LANG LC_ALL LC_CTYPE TERM".split())
FIXED = {"schema", "state", "lock", "manager_home", "generation", "revision", "artifact_sha256",
         "manager_config", "activation_digest", "legacy_digest", "quarantine_digest", "legacy_fenced"}
GEN = re.compile(r"[0-9a-f]{32}", re.ASCII)
REV = re.compile(r"[0-9a-f]{40}", re.ASCII)
FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
class Held(ValueError):
    pass


class ObservationHeld(Held):
    # Fixed public reason only; never forward child stderr, exception text,
    # task arguments, or native command/status data.
    def __init__(self, reason):
        if reason not in ("OBSERVER_TIMEOUT","OBSERVER_UNAVAILABLE","INVALID_RECEIPT"):
            raise Held("migration route held")
        self.reason=reason


def need(condition):
    if not condition:
        raise Held("migration route held")


def identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def safe_home(path, *, private):
    need(path.is_absolute() and path != Path("/") and path.resolve(strict=True) == path)
    st = path.lstat()
    need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o022
         and (not private or stat.S_IMODE(st.st_mode) == 0o700))
    return path


def login_home():
    need(os.getuid() == os.geteuid() != 0)
    return safe_home(Path(pwd.getpwuid(os.geteuid()).pw_dir), private=False)


@contextlib.contextmanager
def select_lock(login):
    # Existing owner-only lock, never created by a route call. All later
    # coordinated selector changes MUST hold LOCK_EX on this same inode.
    root=login/".local"/ROOT_NAME
    safe_home(root, private=True)
    root_pin=identity(root.lstat())
    fd=os.open(root/"handoff.lock", os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        lock=os.fstat(fd)
        need(stat.S_ISREG(lock.st_mode) and lock.st_uid == os.getuid() and lock.st_nlink == 1
             and stat.S_IMODE(lock.st_mode) == 0o600 and lock.st_size == 0)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        def stable():
            need(identity(root.lstat())==root_pin and identity(os.fstat(fd))==identity(lock)
                 and identity((root/"handoff.lock").lstat())==identity(lock))
        stable()
        yield root, lock, stable, fd
    finally:
        os.close(fd)


def _present(path):
    try:path.lstat()
    except FileNotFoundError:return False
    return True


def read_active(root, lock, login):
    need(not _present(root/"compatible-upgrade-pending.json"))
    raw=package.private_file(root/"selector.json",16384,0o600)
    data=package.strict_json(raw)
    need(type(data) is dict and type(data.get("schema")) is int and data["schema"] in (1,2,3)
         and data.get("state") == "PROTECTED_ACTIVE" and set(data)==(FIXED|({"history"} if data["schema"] in (2,3) else set()))
         and data["lock"]==[lock.st_dev,lock.st_ino] and all(type(v) is int for v in data["lock"])
         and data["legacy_fenced"] is True
         and all(legacy.matches(regex,data[key]) for key,regex in
                 (("generation",GEN),("revision",REV),("artifact_sha256",legacy.HEX),("manager_config",legacy.HEX),
                  ("activation_digest",legacy.HEX),("legacy_digest",legacy.HEX)))
         and (data["quarantine_digest"] is None or legacy.matches(legacy.HEX,data["quarantine_digest"]))
         and type(data["manager_home"]) is str)
    manager=safe_home(Path(data["manager_home"]), private=True)
    need(str(manager)==data["manager_home"] and manager!=login and manager not in login.parents
         and not manager.is_relative_to(login/".local/state") and not manager.is_relative_to(root))
    local=safe_home(manager/".local", private=True)
    packages=safe_home(local/"admission-versions", private=True)
    generation=packages/data["generation"]
    need((local/"bin").is_symlink() and (local/"bin").resolve(strict=True)==generation)
    manifest=package.verify_generation(generation)
    need(manifest["artifact_sha256"]==data["artifact_sha256"] and manifest["revision"]==data["revision"])
    verify_manager(manager,generation,data)
    if data["schema"]!=3:need(not _present(local/FRESH_SELECTION))
    if data["schema"] in (2,3):
        history=data["history"]
        need(type(history) is dict and set(history)=={"epoch","manifest","marker_sha256"}
             and legacy.matches(GEN,history["epoch"]) and all(legacy.matches(legacy.HEX,history[k]) for k in ("manifest","marker_sha256")))
        marker=package.private_file(config.load_config(manager).paths.state_dir/"resource-history-active-v1.json",4096,0o600)
        adoption=package.strict_json(package.private_file(manager/".local/resource-history-required-v1.json",4096,0o600))
        expected={**history,"host_root":str(root)}
        if data["schema"]==3:
            verify_fresh_selection(root,manager,generation,raw,data)
            expected={**history,"kind":"fresh-private","activation_sha256":data["activation_digest"]}
        need(digest(marker)==history["marker_sha256"] and type(adoption) is dict and set(adoption)=={"data","tag"}
             and adoption["data"]==expected and legacy.matches(legacy.HEX,adoption["tag"]))
    else:
        # A history-adopted manager cannot be silently routed using the
        # pre-adoption schema even if an old selector is reintroduced.
        need(not _present(manager/".local/resource-history-required-v1.json"))
    return raw,data,manager,generation


FRESH_SELECTION="resource-fresh-selection-v1.json"


def verify_fresh_selection(root,manager,generation,raw,data):
    """An offline owner pins the exact ACTIVE selector after empty genesis."""
    need(data["schema"]==3 and data["state"]=="PROTECTED_ACTIVE"
         and data["manager_home"]==str(manager) and data["generation"]==generation.name
         and generation==manager/".local/admission-versions"/data["generation"]
         and (manager/".local/bin").resolve(strict=True)==generation
         and not _present(root/"compatible-upgrade-pending.json"))
    pin=package.strict_json(package.private_file(manager/".local"/FRESH_SELECTION,4096,0o600))
    need(pin=={"root":str(root),"selector_sha256":digest(raw)})
    path=manager/".local/state/resource-protected-delivery-v1.json"
    activation=package.private_file(path,4096,0o600)
    value=package.strict_json(activation)
    need(digest(activation)==data["activation_digest"] and value["schema"]==3
         and value["mode"]=="fresh-private" and value["state"]=="PROTECTED_ACTIVE"
         and value["history"]==data["history"])


def verify_manager(manager,generation,data):
    local=safe_home(manager/".local",private=True)
    need((local/"bin").is_symlink() and (local/"bin").resolve(strict=True)==generation)
    cfg=config.load_config(manager)
    need(not cfg.is_default and cfg.identity_digest==data["manager_config"]
         and cfg.paths.bin_dir==local/"bin" and cfg.paths.state_dir==local/"state"
         and cfg.paths.pueue==manager/"private-client")
    safe_home(cfg.paths.state_dir, private=True)
    activation=package.private_file(cfg.paths.state_dir/"resource-protected-delivery-v1.json",4096,0o600)
    need(digest(activation)==data["activation_digest"])
    # All actionable operations still pass the installed CLI's own checks.
    # This is an epoch pin, not an installer, activation verifier or new gate.


def frozen_view(root, login, data):
    # Original native status is not copied. The owner supplies only the
    # normalized NativeRow projection already reviewed while the old queue
    # was frozen, with the old queue stopped externally.
    raw=package.private_file(root/"legacy-native.json",legacy.MAX_BYTES,0o600)
    rows=package.strict_json(raw)
    need(type(rows) is list and len(rows)<=legacy.MAX_NATIVE
         and all(type(row) is list and len(row)==12 for row in rows))
    native=tuple(legacy.NativeRow(*row) for row in rows)
    view=legacy.build_view(legacy.read_registry(login/".local/state"),native)
    need(view.digest==data["legacy_digest"])
    review=None
    if data["quarantine_digest"] is not None:
        need(view.review_digest==data["quarantine_digest"] and view.reviewed_drain_possible)
        review=legacy.QuarantineReview(view.digest,view.review_items,view.review_digest)
    need(view.drained or review is not None)
    return view,review


def submit_args(args, login, view, review):
    # Only exact ordinary grammar; reject duplicates, abbreviations, internal
    # worker switches, special profiles, CloudRef and parallel. Never scan or
    # rewrite argv after the first delimiter.
    need(args and args[0] in config.CLASSES and "--" in args)
    end=args.index("--")
    prefix=args[1:end]; command=args[end+1:]
    kind=args[0]
    need(command and len(prefix)%2==0)
    opts=dict(zip(prefix[::2],prefix[1::2]))
    need(len(opts)==len(prefix)//2 and set(opts)<={"--label","--disk-mib","--min-free-gib","--request-id","--ack"}
         and bool(opts.get("--label")))
    if "--ack" in opts:need(kind=="unit" and opts["--ack"]=="durable-v1")
    request=opts.get("--request-id")
    if kind=="deploy":
        # Current ordinary deploy has no durable request-id contract.
        need(request is None)
    else:
        need(legacy.matches(legacy.REQUEST,request))
        defaults=config.default_config(login).policy
        disk=int(opts.get("--disk-mib",defaults.disk_mib[kind]))
        floor=float(opts.get("--min-free-gib",defaults.free_floor_gib[kind]))
        need(0<=disk<=1024*100 and math.isfinite(floor) and 0<floor<10000)
        hash_=legacy.legacy_request_hash(kind,opts["--label"],disk,floor,command,str(Path.cwd().resolve()))
        decision=legacy.decide(view,epoch="protected",pinned_digest=view.digest,request_id=request,
                               request_hash=hash_,reviewed_quarantine=review)
        need(decision.action=="PROTECTED_CANDIDATE")
    need(Path.cwd().resolve() not in (Path("/"),login))
    return [*args[:end],"--payload-home",str(login),*args[end:]]


def command_for(args, login, view, review):
    need(args)
    verb,rest=args[0],args[1:]
    if verb=="submit":
        if rest==["audit"]:return "resource-submit",rest
        return "resource-submit",submit_args(rest,login,view,review)
    if verb=="guard":
        need(rest==["check"] or len(rest)==3 and rest[0]=="--min-free-gib" and rest[2]=="check"
             and math.isfinite(float(rest[1])) and 0<float(rest[1])<10000)
        return "resource-guard",rest
    if verb=="status":
        need(rest in ([],["--json"]))
        return "resource-status",rest
    if verb=="tick":
        need(not rest);return "resource_park.py",["service-tick"]
    if verb in ("reconcile-registration","cancel-acceptance"):
        need(len(rest)==1 and legacy.matches(legacy.REQUEST,rest[0]))
        need(not any(rec.request_id==rest[0] for rec in view.registry.records))
        return "resource_park.py",[verb,rest[0]]
    if verb=="park-status":
        need(not rest);return "resource_park.py",["status"]
    if verb=="telemetry":
        need(rest in (["collect"],["report"]));return "resource-telemetry",rest
    if verb=="maintenance":
        need(rest in (["poll"],["tick"],["plan"]));return "disk-maintenance",rest
    raise Held("migration route held")


def fixed_python(path=Path("/opt/homebrew/bin/python3")):
    # Never resolve the manager interpreter through the caller's PATH/venv.
    # The source launcher is itself pinned to the package-supported CPython.
    package.target_ok()
    path=path.resolve(strict=True)
    st=path.lstat()
    need(path==Path(sys.executable).resolve(strict=True) and stat.S_ISREG(st.st_mode)
         and st.st_uid in (0,os.getuid()) and not st.st_mode&0o022 and os.access(path,os.X_OK))
    return path


def run(manager,generation,program,args,lock_fd, *, capture=False, timeout=10):
    env={k:v for k,v in os.environb.items() if k in ENV_NAMES}
    env[b"HOME"]=os.fsencode(manager)
    env.setdefault(b"PATH",b"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
    # No shell, no caller Python/import overrides, no stdin prompt.
    return subprocess.run([str(fixed_python()),str(generation/program),*args],env=env,stdin=subprocess.DEVNULL,
                          capture_output=capture,check=False,timeout=timeout if capture else None,pass_fds=(lock_fd,))


def protected_receipt(result, ident):
    need(result.returncode==0 and type(result.stdout) is bytes and len(result.stdout)<=legacy.MAX_BYTES)
    return normalize_protected_receipt(package.strict_json(result.stdout)["payload_observation"],ident)


def normalize_protected_receipt(obj,ident,*,allow_unknown=False):
    need(type(obj) is dict and set(obj)=={"task_id","pueue_state","wrapper_result",
                                       "payload_state","payload_exit_code","cleanup_fence"}
         and obj.get("task_id")==ident
         and (obj.get("pueue_state") in ("Running","Queued","Paused","Stashed","Done")
              or allow_unknown and obj.get("pueue_state") is None and obj.get("wrapper_result") is None
              and obj.get("payload_state")=="UNKNOWN" and obj.get("payload_exit_code") is None
              and obj.get("cleanup_fence")=="UNKNOWN")
         and obj.get("payload_state") in ("UNKNOWN","EXIT_OBSERVED")
         and obj.get("cleanup_fence") in ("UNKNOWN","FENCE_OBSERVED","NO_FENCE_OBSERVED"))
    wrapper=obj.get("wrapper_result");wrapper_code=None
    if type(wrapper) is dict:
        need(set(wrapper)=={"Failed"} and type(wrapper["Failed"]) is int and -(2**31)<=wrapper["Failed"]<2**31 and wrapper["Failed"]!=0)
        wrapper_code=wrapper["Failed"];wrapper="Failed"
    need(wrapper in (None,"Success","Killed","Errored","DependencyFailed","Failed","FailedToSpawn"))
    code=obj.get("payload_exit_code");need(code is None or type(code) is int and -(2**31)<=code<2**31)
    need((obj["payload_state"]=="EXIT_OBSERVED")==(code is not None))
    state=obj["pueue_state"]
    # Match the status producer: only a terminal native task has a wrapper
    # result, and only a native started attempt can carry a payload exit.
    need(state=="Done" or wrapper is None)
    need(state in ("Running","Paused","Done") or code is None)
    return {"epoch":"protected","task_id":ident,"native_state":state,
            "wrapper_result":wrapper,"wrapper_code":wrapper_code,"payload_state":obj["payload_state"],
            "payload_exit_code":code,"cleanup_fence":obj["cleanup_fence"]}


BATCH_TASK_LIMIT=10
BATCH_CONSISTENCY="non_atomic_read_only_snapshot"


def batch_receipt(result,ids):
    # The child emits only 1..10 fixed receipts. A small independent bound
    # rejects unexpected active lists or arbitrary raw diagnostic output.
    need(result.returncode==0 and type(result.stdout) is bytes and len(result.stdout)<=16*1024)
    obj=package.strict_json(result.stdout)
    need(type(obj) is dict and set(obj)=={"schema_version","observed_at","consistency","payload_observations"}
         and type(obj["schema_version"]) is int and obj["schema_version"]==1
         and package.valid_stamp(obj["observed_at"]) and obj["observed_at"].endswith("+00:00")
         and obj["consistency"]==BATCH_CONSISTENCY and type(obj["payload_observations"]) is list
         and len(obj["payload_observations"])==len(ids))
    receipts=[normalize_protected_receipt(item,ident,allow_unknown=True)
              for ident,item in zip(ids,obj["payload_observations"],strict=True)]
    return {"schema_version":1,"observed_at":obj["observed_at"],"consistency":BATCH_CONSISTENCY,
            "receipts":receipts}


def observe_batch(ids,manager,generation,verify,lock_fd):
    need(1<=len(ids)<=BATCH_TASK_LIMIT and all(legacy.matches(legacy.ID,i) for i in ids)
         and len(set(ids))==len(ids))
    deadline=time.monotonic()+25
    verify()
    remaining=deadline-time.monotonic()
    if remaining<=0:raise ObservationHeld("OBSERVER_TIMEOUT")
    try:
        result=run(manager,generation,"resource-status",["--json","--tasks",*ids],lock_fd,
                   capture=True,timeout=min(10,remaining))
    except subprocess.TimeoutExpired:raise ObservationHeld("OBSERVER_TIMEOUT") from None
    except (OSError,subprocess.SubprocessError):raise ObservationHeld("OBSERVER_UNAVAILABLE") from None
    if result.returncode!=0:raise ObservationHeld("OBSERVER_UNAVAILABLE")
    try:receipt=batch_receipt(result,ids)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,RuntimeError,RecursionError,OverflowError):
        raise ObservationHeld("INVALID_RECEIPT") from None
    verify()
    if time.monotonic()>=deadline:raise ObservationHeld("OBSERVER_TIMEOUT")
    print(json.dumps(receipt,separators=(",",":")))
    return 0


def observe_request(request,manager,generation,verify,lock_fd,*,durable=False):
    need(legacy.matches(legacy.REQUEST,request))
    verify()
    try:
        result=run(manager,generation,"resource-status",["--json","--durable-request" if durable else "--request-id",request],lock_fd,
                   capture=True,timeout=10)
    except subprocess.TimeoutExpired:raise ObservationHeld("OBSERVER_TIMEOUT") from None
    if result.returncode!=0:raise ObservationHeld("OBSERVER_UNAVAILABLE")
    try:
        need(type(result.stdout) is bytes and len(result.stdout)<=4096)
        obj=package.strict_json(result.stdout)
        allowed=("MATCH","NOT_FOUND","ARCHIVED")
        if durable:
            need(type(obj) is dict and type(obj.get("schema")) is int and obj.pop("schema")==1)
            allowed+=("PENDING","CANCELLED")
        need(type(obj) is dict and obj["lookup"] in allowed)
        output={"lookup":obj["lookup"]}
        if durable:output["schema"]=1
        if obj["lookup"]=="MATCH":
            need(set(obj)=={"lookup","payload_observation"})
            receipt=obj["payload_observation"]
            ident=receipt["task_id"]
            need(legacy.matches(legacy.ID,ident))
            output["receipt"]=normalize_protected_receipt(receipt,ident)
        else:need(set(obj)=={"lookup"})
    except (TypeError,KeyError,ValueError,RuntimeError,OverflowError,RecursionError):
        raise ObservationHeld("INVALID_RECEIPT") from None
    verify()
    print(json.dumps(output,separators=(",",":")))
    return 0


def observe(args, view, manager, generation, verify,lock_fd):
    if args==["protected","recovery-status"]:
        verify()
        try:
            result=run(manager,generation,"resource_park.py",["recovery-status"],lock_fd,capture=True,timeout=10)
        except subprocess.TimeoutExpired:raise ObservationHeld("OBSERVER_TIMEOUT") from None
        if result.returncode:raise ObservationHeld("OBSERVER_UNAVAILABLE")
        try:
            need(type(result.stdout) is bytes and len(result.stdout)<=1024)
            obj=package.strict_json(result.stdout)
            need(type(obj) is dict and set(obj)=={"schema","phase","dispatching","registration_journal",
                 "oldest_registration_age_seconds","pending","scope","next_check"})
            need(type(obj["schema"]) is int and obj["schema"]==1 and type(obj["registration_journal"]) is bool)
            for field,limit in (("dispatching",256),("pending",4),("oldest_registration_age_seconds",2**63-1)):
                value=obj[field]
                need(value is None or type(value) is int and 0<=value<=limit)
            need(obj["phase"] in ("REGISTRY_UNVERIFIED","COMPOUND_HOLD","DISPATCH_UNCERTAIN",
                 "REGISTRATION_UNCERTAIN","ACCEPTED","ATTEMPTED","EMPTY","UNAVAILABLE"))
            need(obj["scope"] in ("SHARED","UNKNOWN","REGISTRATION","DURABLE_INTAKE","INTAKE","NUMERIC_INTAKE","NONE"))
            need(obj["next_check"] in ("INSPECT_REGISTRY_AND_INDEX","INSPECT_BOTH_OWNERS",
                 "INSPECT_RELEASE_AND_OUTCOME","INSPECT_REGISTRATION","INSPECT_RECEIPT",
                 "CHECK_RETENTION","CHECK_DISPATCHER","CHECK_QUEUE"))
        except (TypeError,KeyError,ValueError,RuntimeError,OverflowError,RecursionError):
            raise ObservationHeld("INVALID_RECEIPT") from None
        verify()
        print(json.dumps(obj,separators=(",",":")))
        return 0
    if len(args)==3 and args[:2]==["protected","durable-request"]:
        return observe_request(args[2],manager,generation,verify,lock_fd,durable=True)
    if len(args)==3 and args[:2]==["protected","request"]:
        return observe_request(args[2],manager,generation,verify,lock_fd)
    if len(args)>=2 and args[0]=="protected" and args[1]=="status-batch":
        return observe_batch(args[2:],manager,generation,verify,lock_fd)
    need(len(args)==3 and args[0] in ("legacy","protected") and legacy.matches(legacy.ID,args[2]))
    epoch,verb,ident=args
    if epoch=="legacy":
        need(verb=="status")
        row=next((r for r in view.native if r.task_id==ident),None);need(row is not None)
        receipt={"epoch":"legacy","task_id":ident,"native_state":row.state,"wrapper_result":row.result,
                 "wrapper_code":row.native_code,"payload_state":"UNKNOWN","cleanup_fence":"UNKNOWN"}
    else:
        need(verb in ("status","log","wait"))
        deadline=time.monotonic()+25
        while True:
            verify()
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ObservationHeld("OBSERVER_TIMEOUT")
            try:
                observed=run(manager,generation,"resource-status",["--json","--task",ident],
                             lock_fd,capture=True,timeout=min(10,remaining))
            except subprocess.TimeoutExpired:
                raise ObservationHeld("OBSERVER_TIMEOUT") from None
            except (OSError,subprocess.SubprocessError):
                raise ObservationHeld("OBSERVER_UNAVAILABLE") from None
            if observed.returncode!=0:raise ObservationHeld("OBSERVER_UNAVAILABLE")
            try:receipt=protected_receipt(observed,ident)
            except (ValueError,TypeError,KeyError,IndexError,AttributeError,RuntimeError,RecursionError,OverflowError):
                raise ObservationHeld("INVALID_RECEIPT") from None
            verify()
            if verb=="wait" and time.monotonic()>=deadline:
                raise ObservationHeld("OBSERVER_TIMEOUT")
            if verb!="wait" or receipt["native_state"]=="Done":break
            time.sleep(min(1,max(0,deadline-time.monotonic())))
    print(json.dumps(receipt,separators=(",",":")))
    return 0


def main(argv=None, *, account=login_home):
    args=sys.argv[1:] if argv is None else argv
    try:
        login=account()
        with select_lock(login) as (root,lock,stable,lock_fd):
            raw,data,manager,generation=read_active(root,lock,login)
            view,review=frozen_view(root,login,data)
            def verify():
                stable()
                # No mutable selector change or pin reuse before execution.
                need(package.private_file(root/"selector.json",16384,0o600)==raw)
                verify_manager(manager,generation,data)
                stable()
            verify()
            if args and args[0]=="observe":
                return observe(args[1:],view,manager,generation,verify,lock_fd)
            program,forward=command_for(args,login,view,review)
            verify()
            result=run(manager,generation,program,forward,lock_fd)
            # Keep exact child status; never retry or silence intake 75.
            return result.returncode if result.returncode>=0 else 75
    except ObservationHeld as error:
        print("HOLD: observation "+error.reason,file=sys.stderr)
        return 75
    except (OSError,ValueError,TypeError,KeyError,IndexError,AttributeError,RuntimeError,RecursionError,
            OverflowError,subprocess.SubprocessError):
        message="HOLD: observation ROUTE_UNAVAILABLE" if args and args[0]=="observe" else "HOLD: migration route unavailable"
        print(message,file=sys.stderr)
        return 75
