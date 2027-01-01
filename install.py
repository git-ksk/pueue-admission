"""Offline installer. No daemon commands, shell startup edits or queue mutations."""
import argparse
import contextlib
import fcntl
import hashlib
import datetime
import math
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import uuid
import resource_package as pkg

SOURCE = Path(__file__).resolve().parent
COMMANDS = ("resource-submit", "resource-status", "resource-guard",
            "resource-telemetry", "resource-parallel")
FRESH_INTENT="resource-history-fresh-required-v1.json"
_HEX32=re.compile(r"[0-9a-f]{32}",re.ASCII)
_HEX40=re.compile(r"[0-9a-f]{40}",re.ASCII)
_HEX64=re.compile(r"[0-9a-f]{64}",re.ASCII)


LEGACY_MODULES = ("resource_admission.py", "resource_cloud_run.py", "resource_config.py",
           "resource_dispatch.py", "resource_ledger.py", "resource_m1_dispatch.py",
           "resource_markers.py", "resource_park.py", "resource_platform.py",
           "resource_recovery.py", "resource_runtime.py", "resource_waiting.py")
# Keep the exact pre-helper inventory valid for historical migration.
# The marker itself is protected-package-only; flat installs need the
# observational module because their common runtime imports it.
MODULES = LEGACY_MODULES + ("resource_owned_helper.py",)


def private(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("expected private owner directory")


def inventory(folder):
    result = {}
    for item in folder.iterdir():
        if item.name == "manifest.json":
            continue
        if item.name == "__pycache__":
            private(item)
            continue
        st = item.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
            raise ValueError("unexpected package entry")
        result[item.name] = [stat.S_IMODE(st.st_mode), hashlib.sha256(item.read_bytes()).hexdigest()]
    return result


def verify(folder):
    private(folder)
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing manifest")
    if stat.S_IMODE(folder.lstat().st_mode)==0o500:
        return pkg.verify_generation(folder)
    fd=os.open(manifest,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        st=os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_size>1024*1024:
            raise ValueError("unsafe legacy manifest")
        raw=stream.read(1024*1024+1)
        if len(raw)!=st.st_size:raise ValueError("legacy manifest changed")
    data=pkg.strict_json(raw)
    if type(data) is dict and "schema" in data:
        return pkg.verify_generation(folder)
    files = inventory(folder)
    if (set(files) not in (set(COMMANDS + LEGACY_MODULES), set(COMMANDS + MODULES))
            or files != data):
        raise ValueError("modified installation")
    return None


def _worker_locks(names):
    known={"resource-heavy-slot.lock","resource-extra-slot.lock","resource-launch-serial.lock"}
    return {n for n in names if n in known or
            re.fullmatch(r"resource-v2-[0-9a-f]{32}\.lock",n) or
            re.fullmatch(r"resource-(?:heavy|extra|v2-[0-9a-f]{32})-health\.lock",n)}


def _state_timestamp(value):
    if type(value) is not str or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})",value):
        raise ValueError("invalid native timestamp")
    return datetime.datetime.fromisoformat(value)


def require_unprotected_switch(state):
    # Presence alone is denial evidence, including uninitialized activation,
    # malformed contents or a dangling symlink. Never inspect key material.
    identity=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_mode)
    try:
        before=state.lstat()
        private(state)
        fd=os.open(state,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            if identity(os.fstat(fd))!=identity(before):raise ValueError("protected state directory changed")
            for name in ("resource-protected-delivery-v1.json","resource-protected-v1"):
                try:os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:continue
                raise ValueError("unresolved or protected state; preserve compatible generation")
            if identity(state.lstat())!=identity(before):raise ValueError("protected state directory changed")
        finally:os.close(fd)
    except OSError:
        raise ValueError("protected state unavailable; preserve compatible generation") from None


@contextlib.contextmanager
def offline_package_guard(home):
    """Cooperative conservative fence; external producers still stop offline."""
    import resource_config as rc
    state=home/".local/state";require_unprotected_switch(state)
    fds=[];held={}
    identity=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink)
    def take(name,create=False):
        path=state/name
        if os.path.lexists(path):
            before=path.lstat()
            if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or before.st_nlink!=1
                    or before.st_mode&0o077):
                raise ValueError("unsafe package-operation gate")
        elif not create:raise ValueError("missing known worker gate")
        flags=os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK|(os.O_CREAT if create else 0)
        fd=os.open(path,flags,0o600)
        fds.append(fd);st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:
            raise ValueError("unsafe package-operation gate")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if identity(state.joinpath(name).lstat())!=identity(st):
            raise ValueError("package-operation gate changed")
        held[name]=(fd,identity(st))
    try:
        marker=state/"resource-park-dispatch-frozen"
        marker_mode=stat.S_IMODE(marker.lstat().st_mode)
        if marker_mode not in (0o400,0o600):raise ValueError("unsafe offline freeze marker")
        for name in ("resource-park-controller.lock","resource-start.lock"):
            take(name,True)
        locks=_worker_locks(os.listdir(state))
        for name in sorted(locks):take(name)
        link=home/".local/bin";active=link.resolve()
        def active_stamp():
            verified=verify(active)
            manifest=active/"manifest.json"
            fd=os.open(manifest,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as f:
                st=os.fstat(f.fileno());raw=f.read(2*1024*1024+1)
                if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1
                        or len(raw)!=st.st_size or identity(manifest.lstat())!=identity(st)):
                    raise ValueError("active manifest changed")
            return [identity(link.lstat()),identity(active.lstat()),identity(st),pkg.digest(raw),verified]
        def proof():
            require_unprotected_switch(state)
            try:cfg=rc.load_config(home)
            except rc.ConfigError:raise ValueError("private configuration unavailable") from None
            if (cfg.is_default or cfg.paths.state_dir!=state or cfg.paths.bin_dir!=home/".local/bin"
                    or cfg.paths.pueue!=home/"private-client" or (home/".local/bin").resolve()!=active):
                raise ValueError("unexpected private state authority")
            mark=pkg.private_file(marker,65536,marker_mode)
            config_hash=pkg.digest(pkg.private_file(home/".config/pueue-admission/config.json",1024*1024))
            for name,(fd,original) in held.items():
                if identity(os.fstat(fd))!=original or identity((state/name).lstat())!=original:
                    raise ValueError("package-operation gate changed")
            names=os.listdir(state)
            if (_worker_locks(names)!=locks or any(n in ("resource-park-registration.json","resource-park-reconcile.json")
               or n.startswith(("resource-payload","resource-envelope","resource-diagnostics"))
               or n.startswith("resource-") and n.endswith(("-lease.json","-emergency.json"))
               for n in names)):
                raise ValueError("unresolved or protected state; preserve compatible generation")
            root=state/"resource-parked";private(root);records={}
            required={"id","version","phase","authorized","fingerprint","token","created","task_created_at"}
            for name in os.listdir(root):
                if not re.fullmatch(r"(?:0|[1-9][0-9]{0,19})\.json",name):
                    raise ValueError("unknown registration history")
                ident=name[:-5];rec=pkg.strict_json(pkg.private_file(root/name,1024*1024))
                if (type(rec) is not dict or set(rec) not in (required,required|{"request_id","request_hash"})
                        or rec.get("id")!=ident or type(rec.get("version")) is not int or rec["version"]!=2
                        or rec.get("phase") not in ("dispatched","revoked")
                        or type(rec.get("authorized")) is not bool or rec["authorized"]!=(rec["phase"]=="dispatched")
                        or type(rec.get("token")) is not str or not re.fullmatch(r"[0-9a-f]{32}",rec["token"])
                        or type(rec.get("fingerprint")) is not str or not pkg.HEX.fullmatch(rec["fingerprint"])
                        or type(rec.get("created")) not in (float,int) or not math.isfinite(rec["created"]) or rec["created"]<=0):
                    raise ValueError("undrained or unverified registration")
                _state_timestamp(rec["task_created_at"])
                if "request_id" in rec and (type(rec["request_id"]) is not str
                        or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",rec["request_id"])
                        or type(rec["request_hash"]) is not str or not pkg.HEX.fullmatch(rec["request_hash"])):
                    raise ValueError("invalid durable request history")
                records[ident]=rec
            identifiers=[r["request_id"] for r in records.values() if "request_id" in r]
            if len(set(identifiers))!=len(identifiers):raise ValueError("ambiguous durable request history")
            index=pkg.strict_json(pkg.private_file(state/"resource-registration-index.json",4*1024*1024))
            expected={i:[r.get(k) for k in ("token","fingerprint","request_id","request_hash","created")] for i,r in records.items()}
            if pkg.canonical(index)!=pkg.canonical(expected):
                raise ValueError("registration history changed")
            history=pkg.validate_outcomes(state,records)
            return pkg.digest(pkg.canonical([cfg.identity_digest,config_hash,pkg.digest(mark),identity(marker.lstat()),records,index,history,sorted(locks),active_stamp()]))
        initial=proof()
        def recheck():
            if proof()!=initial:raise ValueError("offline authority changed during package preparation")
        yield recheck
    finally:
        for fd in reversed(fds):os.close(fd)


def finish_package_switch(local,pending,expected):
    st=pending.lstat()
    identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    if pkg.private_file(pending,65536,0o600)!=expected or identity(pending.lstat())!=identity(st):
        raise ValueError("switch marker changed; inspect offline")
    pending.unlink()
    try:pkg.sync_dir(local)
    except OSError:
        # Preserve our exact uncertainty marker if possible, without
        # overwriting a different marker another actor may have published.
        try:
            if not os.path.lexists(pending):
                pkg.write_file(pending,expected,0o600)
            pkg.sync_dir(local)
        except (OSError,ValueError):pass
        raise ValueError("switch marker durability uncertain; inspect offline") from None


def custody_status(home, active=None):
    """Metadata-only doctor report. Never open key bytes or a native client."""
    state=home/".local/state";root=state/"resource-protected-v1"
    marker=state/"resource-protected-delivery-v1.json";intent=state/FRESH_INTENT
    mode=state/"resource-history-active-v1.json";required=home/".local/resource-history-required-v1.json"
    if not any(os.path.lexists(p) for p in (marker,root,intent,mode,required)):return "NOT_PREPARED"
    try:
        key=root/"custody"/"keys-v1.json"
        for path in (home,home/".local",state,root,key.parent):
            if path.resolve(strict=True)!=path:return "UNAVAILABLE_HELD"
            pkg.private_dir(path,0o700)
        if not os.path.lexists(marker):
            partial=any(os.path.lexists(p) for p in (key,root/"worker-authority.json",intent,mode,required))
            return "PARTIAL_HELD" if partial else "PREPARED_INACTIVE"
        marker_raw=pkg.private_file(marker,4096,0o600);data=pkg.strict_json(marker_raw)
        base={"schema","provider","deployment","manager_config","queue_config","key_file_sha256"}
        fresh={"state","mode","closed_sha256","history"}
        if (type(data) is not dict or type(data.get("schema")) is not int
                or data["schema"] not in (2,3) or data.get("provider")!="file"
                or set(data)!=(base|fresh if data["schema"]==3 else base)
                or any(type(data[k]) is not str or not pattern.fullmatch(data[k])
                       for k,pattern in (("deployment",_HEX32),("manager_config",_HEX64),
                                         ("queue_config",_HEX64),("key_file_sha256",_HEX64)))
                or data["deployment"]=="0"*32):
            return "OLD_OR_UNKNOWN_PROVIDER_HELD"
        if data["schema"]==3:
            value=data["history"]
            if (data["state"]!="PROTECTED_ACTIVE" or data["mode"]!="fresh-private"
                    or type(data["closed_sha256"]) is not str or not _HEX64.fullmatch(data["closed_sha256"])
                    or type(value) is not dict or set(value)!={"epoch","manifest","marker_sha256"}
                    or not all(type(value[k]) is str and pattern.fullmatch(value[k])
                               for k,pattern in (("epoch",_HEX32),("manifest",_HEX64),
                                                 ("marker_sha256",_HEX64)))):
                return "OLD_OR_UNKNOWN_PROVIDER_HELD"
            raw=pkg.private_file(intent,4096,0o600);closed=pkg.strict_json(raw)
            if (hashlib.sha256(raw).hexdigest()!=data["closed_sha256"]
                    or type(closed) is not dict
                    or set(closed)!={"schema","mode","state","revision","artifact_sha256","manager_config","deployment","queue_config","enable_dispatch"}
                    or type(closed["schema"]) is not int or closed["schema"]!=1
                    or closed["mode"]!="fresh-private" or closed["state"]!="CLOSED"
                    or type(closed["revision"]) is not str or not _HEX40.fullmatch(closed["revision"])
                    or type(closed["artifact_sha256"]) is not str or not _HEX64.fullmatch(closed["artifact_sha256"])
                    or any(type(closed[k]) is not str or closed[k]!=data[k]
                           for k in ("manager_config","deployment","queue_config"))
                    or type(closed["enable_dispatch"]) is not bool
                    or type(active) is not dict or active.get("version")!=pkg.VERSION
                    or any(closed[k]!=active.get(k) for k in ("revision","artifact_sha256"))):
                return "OLD_OR_UNKNOWN_PROVIDER_HELD"
            # Read only the bounded metadata witnesses, not their authentication
            # keys, history payloads or queue. Runtime validation is still required.
            mode_raw=pkg.private_file(mode,4096,0o600);mode_data=pkg.strict_json(mode_raw)
            witness=pkg.strict_json(pkg.private_file(required,4096,0o600))
            if (hashlib.sha256(mode_raw).hexdigest()!=value["marker_sha256"]
                    or type(mode_data) is not dict or set(mode_data)!={"data","tag"}
                    or type(mode_data["tag"]) is not str or not _HEX64.fullmatch(mode_data["tag"])
                    or type(mode_data["data"]) is not dict
                    or any(mode_data["data"].get(k)!=value[k] for k in ("epoch","manifest"))
                    or mode_data["data"].get("origin")!={"kind":"fresh-private","closed_sha256":data["closed_sha256"]}
                    or mode_data["data"].get("manager_config")!=data["manager_config"]
                    or mode_data["data"].get("endpoint_config")!=data["queue_config"]
                    or type(witness) is not dict or set(witness)!={"data","tag"}
                    or type(witness["tag"]) is not str or not _HEX64.fullmatch(witness["tag"])
                    or witness["data"]!={**value,"kind":"fresh-private","activation_sha256":hashlib.sha256(marker_raw).hexdigest()}):
                return "OLD_OR_UNKNOWN_PROVIDER_HELD"
        elif any(os.path.lexists(p) for p in (intent,mode,required)):return "OLD_OR_UNKNOWN_PROVIDER_HELD"
        st=key.lstat()
        if (key.resolve()!=key or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1
                or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600):return "FILE_METADATA_HELD"
        return "FILE_PRESENT_RUNTIME_VERIFICATION_REQUIRED"
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return "UNAVAILABLE_HELD"


def manage(action, home, generation=None, *, artifact=None,artifact_sha256=None,revision=None,
           confirm_instance=None):
    if action not in ("initialize","install","doctor","upgrade","rollback","uninstall"):
        raise ValueError("unsupported action; v0.1.7 requires a clean install")
    if action=="initialize":
        if confirm_instance!=home or generation is not None or artifact is None:
            raise ValueError("confirm the exact new instance and supply the release artifact")
        action="install"
    elif confirm_instance is not None:
        raise ValueError("instance confirmation only applies to initialize")
    if not home.is_absolute() or home.resolve() != home or home == Path.home().resolve():
        raise ValueError("use a separate absolute canonical HOME")
    if action=="install":
        if os.path.lexists(home):
            raise FileExistsError("manager HOME exists; preserve it and choose a new instance")
        for parent in home.parents:
            if ((parent/".local/admission-versions").exists() or
                    (parent/".local/state/resource-protected-v1").exists()):
                raise ValueError("do not nest a new instance inside an existing manager")
    # Verify external provenance before creating any target namespace.
    if artifact is not None:
        if action not in ("install","upgrade") or artifact_sha256 is None or revision is None:
            raise ValueError("artifact, external checksum and exact revision required")
        pkg.target_ok()
        raw=pkg.private_file(artifact,pkg.MAX_ARCHIVE)
        manifest,_=pkg.parse_artifact(raw,artifact_sha256,revision)
        if manifest["version"]!=pkg.VERSION or action!="install":
            raise ValueError("v0.1.7 requires its own artifact and a new, absent manager HOME")
    elif artifact_sha256 is not None or revision is not None:
        raise ValueError("artifact required with provenance")
    else:raw=None
    local = home / ".local"
    packages = local / "admission-versions"
    link = local / "bin"
    if action == "install":
        home.mkdir(mode=0o700)
        for directory in (local, packages, local / "state", home / "Library", home / "Library/Logs",
                          home / ".config", home / ".config/pueue-admission"):
            directory.mkdir(mode=0o700)
        (local / "state/resource-parked").mkdir(mode=0o700)
        index = local / "state/resource-registration-index.json"
        with index.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({}, stream)
        # No fallback to the user's ordinary client before private endpoint setup.
        cfg = home / ".config/pueue-admission/config.json"
        with cfg.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"version": 1, "paths": {"pueue": str(home / "private-client")}}, stream)
    for path in (home, local, packages):
        private(path)
    fd = os.open(packages, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pending=local/".package-switch-pending"
        if (os.path.lexists(pending) or any(n.startswith(".switch-") for n in os.listdir(local))
                or any(n.startswith(".pending-") for n in os.listdir(packages))):
            raise ValueError("unfinished package operation; inspect offline before retry")
        active=None
        if action != "install":
            target = os.readlink(link)
            if not re.fullmatch(r"admission-versions/[0-9a-f]{32}", target):
                raise ValueError("foreign bin link")
            active=verify(local / target)
            if action == "doctor":
                print("Verified package", target)
                if active is not None:
                    print("Version",active["version"],"revision",active["revision"],"artifact SHA256",active["artifact_sha256"])
                    print(pkg.package_selfcheck(local/target,home))
                print("Private client executable:", os.access(home / "private-client", os.X_OK))
                print("File custody:",custody_status(home,active))
                print("Required: macOS arm64, Python 3.14, Pueue 4.0.5")
                print("Observed:", platform.system(), platform.machine(), platform.python_version())
                return
            if active is not None and action=="upgrade" and raw is None:
                raise ValueError("verified package upgrade requires an explicit expected artifact")
        if action not in ("install","doctor"):
            # Also fence legacy-to-legacy package switches, before any
            # staging, pending marker, or command-link mutation.
            require_unprotected_switch(home/".local/state")
        if action=="rollback":
            if not re.fullmatch("[0-9a-f]{32}", generation or ""):
                raise ValueError("specify the previously printed generation")
            version=packages/generation
            destination=verify(version)
        else:destination=None
        if action in ("upgrade","rollback") and (active is not None or destination is not None):
            raise ValueError("package state cannot be reused; initialize a new manager HOME")
        affected=raw is not None or active is not None or destination is not None
        with (offline_package_guard(home) if affected and action!="install" else contextlib.nullcontext(
                lambda: require_unprotected_switch(home/".local/state") if action!="install" else None)) as recheck:
            if action == "uninstall":
                recheck()
                if affected:
                    marker_data=pkg.canonical({"schema":1,"from":os.readlink(link),"to":None})
                    pkg.write_file(pending,marker_data,0o600)
                    pkg.sync_dir(local);recheck()
                link.unlink()
                if affected:
                    pkg.sync_dir(local);finish_package_switch(local,pending,marker_data)
                print("Commands detached. Offline versions, configuration and state retained.")
                return
            if action in ("install","upgrade"):
                version=packages/uuid.uuid4().hex
                if raw is not None:
                    staging=packages/(".pending-"+version.name)
                    staging.mkdir(mode=0o700)
                    pkg.populate(staging,raw,artifact_sha256,revision)
                    pkg.package_selfcheck(staging,home)
                    pkg.publish_generation(fd,staging,version,artifact_sha256,revision)
                else:
                    version.mkdir(mode=0o700)
                    (version / "__pycache__").mkdir(mode=0o700)
                    for name in COMMANDS + MODULES:
                        source = SOURCE / name
                        dest = version / source.name
                        dest.write_bytes(source.read_bytes())
                        dest.chmod(0o700 if source.name in COMMANDS else 0o600)
                    (version / "manifest.json").write_text(json.dumps(inventory(version)))
            elif action!="rollback":
                raise ValueError("unknown operation")
            selected=verify(version)
            if selected is not None:pkg.package_selfcheck(version,home)
            temp=local/(".switch-"+uuid.uuid4().hex)
            temp.symlink_to(version.relative_to(local))
            # Once the atomic switch has occurred, a failed directory sync
            # is an uncertain activation; never auto-retry or roll it back.
            recheck()
            if affected:
                marker_data=pkg.canonical({"schema":1,
                    "from":os.readlink(link) if os.path.lexists(link) else None,
                    "to":str(version.relative_to(local))})
                pkg.write_file(pending,marker_data,0o600)
                pkg.sync_dir(local)
                recheck()
            temp.replace(link)
            if affected:
                pkg.sync_dir(local)
                finish_package_switch(local,pending,marker_data)
            print("Active generation",version.name)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["doctor", "install", "upgrade", "rollback", "uninstall", "initialize"])
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--generation")
    parser.add_argument("--artifact",type=Path)
    parser.add_argument("--artifact-sha256")
    parser.add_argument("--revision")
    parser.add_argument("--confirm-offline", action="store_true")
    parser.add_argument("--confirm-instance",type=Path)
    args = parser.parse_args()
    if args.action != "doctor" and not args.confirm_offline:
        parser.error("freeze producers, drain, stop the private namespace and pass --confirm-offline")
    os.umask(0o077)
    try:
        manage(args.action,args.target,args.generation,artifact=args.artifact,
               artifact_sha256=args.artifact_sha256,revision=args.revision,confirm_instance=args.confirm_instance)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Installer stopped: {exc}\n")
