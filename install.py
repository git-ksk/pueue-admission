"""Offline installer. No daemon commands, shell startup edits or queue mutations."""
import argparse
import contextlib
import fcntl
import hashlib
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


MODULES = ("resource_admission.py", "resource_cloud_run.py", "resource_config.py",
           "resource_dispatch.py", "resource_ledger.py", "resource_m1_dispatch.py",
           "resource_markers.py", "resource_park.py", "resource_platform.py",
           "resource_recovery.py", "resource_runtime.py", "resource_waiting.py")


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
    if set(COMMANDS + MODULES) != files.keys() or files != data:
        raise ValueError("modified installation")
    return None


@contextlib.contextmanager
def offline_package_guard(home):
    """A cooperative, conservative state fence, not proof all producers stopped.

    The human's existing offline/freeze/drain confirmation remains required.
    Raw native manual stashes are not read, converted or modified here.
    """
    import resource_config as rc
    try:cfg=rc.load_config(home)
    except rc.ConfigError:raise ValueError("private configuration unavailable") from None
    state=home/".local/state"
    if (cfg.is_default or cfg.paths.state_dir!=state or cfg.paths.bin_dir!=home/".local/bin"
            or cfg.paths.pueue!=home/"private-client"):
        raise ValueError("unexpected private state authority")
    private(state)
    fds=[]
    try:
        for name in ("resource-park-controller.lock","resource-start.lock"):
            fd=os.open(state/name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
            fds.append(fd);st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:
                raise ValueError("unsafe package-operation gate")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        marker=state/"resource-park-dispatch-frozen"
        marker_mode=stat.S_IMODE(marker.lstat().st_mode)
        if marker_mode not in (0o400,0o600):raise ValueError("unsafe offline freeze marker")
        pkg.private_file(marker,65536,marker_mode)
        names=os.listdir(state)
        if any(n in ("resource-park-registration.json","resource-park-reconcile.json")
               or n.startswith(("resource-payload","resource-envelope","resource-diagnostics"))
               or n.startswith("resource-") and n.endswith(("-lease.json","-emergency.json"))
               for n in names):
            raise ValueError("unresolved or protected state; preserve compatible generation")
        root=state/"resource-parked";private(root);records={}
        for name in os.listdir(root):
            if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.json",name):
                raise ValueError("unknown registration history")
            ident=name[:-5];rec=pkg.strict_json(pkg.private_file(root/name,1024*1024))
            if (type(rec) is not dict or rec.get("id")!=ident or
                    rec.get("phase") not in ("dispatched","revoked") or
                    type(rec.get("token")) is not str or not re.fullmatch(r"[0-9a-f]{32}",rec["token"])):
                raise ValueError("undrained or unverified registration")
            records[ident]=rec
            if rec["phase"]=="dispatched":
                token=rec["token"]
                base=state/"resource-outcomes";wait_dir=state/"resource-waiting"
                private(base);private(wait_dir)
                if os.path.lexists(base/(token+"-pending.json")):
                    raise ValueError("terminal outcome uncertain")
                launch=pkg.strict_json(pkg.private_file(base/(token+"-launch.json"),1024*1024))
                exit=pkg.strict_json(pkg.private_file(base/(token+"-exit.json"),1024*1024))
                w=pkg.strict_json(pkg.private_file(wait_dir/(token+".json"),1024*1024))
                if (not all(type(r) is dict for r in (launch,exit,w))
                        or launch.get("task")!=ident or launch.get("token")!=token
                        or launch.get("created_at")!=rec.get("task_created_at")
                        or set(exit)!=set(launch)|{"child_pid","exit_code"}
                        or any(type(exit.get(k)) is not type(v) or exit.get(k)!=v for k,v in launch.items())
                        or type(exit.get("child_pid")) is not int or exit["child_pid"]<=1
                        or type(exit.get("exit_code")) is not int or type(w.get("result")) is not int
                        or w["result"]!=exit["exit_code"] or w.get("phase")!="terminal"
                        or any(w.get(k)!=launch.get(k) for k in ("task","token","created_at","native_enqueued_at","native_start"))):
                    raise ValueError("terminal outcome unverified")
        index=pkg.strict_json(pkg.private_file(state/"resource-registration-index.json",4*1024*1024))
        expected={i:[r.get(k) for k in ("token","fingerprint","request_id","request_hash","created")] for i,r in records.items()}
        if pkg.canonical(index)!=pkg.canonical(expected):
            raise ValueError("registration history changed")
        yield
    finally:
        for fd in reversed(fds):os.close(fd)


def manage(action, home, generation=None, *, artifact=None,artifact_sha256=None,revision=None):
    if not home.is_absolute() or home.resolve() != home or home == Path.home().resolve():
        raise ValueError("use a separate absolute canonical HOME")
    # Verify external provenance before creating any target namespace.
    if artifact is not None:
        if action not in ("install","upgrade") or artifact_sha256 is None or revision is None:
            raise ValueError("artifact, external checksum and exact revision required")
        pkg.target_ok()
        raw=pkg.private_file(artifact,pkg.MAX_ARCHIVE)
        pkg.parse_artifact(raw,artifact_sha256,revision)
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
                print("Required: macOS arm64, Python 3.14, Pueue 4.0.5")
                print("Observed:", platform.system(), platform.machine(), platform.python_version())
                return
            if active is not None and action=="upgrade" and raw is None:
                raise ValueError("verified package upgrade requires an explicit expected artifact")
        if action=="rollback":
            if not re.fullmatch("[0-9a-f]{32}", generation or ""):
                raise ValueError("specify the previously printed generation")
            version=packages/generation
            destination=verify(version)
        else:destination=None
        affected=raw is not None or active is not None or destination is not None
        with (offline_package_guard(home) if affected and action!="install" else contextlib.nullcontext()):
            if action == "uninstall":
                link.unlink()
                if affected:pkg.sync_dir(local)
                print("Commands detached. Offline versions, configuration and state retained.")
                return
            if action in ("install","upgrade"):
                version=packages/uuid.uuid4().hex
                if raw is not None:
                    staging=packages/(".pending-"+version.name)
                    staging.mkdir(mode=0o700)
                    pkg.populate(staging,raw,artifact_sha256,revision)
                    pkg.package_selfcheck(staging,home)
                    staging.rename(version);pkg.sync_dir(packages)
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
            temp.replace(link)
            if affected:pkg.sync_dir(local)
            print("Active generation",version.name)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["doctor", "install", "upgrade", "rollback", "uninstall"])
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--generation")
    parser.add_argument("--artifact",type=Path)
    parser.add_argument("--artifact-sha256")
    parser.add_argument("--revision")
    parser.add_argument("--confirm-offline", action="store_true")
    args = parser.parse_args()
    if args.action != "doctor" and not args.confirm_offline:
        parser.error("freeze producers, drain, stop the private namespace and pass --confirm-offline")
    os.umask(0o077)
    try:
        manage(args.action,args.target,args.generation,artifact=args.artifact,
               artifact_sha256=args.artifact_sha256,revision=args.revision)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Installer stopped: {exc}\n")
