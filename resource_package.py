"""Deterministic offline release-candidate package for macOS arm64 CPython 3.14.

No network, pip installation, daemon operation or real-key creation here.
The builder consumes only exact committed source and independently pinned
official wheel files; installation requires an external expected digest.
"""
import argparse
import hashlib
import io
import json
import math
import datetime
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import sysconfig
import zipfile

VERSION="0.1.9"
HISTORY_VERSION="0.1.6"
PREVIOUS_VERSION="0.1.5"
HISTORICAL_UPGRADE_VERSION="0.1.4"
HISTORICAL_PREVIOUS_VERSION="0.1.3"
HISTORICAL_FULL_VERSION="0.1.2"
LEGACY_VERSION="0.1.1"
TARGET="macos-arm64-cpython3.14"
COMMANDS=("resource-submit","resource-status","resource-guard","resource-telemetry","resource-parallel","resource-output","resource-protected-setup","resource-owned-helper")
LEGACY_MODULES=("resource_admission.py","resource_cloud_run.py","resource_config.py","resource_dispatch.py",
                "resource_ledger.py","resource_m1_dispatch.py","resource_markers.py","resource_park.py",
                "resource_platform.py","resource_recovery.py","resource_runtime.py","resource_waiting.py")
SOURCE_FILES=COMMANDS+LEGACY_MODULES+("resource_package.py","resource_payload.py","resource_diagnostics.py","resource_delivery.py","resource_output.py","resource_file_custody.py","resource_protected.py","resource_owned_helper.py",
    "install.py","LICENSE","requirements-encryption-macos-arm64.txt")
# Only exact version/inventory pairs: shipped v0.1.1, its complete
# post-release host route + maintenance generation, and full v0.1.2/v0.1.3/v0.1.4/v0.1.5.
# No partial capability or unknown intermediate inventory.
RELEASED_SOURCE_FILES=SOURCE_FILES
COMMANDS=COMMANDS+("disk-maintenance","resource-migration-route")
PREVIOUS_ROUTE_SOURCE_FILES=RELEASED_SOURCE_FILES+("disk-maintenance","resource_maintenance.py",
                                  "resource-migration-route","resource_migration_route.py","resource_legacy_routing.py")
PREVIOUS_SOURCE_FILES=PREVIOUS_ROUTE_SOURCE_FILES+("resource_compatible_upgrade.py","resource_registration_recovery.py")
COMMANDS=COMMANDS+("resource-history-maintenance",)
SOURCE_FILES=PREVIOUS_SOURCE_FILES+("resource_history_index.py","resource_history_lookup.py","resource_history_cold.py","resource_history_runtime.py","resource_history_projection.py","resource_history_retirement.py","resource-history-maintenance","resource_history_maintenance.py","resource_history_remove.py")
HISTORY_SOURCE_FILES=SOURCE_FILES
SOURCE_FILES=SOURCE_FILES+("resource_intake.py",)
WHEELS={
    "cryptography-51.0.1-cp39-abi3-macosx_11_0_arm64.whl":{
        "name":"cryptography","version":"51.0.1","size":4064259,
        "sha256":"2dee44de9454b6530a36f2eb8cc4945c4240b9c5684f6196b19500c5ab647fff",
        "license":"Apache-2.0 OR BSD-3-Clause","pypi_provenance":"listed"},
    "cffi-2.1.1-cp314-cp314-macosx_11_0_arm64.whl":{
        "name":"cffi","version":"2.1.1","size":184962,
        "sha256":"661c298b4821edebead0c91edd2b00374d67ad7c5a1f7a91d4442633b79d6a72",
        "license":"MIT-0","pypi_provenance":"not listed"},
    "pycparser-3.12-py3-none-any.whl":{
        "name":"pycparser","version":"3.12","size":62600,
        "sha256":"a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e",
        "license":"BSD-3-Clause","pypi_provenance":"not listed"},
}
MAX_ARCHIVE=32*1024*1024
MAX_EXTRACT=128*1024*1024
MAX_FILES=4096
HEX=re.compile(r"[0-9a-f]{64}")
REV=re.compile(r"[0-9a-f]{40}")
SAFE_COMPONENT=re.compile(r"[A-Za-z0-9_.+-]{1,200}")


def stop():
    return ValueError("release package verification failed")


def target_ok():
    if (platform.system()!="Darwin" or platform.machine()!="arm64"
            or platform.python_implementation()!="CPython" or sys.version_info[:2]!=(3,14)
            or sysconfig.get_config_var("Py_GIL_DISABLED")):
        raise stop()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")


def strict_json(raw):
    def pairs(items):
        data={}
        for key,value in items:
            if key in data:raise stop()
            data[key]=value
        return data
    def constant(_):raise stop()
    def finite(value):
        number=float(value)
        if not math.isfinite(number):raise stop()
        return number
    try:return json.loads(raw,object_pairs_hook=pairs,parse_constant=constant,parse_float=finite)
    except (ValueError,TypeError,RecursionError):raise stop() from None


def private_dir(path,mode=None):
    st=path.lstat()
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077
            or (mode is not None and stat.S_IMODE(st.st_mode)!=mode)):
        raise stop()


def private_file(path,limit,mode=None):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        x=os.fstat(f.fileno())
        ident=lambda s:(s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
        if (not stat.S_ISREG(x.st_mode) or x.st_uid!=os.getuid() or x.st_nlink!=1
                or x.st_mode&0o077 or (mode is not None and stat.S_IMODE(x.st_mode)!=mode)
                or not 0<=x.st_size<=limit):
            raise stop()
        raw=f.read(x.st_size+1)
        if len(raw)!=x.st_size or ident(os.fstat(f.fileno()))!=ident(x) or ident(path.lstat())!=ident(x):
            raise stop()
        return raw


def safe_name(name):
    parts=name.split("/")
    if (not parts or any(not SAFE_COMPONENT.fullmatch(x) or x in (".","..") for x in parts)
            or len(parts)>20 or len(name)>1024):
        raise stop()
    return parts


def zip_entries(raw,*,outer=False):
    result={};seen=set();total=0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            listing=z.infolist()
            names=[(e.filename.rstrip("/") if e.is_dir() else e.filename).casefold() for e in listing]
            if len(listing)>MAX_FILES or len(set(names))!=len(names):raise stop()
            for entry in listing:
                name=entry.filename.rstrip("/") if entry.is_dir() else entry.filename
                safe_name(name)
                key=name.casefold()
                if key in seen:raise stop()
                seen.add(key)
                mode=stat.S_IFMT(entry.external_attr>>16)
                if entry.flag_bits&1 or mode not in (0,stat.S_IFREG,stat.S_IFDIR):
                    raise stop()
                if entry.is_dir():
                    if outer or mode==stat.S_IFREG:raise stop()
                    continue
                if mode==stat.S_IFDIR or (outer and (entry.compress_type!=zipfile.ZIP_STORED or mode!=stat.S_IFREG)):
                    raise stop()
                total+=entry.file_size
                if total>MAX_EXTRACT or entry.file_size>MAX_EXTRACT:raise stop()
                value=z.read(entry)
                if len(value)!=entry.file_size:raise stop()
                result[name]=value
        return result
    except (zipfile.BadZipFile,OSError,RuntimeError,NotImplementedError,ValueError):
        raise stop() from None


def wheel_data(wheels):
    if set(wheels)!=set(WHEELS):raise stop()
    contents={};seen=set()
    for name,meta in WHEELS.items():
        raw=wheels[name]
        if len(raw)!=meta["size"] or digest(raw)!=meta["sha256"]:raise stop()
        entries=zip_entries(raw)
        for filename,value in entries.items():
            parts=safe_name(filename)
            if (filename.casefold() in seen or parts[0].endswith(".data")
                    or filename.endswith((".pth",".pyc")) or "__pycache__" in parts
                    or parts[-1] in ("sitecustomize.py","usercustomize.py")):
                raise stop()
            seen.add(filename.casefold())
            contents["deps/"+filename]=value
    if len(contents)>MAX_FILES or sum(map(len,contents.values()))>MAX_EXTRACT:raise stop()
    return contents


def git_source(repo,revision):
    if not REV.fullmatch(revision):raise stop()
    def run(*args):
        return subprocess.check_output(["/usr/bin/git","-C",str(repo),*args],timeout=15)
    if (run("rev-parse","HEAD").strip().decode()!=revision
            or run("status","--porcelain") or run("cat-file","-t",revision).strip()!=b"commit"):
        raise stop()
    files={}
    for name in SOURCE_FILES:
        tree=run("ls-tree",revision,"--",name).decode().strip()
        if not re.fullmatch(r"100(?:644|755) blob [0-9a-f]{40}\t"+re.escape(name),tree):
            raise stop()
        files[name]=run("show",revision+":"+name)
    return files


def source_record(files):
    return {name:{"sha256":digest(data),"size":len(data),
                  "mode":0o500 if name in COMMANDS else 0o400}
            for name,data in files.items()}


def build(repo,revision,wheelhouse,output):
    target_ok()
    private_dir(wheelhouse);private_dir(output.parent)
    if wheelhouse.resolve()!=wheelhouse or output.parent.resolve()!=output.parent:
        raise stop()
    if set(os.listdir(wheelhouse))!=set(WHEELS):raise stop()
    wheels={name:private_file(wheelhouse/name,meta["size"]) for name,meta in WHEELS.items()}
    wheel_data(wheels)
    files=git_source(repo,revision)
    record={"schema":2,"version":VERSION,"target":TARGET,"revision":revision,
            "source":source_record(files),"wheels":WHEELS}
    entries={"package.json":canonical(record),**{"source/"+n:raw for n,raw in files.items()},
             **{"wheels/"+n:raw for n,raw in wheels.items()}}
    data=io.BytesIO()
    with zipfile.ZipFile(data,"w",compression=zipfile.ZIP_STORED) as z:
        for name,value in sorted(entries.items()):
            info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
            info.create_system=3;info.external_attr=(stat.S_IFREG|0o600)<<16
            z.writestr(info,value)
    raw=data.getvalue()
    if len(raw)>MAX_ARCHIVE:raise stop()
    # Verify the exact artifact before publishing the local file.
    parse_artifact(raw,digest(raw),revision)
    write_file(output,raw,0o400)
    sync_dir(output.parent)
    return digest(raw)


def parse_artifact(raw,expected_sha,revision):
    if (type(expected_sha) is not str or not HEX.fullmatch(expected_sha)
            or type(revision) is not str or not REV.fullmatch(revision)
            or len(raw)>MAX_ARCHIVE or digest(raw)!=expected_sha):
        raise stop()
    entries=zip_entries(raw,outer=True)
    selected=None
    if "package.json" not in entries:raise stop()
    recorded=strict_json(entries["package.json"])
    version=recorded.get("version") if type(recorded) is dict else None
    # Exact historical inventory/version pairs only. Never infer a version
    # from a subset or allow an unknown provider/metadata schema.
    inventories=((SOURCE_FILES,) if version in (VERSION,"0.1.8","0.1.7") else
                 (HISTORY_SOURCE_FILES,) if version==HISTORY_VERSION else
                 (PREVIOUS_SOURCE_FILES,) if version in (PREVIOUS_VERSION,HISTORICAL_UPGRADE_VERSION,HISTORICAL_PREVIOUS_VERSION,HISTORICAL_FULL_VERSION) else
                 (PREVIOUS_ROUTE_SOURCE_FILES,RELEASED_SOURCE_FILES) if version==LEGACY_VERSION else ())
    for inventory in inventories:
        expected={"package.json",*("source/"+n for n in inventory),*("wheels/"+n for n in WHEELS)}
        if set(entries)==expected:selected=inventory;break
    if selected is None:raise stop()
    files={n:entries["source/"+n] for n in selected}
    meta={"schema":2,"version":version,"target":TARGET,"revision":revision,
          "source":source_record(files),"wheels":WHEELS}
    if canonical(recorded)!=canonical(meta):raise stop()
    wheels={n:entries["wheels/"+n] for n in WHEELS}
    deps=wheel_data(wheels)
    result={**files,**deps,"release.zip":raw}
    return meta,result


def expected_inventory(files):
    return {name:[0o500 if name in COMMANDS else 0o400,digest(data)]
            for name,data in files.items()}


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)


def write_file(path,raw,mode,*,staging=False):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    owned=None
    try:
        with os.fdopen(fd,"wb") as f:
            if staging:owned=os.fstat(fd)
            f.write(raw);f.flush();os.fchmod(f.fileno(),mode);os.fsync(f.fileno())
    except BaseException:
        if owned is not None:
            try:
                if os.path.samestat(owned,path.lstat()):path.unlink()
            except FileNotFoundError:
                pass
        raise
    return owned


def populate(folder,raw,external_sha,revision):
    target_ok()
    meta,files=parse_artifact(raw,external_sha,revision)
    private_dir(folder,0o700)
    if list(folder.iterdir()):raise stop()
    required_dirs={folder}
    for name,data in sorted(files.items()):
        path=folder.joinpath(*safe_name(name))
        path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        parent=path.parent
        while parent!=folder:
            required_dirs.add(parent);parent=parent.parent
        write_file(path,data,0o500 if name in COMMANDS else 0o400)
    manifest={"schema":2,"version":meta["version"],"target":TARGET,"revision":meta["revision"],
              "artifact_sha256":external_sha,"files":expected_inventory(files)}
    write_file(folder/"manifest.json",canonical(manifest),0o400)
    for directory in sorted(required_dirs,key=lambda p:len(p.parts),reverse=True):
        private_dir(directory,0o700);directory.chmod(0o500);sync_dir(directory)
    verify_generation(folder)
    return manifest


def publish_generation(packages_fd,staging,destination,artifact_sha256,revision):
    """Publish an inactive generation before any command-link/selector switch.

    The caller holds the existing exclusive package directory lock. Darwin
    may reject renaming a 0500 directory even with a writable parent. Only
    this staging root is temporarily writable; its children stay sealed.
    The durable .pending-* marker uses both installers' existing hold gate.
    """
    parent=staging.parent
    if (destination.parent!=parent or not re.fullmatch(r"[0-9a-f]{32}",destination.name)
            or staging.name!=".pending-"+destination.name):
        raise stop()
    identity=lambda st:(st.st_dev,st.st_ino,st.st_uid)
    parent_id=identity(os.fstat(packages_fd))
    def check_dir(st,expected,mode):
        if (identity(st)!=expected or not stat.S_ISDIR(st.st_mode)
                or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=mode):
            raise stop()
    def check_parent():
        check_dir(os.fstat(packages_fd),parent_id,0o700)
        check_dir(parent.lstat(),parent_id,0o700)
    def at(name):
        return os.stat(name,dir_fd=packages_fd,follow_symlinks=False)
    def absent(name):
        try:at(name)
        except FileNotFoundError:return True
        return False
    check_parent()
    if not absent(destination.name):raise stop()
    stage_fd=os.open(staging.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=packages_fd)
    try:
        stage_id=identity(os.fstat(stage_fd))
        def check_stage(name,mode):
            check_parent()
            check_dir(os.fstat(stage_fd),stage_id,mode)
            check_dir(at(name),stage_id,mode)
        check_stage(staging.name,0o500)
        expected=verify_generation(staging)
        if expected["artifact_sha256"]!=artifact_sha256 or expected["revision"]!=revision:raise stop()
        check_stage(staging.name,0o500)
        marker=parent/(".pending-publication-"+destination.name+".json")
        marker_data=canonical({"schema":1,"from":staging.name,"to":destination.name,
                               "artifact_sha256":artifact_sha256,"revision":revision,
                               "root":[stage_id[0],stage_id[1]]})
        def create_marker():
            check_parent()
            fd=os.open(marker.name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
                       0o600,dir_fd=packages_fd)
            with os.fdopen(fd,"wb") as f:
                f.write(marker_data);f.flush();os.fchmod(f.fileno(),0o600);os.fsync(f.fileno())
                owned=mark_id(os.fstat(f.fileno()))
            os.fsync(packages_fd)
            return owned
        mark_id=lambda st:(st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,
                          st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        def check_marker(expected_id):
            check_parent()
            if (mark_id(at(marker.name))!=expected_id or
                    private_file(marker,4096,0o600)!=marker_data or
                    mark_id(at(marker.name))!=expected_id):raise stop()
        # Marker remains recognizable even after the pending staging name
        # has disappeared. Any crash before retirement blocks later installs.
        marker_id=create_marker()
        check_marker(marker_id)
        unsealed=False;retiring=False
        try:
            check_stage(staging.name,0o500)
            if not absent(destination.name):raise stop()
            unsealed=True
            os.fchmod(stage_fd,0o700)
            check_stage(staging.name,0o700)
            if not absent(destination.name):raise stop()
            os.rename(staging.name,destination.name,src_dir_fd=packages_fd,dst_dir_fd=packages_fd)
            check_stage(destination.name,0o700)
            if not absent(staging.name):raise stop()
            os.fchmod(stage_fd,0o500)
            check_stage(destination.name,0o500)
            os.fsync(stage_fd);unsealed=False
            if verify_generation(destination)!=expected:raise stop()
            check_stage(destination.name,0o500)
            os.fsync(packages_fd)
            check_marker(marker_id)
            retiring=True
            os.unlink(marker.name,dir_fd=packages_fd)
            os.fsync(packages_fd)
            if not absent(marker.name):raise stop()
            check_stage(destination.name,0o500)
            return expected
        except BaseException:
            # No selector/link changes have occurred in either caller. At
            # most reseal our own exact held root, never rename it back or
            # delete a generation. The marker protects any uncertainty.
            if unsealed:
                try:
                    check_parent()
                    names=[name for name in (staging.name,destination.name) if not absent(name)]
                    if len(names)==1:
                        mode=stat.S_IMODE(os.fstat(stage_fd).st_mode)
                        if mode in (0o500,0o700):
                            check_stage(names[0],mode)
                            if mode==0o700:os.fchmod(stage_fd,0o500)
                            check_stage(names[0],0o500);os.fsync(stage_fd)
                except (OSError,ValueError):pass
            if retiring:
                try:
                    check_parent()
                    if absent(marker.name):check_marker(create_marker())
                    else:os.fsync(packages_fd)
                except (OSError,ValueError):pass
            raise
    finally:os.close(stage_fd)


def verify_generation(folder):
    private_dir(folder,0o500)
    manifest=strict_json(private_file(folder/"manifest.json",2*1024*1024,0o400))
    if type(manifest) is not dict or set(manifest)!={"schema","version","target","revision","artifact_sha256","files"}:
        raise stop()
    raw=private_file(folder/"release.zip",MAX_ARCHIVE,0o400)
    meta,files=parse_artifact(raw,manifest["artifact_sha256"],manifest["revision"])
    expected={"schema":2,"version":meta["version"],"target":TARGET,"revision":meta["revision"],
              "artifact_sha256":digest(raw),"files":expected_inventory(files)}
    if canonical(manifest)!=canonical(expected):raise stop()
    dirs={folder}
    for name in files:
        parent=(folder/name).parent
        while parent!=folder:
            dirs.add(parent);parent=parent.parent
    actual=set()
    def walk(directory):
        private_dir(directory,0o500)
        for name in os.listdir(directory):
            path=directory/name
            if path==folder/"manifest.json":continue
            s=path.lstat()
            if stat.S_ISDIR(s.st_mode):
                if path not in dirs:raise stop()
                walk(path)
            else:
                rel=path.relative_to(folder).as_posix()
                if rel not in files or rel in actual:raise stop()
                value=private_file(path,len(files[rel]),expected["files"][rel][0])
                if digest(value)!=expected["files"][rel][1]:raise stop()
                actual.add(rel)
    walk(folder)
    if actual!=set(files):raise stop()
    return expected


def dependency_origins(deps):
    names=("cryptography","cffi","_cffi_backend","pycparser")
    rust=sys.modules.get("cryptography.hazmat.bindings._rust")
    rust_location=getattr(rust,"__file__",None)
    trusted_rust=rust_location and Path(rust_location).resolve().is_relative_to(deps)
    for name,module in tuple(sys.modules.items()):
        if name.split(".")[0] not in names:continue
        location=getattr(module,"__file__",None)
        if not location:
            # PyO3 exposes nested modules from the verified extension;
            # they have no independently importable filesystem origin.
            if trusted_rust and name.startswith("cryptography.hazmat.bindings._rust."):
                continue
            raise stop()
        if not Path(location).resolve().is_relative_to(deps):raise stop()


def activate_dependencies(folder):
    target_ok()
    verify_generation(folder)
    deps=folder/"deps"
    sys.dont_write_bytecode=True
    dependency_origins(deps)
    sys.path[:]=[str(deps),*(p for p in sys.path if p!=str(deps))]
    import importlib.metadata as md
    import cryptography,cffi,pycparser,_cffi_backend
    dependency_origins(deps)
    for meta in WHEELS.values():
        if md.version(meta["name"])!=meta["version"]:raise stop()


def selfcheck(folder):
    activate_dependencies(folder)
    import importlib.metadata as md
    import cryptography,cffi,pycparser,_cffi_backend
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.backends.openssl.backend import backend
    from resource_payload import derive_key
    for m in (cryptography,cffi,pycparser,_cffi_backend):
        if not Path(m.__file__).resolve().is_relative_to(folder/"deps"):raise stop()
    for meta in WHEELS.values():
        if md.version(meta["name"])!=meta["version"]:raise stop()
    key=derive_key(b"a"*32,b"isolated-package-selfcheck");nonce=b"n"*12
    cipher=AESGCM(key)
    sealed=cipher.encrypt(nonce,b"synthetic",b"fixture")
    if cipher.decrypt(nonce,sealed,b"fixture")!=b"synthetic":raise stop()
    print("Verified isolated dependencies:",
          ", ".join(m["name"]+" "+m["version"] for m in WHEELS.values()),
          ";",backend.openssl_version_text())


def package_selfcheck(folder,home):
    code="import sys;from pathlib import Path;sys.path.insert(0,sys.argv[1]);import resource_package as p;p.selfcheck(Path(sys.argv[1]))"
    result=subprocess.run([sys.executable,"-I","-B","-c",code,str(folder)],
           env={"HOME":str(home),"PATH":"/usr/bin:/bin","LC_ALL":"C"},cwd=folder,
           capture_output=True,timeout=30)
    if result.returncode or not result.stdout.startswith(b"Verified isolated dependencies:"):
        raise stop()
    return result.stdout.decode("ascii").strip()


# Pure compatibility copy of resource_waiting's current #40 schema-1
# validators. Do not import an active legacy generation (its historical
# cache/inventory contract is not the authority for package cutover).
OUTCOME_FIELDS={"schema","task","created_at","token","kind","generation","owner_pid",
                "supervisor_birth","launch_id","native_enqueued_at","native_start"}
OUTCOME_GEN="20261217-hardening1"
TASK=re.compile(r"(?:0|[1-9][0-9]{0,19})")
TOKEN=re.compile(r"[0-9a-f]{32}")
STAMP=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})")


def valid_stamp(value):
    if type(value) is not str or not STAMP.fullmatch(value):return False
    try:datetime.datetime.fromisoformat(value);return True
    except ValueError:return False


def valid_launch(rec):
    return (type(rec) is dict and set(rec)==OUTCOME_FIELDS
            and type(rec["schema"]) is int and rec["schema"]==1
            and type(rec["task"]) is str and TASK.fullmatch(rec["task"]) is not None
            and all(type(rec[k]) is str and TOKEN.fullmatch(rec[k]) is not None for k in ("token","launch_id"))
            and all(type(rec[k]) is str and 0<len(rec[k])<=256 for k in ("created_at","kind","generation","supervisor_birth"))
            and all(valid_stamp(rec[k]) for k in ("created_at","native_enqueued_at","native_start"))
            and type(rec["owner_pid"]) is int and rec["owner_pid"]>1)


def valid_exit(rec,launch):
    return (type(rec) is dict and set(rec)==OUTCOME_FIELDS|{"child_pid","exit_code"}
            and all(type(rec[k]) is type(v) and rec[k]==v for k,v in launch.items())
            and type(rec["child_pid"]) is int and rec["child_pid"]>1
            and type(rec["exit_code"]) is int and -(2**31)<=rec["exit_code"]<2**31)


def validate_outcomes(state,records):
    """Pure strict #40 schema-1 validation; no active imports/native call."""
    directories={"wait":state/"resource-waiting","outcome":state/"resource-outcomes"}
    named={}
    for role,directory in directories.items():
        entries=set()
        if os.path.lexists(directory):
            private_dir(directory)
            for name in os.listdir(directory):
                match=re.fullmatch(r"([0-9a-f]{32})\.json" if role=="wait" else
                                   r"([0-9a-f]{32})-(launch|exit)\.json",name)
                if match is None:raise ValueError("unknown outcome history")
                entries.add((match[1],"wait" if role=="wait" else match[2]))
        named[role]=entries
    waits={token for token,_ in named["wait"]}
    launches={token for token,kind in named["outcome"] if kind=="launch"}
    exits={token for token,kind in named["outcome"] if kind=="exit"}
    if waits!=launches or waits!=exits:raise ValueError("incomplete historical outcome")
    def read(path):
        mode=stat.S_IMODE(path.lstat().st_mode)
        if mode not in (0o400,0o600):raise stop()
        return strict_json(private_file(path,16*1024,mode))
    proof={}
    identities={"task","created_at","token","kind","generation","owner_pid","native_enqueued_at","native_start"}
    wait_fields=identities|{"first_wait","phase","reason","updated","result","auto_replay"}
    kinds={"review","unit","build","heavy","emulator","simulator","deploy"}
    by_token={r["token"]:r for r in records.values()}
    by_native={(r["id"],r["task_created_at"]):r for r in records.values()}
    if len(by_token)!=len(records) or len(by_native)!=len(records):raise ValueError("ambiguous registration identity")
    observed=set()
    for token in sorted(waits):
        wait=read(directories["wait"]/(token+".json"))
        launch=read(directories["outcome"]/(token+"-launch.json"))
        exit=read(directories["outcome"]/(token+"-exit.json"))
        if (not valid_launch(launch) or not valid_exit(exit,launch)
                or type(wait) is not dict or set(wait)!=wait_fields
                or launch["token"]!=token or launch["generation"]!=OUTCOME_GEN
                or launch["kind"] not in kinds or wait["phase"]!="terminal"
                or wait["auto_replay"] is not False or wait["reason"] is not None
                or type(wait["result"]) is not int or wait["result"]!=exit["exit_code"]
                or any(type(wait[k]) is not type(launch[k]) or wait[k]!=launch[k] for k in identities)
                or any(type(wait[k]) not in (int,float) or not math.isfinite(wait[k]) or wait[k]<=0
                       for k in ("first_wait","updated")) or wait["updated"]<wait["first_wait"]):
            raise ValueError("historical outcome not an exact terminal schema")
        native=(launch["task"],launch["created_at"])
        if native in observed:raise ValueError("duplicate native outcome identity")
        observed.add(native)
        if token in by_token or native in by_native:
            if (token not in by_token or native not in by_native or by_token[token]!=by_native[native]
                    or by_token[token]["phase"]!="dispatched"):
                raise ValueError("conflicting native registration identity")
        proof[token]=[wait,launch,exit]
    if any(rec["phase"]=="dispatched" and rec["token"] not in proof for rec in records.values()):
        raise ValueError("registered outcome unverified")
    return digest(canonical(proof))


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True);p.add_argument("--revision",required=True)
    p.add_argument("--wheelhouse",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    try:
        os.umask(0o077)
        print("Artifact SHA256",build(a.repo,a.revision,a.wheelhouse,a.output))
    except (OSError,ValueError,subprocess.SubprocessError):p.exit(1,"Package verification failed\n")
