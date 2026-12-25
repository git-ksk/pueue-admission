#!/usr/bin/env python3
"""Offline package lifecycle with one disposable native Pueue namespace."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
import zipfile

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
import install
import resource_package as pkg
C=runpy.run_path(str(HERE.with_name("native-pueue-config.py")))
N=C["HARNESS"];NativeQueue=N["NativeQueue"];require=N["require"];PYTHON=C["PYTHON"]
STABLE="package-owned-fixture-v1"
WAIT_CODE="import pathlib,sys,time; p=pathlib.Path(sys.argv[1]);p.write_text('run\\n');r=pathlib.Path(sys.argv[2]);d=time.monotonic()+45;\nwhile not r.exists() and time.monotonic()<d:time.sleep(.05)\nassert r.exists()"


def stop_expected(fn):
    try:fn()
    except (OSError,ValueError):return
    raise RuntimeError("unsafe package operation was accepted")


def snapshot_state(home):
    state=home/".local/state";result={}
    for p in state.rglob("*"):
        if p.is_symlink():raise RuntimeError("unexpected state link")
        if p.is_file() and not p.name.endswith(".lock"):
            result[p.relative_to(state).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
    result["config"]=hashlib.sha256((home/".config/pueue-admission/config.json").read_bytes()).hexdigest()
    return result


def owned_client(q,home):
    path=home/"private-client";new=path.with_name("private-client.next")
    C["launcher"](new,"--client",q.root,q.client,str(q.child.pid))
    new.replace(path)


def invoke(q,home,*args,expected=0):
    binary=home/".local/bin"
    if args[0]=="park":
        argv=[PYTHON,"-I","-B","-c",
              "import sys;sys.path.insert(0,sys.argv.pop(1));import resource_park as p;p.main()",
              str(binary),*args[1:]]
    else:
        argv=[str(binary/args[0]),*args[1:]]
    result=subprocess.run(argv,cwd=q.root/"work",env=q.env,capture_output=True,timeout=30)
    require(result.returncode==expected,"installed private command result mismatch")
    return result.stdout.strip().decode("utf-8")


def freeze(q,home):
    invoke(q,home,"park","freeze")
    # Existing real controller acquires its lock, but the freeze prevents
    # dispatch. This pre-provisions neutral locks before evidence comparison.
    invoke(q,home,"park","service-tick")


def guarded(q,home,fn,before=None):
    state=snapshot_state(home)
    queue=q.tasks() if q.child is not None else before
    active=(home/".local/bin").resolve()
    stop_expected(fn)
    require((home/".local/bin").resolve()==active and snapshot_state(home)==state,
            "denied package operation altered authority/state")
    if q.child is not None:require(q.tasks()==queue,"denied switch changed native tasks")


def scenario(q,artifact,sha,revision):
    # NativeQueue provisions an empty HOME; installer deliberately accepts
    # only a new separate namespace. Remove only that known empty fixture.
    home=q.root/"home";home.rmdir();install.manage("install",home)
    legacy=(home/".local/bin").resolve()
    work=q.root/"work";work.mkdir(mode=0o700)
    q.verify_versions();q.start();owned_client(q,home)
    for name,cap in C["NATIVE_GROUPS"].items():
        if name=="default":q.cli("parallel",str(cap))
        else:q.cli("group","add",name,"--parallel",str(cap))
    state=home/".local/state"
    C["fixture_note"](state/"resource-auto-intake-enabled",b"test enabled\n")
    launched=q.root/"payload-started";release=q.root/"release-owned"
    cmd=[PYTHON,"-B","-c",WAIT_CODE,str(launched),str(release)]
    submit=("resource-submit","unit","--label","package-owned-fixture","--request-id",STABLE,
            "--min-free-gib","10","--disk-mib","128","--",*cmd)
    ident=invoke(q,home,*submit)
    initial=q.status(ident,"Stashed")
    manual=q.add("/usr/bin/true",options=("--stashed",));manual_initial=q.status(manual,"Stashed")
    upgrade=lambda:install.manage("upgrade",home,artifact=artifact,artifact_sha256=sha,revision=revision)
    freeze(q,home)
    guarded(q,home,upgrade)
    require(not launched.exists(),"parked task executed during package hold")
    (state/"resource-park-dispatch-frozen").unlink() # exact owned fixture marker only
    require("DISPATCH "+ident in invoke(q,home,"park","service-tick"),"original owned dispatch missing")
    q.status(ident,"Running")
    N["wait_for"](lambda:True if launched.exists() else None,"owned payload did not launch")
    freeze(q,home)
    guarded(q,home,upgrade)
    C["fixture_note"](release,b"release\n")
    terminal=q.status(ident,"Done","Success")
    require(C["same_native_identity"](initial,terminal) and launched.read_bytes()==b"run\n",
            "original task changed or replayed")
    require(q.status(manual,"Stashed")==manual_initial,"manual stash changed")
    observed=json.loads(invoke(q,home,"resource-status","--json","--task",ident))
    require(observed["payload_observation"]["payload_exit_code"]==0,"payload outcome unavailable")
    before=snapshot_state(home);q.stop()
    # Proven false digest and interrupted staging cannot change active reader.
    guarded(q,home,lambda:install.manage("upgrade",home,artifact=artifact,artifact_sha256="0"*64,revision=revision))
    with patch.object(pkg,"populate",side_effect=OSError("synthetic staging interruption")):
        guarded(q,home,upgrade)
    original_replace=Path.replace
    def interrupt_switch(self,target):
        if self.name.startswith(".switch-"):raise OSError("synthetic pre-switch interruption")
        return original_replace(self,target)
    with patch.object(Path,"replace",interrupt_switch):
        guarded(q,home,upgrade)
    upgrade();new=(home/".local/bin").resolve()
    require(new!=legacy and snapshot_state(home)==before,"upgrade mutated registry/config/state")
    verified=install.verify(new)
    require(verified["revision"]==revision and verified["artifact_sha256"]==sha,"installed provenance mismatch")
    install.manage("doctor",home)
    # Byte modification and unsafe mode are not accepted as verified package.
    dep=new/"deps/cryptography/__init__.py";saved=dep.read_bytes()
    dep.chmod(0o600);dep.write_bytes(saved+b"\n");dep.chmod(0o400)
    stop_expected(lambda:install.manage("doctor",home))
    dep.chmod(0o600);dep.write_bytes(saved);dep.chmod(0o400)
    require(install.verify(new)==verified,"restored artifact verification mismatch")
    q.start();owned_client(q,home)
    require(q.status(ident,"Done","Success")==terminal and q.status(manual,"Stashed")==manual_initial,
            "native accepted/manual identities not preserved")
    require(invoke(q,home,*submit)==ident and len(q.tasks())==2,"old ID was registered again")
    invoke(q,home,"resource-submit","unit","--label","new-while-frozen","--request-id","package-new-denied","--","/usr/bin/true",expected=75)
    invoke(q,home,"resource-submit","unit","--fixture-opaque","--label","opaque-disabled","--","/usr/bin/true",expected=75)
    require(q.tasks()=={ident:terminal,manual:manual_initial},"candidate enabled new work")
    q.stop()
    # Compatible raw-only offline rollback is explicit, not a fallback.
    before=snapshot_state(home)
    install.manage("rollback",home,legacy.name)
    require((home/".local/bin").resolve()==legacy and snapshot_state(home)==before,"legacy rollback lost state")
    install.manage("rollback",home,new.name)
    require((home/".local/bin").resolve()==new and snapshot_state(home)==before,"artifact reactivation lost state")
    # Unknown/protected lineage is never handed to an older reader.
    lineage=state/"resource-payload-delivery";lineage.mkdir(mode=0o700)
    for name in ("intent","claim","key-lineage"):
        C["fixture_note"](lineage/name,b"synthetic retained evidence\n")
    guarded(q,home,lambda:install.manage("rollback",home,legacy.name))
    guarded(q,home,upgrade)
    print("Native package lifecycle PASS: accepted/active holds; exact artifact upgrade, read-only old ID, raw-only rollback; protected lineage held")


def corrupt_archives(raw,revision):
    # Recomputed digest tests schema/path protections, not merely SHA rejection.
    def make(change):
        with zipfile.ZipFile(io.BytesIO(raw)) as src:
            vals={e.filename:(e,src.read(e)) for e in src.infolist()}
        change(vals);buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z:
            for e,v in vals.values():z.writestr(e,v)
        return buf.getvalue()
    def missing(vals):vals.pop(next(n for n in vals if n.startswith("wheels/")))
    def traversal(vals):
        e=zipfile.ZipInfo("../escape");e.create_system=3;e.external_attr=(stat.S_IFREG|0o600)<<16
        vals[e.filename]=(e,b"x")
    def symlink(vals):
        n="source/resource-submit";e,v=vals[n];e.external_attr=(stat.S_IFLNK|0o777)<<16
        vals[n]=(e,v)
    for change in (missing,traversal,symlink):
        bad=make(change);stop_expected(lambda:pkg.parse_artifact(bad,pkg.digest(bad),revision))
    stop_expected(lambda:pkg.parse_artifact(raw,"0"*64,revision))
    print("Artifact missing/traversal/symlink/external checksum negative PASS")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    p.add_argument("--artifact",type=Path,required=True);p.add_argument("--sha256",required=True);p.add_argument("--revision",required=True)
    a=p.parse_args();raw=pkg.private_file(a.artifact,pkg.MAX_ARCHIVE)
    corrupt_archives(raw,a.revision)
    with tempfile.TemporaryDirectory(prefix="pueue-native-",dir="/tmp") as folder:
        q=NativeQueue(Path(folder).resolve(),N["executable"](a.pueue),N["executable"](a.pueued))
        try:scenario(q,a.artifact,a.sha256,a.revision)
        finally:
            q.cleanup()
            # Only our private disposable generations; owner read-only
            # permissions are restored solely for fixture removal.
            versions=q.root/"home/.local/admission-versions"
            if versions.is_dir():
                for d,_,files in os.walk(versions):
                    Path(d).chmod(0o700)
                    for f in files:
                        x=Path(d)/f
                        if not x.is_symlink():x.chmod(0o600)


if __name__=="__main__":
    try:main()
    except Exception as err:
        import traceback
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"isolated package held ({type(err).__name__}, {where})",file=sys.stderr);sys.exit(75)
