#!/usr/bin/env python3
"""Offline package lifecycle with one disposable native Pueue namespace."""
import argparse
import hashlib
import fcntl
import shlex
import warnings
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


# Read the actual pinned installed legacy admission, not the current source
# or a fake physical sample. This child never acquires a writing gate, starts
# a job or changes state; it requires an exact empty-active fixture first.
OLD_ADMISSION_PROBE="""import json,sys
from pathlib import Path
legacy=Path(sys.argv[1]);ident=sys.argv[2]
expected=json.load(sys.stdin)
sys.path.insert(0,str(legacy))
import resource_runtime as rt, resource_admission as ad, resource_park as park
import resource_dispatch as dispatch
assert rt.INSTALLED and Path(rt.__file__).resolve().parent==legacy.resolve()
assert rt.H==Path.home() and rt.B.resolve()==legacy.resolve() and rt.S==rt.H/".local/state"
assert rt.P==str(rt.H/"private-client")
rt.ensure_current_config()
s=rt.state();records=park.read()
assert s["tasks"]==expected and len(expected)==2 and all(set(t["status"])=={"Stashed"} for t in expected.values())
assert set(records)=={ident} and dispatch.eligible_record(records[ident],s["tasks"][ident])
assert ad.group_ok(s) and not park.pending_groups(s)
assert not rt.lease_names() and not rt.exists_strict(park.REGISTRATION) and not park.journal_exists()
assert not park.markers.present(park.FREEZE)
rt.check_emergency()
t=s["tasks"][ident];info=ad.task_info(t)
assert info[0]=="unit" and info[2:]==(128,10) and t["path"]==str(Path.cwd())
sample=ad.snapshot();free,pressure,load=sample
try:
    ad.evaluate(info[0],info[2],info[3],t["path"],[],sample)
except ad.RetryAdmission as err:
    reason=str(err)
    q=ad.THRESHOLDS
    # The actual old evaluator coalesces disk and sustained load. Wait only
    # when the same sample proves green memory and adequate disk/reserve.
    if (reason=="local resource headroom insufficient" and pressure==1
            and free>=max(q.critical_free_gib,q.local_free_gib,info[3])
            and free-info[2]/1024>=q.shared_reserve_gib and min(load)>q.local_load_max):
        decision="sustained_high_load"
    elif reason in ("critical resource pressure","local resource headroom insufficient",
                    "projected disk reserve insufficient","memory warning with insufficient stable headroom"):
        decision=reason
    else:decision="other_admission_hold"
else:decision="ready"
print(json.dumps({"decision":decision,"free_gib":round(free,1),"pressure":pressure}))
"""

def await_legacy_admission(q,home,ident,expected):
    legacy=(home/".local/bin").resolve()
    require(install.verify(legacy) is None,"unexpected legacy fixture generation")
    before=snapshot_state(home);deadline=time.monotonic()+120;waits=0
    while time.monotonic()<deadline:
        try:
            result=subprocess.run([PYTHON,"-I","-B","-c",OLD_ADMISSION_PROBE,str(legacy),ident],
                cwd=q.root/"work",env=q.env,input=json.dumps(expected).encode(),capture_output=True,
                timeout=min(20,max(.001,deadline-time.monotonic())))
            if result.returncode:raise RuntimeError("old probe failed")
            evidence=json.loads(result.stdout)
            decision=evidence["decision"]
            if (set(evidence)!={"decision","free_gib","pressure"} or type(evidence["free_gib"]) not in (int,float)
                    or not 0<=evidence["free_gib"]<10**12 or type(evidence["pressure"]) is not int
                    or evidence["pressure"] not in (1,2,4)):
                raise RuntimeError("old probe returned invalid evidence")
            if decision not in {"ready","sustained_high_load","critical resource pressure",
                "local resource headroom insufficient","projected disk reserve insufficient",
                "memory warning with insufficient stable headroom","other_admission_hold"}:
                raise RuntimeError("old probe returned unknown decision")
        except (OSError,ValueError,KeyError,TypeError,RuntimeError,subprocess.SubprocessError):
            print("OLD_ADMISSION_HOLD "+json.dumps({"decision":"unavailable"}),flush=True)
            raise RuntimeError("old fixture read-only admission unavailable") from None
        require(snapshot_state(home)==before and q.tasks()==expected and (home/".local/bin").resolve()==legacy,
                "old probe fixture changed")
        if decision=="ready" and time.monotonic()<deadline:
            print("OLD_ADMISSION_READY "+json.dumps({**evidence,"waits":waits}),flush=True)
            return
        if decision!="sustained_high_load":
            print("OLD_ADMISSION_HOLD "+json.dumps({**evidence,"waits":waits,
                  "wait_exhausted":time.monotonic()>=deadline}),flush=True)
            raise RuntimeError("old fixture admission held")
        waits+=1
        if waits==1:print("OLD_ADMISSION_WAIT "+json.dumps(evidence),flush=True)
        time.sleep(min(5,max(0,deadline-time.monotonic())))
    print("OLD_ADMISSION_HOLD "+json.dumps({"decision":"sustained_high_load","wait_exhausted":True,"waits":waits}),flush=True)
    raise RuntimeError("old fixture sustained-load wait expired")


def dispatch_legacy_once(q,home,ident,expected,launched):
    state=home/".local/state";before=snapshot_state(home)
    binary=home/".local/bin"
    result=None
    try:
        result=subprocess.run([PYTHON,"-I","-B","-c",
            "import sys;sys.path.insert(0,sys.argv.pop(1));import resource_park as p;p.main()",
            str(binary),"service-tick"],cwd=q.root/"work",env=q.env,capture_output=True,timeout=30)
        if result.returncode==0 and result.stdout.strip()==("DISPATCH "+ident).encode():return
    except (OSError,subprocess.SubprocessError):pass
    # Retain the original one-shot failure. Never invoke service-tick again.
    reasons={b"DISPATCH HOLD tick budget exhausted",b"DISPATCH HOLD Deferred",
             b"DISPATCH HOLD OSError",b"DISPATCH HOLD ValueError",b"DISPATCH HOLD TimeoutExpired",
             b"DISPATCH HOLD CalledProcessError",b"DISPATCH HOLD SubprocessError"}
    stderr=result.stderr.strip() if result is not None else b""
    evidence={"exit":result.returncode if result is not None else None,
              "stdout":"empty" if result is not None and not result.stdout.strip() else "other",
              "stderr":stderr.decode("ascii") if stderr in reasons else ("empty" if not stderr else "other"),
              "native":"unavailable","other_native_unchanged":None,"registry_phase":"unavailable",
              "private_state_unchanged":None,"lease_present":None,"emergency_present":None,
              "registration_present":None,"reconcile_present":None,"freeze_present":None,
              "payload_marker":launched.exists()}
    try:
        actual=q.tasks()
        status=actual.get(ident,{}).get("status",{})
        kind=next(iter(status)) if len(status)==1 else None
        evidence["native"]="exact_stashed" if actual==expected else (
            kind if kind in {"Stashed","Queued","Running","Paused","Done"} else "changed")
        evidence["other_native_unchanged"]={k:v for k,v in actual.items() if k!=ident}=={
            k:v for k,v in expected.items() if k!=ident}
        value=json.loads((state/"resource-parked"/(ident+".json")).read_text())
        phase=value.get("phase")
        if phase in {"parked","dispatching","dispatched","held","revoked"}:evidence["registry_phase"]=phase
        evidence["private_state_unchanged"]=snapshot_state(home)==before
        names=set(os.listdir(state))
        evidence["lease_present"]=any(n.startswith("resource-") and n.endswith("-lease.json") for n in names)
        evidence["emergency_present"]=any(n.startswith("resource-") and n.endswith("-emergency.json") for n in names)
        evidence["registration_present"]="resource-park-registration.json" in names
        evidence["reconcile_present"]="resource-park-reconcile.json" in names
        evidence["freeze_present"]="resource-park-dispatch-frozen" in names
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError):pass
    print("OLD_DISPATCH_HOLD "+json.dumps(evidence,sort_keys=True),flush=True)
    raise RuntimeError("original owned dispatch missing")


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


def install_legacy_fixture(home,repo):
    # Last pre-protected main with native-attempt receipts. A flat copy
    # of today's submitter already requires an activated protected endpoint.
    legacy="c1d363ab29a143609400706a002d077c2457d012"
    with tempfile.TemporaryDirectory(dir=home.parent) as directory:
        source=Path(directory)
        for name in install.COMMANDS + install.LEGACY_MODULES:
            data=subprocess.check_output(["/usr/bin/git","--no-replace-objects","-C",str(repo),
                                          "cat-file","blob",legacy+":"+name],timeout=10)
            (source/name).write_bytes(data)
        with patch.object(install,"SOURCE",source), patch.object(install,"MODULES",install.LEGACY_MODULES):
            install.manage("install",home)


def scenario(q,artifact,sha,revision,repo):
    # NativeQueue provisions an empty HOME; installer deliberately accepts
    # only a new separate namespace. Remove only that known empty fixture.
    home=q.root/"home";home.rmdir();install_legacy_fixture(home,repo)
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
    expected={ident:initial,manual:manual_initial}
    await_legacy_admission(q,home,ident,expected)
    dispatch_legacy_once(q,home,ident,expected,launched)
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
    require(invoke(q,home,*submit)==ident and len(q.tasks())==2,"legacy identity lookup changed queue")
    # One explicitly owned historical direct (unkeyed) fixture, rather
    # than a normal resource job. Its #40 receipt must also gate cutover.
    (state/"resource-park-dispatch-frozen").unlink()
    direct_mark=q.root/"direct-launched"
    direct=invoke(q,home,"resource-submit","unit","--label","package-direct-fixture",
                  "--min-free-gib","10","--disk-mib","128","--",*C["action"](direct_mark))
    final_direct=q.status(direct,"Done","Success")
    require(direct_mark.read_bytes()==b"run\n","direct fixture missing exact execution")
    direct_token=shlex.split(final_direct["command"]);direct_token=direct_token[direct_token.index("--token")+1]
    freeze(q,home);before=snapshot_state(home);q.stop()
    # A positive known direct and keyed terminal observation must pass
    # before fault injection, not merely cause every negative to hold.
    with install.offline_package_guard(home) as recheck:recheck()
    # The guard must validate all private known #40 receipts, including
    # non-keyed attempts and partial/unrecognized direct history.
    outcome=state/"resource-outcomes";waiting=state/"resource-waiting"
    launch=outcome/(direct_token+"-launch.json");exit_file=outcome/(direct_token+"-exit.json")
    wait=waiting/(direct_token+".json")
    for file in (launch,exit_file,wait):
        saved=file.read_bytes();file.unlink()
        guarded(q,home,upgrade)
        C["fixture_note"](file,saved)
    for field in ("native_start","generation","owner_pid"):
        saved=launch.read_bytes();bad=json.loads(saved);bad.pop(field)
        launch.write_text(json.dumps(bad));guarded(q,home,upgrade);launch.write_bytes(saved)
    saved=wait.read_bytes();bad=json.loads(saved);bad["phase"]="waiting"
    wait.write_text(json.dumps(bad));guarded(q,home,upgrade);wait.write_bytes(saved)
    wait.chmod(0o644);guarded(q,home,upgrade);wait.chmod(0o600)
    original={p:p.read_bytes() for p in (launch,exit_file,wait)}
    # Exact stock-shaped but conflicting native incarnation with a
    # registered task: a different token is not proof of a different job.
    for p,raw in original.items():
        r=json.loads(raw);r["task"]=ident;r["created_at"]=terminal["created_at"];p.write_text(json.dumps(r))
    guarded(q,home,upgrade)
    for p,raw in original.items():p.write_bytes(raw)
    duplicate=[]
    for p,raw in original.items():
        alias=p.with_name(p.name.replace(direct_token,"f"*32));r=json.loads(raw);r["token"]="f"*32
        C["fixture_note"](alias,json.dumps(r).encode());duplicate.append(alias)
    guarded(q,home,upgrade)
    for p in duplicate:p.unlink()
    for fault in (outcome/(direct_token+"-pending.json"),waiting/("f"*32+".json"),
                  outcome/("f"*32+"-launch.json"),outcome/"unknown-record"):
        C["fixture_note"](fault,b"{}");guarded(q,home,upgrade);fault.unlink()
    # A malformed revoked row cannot be made acceptable by updating its
    # registration index to match the same malformed data.
    revoked=state/"resource-parked/999.json";index=state/"resource-registration-index.json"
    original_index=index.read_bytes();idx=json.loads(original_index)
    r={"id":"999","version":2,"phase":"revoked","authorized":True,"fingerprint":"e"*64,
       "token":"f"*32,"created":time.time(),"task_created_at":final_direct["created_at"]}
    C["fixture_note"](revoked,json.dumps(r).encode())
    idx["999"]=[r["token"],r["fingerprint"],None,None,r["created"]]
    index.write_text(json.dumps(idx))
    guarded(q,home,upgrade);revoked.unlink();index.write_bytes(original_index)
    # Structurally valid revoked record claiming the direct native
    # incarnation must not coexist with an exit under a different token.
    revoked=state/"resource-parked"/(direct+".json")
    r["id"]=direct;r["authorized"]=False
    C["fixture_note"](revoked,json.dumps(r).encode())
    idx=json.loads(original_index);idx[direct]=[r["token"],r["fingerprint"],None,None,r["created"]]
    index.write_text(json.dumps(idx))
    guarded(q,home,upgrade);revoked.unlink();index.write_bytes(original_index)
    lock=state/("resource-v2-"+direct_token+".lock")
    fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        guarded(q,home,upgrade)
    finally:os.close(fd)
    require(snapshot_state(home)==before,"negative evidence fixture restoration changed state")
    # Proven false digest and interrupted staging cannot change active reader.
    guarded(q,home,lambda:install.manage("upgrade",home,artifact=artifact,artifact_sha256="0"*64,revision=revision))
    local=home/".local";packages=local/"admission-versions"
    with patch.object(pkg,"populate",side_effect=OSError("synthetic staging interruption")):
        guarded(q,home,upgrade)
    pending_stages=list(packages.glob(".pending-*"))
    require(len(pending_stages)==1 and not list(pending_stages[0].iterdir()),"owned interrupted stage not exact")
    guarded(q,home,upgrade) # never implicitly ignore a prior interrupted operation
    pending_stages[0].rmdir() # explicit cleanup of our empty synthetic stage only
    original_replace=Path.replace
    switch_probe={"stage":"before_upgrade","exception":None,"interrupt_reached":False,
                  "selfcheck_returncode":None,"selfcheck_output_verified":None,
                  "selfcheck_error_class":None}
    # Trace the real calls only in this one synthetic pre-switch fault case.
    # No raw exception text, child output, path, environment or identity is emitted.
    def fixed_exception(err):
        name=type(err).__name__
        return name if name in {"OSError","PermissionError","FileNotFoundError","ValueError",
                                "RuntimeError","ImportError","ModuleNotFoundError",
                                "TimeoutExpired","CalledProcessError","UnicodeDecodeError"} else "other"
    def checked_call(stage,fn,*args,**kwargs):
        switch_probe.update(stage=stage+"_entered",exception=None)
        try:result=fn(*args,**kwargs)
        except Exception as err:
            switch_probe["exception"]=fixed_exception(err)
            raise
        switch_probe["stage"]=stage+"_completed"
        return result
    original_populate=pkg.populate
    original_selfcheck=pkg.package_selfcheck
    original_verify=install.verify
    original_run=subprocess.run
    def observe_populate(*args,**kwargs):
        return checked_call("populate",original_populate,*args,**kwargs)
    def observe_selfcheck(folder,home):
        stage="staging_selfcheck" if folder.name.startswith(".pending-") else "selected_selfcheck"
        switch_probe.update(selfcheck_returncode=None,selfcheck_output_verified=None,selfcheck_error_class=None)
        def observe_run(*args,**kwargs):
            result=original_run(*args,**kwargs)
            switch_probe["selfcheck_returncode"]=result.returncode
            switch_probe["selfcheck_output_verified"]=result.stdout.startswith(b"Verified isolated dependencies:")
            # Classify the final traceback line only against a fixed allowlist.
            raw=result.stderr
            if raw and len(raw)<=65536:
                last=raw.rstrip().splitlines()[-1] if raw.strip() else b""
                label=last.partition(b":")[0]
                allowed={b"ValueError",b"ImportError",b"ModuleNotFoundError",b"OSError",
                         b"PermissionError",b"FileNotFoundError",b"RuntimeError",b"AttributeError",
                         b"TypeError",b"UnicodeDecodeError",b"AssertionError"}
                switch_probe["selfcheck_error_class"]=label.decode("ascii") if label in allowed else "other"
            elif raw:switch_probe["selfcheck_error_class"]="other"
            return result
        with patch.object(pkg.subprocess,"run",observe_run):
            return checked_call(stage,original_selfcheck,folder,home)
    def observe_verify(folder):
        return checked_call("legacy_verify" if folder==legacy else "selected_verify",original_verify,folder)
    def observe_upgrade():
        try:return upgrade()
        except Exception as err:
            switch_probe["exception"]=fixed_exception(err)
            raise
    def interrupt_switch(self,target):
        if self.name.startswith(".switch-"):
            switch_probe.update(stage="interrupt_switch",exception="OSError",interrupt_reached=True)
            raise OSError("synthetic pre-switch interruption")
        return original_replace(self,target)
    def checked_switch_cleanup(expect_marker=True):
        switches=list(local.glob(".switch-*"))
        require(len(switches)==1 and switches[0].is_symlink(),"unexpected interrupted switch evidence")
        selected=switches[0].resolve()
        require(selected.parent==packages and selected!=legacy and install.verify(selected)["artifact_sha256"]==sha,
                "unpublished fixture generation not verified")
        marker=local/".package-switch-pending"
        if expect_marker:
            info=json.loads(marker.read_text())
            require(info["from"]==str(legacy.relative_to(local)) and info["to"]==str(selected.relative_to(local)),
                    "interrupted switch marker mismatch")
            marker.unlink()
        else:require(not marker.exists(),"unexpected switch commit marker")
        switches[0].unlink();pkg.sync_dir(local)
    try:
        with (patch.object(Path,"replace",interrupt_switch),patch.object(pkg,"populate",observe_populate),
              patch.object(pkg,"package_selfcheck",observe_selfcheck),patch.object(install,"verify",observe_verify)):
            guarded(q,home,observe_upgrade)
        require(switch_probe["interrupt_reached"],"synthetic pre-switch fault was not reached")
    except Exception:
        print("PACKAGE_PRE_SWITCH_HOLD "+json.dumps(switch_probe,sort_keys=True),flush=True)
        raise
    print("PACKAGE_PRE_SWITCH_REACHED "+json.dumps(switch_probe,sort_keys=True),flush=True)
    guarded(q,home,upgrade)
    checked_switch_cleanup()
    # A config/state authority change during package preparation must
    # prevent activation even if the wheel/artifact itself is valid.
    original_populate=pkg.populate;marker=state/"resource-park-dispatch-frozen";marker_bytes=marker.read_bytes()
    def drift(*args):
        result=original_populate(*args)
        marker.write_bytes(b"synthetic changed freeze during prepare")
        return result
    with patch.object(pkg,"populate",drift):
        stop_expected(upgrade)
    require((local/"bin").resolve()==legacy and marker.read_bytes()!=marker_bytes,"prepare authority drift was activated")
    guarded(q,home,upgrade)
    marker.write_bytes(marker_bytes);checked_switch_cleanup(expect_marker=False)
    require(snapshot_state(home)==before,"prepare fault changed other retained state")
    # Failure of the directory fsync after symlink replacement is an
    # uncertain activation, not permission to retry or automatically roll back.
    original_sync=pkg.sync_dir
    def post_switch_sync(path):
        if path==local and (local/"bin").resolve()!=legacy:raise OSError("synthetic post-switch sync loss")
        return original_sync(path)
    with patch.object(pkg,"sync_dir",post_switch_sync):
        stop_expected(upgrade)
    new=(local/"bin").resolve()
    require(new!=legacy and install.verify(new)["artifact_sha256"]==sha
            and (local/".package-switch-pending").is_file() and snapshot_state(home)==before,
            "uncertain activation did not retain exact marker/state")
    guarded(q,home,upgrade)
    # Explicitly inspect and accept the already verified active fixture
    # generation and durable state, never repeat the interrupted operation.
    info=json.loads((local/".package-switch-pending").read_text())
    require(info["from"]==str(legacy.relative_to(local)) and info["to"]==str(new.relative_to(local)),
            "uncertain activation marker identity mismatch")
    pkg.sync_dir(local);(local/".package-switch-pending").unlink();pkg.sync_dir(local)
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
    fake=q.root/"untrusted-deps";fake.mkdir(mode=0o700)
    fake_module=fake/"cryptography";fake_module.mkdir(mode=0o700)
    C["fixture_note"](fake_module/"__init__.py",b"__version__='fixture-fake'\n")
    loader="""import sys;from pathlib import Path
active=Path(sys.argv[1]);fake=sys.argv[2];sys.path.insert(0,str(active))
import resource_package as p
sys.path.insert(0,fake);sys.path.append(str(active/'deps'))
if sys.argv[3]=='preload':
 import cryptography
 try:p.activate_dependencies(active)
 except ValueError:sys.exit(0)
 sys.exit(1)
p.activate_dependencies(active)
import cryptography
assert Path(cryptography.__file__).resolve().is_relative_to(active/'deps')
"""
    for lane in ("preload","order"):
        ans=subprocess.run([PYTHON,"-I","-B","-c",loader,str(new),str(fake),lane],
                           cwd=new,env={"HOME":str(home),"PATH":"/usr/bin:/bin"},capture_output=True,timeout=30)
        require(ans.returncode==0,"mixed interpreter dependency guard failed")
    require((new/"resource_payload.py").is_file() and not (new/"resource_payload_fixture.py").exists()
            and not (new/"resource_payload_diagnostics.py").exists(),"fixture adapter shipped in managed artifact")
    q.start();owned_client(q,home)
    require(q.status(ident,"Done","Success")==terminal and q.status(manual,"Stashed")==manual_initial
            and q.status(direct,"Done","Success")==final_direct,
            "native accepted/manual/direct identities not preserved")
    # The new package has no owner activation. Historical observation
    # remains available but even an identical submission must hold.
    current=json.loads(invoke(q,home,"resource-status","--json","--task",ident))
    require(current["payload_observation"]==observed["payload_observation"],
            "old payload evidence changed after upgrade")
    invoke(q,home,*submit,expected=75)
    invoke(q,home,"resource-submit","unit","--label","new-while-frozen","--request-id","package-new-denied","--","/usr/bin/true",expected=75)
    invoke(q,home,"resource-submit","unit","--fixture-opaque","--label","opaque-disabled","--","/usr/bin/true",expected=75)
    invoke(q,home,"resource-submit","unit","--protected","--label","protected-disabled","--","/usr/bin/true",expected=75)
    invoke(q,home,"resource-submit","unit","--fixture-protected","--label","protected-fixture-disabled","--","/usr/bin/true",expected=75)
    require(q.tasks()=={ident:terminal,manual:manual_initial,direct:final_direct},"candidate enabled new work")
    q.stop()
    # Compatible raw-only offline rollback is explicit, not a fallback.
    before=snapshot_state(home)
    # Inject final marker-removal fsync uncertainty after a successful
    # link fsync; the exact owner marker must be restored, not rewritten
    # over someone else's evidence.
    fail_once=[True]
    def final_sync(path):
        if (fail_once[0] and path==local and (local/"bin").resolve()==legacy
                and not os.path.lexists(local/".package-switch-pending")):
            fail_once[0]=False
            raise OSError("synthetic final marker removal sync loss")
        return original_sync(path)
    with patch.object(pkg,"sync_dir",final_sync):
        stop_expected(lambda:install.manage("rollback",home,legacy.name))
    pending=local/".package-switch-pending"
    require(not fail_once[0] and (local/"bin").resolve()==legacy and pending.is_file()
            and snapshot_state(home)==before,"final marker sync lost rollback evidence")
    guarded(q,home,upgrade)
    info=json.loads(pending.read_text())
    require(info=={"schema":1,"from":str(new.relative_to(local)),"to":str(legacy.relative_to(local))}
            and install.verify(legacy) is None,"final uncertainty marker identity mismatch")
    # Explicit current-generation fixture inspection, not automatic retry.
    pkg.sync_dir(local);pending.unlink();pkg.sync_dir(local)
    install.manage("rollback",home,new.name)
    require((home/".local/bin").resolve()==new and snapshot_state(home)==before,"artifact reactivation lost state")
    # Unknown/protected lineage is never handed to an older reader.
    lineage=state/"resource-payload-delivery";lineage.mkdir(mode=0o700)
    for name in ("intent","claim","key-lineage"):
        C["fixture_note"](lineage/name,b"synthetic retained evidence\n")
    guarded(q,home,lambda:install.manage("rollback",home,legacy.name))
    guarded(q,home,upgrade)
    # Separate empty private namespace: explicit new artifact install and
    # offline detach preserve exact verified generation and config/state.
    fresh=q.root/"fresh-package-home"
    install.manage("install",fresh,artifact=artifact,artifact_sha256=sha,revision=revision)
    fresh_generation=(fresh/".local/bin").resolve()
    require(install.verify(fresh_generation)["artifact_sha256"]==sha,"clean artifact installation not verified")
    C["fixture_note"](fresh/".local/state/resource-park-dispatch-frozen",b"offline empty fixture\n")
    fresh_before=snapshot_state(fresh)
    install.manage("uninstall",fresh)
    require(not os.path.lexists(fresh/".local/bin") and install.verify(fresh_generation)["artifact_sha256"]==sha
            and snapshot_state(fresh)==fresh_before,"offline detach did not preserve package/state")
    print("Native package lifecycle PASS: accepted/active/direct/unknown history and lock holds; exact artifact upgrade, interrupted staging/switch/uncertain activation held, mixed dependency origin denied, read-only old ID, raw-only rollback; protected lineage held")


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
    def casefold(vals):
        e=zipfile.ZipInfo("SOURCE/resource-submit");e.create_system=3;e.external_attr=(stat.S_IFREG|0o600)<<16
        vals[e.filename]=(e,b"x")
    def wheel_tamper(vals):
        n=next(n for n in vals if n.startswith("wheels/"));e,v=vals[n];vals[n]=(e,v[:-1]+bytes([v[-1]^1]))
    for change in (missing,traversal,symlink,casefold,wheel_tamper):
        bad=make(change);stop_expected(lambda:pkg.parse_artifact(bad,pkg.digest(bad),revision))
    duplicate=io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw)) as src,zipfile.ZipFile(duplicate,"w") as dest:
        for e in src.infolist():dest.writestr(e,src.read(e))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore",UserWarning)
            dest.writestr(src.infolist()[0],src.read(src.infolist()[0]))
    bad=duplicate.getvalue();stop_expected(lambda:pkg.parse_artifact(bad,pkg.digest(bad),revision))
    stop_expected(lambda:pkg.parse_artifact(raw,"0"*64,revision))
    stop_expected(lambda:pkg.parse_artifact(raw,pkg.digest(raw),"0"*40))
    for invalid in (b'{"value":NaN}',b'{"value":Infinity}',b'{"value":1e999}'):
        stop_expected(lambda:pkg.strict_json(invalid))
    print("Artifact missing/traversal/symlink/duplicate/casefold/tamper/checksum/revision/finite JSON negative PASS")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,default=REPO,help="checkout containing the pinned pre-protected commit")
    p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    p.add_argument("--artifact",type=Path,required=True);p.add_argument("--sha256",required=True);p.add_argument("--revision",required=True)
    a=p.parse_args();raw=pkg.private_file(a.artifact,pkg.MAX_ARCHIVE)
    corrupt_archives(raw,a.revision)
    with tempfile.TemporaryDirectory(prefix="pueue-native-",dir="/tmp") as folder:
        q=NativeQueue(Path(folder).resolve(),N["executable"](a.pueue),N["executable"](a.pueued))
        try:scenario(q,a.artifact,a.sha256,a.revision,a.repo.resolve(strict=True))
        finally:
            q.cleanup()
            # Only our private disposable generations; owner read-only
            # permissions are restored solely for fixture removal.
            for owned_home in ("home","fresh-package-home"):
                versions=q.root/owned_home/".local/admission-versions"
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
