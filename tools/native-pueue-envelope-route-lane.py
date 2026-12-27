#!/usr/bin/env python3
"""Source-only opaque readonly/ref-only deploy and legacy compatibility."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shlex
import subprocess
import sys
import traceback

HERE=Path(__file__).resolve()
REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
from resource_payload_fixture import (FIXTURE_REVIEW_PROMPT,FIXTURE_DEPLOY_SERVICE,NATIVE_LABEL,
                              FIXTURE_DEPLOY_PROJECT,FIXTURE_DEPLOY_REGION,FixtureLane)
D=runpy.run_path(str(HERE.with_name("native-pueue-envelope-direct-lane.py")))
POC=D["POC"]
require,private_file=D["require"],D["private_file"]
PYTHON,CWD,ENV,LABEL,DISK,FLOOR=(D[k] for k in ("PYTHON","CWD","ENV","LABEL","DISK","FLOOR"))
CANARIES=tuple(x.encode() for x in (FIXTURE_REVIEW_PROMPT,FIXTURE_DEPLOY_SERVICE,
    FIXTURE_DEPLOY_PROJECT,FIXTURE_DEPLOY_REGION,"SEALED_SYNTHETIC_REFERENCE_CANARY",
    "FIXTURE_TOKEN","SEALED_SYNTHETIC_ROUTE_LABEL_CANARY"))


def launch_wrapper(path,action):
    cmd=shlex.join([PYTHON,"-B",str(POC["HERE"]),action])
    path.write_text("#!/bin/sh\nexec "+cmd+' "$@"\n')
    path.chmod(0o700)


def setup(q,route):
    D["setup"](q)
    if route=="review":
        launch_wrapper(q.root/"home/.local/bin/codex","--fixture-codex")
    else:
        fake=q.root/"fake-sdk";fake.mkdir(mode=0o700)
        launch_wrapper(fake/"gcloud","--fixture-gcloud")
        manifest=q.root/"home/.local/state/resource-cloud-run-refs"
        manifest.mkdir(mode=0o700)
        file=manifest/(FIXTURE_DEPLOY_PROJECT+"."+FIXTURE_DEPLOY_REGION+"."+FIXTURE_DEPLOY_SERVICE+".json")
        private_file(file,json.dumps({"env":[{"name":"FIXTURE_TOKEN","secret":"SEALED_SYNTHETIC_REFERENCE_CANARY","version":"7"}]}).encode())
        return file


def invoke(q,route,flags=(),want=0):
    if route=="review":
        cmd=[str(q.root/"home/.local/bin/codex"),"exec","--skip-git-repo-check","-m","example-readonly-model",
             "-c",'model_reasoning_effort="medium"',"-s","read-only","--json","--",FIXTURE_REVIEW_PROMPT]
        opts=["--review-profile","astra-readonly"]
        env=q.env
    else:
        cmd=["gcloud","run","deploy",FIXTURE_DEPLOY_SERVICE,"--project",FIXTURE_DEPLOY_PROJECT,
             "--region",FIXTURE_DEPLOY_REGION,"--source",".","--no-traffic"]
        opts=["--cloud-run-secret-refs"]
        env={**q.env,"PATH":str(q.root/"fake-sdk"),"FIXTURE_INHERITED":"never-persist"}
    args=[PYTHON,"-B",str(REPO/"resource-submit"),route,"--fixture-opaque",
          "--label",LABEL+"-SEALED_SYNTHETIC_ROUTE_LABEL_CANARY","--disk-mib",str(DISK),
          "--min-free-gib",str(FLOOR),*opts,*flags,"--",*cmd]
    env={**env,**{os.fsdecode(k):os.fsdecode(v) for k,v in ENV.items()}}
    result=subprocess.run(args,cwd=q.root/CWD,env=env,capture_output=True,timeout=15)
    D["absent_metadata"](result.stdout+result.stderr,CANARIES)
    require(result.returncode==want,"source route command failed")
    return result.stdout.strip().decode()


def native_token(row):
    words=shlex.split(row["command"])
    return words[words.index("--token")+1]


def outcome(q,ident,code):
    row=q.status(ident,"Done","Success" if code==0 else {"Failed":code})
    token=native_token(row);state=q.root/"home/.local/state"
    launch=json.loads((state/"resource-outcomes"/(token+"-launch.json")).read_text())
    result=json.loads((state/"resource-outcomes"/(token+"-exit.json")).read_text())
    wait=json.loads((state/"resource-waiting"/(token+".json")).read_text())
    require(result["exit_code"]==code and all(result[k]==v for k,v in launch.items())
            and result["native_start"]==row["status"]["Done"]["start"]
            and result["native_enqueued_at"]==row["status"]["Done"]["enqueued_at"]
            and result["task"]==ident and wait["result"]==code,"route outcome evidence mismatch")
    require(not (state/("resource-v2-"+token+"-lease.json")).exists(),"route lease not cleaned")
    D["absent_metadata"](POC["persisted"](q,ident,"Done"),CANARIES)
    D["absent_metadata"](q.cli("status","--json").encode(),CANARIES)
    return token,result


def legacy_compatibility(q):
    # Already accepted legacy workers keep their original native wire.
    # A private wrapper selects only this owned synthetic namespace; the
    # ordinary legacy worker and REAL Resource Guard execute unchanged.
    bin_dir=q.root/"home/.local/bin"
    legacy_work=q.root/"legacy-work";legacy_work.mkdir(mode=0o700)
    worker=bin_dir/"resource-submit"
    wrapper=shlex.join([PYTHON,"-B",str(HERE),"--legacy-entry"])
    worker.write_text("#!/bin/sh\nexec "+wrapper+' "$@"\n')
    worker.chmod(0o700)
    guard=bin_dir/"resource-guard"
    guard.write_text("#!/bin/sh\nexec "+shlex.join([PYTHON,"-B",str(REPO/"resource-guard")])+' "$@"\n')
    guard.chmod(0o700)
    result={}
    for kind,group in (("heavy-run","heavy"),("review-run","default")):
        ident=q.add(str(worker),kind,"--token",secrets.token_hex(16),
                    "--min-free-gib","15","--","/usr/bin/true",
                    options=("--group",group,"--label","legacy-fixture-"+kind,
                             "--working-directory",str(legacy_work)))
        result[ident]=q.status(ident,"Done","Success")
    require(not (q.root/"home/.local/state/resource-heavy-lease.json").exists()
            and not (q.root/"home/.local/state/resource-extra-lease.json").exists(),
            "legacy guard/worker left an active lease")
    return result


def legacy_entry(args):
    # Never route a real legacy task or a different command through this
    # harness. The actual existing worker observes the real private daemon
    # via the source adapter and uses its real Guard for host checks.
    from resource_payload_fixture import SourceFixture
    import resource_runtime as rt
    import resource_admission as ad
    cwd=Path.cwd();root=cwd.parent
    POC["fixture_root"](root)
    require(cwd.name=="legacy-work" and len(args)==7 and args[0] in ("heavy-run","review-run")
            and args[1]=="--token" and ad.TOKEN.fullmatch(args[2])
            and args[3:]==["--min-free-gib","15","--","/usr/bin/true"],
            "not the exact harmless legacy fixture worker")
    SourceFixture(rt,ad)
    main=runpy.run_path(str(REPO/"resource-submit"))["main"]
    sys.argv=[str(rt.B/"resource-submit"),*args]
    return main()


def review(q):
    setup(q,"review")
    old_done=legacy_compatibility(q)
    # Parallel remains a finite HOLD, not a new opaque producer.
    before=q.tasks()
    denied=subprocess.run([PYTHON,"-B",str(REPO/"resource-submit"),"parallel","--fixture-opaque",
                  "--label",LABEL,"--alongside",next(iter(old_done)),"--memory-mib","256",
                  "--disk-mib","128","--reason","fixture","--","/usr/bin/true"],
                  cwd=q.root/CWD,env=q.env,capture_output=True,timeout=10)
    require(denied.returncode==75 and q.tasks()==before,"unsupported opaque parallel did not hold")
    D["absent_metadata"](denied.stdout+denied.stderr,CANARIES)
    # Existing raw legacy row is not converted, resumed or claimed by the
    # new source lane. It is an already-accepted private fixture stash.
    old=q.add(str(q.root/"home/.local/bin/resource-submit"),"heavy-run","--token",secrets.token_hex(16),
              "--min-free-gib","15","--","/usr/bin/true",
              options=("--group","heavy","--stashed","--label","legacy-fixture"))
    old_row=q.status(old,"Stashed")
    invoke(q,"review",("--request-id","synthetic-profile-keyed-denied"),75)
    require(q.tasks()=={**old_done,old:old_row},"keyed profile bypassed existing restriction")
    ident=invoke(q,"review")
    running=q.status(ident,"Running")
    token=native_token(running)
    state=q.root/"home/.local/state"
    lease_path=state/("resource-v2-"+token+"-lease.json")
    def read():
        if not (q.root/"fixture-codex-entered").exists() or not lease_path.exists():
            return None
        rec=json.loads(lease_path.read_text())
        return rec if rec.get("phase")=="running" else None
    lease=POC["wait_for"](read,"readonly lease/fixture did not start")
    # The readonly lease is keyed rather than the old unkeyed prompt digest.
    raw_row=dict(running)
    data=json.loads((q.root/"envelopes"/(token+".bound")).read_text())
    from resource_payload_fixture import Binding,BoundAttempt,Context
    bound=BoundAttempt(Binding(**data["native"]),Context(**data["context"]))
    lane=FixtureLane(q.root/"envelopes",D["read_private"](q.root/"vault"/"test-key",32))
    p=lane.inspect(bound)
    virtual=[str(q.root/"home/.local/bin/resource-submit"),"v2-run","--class","review","--token",token,
             "--disk-mib",str(DISK),"--min-free-gib",str(float(FLOOR)),"--review-profile","astra-readonly",
             "--",*map(os.fsdecode,p.argv)]
    raw_row.update(command=shlex.join(virtual),path=os.fsdecode(p.cwd))
    require(lease["review_profile"]=="astra-readonly" and lease["command_digest"]==lane.fingerprint(raw_row)
            and lease["command_digest"]!=hashlib.sha256(json.dumps([raw_row["created_at"],raw_row["group"],
                  raw_row["path"],raw_row["command"]],separators=(",",":")).encode()).hexdigest(),
            "readonly lease did not bind keyed identity")
    private_file(q.root/"fixture-release-codex",b"release\n")
    outcome(q,ident,0)
    require(q.tasks()[old]==old_row and all(q.tasks()[i]==r for i,r in old_done.items())
            and (q.root/"executions.txt").read_bytes()==b"executed\n",
            "legacy stash changed or readonly reran")
    scan(q)
    print("Opaque readonly route PASS: real profile fence and keyed lease digest; legacy real Guard/workers and old rows unchanged.",flush=True)


def reference_input(manifest):
    import stat
    if manifest is not None:
        # Existing reference-only input is not a leaked delivery artifact.
        # Confirm the exact private regular manifest remains as intended;
        # exclude only this path, not the surrounding state directory.
        st=manifest.lstat();parent=manifest.parent.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
                and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
                and stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.getuid()
                and stat.S_IMODE(parent.st_mode)==0o700 and list(manifest.parent.iterdir())==[manifest],
                "reference-only input boundary changed")
        value=json.loads(manifest.read_text())
        require(value in ({"env":[{"name":"FIXTURE_TOKEN","secret":"SEALED_SYNTHETIC_REFERENCE_CANARY","version":"7"}]},
                          {"env":[{"name":"FIXTURE_TOKEN","secret":"SEALED_SYNTHETIC_REFERENCE_CANARY","version":"8"}]}),
                "reference-only input content changed unexpectedly")
        return (manifest,)
    return ()


def scan(q,manifest=None):
    D["scan"](q,CANARIES,reference_input(manifest))
    q.stop()
    D["scan"](q,CANARIES,reference_input(manifest))


def deploy(q,case):
    manifest=setup(q,"deploy")
    original_manifest=manifest.read_bytes()
    parked_cases=("drift","missing-sdk","replaced-sdk","missing-key","tamper","invocation-create","unavailable-attempt")
    if case in parked_cases:
        q.cli("pause","--group","heavy","--wait")
    if case=="headroom":
        private_file(q.root/"fixture-low-headroom",b"low\n")
    if case=="failure":
        private_file(q.root/"fixture-sdk-fail",b"fail\n")
    invoke(q,"deploy",("--request-id","synthetic-deploy-keyed-denied"),75)
    require(not q.tasks(),"deploy incorrectly accepted keyed intake")
    ident=invoke(q,"deploy")
    initial=q.tasks()[ident];token=native_token(initial)
    sdk=q.root/"fake-sdk"/"gcloud"
    saved_sdk=None;key=q.root/"vault"/"test-key"
    saved_key=None;sealed=q.root/"envelopes"/(token+".sealed");saved_cipher=None
    if case in parked_cases:
        q.status(ident,"Queued")
        if case=="drift":
            manifest.write_text(json.dumps({"env":[{"name":"FIXTURE_TOKEN","secret":"SEALED_SYNTHETIC_REFERENCE_CANARY","version":"8"}]}))
        elif case in ("missing-sdk","replaced-sdk"):
            saved_sdk=sdk.read_bytes();sdk.unlink()
            if case=="replaced-sdk":
                # The wrong fake wrapper is harmless but would leave a
                # marker if the worker accidentally used it.
                sdk.write_text("#!/bin/sh\nexit 99\n");sdk.chmod(0o700)
        elif case=="missing-key":
            saved_key=key.read_bytes();key.unlink()
        elif case=="tamper":
            saved_cipher=sealed.read_bytes()
            sealed.write_bytes(saved_cipher[:-1]+bytes([saved_cipher[-1]^1]))
        elif case in ("invocation-create","unavailable-attempt"):
            fault_name={"invocation-create":"fixture-stop-after-invocation-create",
                        "unavailable-attempt":"fixture-unavailable-native-attempt"}[case]
            private_file(q.root/fault_name,b"halt\n")
        q.cli("start","--group","heavy")
    if case in (*parked_cases,"headroom"):
        row=q.status(ident,"Done",{"Failed":75})
        state=q.root/"home/.local/state";store=q.root/"envelopes"
        observed=store/(token+".attempt-observed");entry=store/(token+".entered")
        invoked=store/(token+".invoked")
        early=case in ("invocation-create","unavailable-attempt")
        require(invoked.is_file() and observed.is_file()==(not early) and not (q.root/"executions.txt").exists()
                and not (store/(token+".claimed")).exists()
                and not (state/"resource-outcomes"/(token+"-exit.json")).exists()
                and not (state/"resource-outcomes"/(token+"-launch.json")).exists(),
                "prelaunch failure did not leave conservative observed fence")
        if not early:
            observation=json.loads(observed.read_text())
            require(observation["task"]==ident and observation["created_at"]==row["created_at"]
                    and observation["native_start"]==row["status"]["Done"]["start"]
                    and observation["native_enqueued_at"]==row["status"]["Done"]["enqueued_at"],
                    "observed native attempt mismatch")
        elif case=="invocation-create":
            require(invoked.read_bytes()==b"","partial invocation fence unexpectedly complete")
        else:
            require(json.loads(invoked.read_text())["token"]==token,"invocation marker identity mismatch")
        require(entry.exists()==(case in ("drift","headroom")), "entry fence did not match release check")
        prior=observed.read_bytes() if observed.exists() else None
        prior_entry=entry.read_bytes() if entry.exists() else None
        prior_invoked=invoked.read_bytes()
        release=store/(token+".release");prior_release=release.read_bytes()
        # Restore the exact prior state, then exercise native in-place
        # restart after entry/pre-auth denial. No new release or spawn.
        if case=="drift":
            manifest.write_bytes(original_manifest)
        if case=="headroom":
            (q.root/"fixture-low-headroom").unlink()
        if saved_sdk is not None:
            if sdk.exists():sdk.unlink()
            sdk.write_bytes(saved_sdk);sdk.chmod(0o700)
        if saved_key is not None:
            private_file(key,saved_key)
        if saved_cipher is not None:
            sealed.write_bytes(saved_cipher)
        if early:(q.root/fault_name).unlink()
        q.cli("restart","--in-place","--stashed",ident); q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists() and not (store/(token+".claimed")).exists()
                and (observed.read_bytes() if observed.exists() else None)==prior
                and invoked.read_bytes()==prior_invoked and release.read_bytes()==prior_release
                and (entry.read_bytes() if entry.exists() else None)==prior_entry
                and not (state/"resource-outcomes"/(token+"-launch.json")).exists()
                and not (state/"resource-outcomes"/(token+"-exit.json")).exists(),
                "restored condition allowed native replay or modified original entry")
        invoke(q,"deploy",want=75)
        require(len(q.tasks())==1,"deploy resubmitted after terminal hold")
    else:
        outcome(q,ident,19 if case=="failure" else 0)
        require((q.root/"executions.txt").read_bytes()==b"executed\n","fake SDK did not execute once")
    scan(q,manifest)
    print("Opaque reference-only deploy fixture PASS: "+case,flush=True)


def malformed_wire(q,case):
    setup(q,"review")
    opts=("--stashed",)
    if case=="false-marker":
        argv=["/usr/bin/true","--fixture-opaque-worker"]
    elif case=="missing-marker":
        argv=[PYTHON,"-B",str(REPO/"resource-submit"),"v2-run","--class","review"]
    else:
        argv=["/usr/bin/true"];opts+=("--label",NATIVE_LABEL)
    ident=q.add(*argv,options=opts)
    original=q.status(ident,"Stashed")
    invoke(q,"review",want=75)
    require(q.tasks()=={ident:original} and not (q.root/"executions.txt").exists(),
            "malformed opaque candidate fell back to legacy raw command")
    scan(q)
    print("Malformed opaque candidate PASS: "+case,flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue",required=True);parser.add_argument("--pueued",required=True)
    a=parser.parse_args();client,daemon=POC["executable"](a.pueue),POC["executable"](a.pueued)
    with POC["queue"](client,daemon) as q:review(q)
    for case in ("false-marker","missing-marker","reserved-label"):
        with POC["queue"](client,daemon) as q:malformed_wire(q,case)
    for case in ("success","failure","drift","headroom","missing-sdk","replaced-sdk","missing-key","tamper","invocation-create","unavailable-attempt"):
        with POC["queue"](client,daemon) as q:deploy(q,case)


if __name__=="__main__":
    try:
        if len(sys.argv)>1 and sys.argv[1]=="--legacy-entry":sys.exit(legacy_entry(sys.argv[2:]))
        main()
    except Exception as err:
        where=":".join(f"{Path(frame.filename).name}/{frame.lineno}" for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated route fixture held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
