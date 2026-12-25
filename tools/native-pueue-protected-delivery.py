#!/usr/bin/env python3
"""Real protected v4 native transport acceptance, isolated source fixtures."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shlex
import sqlite3
import subprocess
import sys
import time
import traceback

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
from resource_payload import CustodyScope,ManagedLane,ManagedBinding,ManagedAttempt,decode_managed_context
from resource_payload_fixture import MockCustody
from resource_delivery import NATIVE_LABEL
from resource_diagnostics import DiagnosticWriter,_MAGIC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
D=runpy.run_path(str(HERE.with_name("native-pueue-envelope-direct-lane.py")))
P=runpy.run_path(str(HERE.with_name("native-pueue-envelope-park-lane.py")))
R=runpy.run_path(str(HERE.with_name("native-pueue-envelope-route-lane.py")))
POC=D["POC"];PYTHON=D["PYTHON"];require=D["require"];private_file=D["private_file"]
GEN_ENV=P["GEN_ENV"];GEN_CWD=P["GEN_CWD"];GEN_LABEL=P["GEN_LABEL"];GEN_ARGS=P["GEN_ARGS"]
REQUEST=P["REQUEST_ID"]+"-protected";REASON="SEALED_SYNTHETIC_REASON_CANARY bounded compatible fixture"
CANARIES=(*P["GEN_CANARIES"],*R["CANARIES"],REQUEST.encode(),REASON.encode(),P["ROTATED_REQUEST"].encode())


def setup(q,route="generic"):
    manifest=None
    if route=="generic":P["setup"](q)
    else:manifest=R["setup"](q,route)
    scope=CustodyScope(os.geteuid(),"pueue-admission",json.loads((q.root/"worker-authority.json").read_text())["queue"])
    provider=MockCustody(q.root/"vault",scope,D["read_private"],writer=True)
    provider.create(scope)
    private_file(q.root/"fixture-protected-v4",b"protected-v4\n")
    return provider,scope,manifest


def call(q,args,cwd=None,env=None,expected=0):
    result=subprocess.run([PYTHON,"-B",str(REPO/"resource-submit"),*args],
            cwd=q.root if cwd is None else cwd,env=q.env if env is None else env,capture_output=True,timeout=30)
    D["absent_metadata"](result.stdout+result.stderr,CANARIES)
    require(result.returncode==expected,"protected CLI exit mismatch")
    text=result.stdout.decode("ascii").strip().splitlines()
    return text[-1] if text else ""


def generic(q,kind="unit",*,request=None,flags=(),diagnostics=False,expected=0,different=False,parallel=False):
    args=[kind,"--fixture-protected","--label",GEN_LABEL,"--disk-mib","128" if parallel else "512",
          *([] if parallel else ["--min-free-gib","15"]),
          *(["--request-id",request] if request is not None else []),*flags,
          "--",PYTHON,"-B",str(POC["HERE"]),"--payload-diagnostics" if diagnostics else "--payload-generic",
          *map(os.fsdecode,GEN_ARGS)]
    if different:args[-1]="different-synthetic-value"
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in GEN_ENV.items()},
         "FIXTURE_UNSET_CANARY":"not-transferred"}
    return call(q,args,q.root/GEN_CWD,env,expected)


def tick(q,expected=0):
    return call(q,["audit","--fixture-protected"],expected=expected)


def native_token(row):
    token=P["task_token"](row)
    require(row["label"]==NATIVE_LABEL and "--protected-worker" in shlex.split(row["command"]),
            "not the actual protected wire")
    require(row["path"] and Path(row["path"]).name.startswith("pqenv-"),"native cwd not neutral")
    return token


def terminal(q,ident,expected=0,kind="unit",wrapper=None):
    expected_result="Success" if (wrapper if wrapper is not None else expected)==0 else {"Failed":wrapper if wrapper is not None else expected}
    row=q.status(ident,"Done",expected_result)
    token=native_token(row);state=q.root/"home/.local/state"
    launch=json.loads((state/"resource-outcomes"/(token+"-launch.json")).read_text())
    result=json.loads((state/"resource-outcomes"/(token+"-exit.json")).read_text())
    wait=json.loads((state/"resource-waiting"/(token+".json")).read_text())
    require((expected is None or result["exit_code"]==expected) and result["kind"]==kind
            and all(result[k]==v for k,v in launch.items())
            and result["native_start"]==row["status"]["Done"]["start"]
            and result["native_enqueued_at"]==row["status"]["Done"]["enqueued_at"]
            and result["task"]==ident and wait["phase"]=="terminal","protected actual outcome mismatch")
    path=state/("resource-extra-lease.json" if kind=="parallel" else "resource-v2-"+token+"-lease.json")
    require(not path.exists(),"protected lease remains")
    return token,result


def replay(q,ident,token,result):
    q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
    q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
    path=q.root/"home/.local/state/resource-outcomes"/(token+"-exit.json")
    require(json.loads(path.read_text())==result,"new native attempt changed prior proof")


def observe(q,ident,code,kind):
    status=subprocess.run([PYTHON,"-B",str(REPO/"resource-status"),"--json","--task",ident],
                  cwd=q.root,env=q.env,capture_output=True,timeout=20)
    D["absent_metadata"](status.stdout+status.stderr,CANARIES)
    require(status.returncode==0,"protected status unavailable")
    result=json.loads(status.stdout)["payload_observation"]
    require(result["payload_state"]=="EXIT_OBSERVED" and result["payload_exit_code"]==code,
            "protected status lost native/child identity")
    root=q.root/"home/.local/state/resource-telemetry"
    telemetry=subprocess.run([PYTHON,"-B",str(REPO/"resource-telemetry"),"collect","--root",str(root)],
                        cwd=q.root,env=q.env,capture_output=True,timeout=20)
    D["absent_metadata"](telemetry.stdout+telemetry.stderr,CANARIES)
    require(telemetry.returncode==0,"protected telemetry unavailable")
    db=root/"metrics.sqlite3"
    require(db.is_file(),"telemetry DB missing")
    with sqlite3.connect(db) as c:
        row=c.execute("SELECT class,repo_hash,command_hash FROM jobs WHERE task_id=?",(ident,)).fetchone()
        require(row is not None and row[0]==kind and len(row[1])==64 and len(row[2])==64,"protected telemetry identity missing")


def diagnostic_data(q,scope,provider,ident,token):
    history=q.root/"envelopes"
    native_record=json.loads((history/(token+".bound")).read_text())["data"]
    bound=ManagedAttempt(ManagedBinding(**native_record["native"]),decode_managed_context(native_record["context"]))
    observed=json.loads((history/(token+".attempt-observed")).read_text())
    attempt=(observed["native_enqueued_at"],observed["native_start"])
    writer=DiagnosticWriter(q.root/"diagnostics",lambda:ManagedLane(history,scope,provider),bound,attempt)
    key=writer._key()
    for stream in ("stdout","stderr"):
        raw=(q.root/"diagnostics"/(token+".diagnostic-"+stream)).read_bytes()
        require(raw.startswith(_MAGIC),"protected diagnostics not encrypted envelope")
        start=len(_MAGIC);rec=json.loads(AESGCM(key).decrypt(raw[start:start+12],raw[start+12:],writer._aad(stream)))
        prefix=base64.b64decode(rec["prefix"],validate=True)
        require(prefix.startswith(POC[stream.upper()]),"actual child output not retained in encrypted prefix")
    require((q.root/"diagnostics"/(token+".diagnostic-index")).is_file(),"encrypted index incomplete")


def scan(q,manifest=None):
    D["scan"](q,CANARIES,R["reference_input"](manifest))
    q.stop();D["scan"](q,CANARIES,R["reference_input"](manifest))


def direct(q):
    provider,scope,_=setup(q)
    marker=q.root/"fixture-low-headroom";private_file(marker,b"low\n")
    ident=generic(q,"build",diagnostics=True)
    row=q.status(ident,"Running");token=native_token(row)
    waiting=q.root/"home/.local/state/resource-waiting"/(token+".json")
    def blocked():
        if not waiting.exists():return None
        value=json.loads(waiting.read_text())
        return value if value["phase"]=="waiting" else None
    POC["wait_for"](blocked,"direct job was not held by actual resource predicate")
    require(not (q.root/"executions.txt").exists(),"direct child started prematurely")
    marker.unlink()
    # Waiting loop is intentionally 30s, longer than immediate q.status.
    end=time.monotonic()+45
    while "Done" not in q.tasks()[ident]["status"] and time.monotonic()<end:time.sleep(.2)
    token,result=terminal(q,ident,kind="build")
    diagnostic_data(q,scope,provider,ident,token)
    observe(q,ident,0,"build")
    replay(q,ident,token,result)
    require((q.root/"executions.txt").read_bytes()==b"executed\n","direct replay executed child")
    scan(q)


def parked(q):
    provider,scope,_=setup(q)
    marker=q.root/"fixture-low-headroom";private_file(marker,b"low\n")
    old=generic(q,request=REQUEST)
    old_row=q.status(old,"Stashed")
    old_token=native_token(old_row)
    require(P["rec"](q,old)["phase"]=="parked" and tick(q)=="","protected dispatcher bypassed pressure")
    provider.rotate(scope);P["restart"](q)
    require(generic(q,request=REQUEST)==old and len(q.tasks())==1,"same protected ID changed")
    generic(q,request=REQUEST,different=True,expected=75)
    new=generic(q,request=P["ROTATED_REQUEST"]);new_row=q.status(new,"Stashed")
    new_token=native_token(new_row)
    history=q.root/"envelopes"
    for token,version in ((old_token,1),(new_token,2)):
        ctx=json.loads((history/(token+".bound")).read_text())["data"]["context"]
        require(ctx["key_version"]==version,"protected key generation drift")
    marker.unlink();results={}
    for _ in range(2):
        i=tick(q);require(i in (old,new) and i not in results,"protected dispatch selected wrong job")
        token,result=terminal(q,i);results[i]=(token,result)
    P["restart"](q)
    require(generic(q,request=REQUEST)==old and generic(q,request=P["ROTATED_REQUEST"])==new,
            "protected historical ID not preserved")
    observe(q,old,0,"unit")
    for i,(token,result) in results.items():replay(q,i,token,result)
    require((q.root/"executions.txt").read_bytes()==b"executed\n"*2,"protected keyed replay executed child")
    scan(q)


def lost(q,case):
    setup(q)
    if case=="add":
        private_file(q.root/"fixture-drop-add-ack",b"loss\n")
        generic(q,request=REQUEST,expected=75)
        require(len(q.tasks())==1,"lost add did not retain sole native stash")
        ident=next(iter(q.tasks()));row=q.status(ident,"Stashed")
        generic(q,request=REQUEST,expected=75);tick(q,75)
        require(q.tasks()[ident]==row and len(q.tasks())==1,"lost add re-registered")
        token=native_token(row)
        require(not (q.root/"envelopes"/(token+".release")).exists(),"uncertain add released")
    elif case=="enqueue":
        ident=generic(q,request=REQUEST)
        private_file(q.root/"fixture-drop-enqueue-ack",b"loss\n")
        tick(q,75);token,result=terminal(q,ident)
        require(P["rec"](q,ident)["phase"]=="dispatching","lost enqueue did not retain reservation")
        require(tick(q)=="" and len(q.tasks())==1,"lost enqueue replay")
        replay(q,ident,token,result)
    else:
        private_file(q.root/"fixture-drop-enqueue-ack",b"loss\n")
        generic(q,expected=75)
        require(len(q.tasks())==1,"lost direct enqueue not uniquely retained")
        ident=next(iter(q.tasks()));token,result=terminal(q,ident)
        require(not (q.root/"envelopes"/(token+".direct-returned")).exists(),"lost ack falsely reconciled")
        generic(q,expected=75)
        require(len(q.tasks())==1,"unknown direct enqueue accepted fresh task")
        replay(q,ident,token,result)
    scan(q)


def route_command(q,route,extra=(),expected=0):
    label=D["LABEL"]+"-SEALED_SYNTHETIC_ROUTE_LABEL_CANARY"
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in D["ENV"].items()}}
    if route=="review":
        args=[str(q.root/"home/.local/bin/codex"),"exec","--skip-git-repo-check","-m","example-readonly-model",
              "-c",'model_reasoning_effort="medium"',"-s","read-only","--json","--",R["FIXTURE_REVIEW_PROMPT"]]
        flags=["--review-profile","astra-readonly"]
    else:
        args=["gcloud","run","deploy",R["FIXTURE_DEPLOY_SERVICE"],"--project",R["FIXTURE_DEPLOY_PROJECT"],
              "--region",R["FIXTURE_DEPLOY_REGION"],"--source",".","--no-traffic"]
        flags=["--cloud-run-secret-refs"];env["PATH"]=str(q.root/"fake-sdk")
    return call(q,[route,"--fixture-protected","--label",label,"--disk-mib","512","--min-free-gib","15",
                   *flags,*extra,"--",*args],q.root/D["CWD"],env,expected)


def readonly(q):
    setup(q,"review")
    route_command(q,"review",("--request-id","synthetic-profile-denied"),75)
    require(not q.tasks(),"protected keyed/profile supported unexpectedly")
    ident=route_command(q,"review")
    row=q.status(ident,"Running");token=native_token(row)
    lease_path=q.root/"home/.local/state"/("resource-v2-"+token+"-lease.json")
    def started():
        if not (q.root/"fixture-codex-entered").exists() or not lease_path.exists():return None
        rec=json.loads(lease_path.read_text());return rec if rec["phase"]=="running" else None
    lease=POC["wait_for"](started,"actual readonly profile did not execute")
    require(lease["review_profile"]=="astra-readonly" and len(lease["command_digest"])==64,"readonly admission/digest absent")
    private_file(q.root/"fixture-release-codex",b"release\n")
    token,result=terminal(q,ident,kind="review")
    replay(q,ident,token,result);scan(q)


def deploy(q,case):
    _,_,manifest=setup(q,"deploy")
    route_command(q,"deploy",("--request-id","synthetic-deploy-denied"),75)
    require(not q.tasks(),"protected deploy allowed request id")
    original=manifest.read_bytes()
    if case=="drift":q.cli("pause","--group","heavy","--wait")
    if case=="failure":private_file(q.root/"fixture-sdk-fail",b"fail\n")
    ident=route_command(q,"deploy")
    if case=="drift":
        row=q.status(ident,"Queued");token=native_token(row)
        manifest.write_text(json.dumps({"env":[{"name":"FIXTURE_TOKEN","secret":"SEALED_SYNTHETIC_REFERENCE_CANARY","version":"8"}]}))
        q.cli("start","--group","heavy")
        q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists() and not (q.root/"envelopes"/(token+".claimed")).exists()
                and (q.root/"envelopes"/(token+".invoked")).exists(),"reference drift allowed child")
        manifest.write_bytes(original)
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists(),"reference drift replay executed")
    else:
        token,result=terminal(q,ident,19 if case=="failure" else 0,"deploy")
        replay(q,ident,token,result)
    scan(q,manifest)


def legacy_wrappers(q):
    bin_dir=q.root/"home/.local/bin"
    for name in ("resource-submit","resource-guard"):
        path=bin_dir/name
        path.write_text("#!/bin/sh\nexec "+shlex.join([PYTHON,"-B",str(REPO/name)])+' "$@"\n')
        path.chmod(0o700)
    return bin_dir/"resource-submit"


def parallel(q,primary_ends=False,same_repo=False):
    provider,scope,_=setup(q)
    worker=legacy_wrappers(q)
    legacy=q.root/("legacy-work" if not same_repo else GEN_CWD)
    if not legacy.exists():legacy.mkdir(mode=0o700)
    done_review=q.add(str(worker),"review-run","--token",secrets.token_hex(16),"--min-free-gib","15","--","/usr/bin/true",
                     options=("--group","default","--label","legacy-review","--working-directory",str(legacy)))
    old_done=q.status(done_review,"Done","Success")
    args=("--alongside",done_review,"--memory-mib","128","--reason",REASON)
    generic(q,"parallel",flags=args,parallel=True,expected=75)
    require(q.tasks()=={done_review:old_done},"invalid terminal primary admitted")
    # Existing real legacy heavy supervisor; only the owned synthetic
    # child waits for its explicit marker. It uses the actual Guard.
    code="from pathlib import Path;import time;Path('primary-started').write_text('started');end=time.monotonic()+55\nwhile not Path('primary-release').exists() and time.monotonic()<end:time.sleep(.05)"
    primary=q.add(str(worker),"heavy-run","--token",secrets.token_hex(16),"--min-free-gib","15","--",PYTHON,"-B","-c",code,
                  options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(legacy)))
    primary_row=q.status(primary,"Running")
    heavy_lease=q.root/"home/.local/state/resource-heavy-lease.json"
    def ready():
        if not (legacy/"primary-started").exists() or not heavy_lease.exists():return None
        value=json.loads(heavy_lease.read_text())
        return value if value.get("phase")=="running" else None
    lease=POC["wait_for"](ready,"legacy primary not established")
    args=("--alongside",primary,"--memory-mib","128","--reason",REASON)
    if same_repo:
        generic(q,"parallel",flags=args,parallel=True,expected=75)
        require(len(q.tasks())==2,"same repository parallel accepted")
        private_file(legacy/"primary-release",b"release\n");q.status(primary,"Done","Success")
        scan(q);return
    low=q.root/"fixture-low-headroom";private_file(low,b"low\n")
    generic(q,"parallel",flags=args,parallel=True,expected=75)
    require(len(q.tasks())==2,"low reserve parallel accepted")
    low.unlink()
    if primary_ends:private_file(q.root/"fixture-diagnostic-wait",b"wait\n")
    child=generic(q,"parallel",flags=args,parallel=True,diagnostics=True)
    if primary_ends:
        POC["wait_for"](lambda:True if (q.root/"fixture-diagnostic-output-drained").exists() else None,
                        "parallel child output did not drain")
        private_file(legacy/"primary-release",b"release\n")
        q.status(primary,"Done","Success")
        end=time.monotonic()+18
        while "Done" not in q.tasks()[child]["status"] and time.monotonic()<end:time.sleep(.2)
        token,result=terminal(q,child,None,"parallel",wrapper=75)
        require(result["exit_code"]!=0,"primary ending did not stop owned parallel child")
        (q.root/"fixture-diagnostic-wait").unlink()
    else:
        token,result=terminal(q,child,0,"parallel")
        require(q.status(primary,"Running")["created_at"]==primary_row["created_at"] and heavy_lease.exists(),
                "protected child altered live primary")
        current=json.loads(heavy_lease.read_text())
        require(all(current[k]==lease[k] for k in ("task","created_at","supervisor","supervisor_birth","pgid","leader_birth")),
                "protected child changed exact primary lease")
        private_file(legacy/"primary-release",b"release\n");q.status(primary,"Done","Success")
    diagnostic_data(q,scope,provider,child,token)
    observe(q,child,result["exit_code"],"parallel")
    replay(q,child,token,result)
    require(q.tasks()[done_review]==old_done and not heavy_lease.exists()
            and (q.root/"executions.txt").read_bytes()==b"executed\n","parallel altered legacy history or replayed child")
    scan(q)



def legacy_register():
    import resource_runtime as rt,resource_admission as ad,resource_park as park
    rt.activate_protected_fixture_observer()
    require(rt.SOURCE_DELIVERY is not None,"private legacy fixture endpoint unavailable")
    with rt.Gate(wait=10),park.tick_budget(seconds=15):
        snap=rt.state();i=park.register_locked("unit","legacy-fixture-park",512,15.0,["/usr/bin/true"],
                       Path.cwd(),snap,park.read(),request_id="legacy-fixture-id")
    print(i,flush=True)


def legacy_collision(q):
    setup(q)
    legacy_wrappers(q)
    cwd=q.root/"legacy-work";cwd.mkdir(mode=0o700)
    made=subprocess.run([PYTHON,"-B",str(HERE),"--legacy-register"],cwd=cwd,env=q.env,
                        capture_output=True,timeout=20)
    D["absent_metadata"](made.stdout+made.stderr,CANARIES)
    require(made.returncode==0,"raw legacy fixture registration failed")
    ident=made.stdout.strip().decode();old=q.status(ident,"Stashed")
    generic(q,request="legacy-fixture-id",expected=75)
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in D["ENV"].items()}}
    same=call(q,["unit","--fixture-protected","--label","legacy-fixture-park","--request-id","legacy-fixture-id",
                "--disk-mib","512","--min-free-gib","15","--","/usr/bin/true"],cwd,env)
    require(same==ident and q.tasks()=={ident:old},"protected alias duplicated legacy raw request")
    require(tick(q)==ident,"legacy raw dispatch unavailable in mixed endpoint")
    q.status(ident,"Done","Success")
    new=generic(q,request=REQUEST)
    require(new!=ident and tick(q)==new,"mixed protected dispatch failed")
    terminal(q,new)
    scan(q)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    a=p.parse_args()
    scenarios=(("direct",direct),("parked rotation",parked),("legacy collision",legacy_collision),("lost add",lambda q:lost(q,"add")),
               ("lost enqueue",lambda q:lost(q,"enqueue")),("lost direct enqueue",lambda q:lost(q,"direct")),
               ("readonly",readonly),("deploy success",lambda q:deploy(q,"success")),
               ("deploy failure",lambda q:deploy(q,"failure")),("deploy drift",lambda q:deploy(q,"drift")),
               ("parallel success",parallel),("parallel primary ending",lambda q:parallel(q,True)),
               ("parallel same repository",lambda q:parallel(q,same_repo=True)))
    for name,scenario in scenarios:
        with POC["queue"](POC["executable"](a.pueue),POC["executable"](a.pueued)) as q:scenario(q)
        print("Genuine protected native PASS: "+name,flush=True)


if __name__=="__main__":
    try:
        if sys.argv[1:]==["--legacy-register"]:legacy_register()
        else:main()
    except Exception as err:
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"genuine protected native held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
