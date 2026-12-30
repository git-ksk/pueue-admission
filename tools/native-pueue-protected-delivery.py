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
from resource_payload_fixture import MockCustody,LEGACY_PRIMARY_CODE,LEGACY_PHYSICAL_FLOOR_GIB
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


def call(q,args,cwd=None,env=None,expected=0,*,old_count_fixture=False):
    command=[PYTHON,"-B",str(REPO/"resource-submit"),*args]
    if old_count_fixture:
        # Only this isolated synthetic producer reconstructs the historical
        # parked-only reservation count for one native submission. The real
        # custody/envelope, registry/index writes and native add are intact.
        require((q.root/"fixture-protected-v4").is_file() and args[0]=="unit" and "--fixture-protected" in args,
                "historical capacity fixture not isolated")
        code=(
            "import sys,runpy; from pathlib import Path; g=Path(sys.argv.pop(1)); sys.path.insert(0,str(g)); "
            "import resource_park as park\n"
            "def old_count(records):\n"
            " assert len(records)==32 and sum(r['phase']=='dispatching' for r in records.values())==1 "
            "and sum(r['phase']=='parked' for r in records.values())==31\n"
            " return {i:r for i,r in records.items() if r['phase']=='parked'}\n"
            "park._reserved_stashes=old_count; sys.argv[0]=str(g/'resource-submit'); "
            "runpy.run_path(sys.argv[0],run_name='__main__')"
        )
        command=[PYTHON,"-B","-c",code,str(REPO),*args]
    result=subprocess.run(command,
            cwd=q.root if cwd is None else cwd,env=q.env if env is None else env,capture_output=True,timeout=30)
    D["absent_metadata"](result.stdout+result.stderr,CANARIES)
    require(result.returncode==expected,"protected CLI exit mismatch")
    text=result.stdout.decode("ascii").strip().splitlines()
    return text[-1] if text else ""


def generic(q,kind="unit",*,request=None,flags=(),diagnostics=False,expected=0,different=False,parallel=False,old_count_fixture=False):
    args=[kind,"--fixture-protected","--label",GEN_LABEL,"--disk-mib","128" if parallel else "512",
          *([] if parallel else ["--min-free-gib","15"]),
          *(["--request-id",request] if request is not None else []),*flags,
          "--",PYTHON,"-B",str(POC["HERE"]),"--payload-diagnostics" if diagnostics else "--payload-generic",
          *map(os.fsdecode,GEN_ARGS)]
    if different:args[-1]="different-synthetic-value"
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in GEN_ENV.items()},
         "FIXTURE_UNSET_CANARY":"not-transferred"}
    return call(q,args,q.root/GEN_CWD,env,expected,old_count_fixture=old_count_fixture)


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
    key=writer._key();hashes={};statuses={};expires=set()
    from resource_diagnostics import PREFIX
    def decode(channel):
        raw=(q.root/"diagnostics"/(token+".diagnostic-"+channel)).read_bytes()
        require(raw.startswith(_MAGIC),"protected diagnostics not encrypted envelope")
        start=len(_MAGIC)
        rec=json.loads(AESGCM(key).decrypt(raw[start:start+12],raw[start+12:],writer._aad(channel)))
        return raw,rec
    for stream,fill in (("stdout",b"o"),("stderr",b"e")):
        raw,rec=decode(stream)
        prefix=base64.b64decode(rec["prefix"],validate=True);expected=POC[stream.upper()]+b"\0\xff"
        require(prefix==expected+fill*(PREFIX-len(expected)) and rec["observed_bytes"]==PREFIX+12*65536
                and rec["channel"]==stream and rec["schema"]==4 and rec["sequence"]==0
                and rec["status"] in ("truncated","incomplete"),"protected bounded output mismatch")
        hashes[stream]=hashlib.sha256(raw).hexdigest();statuses[stream]=rec["status"];expires.add(rec["expires"])
    _,index=decode("index")
    require(index["schema"]==4 and index["sequence"]==0 and index["hashes"]==hashes
            and index["statuses"]==statuses and expires=={index["expires"]},"encrypted output index mismatch")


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


def recover_pre_release(q):
    setup(q)
    # Real isolated Pueue + authenticated histories at 38 rows without
    # launching 37 unrelated payloads. The older registrations are revoked
    # through the existing deny-only entrypoint and remain native stashes.
    # The separate synthetic scaling tests cover dispatched/Done histories.
    older={}
    for n in range(37):
        old=generic(q,request=REQUEST+"-scale-"+str(n))
        old_row=q.status(old,"Stashed")
        revoked=subprocess.run([PYTHON,"-B",str(REPO/"resource_park.py"),"revoke",old],
            cwd=q.root,env=q.env,capture_output=True,timeout=30)
        D["absent_metadata"](revoked.stdout+revoked.stderr,CANARIES)
        require(revoked.returncode==0 and P["rec"](q,old)["phase"]=="revoked" and q.tasks()[old]==old_row,
                "isolated historical revoke changed native task")
        older[old]=old_row
    ident=generic(q,request=REQUEST);row=q.status(ident,"Stashed");token=native_token(row)
    require(len(q.tasks())==38,"native history scale not reached")
    flag=q.root/"fixture-stop-before-release";private_file(flag,b"stop\n")
    tick(q,75)
    require(P["rec"](q,ident)["phase"]=="dispatching","interrupted intent not held")
    require(q.tasks()[ident]==row and not (q.root/"envelopes"/(token+".release")).exists(),"interrupted intent released")
    flag.unlink()
    start=time.monotonic()
    require(tick(q)=="" and P["rec"](q,ident)["phase"]=="parked","exact pre-release intent not recovered")
    recovery_elapsed=time.monotonic()-start
    require(q.tasks()[ident]==row and len(q.tasks())==38 and not (q.root/"executions.txt").exists(),"recovery tick enqueued or added")
    start=time.monotonic()
    require(tick(q)==ident,"normal next tick did not dispatch same native ID")
    dispatch_elapsed=time.monotonic()-start
    token,result=terminal(q,ident)
    require(generic(q,request=REQUEST)==ident and len(q.tasks())==38,"recovery duplicated registration")
    after=q.tasks()
    require({key:after[key] for key in older}==older,"unrelated native history changed")
    require((q.root/"executions.txt").read_bytes()==b"executed\n","recovery replayed payload")
    print("NATIVE_DISPATCH_SCALE "+json.dumps({"rows":38,"revoked_stashes":37,
        "recovery_cli_seconds":round(recovery_elapsed,3),"dispatch_cli_seconds":round(dispatch_elapsed,3),
        "recovery_enqueue":0,"normal_enqueue":1,"payload":1}),flush=True)
    replay(q,ident,token,result);scan(q)



def recover_capacity_overflow(q):
    setup(q)
    state=q.root/"home/.local/state";registry=state/"resource-parked"
    index=state/"resource-registration-index.json";journal=state/"resource-park-registration.json"
    execution=q.root/"executions.txt"
    requests=[REQUEST+"-capacity-"+str(n) for n in range(33)]
    ids=[generic(q,request=requests[n]) for n in range(32)]
    first=ids[0]  # normal oldest accepted identity
    rows=q.tasks()
    require(len(rows)==32 and set(rows)==set(ids) and
            all(row["status"]=={"Stashed":{"enqueue_at":None}} for row in rows.values()),
            "genuine capacity fixture missing stashes")
    tokens={i:native_token(row) for i,row in rows.items()}
    flag=q.root/"fixture-stop-before-release";private_file(flag,b"stop\n")
    tick(q,75);flag.unlink()
    require(P["rec"](q,first)["phase"]=="dispatching" and
            all(P["rec"](q,i)["phase"]=="parked" for i in ids[1:]) and q.tasks()==rows,
            "capacity pre-release intent changed native rows")
    def registry_bytes():return {p.name:p.read_bytes() for p in registry.glob("*.json")}
    # Source-native fixtures do not install a package index. Preserve its
    # exact absence (or bytes if present) and use the independent installed
    # synthetic/compatible gates for index authority.
    def index_bytes():return index.read_bytes() if index.exists() else None
    def no_execution():
        require(not execution.exists() and not journal.exists()
                and all(not (q.root/"envelopes"/(token+".release")).exists() for token in tokens.values())
                and not any(state.glob("resource-v2-*-lease.json"))
                and not any((state/"resource-waiting").glob("*.json"))
                and not any((state/"resource-outcomes").glob("*.json")),
                "capacity recovery released or started work")
    before=registry_bytes();saved_index=index_bytes()
    require(generic(q,request=requests[32],expected=75)=="" and generic(q,request=requests[0])==first
            and q.tasks()==rows and registry_bytes()==before and index_bytes()==saved_index,
            "new reservation or same-ID receipt changed at capacity")
    no_execution()
    # Deliberately reproduce the prior count bug only in this subprocess.
    # All following processes run the unmodified candidate implementation.
    extra=generic(q,request=requests[32],old_count_fixture=True)
    all_rows=q.tasks();tokens[extra]=native_token(all_rows[extra])
    require(extra not in ids and len(all_rows)==33 and
            {i:all_rows[i] for i in ids}==rows and all_rows[extra]["status"]=={"Stashed":{"enqueue_at":None}},
            "historical count fixture did not create one exact native stash")
    before=registry_bytes();saved_index=index_bytes()
    require(generic(q,request=REQUEST+"-unaccepted",expected=75)=="" and generic(q,request=requests[0])==first
            and q.tasks()==all_rows and registry_bytes()==before and index_bytes()==saved_index,
            "overflow accepted additional work")
    no_execution()
    start=time.monotonic()
    require(tick(q)=="" and P["rec"](q,first)["phase"]=="parked",
            "exact overflow pre-release recovery held")
    recovery_elapsed=time.monotonic()-start
    require(recovery_elapsed<8 and q.tasks()==all_rows and index_bytes()==saved_index and
            {k:v for k,v in registry_bytes().items() if k!=first+".json"}==
            {k:v for k,v in before.items() if k!=first+".json"},
            "overflow recovery changed peer state or exceeded tick")
    expected=json.loads(before[first+".json"]);expected["phase"]="parked"
    require(P["rec"](q,first)==expected,"overflow recovery changed more than target phase")
    no_execution()
    start=time.monotonic()
    require(tick(q)==first,"overflow drain did not select oldest accepted native ID")
    dispatch_elapsed=time.monotonic()-start
    require(dispatch_elapsed<8,"overflow drain exceeded tick")
    token,result=terminal(q,first);after=q.tasks()
    require({i:after[i] for i in all_rows if i!=first}=={i:r for i,r in all_rows.items() if i!=first}
            and len(after)==33 and index_bytes()==saved_index and
            {k:v for k,v in registry_bytes().items() if k!=first+".json"}==
            {k:v for k,v in before.items() if k!=first+".json"}
            and execution.read_bytes()==b"executed\n" and generic(q,request=requests[0])==first
            and len(q.tasks())==33 and result["exit_code"]==0,
            "overflow drain changed peers or duplicated original")
    require(all(not (q.root/"envelopes"/(tokens[i]+".release")).exists() for i in all_rows if i!=first),
            "overflow drain released peer")
    # Existing single-task observer and telemetry collector plus explicit
    # batch/global reads exercise the actual native projection; no new jobs.
    observe(q,first,0,"unit")
    def read_status(*args):
        run=subprocess.run([PYTHON,"-B",str(REPO/"resource-status"),"--json",*args],
                           cwd=q.root,env=q.env,capture_output=True,timeout=20)
        D["absent_metadata"](run.stdout+run.stderr,CANARIES)
        require(run.returncode==0,"capacity status unavailable")
        return json.loads(run.stdout)
    single=read_status("--task",first)["payload_observation"]
    peer=read_status("--task",extra)["payload_observation"]
    batch=read_status("--tasks",first,extra)["payload_observations"]
    global_status=read_status()
    require(single["pueue_state"]=="Done" and single["wrapper_result"]=="Success"
            and single["payload_state"]=="EXIT_OBSERVED" and single["payload_exit_code"]==0
            and single["cleanup_fence"]=="NO_FENCE_OBSERVED"
            and batch==[single,peer] and peer["pueue_state"]=="Stashed"
            and peer["payload_state"]=="UNKNOWN" and peer["payload_exit_code"] is None
            and sum(job["state"]=="PARKED" for job in global_status["jobs"])==32
            and q.tasks()==after and execution.read_bytes()==b"executed\n",
            "native global/batch/terminal receipt parity failed")
    print("NATIVE_CAPACITY_OVERFLOW "+json.dumps({"rows":33,"historical_count_fixture":True,
        "recovery_cli_seconds":round(recovery_elapsed,3),"dispatch_cli_seconds":round(dispatch_elapsed,3),
        "recovery_enqueue":0,"normal_enqueue":1,"payload":1,"unchanged_peers":32,
        "batch_single_parity":True}),flush=True)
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


def guard_denials(raw):
    # Only classify exact existing Guard/worker denial strings. Never emit
    # argv, arbitrary task output, paths, request identities or log bytes.
    known={b"disk below minimum",b"critical memory pressure",b"sustained high load",
           b"resource preflight unavailable",b"resource guard"}
    found=set()
    for line in raw.splitlines():
        if not line.startswith(b"BLOCK: "):continue
        parts=line[len(b"BLOCK: "):].split(b", ")
        if parts and all(part in known for part in parts):found.update(parts)
    return sorted(part.decode("ascii") for part in found)

def fixture_headroom():
    # Read-only actual host observation, same Data-volume / pressure / load
    # probes as the real Guard; no new admission policy or simulated capacity.
    from resource_platform import MacOSPlatform
    from resource_config import Thresholds
    try:
        host=MacOSPlatform();thresholds=Thresholds();free=host.disk_free_bytes()/2**30
        load=host.load_averages()
        return {"free_gib":round(free,1),"pressure":host.pressure(),
                "sustained_high_load":load[0]>thresholds.local_load_max and load[1]>thresholds.local_load_max}
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):return {"headroom":"unavailable"}

def legacy_guard_preflight(q,cwd):
    # Wait only on the exact sustained-load refusal before any raw fixture
    # is enqueued. A real successful Guard is still required, and the worker
    # repeats its unchanged real Guard. No retry of a native job is allowed.
    deadline=time.monotonic()+120
    waits=0
    while True:
        remaining=deadline-time.monotonic()
        if remaining<=0:
            print("LEGACY_FIXTURE_HOLD "+json.dumps({"stage":"physical_preflight",
                  "guard_denials":["sustained high load"],"wait_exhausted":True,
                  "waits":waits,**fixture_headroom()},sort_keys=True),flush=True)
            raise RuntimeError("legacy synthetic fixture physical Guard wait expired")
        try:
            result=subprocess.run([PYTHON,"-B",str(REPO/"resource-guard"),"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),"check"],
                                   cwd=cwd,env=q.env,capture_output=True,timeout=min(12,remaining))
        except (OSError,subprocess.SubprocessError):
            print("LEGACY_FIXTURE_HOLD "+json.dumps({"stage":"physical_preflight","exit":None,
                  "guard_denials":["resource preflight unavailable"],"waits":waits,
                  **fixture_headroom()},sort_keys=True),flush=True)
            raise RuntimeError("legacy synthetic fixture physical Guard unavailable") from None
        if result.returncode==0 and time.monotonic()<deadline:
            if waits:print("LEGACY_FIXTURE_GUARD_READY "+json.dumps({"waits":waits}),flush=True)
            return
        raw=result.stdout+result.stderr
        blocks=[line for line in raw.splitlines() if line.startswith(b"BLOCK:")]
        # Unknown/multiple/mixed denials, timeouts and other exits never wait.
        if (result.returncode==75 and blocks==[b"BLOCK: sustained high load"]
                and time.monotonic()<deadline):
            waits+=1
            if waits==1:
                print("LEGACY_FIXTURE_GUARD_WAIT "+json.dumps({"stage":"physical_preflight",
                      "guard_denials":["sustained high load"],**fixture_headroom()},sort_keys=True),flush=True)
            time.sleep(min(5,max(0,deadline-time.monotonic())))
            continue
        print("LEGACY_FIXTURE_HOLD "+json.dumps({"stage":"physical_preflight","exit":result.returncode,
              "guard_denials":guard_denials(raw),"wait_exhausted":time.monotonic()>=deadline,
              "waits":waits,**fixture_headroom()},sort_keys=True),flush=True)
        raise RuntimeError("legacy synthetic fixture physical Guard held")

def await_legacy_primary(q,ident,legacy):
    lease=q.root/"home/.local/state/resource-heavy-lease.json";phase="native_running"
    try:
        row=q.status(ident,"Running");phase="worker_readiness"
        def ready():
            if not (legacy/"primary-started").exists() or not lease.exists():return None
            value=json.loads(lease.read_text())
            return value if value.get("phase")=="running" else None
        return row,POC["wait_for"](ready,"legacy primary not established")
    except (RuntimeError,OSError,ValueError,KeyError,subprocess.SubprocessError):
        # Failure trace is never dumped. Preserve categorical evidence before
        # the isolated native fixture and synthetic log are deleted.
        evidence={"stage":phase,"marker_present":(legacy/"primary-started").exists(),"lease_present":lease.exists(),
                  "native_state":"unavailable","native_result":None,"lease_phase":None,"guard_log_observed":False,"guard_denials":[]}
        try:
            status=q.tasks().get(ident,{}).get("status",{})
            kind=next(iter(status)) if len(status)==1 else None
            if kind in ("Stashed","Queued","Running","Paused","Done"):evidence["native_state"]=kind
            if kind=="Done":
                result=status["Done"].get("result")
                if result=="Success":evidence["native_result"]="Success"
                elif isinstance(result,dict) and set(result)=={"Failed"} and type(result["Failed"]) is int:
                    evidence["native_result"]={"Failed":result["Failed"]}
                else:evidence["native_result"]="other"
        except (RuntimeError,OSError,ValueError,KeyError,subprocess.SubprocessError):pass
        try:
            value=json.loads(D["read_private"](lease,1024*1024))
            if value.get("phase") in ("starting","running","stopping","unresolved"):evidence["lease_phase"]=value["phase"]
        except (RuntimeError,OSError,ValueError,KeyError,AttributeError):pass
        try:
            require(ident.isascii() and ident.isdecimal(),"invalid synthetic native ID")
            path=q.root/"data/task_logs"/(ident+".log")
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,"rb") as log:
                import stat
                st=os.fstat(log.fileno())
                require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and 0<=st.st_size<=65536,
                        "synthetic task log unavailable")
                raw=log.read(65537);require(len(raw)<=65536,"synthetic task log unavailable")
                evidence["guard_denials"]=guard_denials(raw);evidence["guard_log_observed"]=True
        except (RuntimeError,OSError,ValueError):pass
        print("LEGACY_FIXTURE_HOLD "+json.dumps({**evidence,**fixture_headroom()},sort_keys=True),flush=True)
        raise

def parallel(q,primary_ends=False,same_repo=False):
    provider,scope,_=setup(q)
    worker=legacy_wrappers(q)
    legacy=q.root/"legacy-work" if not same_repo else q.root
    if not legacy.exists():legacy.mkdir(mode=0o700)
    legacy_guard_preflight(q,legacy)
    done_review=q.add(str(worker),"review-run","--token",secrets.token_hex(16),"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),"--","/usr/bin/true",
                     options=("--group","default","--label","legacy-review","--working-directory",str(legacy)))
    old_done=q.status(done_review,"Done","Success")
    args=("--alongside",done_review,"--memory-mib","128","--reason",REASON)
    generic(q,"parallel",flags=args,parallel=True,expected=75)
    require(q.tasks()=={done_review:old_done},"invalid terminal primary admitted")
    # Existing real legacy heavy supervisor; only the owned synthetic
    # child waits for its explicit marker. It uses the actual Guard.
    legacy_guard_preflight(q,legacy)
    primary=q.add(str(worker),"heavy-run","--token",secrets.token_hex(16),"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),"--",PYTHON,"-B","-c",LEGACY_PRIMARY_CODE,
                  options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(legacy)))
    primary_row,lease=await_legacy_primary(q,primary,legacy)
    heavy_lease=q.root/"home/.local/state/resource-heavy-lease.json"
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



def legacy_register(denied=False):
    import resource_runtime as rt,resource_admission as ad,resource_park as park
    rt.activate_protected_fixture_observer()
    require(rt.SOURCE_DELIVERY is not None,"private legacy fixture endpoint unavailable")
    with rt.Gate(wait=10),park.tick_budget(seconds=15):
        snap=rt.state();i=park.register_locked("unit","legacy-fixture-park",512,15.0,["/usr/bin/touch",str(Path.cwd()/"forbidden-marker")] if denied else ["/usr/bin/true"],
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



def collisions(q):
    setup(q);worker=legacy_wrappers(q)
    cwd=q.root/"legacy-work";cwd.mkdir(mode=0o700)
    token="91"*16
    raw=q.add(str(worker),"v2-run","--class","unit","--token",token,"--disk-mib","512",
              "--min-free-gib","15.0","--","/usr/bin/true",
              options=("--group","unit","--stashed","--label","legacy-manual","--working-directory",str(cwd)))
    old=q.status(raw,"Stashed")
    forced=q.root/"fixture-force-token";private_file(forced,token.encode())
    generic(q,expected=75);generic(q,request=REQUEST,expected=75)
    state=q.root/"home/.local/state"
    require(q.tasks()=={raw:old} and not (state/"resource-park-registration.json").exists(),
            "raw native token collision changed queue/registration")
    forced.unlink()
    # Existing waiting/outcome identity names are not free tokens even if
    # no native row is present. Synthetic malformed receipt is a hold.
    waiting=state/"resource-waiting";waiting.mkdir(mode=0o700,exist_ok=True)
    token="92"*16;path=waiting/(token+".json");private_file(path,b"{}")
    private_file(forced,token.encode())
    generic(q,request=REQUEST,expected=75)
    require(q.tasks()=={raw:old} and not (state/"resource-park-registration.json").exists(),"waiting token collision registered")
    forced.unlink();path.unlink()
    out=state/"resource-outcomes";out.mkdir(mode=0o700,exist_ok=True)
    token="93"*16;path=out/(token+"-exit.json");private_file(path,b"{}")
    private_file(forced,token.encode());generic(q,expected=75)
    require(q.tasks()=={raw:old},"outcome token collision registered")
    forced.unlink();path.unlink()
    # Late duplicate raw native incarnation cannot authorize the protected
    # token even if the genuine protected row has an exact release.
    q.cli("pause","--group","unit","--wait")
    ident=generic(q);row=q.status(ident,"Queued");token=native_token(row)
    conflict=q.add(str(worker),"v2-run","--class","unit","--token",token,"--disk-mib","512","--min-free-gib","15.0",
                   "--","/usr/bin/true",options=("--group","unit","--stashed","--label","legacy-conflict","--working-directory",str(cwd)))
    conflict_row=q.status(conflict,"Stashed")
    q.cli("start","--group","unit");q.status(ident,"Done",{"Failed":75})
    require(q.tasks()[raw]==old and q.tasks()[conflict]==conflict_row and not (q.root/"executions.txt").exists()
            and not (q.root/"envelopes"/(token+".claimed")).exists(),"duplicate native token acquired authority")
    scan(q)


def identity_loss(q):
    provider,scope,_=setup(q)
    ident=generic(q,request=REQUEST);require(tick(q)==ident,"identity fixture dispatch failed")
    token,result=terminal(q,ident)
    manager=q.root/"home/.local/state/resource-payload-delivery-identity.json"
    original=manager.read_bytes()
    manager.unlink();generic(q,request=REQUEST,expected=75)
    private_file(manager,original)
    corrupted=json.loads(original);corrupted["tag"]="0"*64;manager.write_text(json.dumps(corrupted))
    generic(q,request=REQUEST,expected=75);manager.write_bytes(original)
    require(generic(q,request=REQUEST)==ident and len(q.tasks())==1,"restored exact identity changed accepted ID")
    # Protected native row removed, envelope and key material lost, but
    # independent manager identity/token and stock outcome remain.
    q.cli("remove",ident)
    require(not q.tasks(),"owned native fixture removal failed")
    history=q.root/"envelopes"
    for path in history.iterdir():
        require(path.is_file() and not path.is_symlink(),"unexpected fixture history entry")
        path.unlink()
    for name in ("mock-identity","mock-key1"):
        (q.root/"vault"/name).unlink()
    provider.create(scope)
    generic(q,request=REQUEST,expected=75)
    require(not q.tasks(),"lost identity adopted new alias and registered")
    scan(q)


def raw_guard(q):
    setup(q);worker=legacy_wrappers(q)
    cwd=q.root/"legacy-work";cwd.mkdir(mode=0o700)
    marker=cwd/"forbidden-marker"
    legacy_guard_preflight(q,cwd)
    ident=q.add(str(worker),"heavy-run","--token",secrets.token_hex(16),"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),
                "--","/usr/bin/touch",str(marker),options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(cwd)))
    q.status(ident,"Done",{"Failed":75})
    require(not marker.exists(),"unsupported source raw worker executed")
    # Arbitrary source raw park registration is rejected before native
    # submission/journal even when its ordinary raw wrapper is recognizable.
    denied=subprocess.run([PYTHON,"-B",str(HERE),"--legacy-register-denied"],cwd=cwd,env=q.env,
                         capture_output=True,timeout=15)
    require(denied.returncode==75 and len(q.tasks())==1 and not marker.exists()
            and not (q.root/"home/.local/state/resource-park-registration.json").exists(),
            "unsupported source raw park registered")
    scan(q)


def diagnostic_fault(q,case):
    _,_,_=setup(q)
    if case=="partial":private_file(q.root/"fixture-protected-diagnostic-partial",b"fail\n")
    else:private_file(q.root/"fixture-diagnostic-wait",b"wait\n")
    ident=generic(q,diagnostics=True);token=native_token(q.tasks()[ident])
    key=q.root/"vault/mock-key1";saved=None
    if case=="key":
        POC["wait_for"](lambda:True if (q.root/"fixture-diagnostic-output-drained").exists() else None,
                        "diagnostic fixture did not drain")
        saved=key.read_bytes();key.unlink()
        (q.root/"fixture-diagnostic-wait").unlink()
    token,result=terminal(q,ident)
    if saved is not None:private_file(key,saved)
    root=q.root/"diagnostics"
    require(not (root/(token+".diagnostic-index")).exists()
            and (root/(token+".diagnostic-stdout")).exists()==(case=="partial")
            and not (root/(token+".diagnostic-stderr")).exists(),"incomplete diagnostic marked complete")
    log=q.root/"data/task_logs"/(ident+".log")
    require(b"DIAGNOSTICS unavailable" in log.read_bytes(),"diagnostic failure not represented")
    observe(q,ident,0,"unit");scan(q)


def interrupted(q,case):
    setup(q)
    if case in ("invoke","lookup"):
        q.cli("pause","--group","unit","--wait")
        flag=q.root/("fixture-stop-after-invocation-create" if case=="invoke" else "fixture-unavailable-native-attempt");private_file(flag,b"stop\n")
        ident=generic(q);q.status(ident,"Queued");q.cli("start","--group","unit")
    else:
        flag=q.root/"fixture-stop-after-claim";private_file(flag,b"stop\n")
        ident=generic(q)
    row=q.status(ident,"Done",{"Failed":75});token=native_token(row)
    history=q.root/"envelopes";state=q.root/"home/.local/state"
    require(not (q.root/"executions.txt").exists() and not (state/"resource-outcomes"/(token+"-exit.json")).exists(),
            "interrupted protected attempt executed")
    if case in ("invoke","lookup"):
        files=[history/(token+".invoked")]
        observed=files[0].read_bytes()
        require((observed==b"" if case=="invoke" else json.loads(observed)["token"]==token) and not (history/(token+".attempt-observed")).exists()
                and not (history/(token+".claimed")).exists(),"partial invocation not held")
    else:
        files=[history/(token+".claimed"),state/("resource-v2-"+token+"-lease.json"),
               state/"resource-outcomes"/(token+"-launch.json"),state/"resource-waiting"/(token+".json")]
        require(json.loads(files[1].read_text())["phase"]=="starting","protected claim lost starting lease")
    before=[f.read_bytes() for f in files]
    if case=="claim":
        tick(q)
        require([f.read_bytes() for f in files]==before,"idle recovery changed protected starting fence")
    flag.unlink()
    q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
    q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
    require([f.read_bytes() for f in files]==before and not (q.root/"executions.txt").exists(),"interrupted attempt replayed")
    scan(q)


def nonref_deploy(q):
    setup(q)
    ident=generic(q,"deploy")
    token,result=terminal(q,ident,kind="deploy")
    replay(q,ident,token,result);scan(q)



def historical_token_reuse(q):
    setup(q);worker=legacy_wrappers(q)
    cwd=q.root/"legacy-work";cwd.mkdir(mode=0o700)
    ident=generic(q,request=REQUEST);row=q.status(ident,"Stashed");token=native_token(row)
    q.cli("remove",ident);require(not q.tasks(),"owned protected native row was not removed")
    # Exact historical protected token remains independently reserved.
    legacy_guard_preflight(q,cwd)
    raw=q.add(str(worker),"heavy-run","--token",token,"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),"--",PYTHON,"-B","-c",LEGACY_PRIMARY_CODE,
              options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(cwd)))
    q.status(raw,"Done",{"Failed":75})
    require(not (cwd/"primary-started").exists() and not (q.root/"executions.txt").exists(),
            "retired protected token authorized raw child")
    scan(q)


def fixture_entry_scope():
    import resource_runtime as rt
    root=rt.H.parent
    require(not rt.INSTALLED and root.parent==Path("/tmp").resolve() and root.name.startswith("pqenv-")
            and rt.H==root/"home" and rt.S==rt.H/".local/state", "not a private protected fixture HOME")
    POC["fixture_root"](root)
    require(D["read_private"](root/"fixture-protected-v4",64)==b"protected-v4\n",
            "private protected fixture marker missing")
    return rt,root


def observation_fault_entry(ident):
    """Actual observers receive a previously authenticated snapshot after custody loss."""
    import contextlib,io,re
    from unittest.mock import patch
    rt,root=fixture_entry_scope()
    require(re.fullmatch(r"(?:0|[1-9][0-9]{0,19})",ident) is not None,"invalid owned task identity")
    os.umask(0o077)
    rt.activate_protected_fixture_observer()
    from resource_payload_fixture import ProtectedSourceTransport
    require(type(rt.SOURCE_DELIVERY) is ProtectedSourceTransport and rt.SOURCE_DELIVERY.endpoint.root==root,
            "owned protected fixture transport unavailable")
    rt.SOURCE_DELIVERY.endpoint.verify()
    snapshot=rt.state();row=snapshot["tasks"].get(ident)
    require(type(row) is dict and type(row.get("id")) is int and str(row["id"])==ident
            and row.get("_protected_delivery") and row.get("label")==NATIVE_LABEL,
            "owned protected fixture task unavailable")
    telemetry=runpy.run_path(str(REPO/"resource-telemetry"))
    status=runpy.run_path(str(REPO/"resource-status"))
    root=rt.S/"resource-telemetry"
    with telemetry["connect"](root) as db:
        telemetry["collect"](db,snapshot,{},(100000000000,16000000000,1,0,1,1),time.time(),rt.S)
        before=db.execute("SELECT * FROM jobs ORDER BY key").fetchall()
        host_before=db.execute("SELECT * FROM host ORDER BY ts").fetchall()
    key=rt.H.parent/"vault/mock-key1";saved=key.read_bytes();key.unlink()
    original=sys.argv
    try:
        capture=io.StringIO()
        with patch.object(rt,"state",return_value=snapshot),contextlib.redirect_stdout(capture):
            sys.argv=[str(REPO/"resource-status"),"--json"]
            require(status["main"]()==1,"stale protected status incorrectly succeeded")
        document=json.loads(capture.getvalue())
        require(document["recovery"]["queue_observation"]=="unavailable","stale protected status not unavailable")
        with telemetry["connect"](root) as db:
            try:telemetry["collect"](db,snapshot,{},(100000000000,16000000000,1,0,1,1),time.time(),rt.S)
            except rt.Deferred:pass
            else:raise RuntimeError("stale protected telemetry unexpectedly committed")
            require(db.execute("SELECT * FROM jobs ORDER BY key").fetchall()==before
                    and db.execute("SELECT * FROM host ORDER BY ts").fetchall()==host_before,
                    "failed protected telemetry changed existing jobs/host")
    finally:
        sys.argv=original
        private_file(key,saved)
    print("protected observation fixed unavailable; existing telemetry unchanged")


def marker_and_observer(q):
    setup(q);worker=legacy_wrappers(q)
    ident=generic(q,request=REQUEST);row=q.status(ident,"Stashed")
    fault=subprocess.run([PYTHON,"-B",str(HERE),"--observation-fault",ident],cwd=q.root,env=q.env,
                        capture_output=True,timeout=25)
    D["absent_metadata"](fault.stdout+fault.stderr,CANARIES)
    require(fault.returncode==0,"post-snapshot custody fault not held")
    marker=q.root/"fixture-protected-v4";saved=marker.read_bytes();marker.unlink()
    status=subprocess.run([PYTHON,"-B",str(REPO/"resource-status"),"--json"],cwd=q.root,env=q.env,
                 capture_output=True,timeout=20)
    D["absent_metadata"](status.stdout+status.stderr,CANARIES)
    require(status.returncode==1 and json.loads(status.stdout)["recovery"]["queue_observation"]=="unavailable",
            "lost activation marker fell back to raw status")
    cwd=q.root/"legacy-work";cwd.mkdir(mode=0o700)
    legacy_guard_preflight(q,cwd)
    raw=q.add(str(worker),"heavy-run","--token",secrets.token_hex(16),"--min-free-gib",str(LEGACY_PHYSICAL_FLOOR_GIB),"--",PYTHON,"-B","-c",LEGACY_PRIMARY_CODE,
              options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(cwd)))
    q.status(raw,"Done",{"Failed":75})
    require(not (cwd/"primary-started").exists(),"lost activation marker allowed raw worker")
    private_file(marker,saved)
    require(generic(q,request=REQUEST)==ident and q.tasks()[ident]==row,"restored activation changed protected row")
    scan(q)



def standalone_guard_entry():
    rt,root=fixture_entry_scope()
    from unittest.mock import patch
    import resource_recovery as recovery
    require(rt.SOURCE_DELIVERY is None,"standalone boundary unexpectedly active")
    token="a7"*16
    lease=rt.S/("resource-v2-"+token+"-lease.json")
    private_file(lease,b"{}")
    original=lease.read_bytes()
    # Exercise the standalone guard before inspection activates the observer.
    old=sys.argv
    try:
        sys.argv=[str(REPO/"resource-parallel"),"--alongside","1","--created-at","fixture","--memory-mib","128",
                  "--disk-mib","128","--reason","harmless fixture","check"]
        with patch.object(rt.subprocess,"run",side_effect=AssertionError("must not reach raw Guard")):
            require(runpy.run_path(str(REPO/"resource-parallel"))["main"]()==75,
                    "standalone source parallel fell back")
    finally:sys.argv=old
    check_output=subprocess.check_output
    def process_probe_only(argv,**kwargs):
        # Recovery reads the process table through the same subprocess module.
        require(tuple(argv[:2])==("/bin/ps","-axo"),"unexpected native client")
        return check_output(argv,**kwargs)
    with patch.object(rt.subprocess,"check_output",side_effect=process_probe_only):
        try:rt.state()
        except rt.Deferred:pass
        else:raise RuntimeError("standalone protected state fell back")
        require(recovery.inspect(token)["reason"]=="launch_identity_uncertain",
                "standalone recovery did not inspect the owned fixture")
        require(rt.SOURCE_DELIVERY.endpoint.root==root,"wrong protected observer")
    require(lease.read_bytes()==original,"read-only recovery altered fixture lease")
    lease.unlink()


def standalone_boundaries(q):
    setup(q)
    before=q.tasks()
    actual=subprocess.run([PYTHON,"-B",str(HERE),"--standalone-guard"],cwd=q.root,env=q.env,
                         capture_output=True,timeout=15)
    require(actual.returncode==0 and q.tasks()==before,"standalone fixture guard did not hold")
    # Intentionally different OWNED, nonfixture HOME. No test ever selects
    # the real user's home/telemetry database as a negative case.
    other=q.root/"not-fixture-home";other.mkdir(mode=0o700)
    (other/".local/state").mkdir(mode=0o700,parents=True)
    before=set(p.relative_to(other) for p in other.rglob("*"))
    env={**q.env,"HOME":str(other)}
    denied=subprocess.run([PYTHON,"-B",str(HERE),"--observation-fault","1"],cwd=other,env=env,
                          capture_output=True,timeout=15)
    require(denied.returncode==75 and set(p.relative_to(other) for p in other.rglob("*"))==before
            and not (other/".local/state/resource-telemetry").exists(),"nonfixture observation entered state/DB")
    scan(q)


def diag_residue(q):
    setup(q)
    ident=generic(q,diagnostics=True);token,result=terminal(q,ident)
    q.cli("remove",ident)
    require(not q.tasks() and (q.root/"diagnostics"/(token+".diagnostic-index")).exists(),
            "fixture diagnostic evidence unavailable")
    state=q.root/"home/.local/state"
    for name in ("resource-payload-delivery-identity.json","resource-payload-token-"+token+".json"):
        (state/name).unlink()
    for path in (q.root/"envelopes").iterdir():
        require(path.is_file() and not path.is_symlink(),"unexpected owned history path")
        path.unlink()
    def unavailable():
        rc=subprocess.run([PYTHON,"-B",str(REPO/"resource-status"),"--json"],cwd=q.root,env=q.env,
                          capture_output=True,timeout=15)
        D["absent_metadata"](rc.stdout+rc.stderr,CANARIES)
        require(rc.returncode==1 and json.loads(rc.stdout)["recovery"]["queue_observation"]=="unavailable",
                "diagnostic-only residue treated as raw queue")
    unavailable()
    (q.root/"fixture-protected-v4").unlink()
    unavailable()
    require(not q.tasks(),"diagnostic-only residue changed native queue")
    scan(q)



def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    p.add_argument("--only-special",action="store_true",help="Run existing exact local mock Codex/SDK/legacy-primary route fixtures only.")
    a=p.parse_args()
    scenarios=(("direct",direct),("parked rotation",parked),("legacy collision",legacy_collision),("lost add",lambda q:lost(q,"add")),
               ("lost enqueue",lambda q:lost(q,"enqueue")),("pre-release intent recovery",recover_pre_release),("historical capacity overflow",recover_capacity_overflow),("lost direct enqueue",lambda q:lost(q,"direct")),
               ("readonly",readonly),("deploy success",lambda q:deploy(q,"success")),
               ("deploy failure",lambda q:deploy(q,"failure")),("deploy drift",lambda q:deploy(q,"drift")),
               ("parallel success",parallel),("parallel primary ending",lambda q:parallel(q,True)),
               ("parallel ancestor overlap",lambda q:parallel(q,same_repo=True)),
               ("raw/native token collision",collisions),("identity continuity loss",identity_loss),("source raw guard",raw_guard),
               ("diagnostic partial",lambda q:diagnostic_fault(q,"partial")),("diagnostic key loss",lambda q:diagnostic_fault(q,"key")),
               ("partial invocation",lambda q:interrupted(q,"invoke")),("claim crash",lambda q:interrupted(q,"claim")),("unavailable native lookup",lambda q:interrupted(q,"lookup")),("nonref deploy",nonref_deploy),
               ("historical raw token reuse",historical_token_reuse),("marker and observer custody loss",marker_and_observer),
               ("standalone fixture boundaries",standalone_boundaries),("diagnostic residue only",diag_residue))
    if a.only_special:
        wanted={"readonly","deploy success","deploy failure","deploy drift","parallel success","parallel primary ending","parallel ancestor overlap"}
        scenarios=tuple((name,scenario) for name,scenario in scenarios if name in wanted)
        require({name for name,_ in scenarios}==wanted,"special fixture coverage mismatch")
    for name,scenario in scenarios:
        with POC["queue"](POC["executable"](a.pueue),POC["executable"](a.pueued)) as q:scenario(q)
        print("Genuine protected native PASS: "+name,flush=True)


if __name__=="__main__":
    try:
        if sys.argv[1:] in (["--legacy-register"],["--legacy-register-denied"]):legacy_register(sys.argv[1]=="--legacy-register-denied")
        elif len(sys.argv)==3 and sys.argv[1]=="--observation-fault":observation_fault_entry(sys.argv[2])
        elif sys.argv[1:]==["--standalone-guard"]:standalone_guard_entry()
        else:main()
    except Exception as err:
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"genuine protected native held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
