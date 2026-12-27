#!/usr/bin/env python3
"""Native explicit diagnostic export/expiry proof; no actual user data or home."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import stat
import subprocess
import sys
import time
import traceback

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
H=runpy.run_path(str(HERE.with_name("native-pueue-protected-delivery.py")))
Q=H["POC"];PYTHON=H["PYTHON"];require=H["require"];private_file=H["private_file"]
from resource_output import MAX_TTL,PREFIX,STREAMS,CHANNELS

def enable(q,small=False):
    (q.root/"output-control").mkdir(mode=0o700)
    (q.root/"output-exports").mkdir(mode=0o700)
    private_file(q.root/"fixture-output-v5",b"output-v5-small\n" if small else b"output-v5\n")

def source_service():
    rt,root=H["fixture_entry_scope"]()
    rt.activate_protected_fixture_observer()
    from resource_payload_fixture import ProtectedSourceTransport
    require(type(rt.SOURCE_DELIVERY) is ProtectedSourceTransport and rt.SOURCE_DELIVERY.endpoint.root==root,
            "not an owned source output fixture")
    rt.SOURCE_DELIVERY.endpoint.verify()
    return rt.SOURCE_DELIVERY.output_service()

def fixture_entry(args):
    from unittest.mock import patch
    service=source_service()
    action,task,enqueued,started,stream,name,grant,mode=args
    attempt=(enqueued,started)
    if mode in ("export-fault","export-crash-before-link","export-crash-after-link"):
        link=os.link
        def fault(src,dst,*a,**kw):
            if str(dst)==name:
                if mode=="export-crash-before-link":os._exit(75)
                if mode=="export-crash-after-link":
                    link(src,dst,*a,**kw);os._exit(75)
                raise OSError("synthetic atomic destination publication failure")
            return link(src,dst,*a,**kw)
        with patch.object(os,"link",fault):
            service.execute(task,attempt,action,stream,name,grant)
        raise RuntimeError("injected export failure not held")
    if mode in ("policy-revoke-export","policy-revoke-prune"):
        publish=service.control.publish
        def revoke(lane,fd,basename,value):
            publish(lane,fd,basename,value)
            if basename.endswith(".export-file" if mode=="policy-revoke-export" else ".prune-intent"):
                (service.delivery.endpoint.root/"fixture-output-v5").unlink()
        with patch.object(service.control,"publish",revoke):
            service.execute(task,attempt,action,stream,name,grant)
        raise RuntimeError("withdrawn policy action not held")
    if mode=="prune-fault":
        unlink=os.unlink
        def fault(path,*a,**kw):
            if str(path).endswith(".diagnostic-stderr"):raise OSError("synthetic unlink failure")
            return unlink(path,*a,**kw)
        with patch.object(os,"unlink",fault):
            service.execute(task,attempt,action,stream,name,grant)
        raise RuntimeError("injected prune failure not held")
    if mode not in ("grant","wrong-owner"):raise RuntimeError("unknown fixture operation")
    ctl=service.control
    with ctl.locked() as fd:
        lane=service.delivery.lane()
        now=ctl.now(lane,fd)
        req=service.request(task,attempt,action,stream,name)
        if mode=="wrong-owner":
            req={**req,"scope":{**req["scope"],"owner":req["scope"]["owner"]+1}}
        ctl.publish(lane,fd,grant+".grant",{"request":req,"issued":now,"expires":now+60,"grant":grant})

def call(q,args,expected=0,fixture=False,env=None,cwd=None,state=None):
    path=HERE if fixture else REPO/"resource-output"
    command=[PYTHON,"-B",str(path),*(["--fixture"] if fixture else []),*args]
    response=subprocess.run(command,cwd=q.root if cwd is None else cwd,env=q.env if env is None else env,
                            capture_output=True,timeout=20)
    H["D"]["absent_metadata"](response.stdout+response.stderr,H["CANARIES"])
    require(response.returncode==expected,"protected output CLI result mismatch")
    if not fixture:
        require(json.loads(response.stdout)=={"state":"HOLD" if expected else (state or ("PRUNED" if args[0]=="prune" else "EXPORTED"))}
                and not response.stderr,"output CLI did not return fixed structured state")

def pair(q,ident):
    done=q.tasks()[ident]["status"]["Done"]
    return done["enqueued_at"],done["start"]

def grant(q,ident,action="read",stream="stdout",name="approved.bin",mode="grant",attempt=None,expected=0):
    enq,start=pair(q,ident) if attempt is None else attempt
    value=secrets.token_hex(16)
    call(q,[action,ident,enq,start,stream,name,value,mode],expected,fixture=True)
    return value,(enq,start)

def use(q,ident,authorization,attempt,action="read",stream="stdout",name="approved.bin",expected=0,**kw):
    enq,start=attempt
    args=[action,"--task",ident,"--enqueued",enq,"--started",start,"--authorization",authorization,
          "--stream",stream,"--destination",name]
    call(q,args,expected,**kw)

def data(q,filename,stream):
    path=q.root/"output-exports"/filename
    info=path.lstat()
    expected=Q[stream.upper()]+b"\0\xff"
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1
            and path.read_bytes()==expected+(b"o" if stream=="stdout" else b"e")*(PREFIX-len(expected)),
            "explicit binary export mismatch")
    path.unlink()

def finish(q,ident,kind="unit"):
    token,exit=H["terminal"](q,ident,0,kind)
    return token,exit

def next_output(q):
    # Generic child writes one exclusive completion marker per run. Only
    # after its terminal receipt, remove the exact owned fixture marker.
    marker=q.root/"fixture-diagnostic-output-drained"
    st=marker.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
            and marker.read_bytes()==b"drained\n","prior synthetic output completion proof unavailable")
    marker.unlink()

def reconcile(q,ident,value,a,state,name="approved.bin"):
    use(q,ident,value,a,action="reconcile",name=name,state=state)

def evidence(q,token):
    state=q.root/"home/.local/state"
    paths=(state/"resource-outcomes"/(token+"-launch.json"),state/"resource-outcomes"/(token+"-exit.json"),
           state/"resource-waiting"/(token+".json"),q.root/"envelopes"/(token+".claimed"))
    return [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]

def do_read(q,ident,name,stream):
    value,attempt=grant(q,ident,stream=stream,name=name)
    use(q,ident,value,attempt,stream=stream,name=name)
    data(q,name,stream)
    use(q,ident,value,attempt,stream=stream,name=name,expected=75)
    require(not (q.root/"output-exports"/name).exists(),"replayed access grant exported again")

def direct(q):
    provider,scope,_=H["setup"](q);enable(q)
    ident=H["generic"](q,diagnostics=True);token,_=finish(q,ident)
    recorded=evidence(q,token)
    do_read(q,ident,"stdout.bin","stdout")
    do_read(q,ident,"stderr.bin","stderr")
    # Signed owner mismatch, explicit wrong stream or destination; no file.
    value,a=grant(q,ident,mode="wrong-owner");use(q,ident,value,a,expected=75)
    value,a=grant(q,ident);use(q,ident,value,a,stream="stderr",expected=75)
    use(q,ident,value,(a[1],a[0]),expected=75)
    use(q,ident,value,a,name="../bad",expected=75)
    # Existing owner-private destination never overwritten, including symlink.
    dst=q.root/"output-exports/approved.bin";target=q.root/"output-exports/protected.bin"
    private_file(target,b"unchanged\n");dst.symlink_to(target)
    use(q,ident,value,a,expected=75)
    require(dst.is_symlink() and target.read_bytes()==b"unchanged\n","export overwrote existing destination")
    dst.unlink();target.unlink()
    for fault in ("export-fault","export-crash-before-link","export-crash-after-link"):
        value,a=grant(q,ident)
        call(q,["read",ident,*a,"stdout","approved.bin",value,fault],75,fixture=True)
        tmp=q.root/"output-exports"/(".export-"+value+".pending")
        final=q.root/"output-exports/approved.bin"
        require(tmp.exists() and stat.S_IMODE(tmp.lstat().st_mode)==0o600
                and (q.root/"output-control"/(value+".export-file")).exists()
                and final.exists()==(fault=="export-crash-after-link"),"missing crash-contained export proof")
        retry,_=grant(q,ident)
        use(q,ident,retry,a,expected=75)
        use(q,ident,value,a,action="reconcile",stream="stderr",expected=75)
        reconcile(q,ident,value,a,"PRESERVED" if final.exists() else "ABORTED")
        require(not tmp.exists(),"owned pending export was not reconciled")
        if final.exists():data(q,"approved.bin","stdout")
        require(not list((q.root/"output-exports").iterdir()),"explicit reconciliation left unexpected output")
        use(q,ident,value,a,expected=75)
    policy=q.root/"fixture-output-v5";saved_policy=policy.read_bytes()
    value,a=grant(q,ident)
    call(q,["read",ident,*a,"stdout","approved.bin",value,"policy-revoke-export"],75,fixture=True)
    tmp=q.root/"output-exports"/(".export-"+value+".pending")
    require(tmp.exists() and tmp.stat().st_size==0 and not policy.exists(),"policy withdrawal exposed pending plaintext")
    private_file(policy,saved_policy);reconcile(q,ident,value,a,"ABORTED")
    # Busy reader/pruner lock stays held; no output on contention.
    value,a=grant(q,ident)
    fd=os.open(q.root/"output-control/access.lock",os.O_RDWR|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        use(q,ident,value,a,expected=75)
    finally:os.close(fd)
    use(q,ident,value,a);data(q,"approved.bin","stdout")
    idx=q.root/"diagnostics"/(token+".diagnostic-index");saved=idx.read_bytes()
    # Authenticated index corruption and hardlink/symlink are not readable.
    value,a=grant(q,ident)
    idx.write_bytes(saved[:-1]+bytes([saved[-1]^1]));use(q,ident,value,a,expected=75);idx.write_bytes(saved)
    alias=q.root/"index-alias";os.link(idx,alias);use(q,ident,value,a,expected=75);alias.unlink()
    idx.unlink();private_file(alias,saved);idx.symlink_to(alias);use(q,ident,value,a,expected=75);idx.unlink();private_file(idx,saved);alias.unlink()
    out=q.root/"diagnostics"/(token+".diagnostic-stdout");err=q.root/"diagnostics"/(token+".diagnostic-stderr")
    first,second=out.read_bytes(),err.read_bytes();out.write_bytes(second);err.write_bytes(first)
    use(q,ident,value,a,expected=75);out.write_bytes(first);err.write_bytes(second)
    key=q.root/"vault/mock-key1";saved_key=key.read_bytes();key.unlink()
    use(q,ident,value,a,expected=75);private_file(key,saved_key)
    # Receipt mismatch and original restoration are distinct from replay.
    result=q.root/"home/.local/state/resource-outcomes"/(token+"-exit.json")
    original=result.read_bytes()
    wrong=json.loads(original);wrong["native_start"]=a[0] if a[0]!=a[1] else "2000-01-01T00:00:00Z"
    result.write_text(json.dumps(wrong));use(q,ident,value,a,expected=75);result.write_bytes(original)
    use(q,ident,value,a);data(q,"approved.bin","stdout")
    # Nonfixture HOME never enters actual queue, custody or output store.
    other=q.root/"other-home";other.mkdir(mode=0o700)
    use(q,ident,value,a,expected=75,env={**q.env,"HOME":str(other)},cwd=other)
    require(not list(other.iterdir()) and evidence(q,token)==recorded,"output access changed unrelated or job state")
    policy=q.root/"fixture-output-v5";mark=policy.read_bytes();policy.unlink()
    value,a=grant(q,ident,expected=75)
    use(q,ident,value,a,expected=75)
    # Missing control/export dirs cannot silently restore the old writer
    # while a v5 diagnostic record remains. Move owned dirs only, restore.
    for n in ("output-control","output-exports"):(q.root/n).rename(q.root/(n+"-held"))
    next_output(q)
    extra=H["generic"](q,diagnostics=True);extra_token,_=finish(q,extra)
    require(not (q.root/"diagnostics"/(extra_token+".diagnostic-index")).exists(),"lost output opt-in fell back to v4")
    for n in ("output-control","output-exports"):(q.root/(n+"-held")).rename(q.root/n)
    private_file(policy,mark)
    next_output(q)
    revoke=q.root/"fixture-output-revoke-on-publication";private_file(revoke,b"fault\n")
    late=H["generic"](q,diagnostics=True);late_token,_=finish(q,late)
    require(not policy.exists() and not (q.root/"diagnostics"/(late_token+".diagnostic-index")).exists(),
            "revoked capture publication succeeded")
    revoke.unlink();private_file(policy,mark)
    next_output(q)
    waiter=q.root/"fixture-diagnostic-wait";private_file(waiter,b"wait\n")
    live=H["generic"](q,diagnostics=True)
    running=q.status(live,"Running")["status"]["Running"]
    now_attempt=(running["enqueued_at"],running["start"])
    val,attempt=grant(q,live,attempt=now_attempt,expected=75)
    use(q,live,val,attempt,expected=75)
    waiter.unlink();finish(q,live)
    # The grant alone expires; the seven-day diagnostic remains available
    # with a fresh grant. No host clock modification.
    value,a=grant(q,ident)
    private_file(q.root/"fixture-output-clock",str(int(time.time())+90).encode())
    use(q,ident,value,a,expected=75)
    do_read(q,ident,"fresh-grant.bin","stdout")
    H["scan"](q)

def keyed(q):
    provider,scope,_=H["setup"](q);enable(q)
    ident=H["generic"](q,request=H["REQUEST"],diagnostics=True)
    row=q.status(ident,"Stashed")
    # No native terminal/attempt means no authorization or output.
    call(q,["read",ident,"2000-01-01T00:00:00Z","2000-01-01T00:00:00Z","stdout","never.bin",
                 secrets.token_hex(16),"grant"],75,fixture=True)
    provider.rotate(scope);H["P"]["restart"](q)
    require(H["tick"](q)==ident,"keyed output dispatch mismatch")
    token,_=finish(q,ident)
    do_read(q,ident,"old-generation.bin","stderr")
    next_output(q)
    new=H["generic"](q,request=H["P"]["ROTATED_REQUEST"],diagnostics=True)
    require(H["tick"](q)==new,"rotated output dispatch mismatch")
    next_token,_=finish(q,new)
    do_read(q,new,"new-generation.bin","stdout")
    require(token!=next_token,"rotated output token collision")
    H["scan"](q)

def parallel(q):
    H["setup"](q);enable(q)
    worker=H["legacy_wrappers"](q)
    legacy=q.root/"legacy-work";legacy.mkdir(mode=0o700)
    primary=q.add(str(worker),"heavy-run","--token",secrets.token_hex(16),"--min-free-gib","15","--",
                  PYTHON,"-B","-c",H["LEGACY_PRIMARY_CODE"],
                  options=("--group","heavy","--label","legacy-heavy-primary","--working-directory",str(legacy)))
    row=q.status(primary,"Running")
    lease=q.root/"home/.local/state/resource-heavy-lease.json"
    Q["wait_for"](lambda:True if (legacy/"primary-started").exists() and lease.exists()
                   and json.loads(lease.read_text())["phase"]=="running" else None,"raw primary not started")
    child=H["generic"](q,"parallel",flags=("--alongside",primary,"--memory-mib","128","--reason",H["REASON"]),
                       parallel=True,diagnostics=True)
    token,_=finish(q,child,"parallel")
    do_read(q,child,"parallel.bin","stdout")
    require(q.status(primary,"Running")["created_at"]==row["created_at"],"output reader touched primary")
    private_file(legacy/"primary-release",b"release\n");q.status(primary,"Done","Success")
    H["scan"](q)

def expiration(q,partial=False,revoke=False):
    H["setup"](q);enable(q)
    ident=H["generic"](q,diagnostics=True);token,_=finish(q,ident)
    old=evidence(q,token)
    a=pair(q,ident)
    value,_=grant(q,ident,action="prune",stream="",name="")
    use(q,ident,value,a,action="prune",stream="",name="",expected=75)
    clock=q.root/"fixture-output-clock";past=int(time.time())
    private_file(clock,str(past+MAX_TTL+100).encode())
    value,_=grant(q,ident)
    use(q,ident,value,a,expected=75)
    prune,_=grant(q,ident,action="prune",stream="",name="")
    clock.write_text(str(past))
    use(q,ident,prune,a,action="prune",stream="",name="",expected=75)
    clock.write_text(str(past+MAX_TTL+100))
    if revoke:
        policy=q.root/"fixture-output-v5";saved=policy.read_bytes()
        call(q,["prune",ident,*a,"","",prune,"policy-revoke-prune"],75,fixture=True)
        require(not policy.exists() and all((q.root/"diagnostics"/(token+".diagnostic-"+ch)).exists() for ch in CHANNELS)
                and (q.root/"output-control"/(token+".prune-intent")).exists(),"withdrawn retention pruned output")
        private_file(policy,saved)
        new,_=grant(q,ident,action="prune",stream="",name="")
        use(q,ident,new,a,action="prune",stream="",name="",expected=75)
    elif partial:
        call(q,["prune",ident,*a,"","",prune,"prune-fault"],75,fixture=True)
        require(not (q.root/"diagnostics"/(token+".diagnostic-stdout")).exists()
                and (q.root/"diagnostics"/(token+".diagnostic-index")).exists()
                and (q.root/"output-control"/(token+".prune-intent")).exists(),"partial prune did not fence")
        new,_=grant(q,ident,action="prune",stream="",name="")
        use(q,ident,new,a,action="prune",stream="",name="",expected=75)
    else:
        use(q,ident,prune,a,action="prune",stream="",name="")
        require(not any((q.root/"diagnostics"/(token+".diagnostic-"+s)).exists() for s in CHANNELS)
                and (q.root/"output-control"/(token+".pruned")).exists(),"exact expiry prune missing")
        use(q,ident,prune,a,action="prune",stream="",name="",expected=75)
    require(evidence(q,token)==old,"prune changed job/claim evidence")
    H["scan"](q)

def failure(q,mode):
    H["setup"](q);enable(q,small=mode=="budget")
    marker=q.root/"fixture-protected-diagnostic-partial"
    if mode=="partial":private_file(marker,b"fail\n")
    a=H["generic"](q,diagnostics=True);token,_=finish(q,a)
    if mode=="budget":
        records={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (q.root/"diagnostics").iterdir()}
        require(set(records)=={token+".diagnostic-"+ch for ch in CHANNELS},"first budget capture did not complete")
        do_read(q,a,"budget-first.bin","stdout")
        next_output(q)
        b=H["generic"](q,diagnostics=True);token,_=finish(q,b)
        require({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (q.root/"diagnostics").iterdir()}==records,
                "budget refusal evicted or altered first capture")
        a=b
    else:
        require((q.root/"diagnostics"/(token+".diagnostic-stdout")).exists()
                and not (q.root/"diagnostics"/(token+".diagnostic-stderr")).exists(),"partial capture not exercised")
    require(not (q.root/"diagnostics"/(token+".diagnostic-index")).exists(),"failed output unexpectedly indexed")
    value,attempt=grant(q,a)
    use(q,a,value,attempt,expected=75)
    H["scan"](q)

def legacy(q):
    H["setup"](q)
    ident=H["generic"](q,diagnostics=True);token,_=finish(q,ident)
    old={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (q.root/"diagnostics").iterdir()}
    enable(q)
    value,a=grant(q,ident,expected=75)
    use(q,ident,value,a,expected=75)
    next_output(q)
    newer=H["generic"](q,diagnostics=True);finish(q,newer)
    require({p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (q.root/"diagnostics").iterdir()}==old,
            "legacy output was migrated, deleted or implicitly adopted")
    H["scan"](q)

def main():
    p=argparse.ArgumentParser();p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True);a=p.parse_args()
    for name,fn in (("direct export and denied identities",direct),("keyed rotated generations",keyed),
                    ("parallel terminal export",parallel),("expired exact prune",expiration),
                    ("partial prune quarantine",lambda q:expiration(q,True)),("withdrawn retention policy HOLD",lambda q:expiration(q,revoke=True)),
                    ("capture partial hold",lambda q:failure(q,"partial")),("capture budget hold",lambda q:failure(q,"budget")),
                    ("historical v4 output retained",legacy)):
        with Q["queue"](Q["executable"](a.pueue),Q["executable"](a.pueued)) as q:fn(q)
        print("Protected output native PASS: "+name,flush=True)

if __name__=="__main__":
    try:
        if sys.argv[1:2]==["--fixture"]:fixture_entry(sys.argv[2:])
        else:main()
    except Exception as exc:
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(exc.__traceback__))
        print(f"protected output held ({type(exc).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
