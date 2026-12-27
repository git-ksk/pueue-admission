#!/usr/bin/env python3
"""Single source-only protected output/status/telemetry acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import time
import traceback

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
from resource_payload_fixture import Binding,BoundAttempt,decode_context,IsolatedKeyProvider,PayloadUnavailable,SourceFixture
from resource_payload_diagnostics import DiagnosticVault,PREFIX
P=runpy.run_path(str(HERE.with_name("native-pueue-envelope-park-lane.py")))
D=P["D"];POC=P["POC"];require,private_file=P["require"],P["private_file"]
PYTHON=P["PYTHON"];GEN_ARGS=P["GEN_ARGS"];GEN_ENV=P["GEN_ENV"];GEN_CWD=P["GEN_CWD"];GEN_LABEL=P["GEN_LABEL"]
REQ=P["REQUEST_ID"]+"-diagnostics"
UNSET="SEALED_UNSET_ENV_CANARY"
CANARIES=(*P["GEN_CANARIES"],REQ.encode(),UNSET.encode())
STREAM_CANARIES={s:POC[s.upper()] for s in ("stdout","stderr")}


def submit(q,parked=False):
    args=[PYTHON,"-B",str(REPO/"resource-submit"),"unit" if parked else "build",
          "--fixture-opaque","--label",GEN_LABEL,"--disk-mib",str(P["DISK"]),"--min-free-gib",str(P["FLOOR"]),
          *(["--request-id",REQ] if parked else []),"--",PYTHON,"-B",str(POC["HERE"]),
          "--payload-diagnostics",*map(os.fsdecode,GEN_ARGS)]
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in GEN_ENV.items()},"FIXTURE_UNSET_CANARY":UNSET}
    res=subprocess.run(args,cwd=q.root/GEN_CWD,env=env,capture_output=True,timeout=20)
    D["absent_metadata"](res.stdout+res.stderr,CANARIES)
    require(res.returncode==0,"diagnostic fixture registration failed")
    ident=res.stdout.strip().decode()
    if parked:
        require(P["invoke"](q,"--tick")==ident,"diagnostic keyed release failed")
    return ident


def observe_main(ident):
    # Both real observation implementations see the authenticated in-memory
    # projection and private manager state, never the live daemon.
    import resource_runtime as rt,resource_admission as ad
    os.umask(0o077)
    fixture=SourceFixture(rt,ad)
    snapshot=rt.state();row=snapshot["tasks"][ident]
    status=runpy.run_path(str(REPO/"resource-status"))
    payload=status["payload_observation"](snapshot,ident)
    document=status["observe"](snapshot,time.time())
    telemetry=runpy.run_path(str(REPO/"resource-telemetry"))
    root=rt.S/"resource-telemetry"
    with telemetry["connect"](root) as c:
        telemetry["collect"](c,snapshot,{},(100000000000,16000000000,1,0,1,1),time.time(),rt.S)
        entries=c.execute("SELECT task_id,repo_hash,command_hash FROM jobs").fetchall()
        require(len(entries)==1 and entries[0][0]==ident,"telemetry observation dropped opaque job")
        words=shlex.split(row["command"]);cmd=words[words.index("--")+1:]
        require(entries[0][1:]==fixture.telemetry_digests(row,cmd)
                and entries[0][1]!=hashlib.sha256(row["path"].encode()).hexdigest(),"unkeyed raw telemetry digest")
    report=telemetry["report"](root)
    print(json.dumps({"status":document,"payload":payload,"telemetry":report}),flush=True)


def observe(q,ident,expected):
    r=subprocess.run([PYTHON,"-B",str(HERE),"--observe",ident],cwd=q.root,env=q.env,
                     capture_output=True,timeout=15)
    D["absent_metadata"](r.stdout+r.stderr,CANARIES)
    require(r.returncode==0,"protected observation failed")
    data=json.loads(r.stdout)
    require(data["payload"]["payload_state"]=="EXIT_OBSERVED"
            and data["payload"]["payload_exit_code"]==expected,"status lost actual payload outcome")


def access(q,ident,case):
    row=q.tasks()[ident];token=P["task_token"](row)
    root=q.root/"diagnostics"
    boundrec=json.loads((q.root/"envelopes"/(token+".bound")).read_text())
    bound=BoundAttempt(Binding(**boundrec["native"]),decode_context(boundrec["context"]))
    observation=json.loads((q.root/"envelopes"/(token+".attempt-observed")).read_text())
    attempt=(observation["native_enqueued_at"],observation["native_start"])
    fixture=SourceFixture.__new__(SourceFixture)
    provider=IsolatedKeyProvider(fixture._private,q.root/"vault"/"test-key",q.root/"envelopes")
    vault=DiagnosticVault(root,provider,bound,attempt)
    permit=root/(token+".read-permit")
    def refused(now=None):
        try:vault.fixture_read(fixture._private,permit,now=now)
        except PayloadUnavailable:return
        raise RuntimeError("diagnostic access not held")
    refused()
    now=time.time()
    private_file(permit,json.dumps({"schema":1,"authority":"isolated-owner-read-v1",
                 "identity":vault.identity,"expires":now+60}).encode())
    if case in ("publish-fault","prepare-fail","key-change"):
        require((root/(token+".diagnostic-stdout")).is_file()==(case=="publish-fault")
                and not (root/(token+".diagnostic-index")).exists(),"unavailable output index incorrectly complete")
        refused();permit.unlink()
        return
    records=vault.fixture_read(fixture._private,permit,now=now)
    for stream,record in records.items():
        expected=STREAM_CANARIES[stream]+b"\0\xff"
        fill=b"o" if stream=="stdout" else b"e"
        require(record["prefix"]==expected+fill*(PREFIX-len(expected))
                and record["observed_bytes"]==PREFIX+12*65536 and record["status"]=="truncated",
                "bounded prefix or stream drain mismatch")
    # Same exact output remains inaccessible without an active explicit
    # owner-prepared permit, correct attempt and exact ciphertext/key.
    refused(now=now+60)
    saved=permit.read_bytes()
    bad=json.loads(saved);bad["identity"]["task"]="999"
    permit.write_text(json.dumps(bad));refused(now=now)
    permit.write_bytes(saved)
    invalid_expiry=json.loads(saved);invalid_expiry["expires"]=now+3600
    permit.write_text(json.dumps(invalid_expiry));refused(now=now);permit.write_bytes(saved)
    permit.chmod(0o644);refused(now=now);permit.chmod(0o600)
    keypath=q.root/"vault"/"test-key";key=keypath.read_bytes();keypath.unlink()
    refused(now=now);private_file(keypath,key)
    path=root/(token+".diagnostic-stderr");cipher=path.read_bytes()
    path.write_bytes(cipher[:-1]+bytes([cipher[-1]^1]));refused(now=now);path.write_bytes(cipher)
    other=root/(token+".diagnostic-stdout")
    path.write_bytes(other.read_bytes());refused(now=now);path.write_bytes(cipher)
    index=root/(token+".diagnostic-index");index_original=index.read_bytes()
    index.write_bytes(index_original[:-1]+bytes([index_original[-1]^1]))
    refused(now=now);index.write_bytes(index_original)
    require(vault.fixture_read(fixture._private,permit,now=now)==records,"restored fixture read mismatch")
    permit.unlink()
    refused(now=now)


def valid_process_identity(pid,birth):
    return type(pid) is int and pid>1 and type(birth) is str and bool(birth.strip())


def process_sample():
    import resource_runtime as runtime
    try:
        rows=runtime.proc_table()
        return rows if isinstance(rows,dict) and os.getpid() in rows else None
    except (runtime.Deferred,OSError,ValueError,subprocess.SubprocessError):
        return None


def process_matches(row,birth):
    return (isinstance(row,(tuple,list)) and len(row)>3 and type(row[2]) is str
            and bool(row[2].strip()) and type(row[3]) is str and bool(row[3].strip())
            and row[2]==birth and not row[3].startswith("Z"))


def child_ended(pid,birth):
    require(valid_process_identity(pid,birth),"owned process identity unavailable")
    rows=process_sample()
    if rows is None:return None
    row=rows.get(pid)
    if row is None:return True
    if (not isinstance(row,(tuple,list)) or len(row)<=3 or type(row[2]) is not str
            or not row[2].strip() or type(row[3]) is not str or not row[3].strip()):
        return None
    return True if row[2]!=birth or row[3].startswith("Z") else None


def scenario(q,case):
    P["setup"](q)
    if case=="publish-fault":private_file(q.root/"fixture-diagnostics-fail-publish",b"fail\n")
    if case in ("prepare-fail","prepare-signal","prepare-fence"):
        private_file(q.root/("fixture-diagnostics-"+case),b"hold\n")
    if case in ("cancel","key-change"):private_file(q.root/"fixture-diagnostic-wait",b"wait\n")
    ident=submit(q,parked=(case=="keyed"))
    if case in ("prepare-signal","prepare-fence"):
        row=q.status(ident,"Done",{"Failed":75});token=P["task_token"](row)
        state=q.root/"home/.local/state/resource-outcomes"
        launch=state/(token+"-launch.json");exit_file=state/(token+"-exit.json")
        require(launch.is_file() and not exit_file.exists() and not (q.root/"executions.txt").exists()
                and not list((q.root/"diagnostics").iterdir()),"preparation fence allowed payload or diagnostics")
        original=launch.read_bytes()
        claim=q.root/"envelopes"/(token+".claimed")
        claim_before=claim.read_bytes() if claim.exists() else None
        require(case!="prepare-signal" or claim_before is None,"prepare signal crossed claim")
        D["scan"](q,CANARIES)
        (q.root/("fixture-diagnostics-"+case)).unlink()
        if case=="prepare-fence":
            (q.root/"home/.local/state/resource-fixture-diagnostics-emergency.json").unlink()
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        require(launch.read_bytes()==original and not exit_file.exists() and not (q.root/"executions.txt").exists()
                and (claim.read_bytes() if claim.exists() else None)==claim_before,
                "prepare fence replay mutated evidence")
    elif case=="cancel":
        row=q.status(ident,"Running");token=P["task_token"](row)
        POC["wait_for"](lambda:True if (q.root/"fixture-diagnostic-output-drained").exists() else None,
                         "payload output not drained")
        state_root=q.root/"home/.local/state"
        root=state_root/"resource-outcomes";exit_file=root/(token+"-exit.json");launch=root/(token+"-launch.json")
        lease=state_root/("resource-v2-"+token+"-lease.json")
        def running():
            if not lease.exists():return None
            value=json.loads(lease.read_text())
            return value if value.get("phase")=="running" else None
        owned=POC["wait_for"](running,"diagnostic child lease unavailable")
        identities=((owned["pgid"],owned["leader_birth"]),(owned["supervisor"],owned["supervisor_birth"]))
        rows=process_sample()
        require(rows is not None and all(valid_process_identity(pid,birth)
                and process_matches(rows.get(pid),birth) for pid,birth in identities),
                "exact pre-cancel owned process identity unavailable")
        require(launch.is_file() and (q.root/"envelopes"/(token+".claimed")).exists(),
                "launched task missing durable claim/launch")
        q.cli("kill",ident);q.status(ident,"Done")
        (q.root/"fixture-diagnostic-wait").unlink()
        POC["wait_for"](lambda:child_ended(owned["pgid"],owned["leader_birth"]),
                         "owned diagnostic child still observed")
        POC["wait_for"](lambda:child_ended(owned["supervisor"],owned["supervisor_birth"]),
                         "owned diagnostic supervisor still observed")
        require(launch.is_file() and (q.root/"envelopes"/(token+".claimed")).exists()
                and (exit_file.exists() or lease.exists()),"cancelled launch lost outcome/fence")
        original=exit_file.read_bytes() if exit_file.exists() else None
        original_launch=launch.read_bytes()
        D["scan"](q,CANARIES)
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        require((q.root/"executions.txt").read_bytes()==b"executed\n"
                and launch.read_bytes()==original_launch and (exit_file.read_bytes() if exit_file.exists() else None)==original,
                "cancelled diagnostic attempt replayed or changed result")
    else:
        if case=="key-change":
            POC["wait_for"](lambda:True if (q.root/"fixture-diagnostic-output-drained").exists() else None,
                             "output drain marker absent")
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            keypath=q.root/"vault"/"test-key";old=keypath.read_bytes()
            keypath.write_bytes(AESGCM.generate_key(bit_length=256))
            (q.root/"fixture-diagnostic-wait").unlink()
        row=q.status(ident,"Done","Success");token=P["task_token"](row)
        if case=="key-change":
            require(not list((q.root/"diagnostics").iterdir()),"replacement key encrypted diagnostic output")
            keypath.write_bytes(old)
        require((q.root/"executions.txt").read_bytes()==b"executed\n","diagnostic execution count mismatch")
        proof=P["done"](q,ident,row["created_at"])
        access(q,ident,case)
        observe(q,ident,0)
        D["scan"](q,CANARIES)
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        state=q.root/"home/.local/state/resource-outcomes"
        require(json.loads((state/(token+"-exit.json")).read_text())==proof
                and (q.root/"executions.txt").read_bytes()==b"executed\n",
                "diagnostic replay changed result or count")
    D["scan"](q,CANARIES)
    q.stop()
    D["scan"](q,CANARIES)
    print("Bounded diagnostics fixture PASS: "+case,flush=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue",required=True);parser.add_argument("--pueued",required=True)
    args=parser.parse_args()
    for case in ("direct","keyed","publish-fault","prepare-fail","key-change","prepare-signal","prepare-fence","cancel"):
        with POC["queue"](POC["executable"](args.pueue),POC["executable"](args.pueued)) as q:
            scenario(q,case)


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1]=="--observe":
            observe_main(sys.argv[2]);sys.exit(0)
        main()
    except Exception as err:
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"isolated diagnostics held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
