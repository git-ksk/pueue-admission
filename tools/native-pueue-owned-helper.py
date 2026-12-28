#!/usr/bin/env python3
"""One real, private protected Pueue owned sidecar and restart-of-waiting case."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import time

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
sys.path.insert(0,str(REPO))
from resource_payload_fixture import FIXTURE_ENV, FIXTURE_LABEL, FIXTURE_CWD

HELPER_ARG=b"SEALED_SYNTHETIC_HELPER_ARG"
MAIN_ARG=b"SEALED_SYNTHETIC_MAIN_ARG"


def require(ok, message):
    if not ok:raise RuntimeError(message)


def actual(role,arg):
    expected=HELPER_ARG if role=="--helper-run" else MAIN_ARG
    require(os.fsencode(arg)==expected,"owned command argv mismatch")
    cwd=Path.cwd()
    require(cwd.name==FIXTURE_CWD+"-generic" and cwd.parent.parent==Path("/tmp").resolve()
            and cwd.parent.name.startswith("pqenv-"),"not isolated owned fixture")
    # D.setup uses the same venv and exact FIXTURE_ENV in its direct
    # reference spawn. Compare the complete effective environment, including
    # any Darwin/Python injection, and every explicitly supplied entry.
    reference=(cwd.parent/"fixture-env-reference").read_bytes()
    fingerprint=hashlib.sha256(b"\0".join(k+b"="+v for k,v in sorted(os.environb.items()))).hexdigest().encode("ascii")
    require(all(os.environb.get(k)==v for k,v in FIXTURE_ENV.items())
            and fingerprint==reference,"owned command env mismatch")
    if role=="--helper-run":
        signal.signal(signal.SIGTERM,signal.SIG_IGN)
        (cwd/"helper-ready").write_bytes(b"ready\n")
        sys.stdout.buffer.write(HELPER_ARG);sys.stdout.flush()
        sys.stderr.buffer.write(HELPER_ARG);sys.stderr.flush()
        deadline=time.monotonic()+25
        while time.monotonic()<deadline and cwd.is_dir():time.sleep(.05)
        return 3
    (cwd/"main-executions").open("ab").write(b"run\n")
    print(arg,flush=True)
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        if (cwd/"main-release").exists():return 0
        time.sleep(.05)
    return 75


def wait_for(fn, message, seconds=15):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        result=fn()
        if result:return result
        time.sleep(.1)
    raise RuntimeError(message)


def scenario(q,d):
    import resource_platform
    d["setup"](q)
    private=d["private_file"];python=d["PYTHON"]
    cwd=q.root/(FIXTURE_CWD+"-generic")
    marker=q.root/"home/.local/bin/resource-owned-helper"
    private(marker,(REPO/"resource-owned-helper").read_bytes());marker.chmod(0o700)
    private(q.root/"fixture-owned-helper-crash",b"crash-after-reap\n")
    manual=q.add("/usr/bin/true",options=("--stashed",));manual_row=q.status(manual,"Stashed")
    other=subprocess.Popen([python,"-B",str(HERE),"--unrelated"],cwd=cwd,env=FIXTURE_ENV,
                           start_new_session=True,stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in FIXTURE_ENV.items()}}
    command=["unit","--fixture-protected","--label",FIXTURE_LABEL+"-owned",
             "--request-id","owned-helper-stable-fixture","--disk-mib","128","--min-free-gib","15","--",
             str(marker),"--helper",python,"-B",str(HERE),"--helper-run",os.fsdecode(HELPER_ARG),"--",
             python,"-B",str(HERE),"--main-run",os.fsdecode(MAIN_ARG)]
    try:
        first=d["call"](q,command,cwd,env)
        original=q.status(first,"Stashed");token=d["native_token"](original)
        state=q.root/"home/.local/state"
        lease=state/("resource-v2-"+token+"-lease.json")
        outcome=state/"resource-outcomes"
        require(d["tick"](q)==first,"owned helper job did not dispatch")
        wait_for(lambda:(cwd/"helper-ready").exists() and (cwd/"main-executions").exists() and lease.exists(),
                 "owned main/helper readiness missing")
        start=json.loads((outcome/(token+"-helper-start.json")).read_text())
        rows=resource_platform.MacOSPlatform().process_rows()
        require(start["guardian_pid"]!=start["child_pid"] and rows[start["child_pid"]][1]==start["child_pid"]
                and rows[start["guardian_pid"]][1]==start["guardian_pid"],
                "fixture helper wasn't owned independent session")
        waiting=d["generic"](q,request="owned-helper-waited-fixture")
        waiting_row=q.status(waiting,"Stashed")
        require(d["tick"](q)=="" and q.status(waiting,"Stashed")==waiting_row,
                "conflicting waiter started early")
        (cwd/"main-release").touch()
        terminal=q.status(first,"Done",{"Failed":75})
        require(terminal["created_at"]==original["created_at"] and lease.exists(),"abrupt supervisor exit lost lease")
        exit_record=json.loads((outcome/(token+"-exit.json")).read_text())
        require(exit_record["exit_code"]==0 and (cwd/"main-executions").read_bytes()==b"run\n",
                "main payload outcome not durable once")
        # Guardian may still be terminating; native Done and pipe EOF are
        # never alone sufficient for archive. Tick until the existing
        # two-sample recovery and keyed dispatcher accept the same waiter.
        end=time.monotonic()+20
        while time.monotonic()<end:
            dispatched=d["tick"](q)
            if dispatched==waiting:break
            require(dispatched=="","unexpected native dispatch")
            time.sleep(.15)
        else:raise RuntimeError("owned helper recovery did not resume same waiter")
        after=q.status(waiting,"Done","Success")
        require(after["created_at"]==waiting_row["created_at"] and (q.root/"executions.txt").read_bytes()==b"executed\n",
                "waiter identity or launch count changed")
        proof=json.loads((outcome/(token+"-helper-done.json")).read_text())
        require(proof["exit_code"]==-9 and proof["stop_reason"]=="eof" and not lease.exists(),
                "owned helper termination/lease recovery proof missing")
        rows=resource_platform.MacOSPlatform().process_rows()
        require(start["guardian_pid"] not in rows and start["child_pid"] not in rows and other.poll() is None,
                "owned helper remained or unrelated helper was terminated")
        archives=list(state.glob("resource-v2-lease-recovered-"+first+"-"+token+"-*-evidence.json"))
        require(len(archives)==1,"expected one recovery archive")
        checks=json.loads(archives[0].read_text())["checks"]
        require(len(checks)==2 and checks[0]==checks[1] and checks[0]["owned_helper"]==proof
                and checks[0]["exit_code"]==0,"recovery didn't corroborate durable outcome and helper proof")
        require(d["call"](q,command,cwd,env)==first and q.status(first,"Done",{"Failed":75})==terminal
                and d["tick"](q)=="" and q.status(manual,"Stashed")==manual_row
                and (cwd/"main-executions").read_bytes()==b"run\n","helper job replayed or unrelated task changed")
        # Scope this scan to manager/native artifacts; fixture source and
        # no child logs except deliberately discarded synthetic canaries.
        d["D"]["scan"](q, (HELPER_ARG, MAIN_ARG))
    finally:
        # Test harness owns this direct Popen only. Actual managed guardian
        # has its own bounded EOF path and no numeric PID signals.
        (cwd/"main-release").touch(exist_ok=True)
        if other.poll() is None:other.terminate()
        other.wait(timeout=5)


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pueue",required=True);p.add_argument("--pueued",required=True)
    a=p.parse_args()
    d=runpy.run_path(str(HERE.with_name("native-pueue-protected-delivery.py")))
    with d["POC"]["queue"](d["POC"]["executable"](a.pueue),d["POC"]["executable"](a.pueued)) as q:
        scenario(q,d)
    print("Native protected owned-helper PASS: main exit0, supervisor loss, EOF direct reaped, same keyed waiter once, unrelated live")


if __name__=="__main__":
    try:
        if len(sys.argv)==3 and sys.argv[1] in ("--helper-run","--main-run"):
            sys.exit(actual(*sys.argv[1:]))
        if sys.argv[1:]==["--unrelated"]:
            time.sleep(40);sys.exit(0)
        main()
    except Exception as err:
        import traceback
        where=":".join(f"{Path(f.filename).name}/{f.lineno}" for f in traceback.extract_tb(err.__traceback__))
        print(f"owned-helper fixture held ({type(err).__name__}, {where})",file=sys.stderr)
        sys.exit(75)
