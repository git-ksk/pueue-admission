#!/usr/bin/env python3
"""Isolated keyed build park seam; no production install or new authority."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

HERE = Path(__file__).resolve()
D = runpy.run_path(str(HERE.with_name("native-pueue-envelope-direct-lane.py")))
POC = D["POC"]
require, private_file = D["require"], D["private_file"]
KIND, DISK, FLOOR, LABEL, REQUEST_ID, CWD, ENV, PYTHON = (
    D[name] for name in ("KIND", "DISK", "FLOOR", "LABEL", "REQUEST_ID", "CWD", "ENV", "PYTHON")
)


GEN_ARGS=(b"",b"SEALED_SYNTHETIC_ARG_CANARY-generic",b"synthetic \xff\n","日本語".encode())
GEN_ENV={**ENV,b"ENVELOPE_TEST_VALUE":b"SEALED_SYNTHETIC_ENV_CANARY-generic"}
GEN_LABEL=LABEL+"-generic"
GEN_CWD=CWD+"-generic"
GEN_CANARIES=(GEN_ARGS[1],GEN_ARGS[2],GEN_ENV[b"ENVELOPE_TEST_VALUE"],GEN_LABEL.encode(),GEN_CWD.encode())


def setup(q):
    D["setup"](q)
    (q.root/GEN_CWD).mkdir(mode=0o700)
    import hashlib
    values=[os.fsencode(q.root/GEN_CWD),*GEN_ARGS,*(k+b"="+GEN_ENV[k] for k in sorted(GEN_ENV))]
    private_file(q.root/"fixture-generic-reference",hashlib.sha256(b"\0".join(values)).hexdigest().encode())
    private_file(q.root / "home/.local/state/resource-auto-intake-enabled", b"enabled\n")


def restart(q):
    q.stop()
    D["scan"](q,GEN_CANARIES)
    q.start()
    orig = q.root / "worker-authority.json"
    current = json.loads(D["read_private"](orig, 4096))
    fresh = q.root / "worker-authority.tmp"
    private_file(fresh, json.dumps({**current, "pid": q.child.pid}).encode("ascii"))
    os.replace(fresh, orig)


def invoke(q,action,expected_code=0,*,different=False,kind="build",disk=DISK):
    submit=action=="--submit"
    args=[PYTHON,"-B",str(D["REPO"]/"resource-submit")]
    if submit:
        args += [kind,"--fixture-opaque","--label",GEN_LABEL,
                 "--request-id",REQUEST_ID,"--disk-mib",str(disk),"--min-free-gib",str(FLOOR),
                 "--",PYTHON,"-B",str(POC["HERE"]),"--payload-generic",*map(os.fsdecode,GEN_ARGS)]
        if different:
            args[-1]="different-synthetic-payload"
    else:
        args += ["audit","--fixture-opaque-tick"]
    env={**q.env,**{os.fsdecode(k):os.fsdecode(v) for k,v in GEN_ENV.items()}}
    result=subprocess.run(args,cwd=q.root/(GEN_CWD if submit else ""),env=env,capture_output=True,timeout=20)
    D["absent_metadata"](result.stdout+result.stderr,GEN_CANARIES)
    require(result.returncode==expected_code,"isolated keyed command exit mismatch")
    return result.stdout.strip().decode("ascii")


def task_token(row):
    words=shlex.split(row["command"])
    return words[words.index("--token")+1]


def rec(q, ident):
    return json.loads((q.root / "home/.local/state/resource-parked" / (ident + ".json")).read_text())


def done(q, ident, created):
    row = q.status(ident, "Done", "Success")
    require(row["created_at"] == created, "terminal native identity changed")
    require((q.root / "executions.txt").read_bytes() == b"executed\n",
            "parked payload execution count changed")
    token = task_token(row)
    waiting = q.root / "home/.local/state/resource-waiting" / (token + ".json")
    require(json.loads(waiting.read_text())["phase"] == "terminal"
            and not (q.root / "home/.local/state" / ("resource-v2-" + token + "-lease.json")).exists(),
            "existing receipt/lease lifecycle did not complete")
    state_root=q.root/"home/.local/state"
    outcome=json.loads((state_root/"resource-outcomes"/(token+"-exit.json")).read_text())
    launch=json.loads((state_root/"resource-outcomes"/(token+"-launch.json")).read_text())
    final_wait=json.loads(waiting.read_text())
    require(outcome["exit_code"]==0 and all(outcome[k]==v for k,v in launch.items())
            and outcome["native_start"]==row["status"]["Done"]["start"]
            and outcome["native_enqueued_at"]==row["status"]["Done"]["enqueued_at"]
            and outcome["task"]==ident and outcome["created_at"]==created
            and final_wait["result"]==0,"keyed #40 payload outcome/attempt mismatch")
    D["absent_metadata"](POC["persisted"](q, ident, "Done"),GEN_CANARIES)
    D["absent_metadata"](q.cli("status", "--json").encode(),GEN_CANARIES)
    return outcome


def ordinary(q):
    setup(q)
    marker = q.root / "fixture-low-headroom"
    private_file(marker, b"low\n")
    ident = invoke(q, "--submit",kind="unit")
    initial = q.status(ident, "Stashed")
    require(rec(q, ident)["phase"] == "parked", "stock registry not parked")
    require(invoke(q, "--tick") == "", "low headroom dispatched")
    restart(q)
    require(q.status(ident, "Stashed")["created_at"] == initial["created_at"],
            "stashed identity not retained")
    require(invoke(q, "--submit",kind="unit") == ident and len(q.tasks()) == 1,
            "same request did not return the same registered ID")
    invoke(q, "--submit", 75, different=True,kind="unit")
    invoke(q, "--submit", 75, kind="unit",disk=DISK+1)
    require(invoke(q, "--tick") == "" and not (q.root / "executions.txt").exists(),
            "resource hold lost after daemon restart")
    marker.unlink()
    require(invoke(q, "--tick") == ident, "existing dispatcher did not release")
    original_outcome=done(q, ident, initial["created_at"])
    require(rec(q, ident)["phase"] == "dispatched", "dispatch not made durable")
    restart(q)
    require(invoke(q, "--submit",kind="unit") == ident and len(q.tasks()) == 1
            and invoke(q, "--tick") == "", "completed request replayed")
    q.cli("restart", "--in-place", "--stashed", ident)
    q.status(ident, "Stashed")
    q.cli("enqueue", ident)
    q.status(ident, "Done", {"Failed": 75})
    token=task_token(initial)
    state_root=q.root/"home/.local/state"
    require((q.root / "executions.txt").read_bytes() == b"executed\n"
            and json.loads((state_root/"resource-outcomes"/(token+"-exit.json")).read_text())==original_outcome,
            "native replay executed or changed original outcome")
    q.cli("remove",ident)
    require(not q.tasks(),"terminal fixture could not be removed for key-history test")
    restart(q)
    replacement=q.root/"vault"/"test-replacement"
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    private_file(replacement,AESGCM.generate_key(bit_length=256))
    os.replace(replacement,q.root/"vault"/"test-key")
    invoke(q,"--submit",75,kind="unit")
    require(not q.tasks() and (q.root/"executions.txt").read_bytes()==b"executed\n",
            "replacement key with missing native history allowed duplicate registration")
    (q.root/"envelopes"/".key-continuity").unlink()
    invoke(q,"--submit",75,kind="unit")
    require(not q.tasks() and not (q.root/"envelopes"/".key-continuity").exists()
            and (q.root/"executions.txt").read_bytes()==b"executed\n",
            "missing continuity witness was recreated over older evidence")
    q.stop()
    D["scan"](q,GEN_CANARIES)


def lost_add(q):
    setup(q)
    marker = q.root / "fixture-drop-add-ack"
    private_file(marker, b"drop\n")
    invoke(q, "--submit", 75)
    tasks = q.tasks()
    require(len(tasks) == 1, "native registration missing")
    ident = next(iter(tasks))
    require(q.status(ident, "Stashed") and
            (q.root / "home/.local/state/resource-park-registration.json").exists(),
            "uncertain registration fence missing")
    restart(q)
    marker.unlink()
    invoke(q, "--submit", 75)
    invoke(q, "--tick", 75)
    require(len(q.tasks()) == 1 and q.status(ident, "Stashed")
            and not (q.root / "executions.txt").exists(), "uncertain add replayed")
    q.stop()
    D["scan"](q,GEN_CANARIES)


def lost_enqueue(q):
    setup(q)
    ident = invoke(q, "--submit")
    initial = q.status(ident, "Stashed")
    marker = q.root / "fixture-drop-enqueue-ack"
    private_file(marker, b"drop\n")
    invoke(q, "--tick", 75)
    original_outcome=done(q, ident, initial["created_at"])
    require(rec(q, ident)["phase"] == "dispatching", "unknown enqueue not retained")
    restart(q)
    marker.unlink()
    require(invoke(q, "--submit") == ident and len(q.tasks()) == 1
            and invoke(q, "--tick") == "", "uncertain enqueue replayed")
    require(done(q, ident, initial["created_at"])==original_outcome,"uncertain enqueue outcome changed after restart")
    q.stop()
    D["scan"](q,GEN_CANARIES)


def unauthorized(q):
    setup(q)
    ident = invoke(q, "--submit")
    row = q.status(ident, "Stashed")
    token = task_token(row)
    # Explicitly exercise the existing parked authorization gate. Only our
    # disposable queue is touched, and there has been no dispatch intent.
    q.cli("enqueue", ident)
    q.status(ident, "Done", {"Failed": 75})
    require(not (q.root / "executions.txt").exists()
            and not (q.root / "envelopes" / (token + ".claimed")).exists(),
            "unapproved native enqueue reached the payload launch boundary")
    restart(q)
    require(invoke(q, "--submit") == ident and len(q.tasks()) == 1,
            "unapproved task caused new registration")
    require(invoke(q, "--tick") == "" and rec(q, ident)["phase"] == "held",
            "manually released task was not held by the existing reconciliation")
    require(not (q.root / "executions.txt").exists(), "held task executed")
    q.stop()
    D["scan"](q,GEN_CANARIES)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    for scenario in (ordinary, lost_add, lost_enqueue, unauthorized):
        with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
            scenario(q)
        print("Keyed park fixture PASS: " + scenario.__name__, flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as err:
        # Never print payload-containing exceptions or child output.
        where = ":".join(f"{Path(frame.filename).name}/{frame.lineno}"
                         for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated park lane held ({type(err).__name__}, {where})", file=sys.stderr)
        sys.exit(75)
