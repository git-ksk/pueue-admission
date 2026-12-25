#!/usr/bin/env python3
"""Non-installed synthetic direct-route seam around the existing v2-run CLI."""
import argparse
import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import runpy
import secrets
import shlex
import subprocess
import sys
import time
import traceback

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from resource_payload_fixture import Binding, Payload
from resource_payload_fixture import FixtureLane, BoundAttempt, KIND, DISK, FLOOR, APPROVAL, PARK_APPROVAL, FIXTURE_REQUEST, reject

HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
POC = runpy.run_path(str(HERE.with_name("native-pueue-payload-envelope-poc.py")))
require, fixture_root, private_file, read_private, config_digest = (
    POC[name] for name in ("require", "fixture_root", "private_file", "read_private", "config_digest")
)
PYTHON = POC["PYTHON"]
CWD, ARGS, ENV = (POC[name] for name in ("CWD", "ARGS", "ENV"))
GENERIC = "opaque-direct-build-fixture"
LABEL = "SEALED_SYNTHETIC_LABEL_CANARY"
REQUEST_ID = "SEALED_SYNTHETIC_REQUEST_CANARY"


def expected(root):
    return Payload(tuple(map(os.fsencode, [PYTHON, "-B", str(POC["HERE"]), "--payload"])) + ARGS,
                   os.fsencode(root / CWD), ENV)


def setup(q):
    root = q.root
    for folder in ("vault", "envelopes", "diagnostics", CWD, "home/.local/bin", "home/.local/state", "home/Library/Logs"):
        (root / folder).mkdir(mode=0o700, parents=True)
    POC["environment_control"](root)
    private_file(root / "vault" / "test-key", AESGCM.generate_key(bit_length=256))
    private_file(root / "worker-authority.json", json.dumps(
        {"queue": secrets.token_hex(16), "pid": q.child.pid, "client": q.client}).encode("ascii"))
    for group, cap in {"default": 1, "unit": 4, "cloud-review": 4, "heavy": 1,
                       "opportunistic": 1, "build": 2}.items():
        if group == "default":
            q.cli("parallel", str(cap))
        else:
            q.cli("group", "add", group, "--parallel", str(cap))


def absent_metadata(raw,extra=()):
    POC["absent"](raw)
    require(all(v not in raw and base64.b64encode(v) not in raw for v in (*extra,LABEL.encode(), REQUEST_ID.encode(), FIXTURE_REQUEST)),
            "raw label or request identity persisted")


def scan(q,extra=(),source_files=()):
    POC["scan"](q.root)
    for p in q.root.glob("daemon-*.log"):
        absent_metadata(p.read_bytes(),extra)
    # Single protected fixture root: includes present native/client temp,
    # manager state/receipt/lease/history, diagnostics, telemetry DB and
    # owner-only fixture artifacts. Only the verified typed input manifest
    # is excluded; directories named by the actual synthetic input are not
    # themselves delivery artifacts.
    for p in q.root.rglob("*"):
        if p in source_files:
            continue
        if p.is_symlink() or not p.is_file():
            continue
        raw = p.read_bytes()
        if raw.startswith(b"\x1f\x8b"):
            import gzip
            raw = gzip.decompress(raw)
        absent_metadata(raw,extra)


def scenario(q, wrong_key=False, no_release=False, cancelled=False, claim_crash=False, prepare=setup):
    prepare(q)
    marker = q.root / "fixture-low-headroom"
    private_file(marker, b"low\n")
    argv = [PYTHON, "-B", str(REPO / "resource-submit"), "build", "--label", LABEL,
            "--disk-mib", str(DISK), "--min-free-gib", str(FLOOR), "--fixture-opaque",
            "--", *list(map(os.fsdecode, expected(q.root).argv))]
    env = {**q.env, **{os.fsdecode(k): os.fsdecode(v) for k, v in ENV.items()}}
    default = [a for a in argv if a != "--fixture-opaque"]
    blocked = subprocess.run(default, cwd=q.root / CWD, env=env, capture_output=True, timeout=10)
    absent_metadata(blocked.stdout+blocked.stderr)
    require(blocked.returncode == 75 and not q.tasks(), "default credential filter was bypassed")
    wrong = list(argv)
    wrong[-1] = "different-synthetic-input"
    bad = subprocess.run(wrong, cwd=q.root / CWD, env=env, capture_output=True, timeout=10)
    absent_metadata(bad.stdout+bad.stderr)
    require(bad.returncode == 75 and not q.tasks(), "changed fixture input accepted")
    if no_release:
        private_file(q.root/"fixture-stop-before-release",b"hold\n")
    result = subprocess.run(argv, cwd=q.root / CWD, env=env, capture_output=True, timeout=10)
    absent_metadata(result.stdout+result.stderr)
    if no_release:
        require(result.returncode==75 and len(q.tasks())==1, "expected bound but unauthorized stash")
        ident=next(iter(q.tasks()))
        row=q.status(ident,"Stashed")
        words=shlex.split(row["command"]); token=words[words.index("--token")+1]
        require((q.root/"envelopes"/(token+".bound")).exists()
                and not (q.root/"envelopes"/(token+".release")).exists(),"release witness incorrectly exists")
        marker.unlink()
        q.cli("enqueue",ident)
        q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists() and not (q.root/"envelopes"/(token+".claimed")).exists()
                and not (q.root/"home/.local/state/resource-outcomes"/(token+"-launch.json")).exists(),
                "bound-only manual release bypassed authorization")
        scan(q); q.stop(); scan(q)
        print("Source direct bound-only release PASS: unauthorized native enqueue denied",flush=True)
        return
    require(result.returncode == 0, "isolated direct submit did not register")
    ident = result.stdout.strip().decode("ascii")
    row = q.status(ident, "Running")
    words = shlex.split(row["command"])
    token = words[words.index("--token")+1]
    require("--fixture-opaque-worker" in words and row["path"]==str(q.root),"not the real source worker")
    waiting = q.root / "home/.local/state/resource-waiting" / (token + ".json")

    def waiting_for_resource():
        try:
            record = json.loads(waiting.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        return record if record["phase"] == "waiting" else None

    wait = POC["wait_for"](waiting_for_resource, "worker never hit existing resource predicate")
    require("reserve" in wait["reason"] and not (q.root / "executions.txt").exists(),
            "actual floor failed to defer before launch")
    # Retry same request while the accepted native task waits: no second add.
    duplicate = subprocess.run(argv, cwd=q.root / CWD, env=env,
                               capture_output=True, timeout=10)
    absent_metadata(duplicate.stdout+duplicate.stderr)
    require(duplicate.returncode == 75 and len(q.tasks()) == 1,
            "same request registered a second task")
    if cancelled:
        q.cli("kill",ident)
        q.status(ident,"Done","Killed")
        marker.unlink()
        q.cli("restart","--in-place","--stashed",ident)
        q.status(ident,"Stashed")
        q.cli("enqueue",ident)
        q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists() and not (q.root/"envelopes"/(token+".claimed")).exists(),
                "cancelled waiting attempt replayed")
        scan(q);q.stop();scan(q)
        print("Source direct cancelled wait PASS: no replay or claim",flush=True)
        return
    if claim_crash:
        private_file(q.root/"fixture-stop-after-claim",b"stop\n")
    if wrong_key:
        key=q.root/"vault"/"test-key"
        replacement=q.root/"vault"/"fixture-replacement-key"
        private_file(replacement,AESGCM.generate_key(bit_length=256))
        os.replace(replacement,key)
    marker.unlink()
    deadline = time.monotonic() + 42
    observed = None
    while time.monotonic() < deadline:
        current = q.tasks()[ident]
        if "Done" in current["status"]:
            observed = current
            break
        time.sleep(.2)
    if claim_crash:
        require(observed is not None and observed["status"]["Done"]["result"]=={"Failed":75}
                and not (q.root/"executions.txt").exists() and (q.root/"envelopes"/(token+".claimed")).exists()
                and not (q.root/"home/.local/state/resource-outcomes"/(token+"-exit.json")).exists(),
                "claim-boundary interruption not held")
        state_root=q.root/"home/.local/state"
        lease=state_root/("resource-v2-"+token+"-lease.json")
        launch=state_root/"resource-outcomes"/(token+"-launch.json")
        original=[p.read_bytes() for p in (lease,launch,waiting)]
        lease_rec,launch_rec,wait_rec=map(json.loads,original)
        require(lease_rec["phase"]=="starting" and wait_rec["phase"]=="launch-boundary"
                and lease_rec["launch_id"]==launch_rec["launch_id"]
                and launch_rec["task"]==ident,"claim crash lost starting fence or launch evidence")
        tick=subprocess.run([PYTHON,"-B",str(REPO/"resource-submit"),"audit","--fixture-opaque-tick"],
                            cwd=q.root,env=env,capture_output=True,timeout=10)
        absent_metadata(tick.stdout+tick.stderr)
        require(tick.returncode==0 and tick.stdout==b"" and [p.read_bytes() for p in (lease,launch,waiting)]==original,
                "#49 idle tick incorrectly released or changed starting fence")
        require(not list(state_root.glob("resource-v2-lease-recovered-*")),"unexpected recovery archive")
        (q.root/"fixture-stop-after-claim").unlink()
        q.cli("restart","--in-place","--stashed",ident);q.status(ident,"Stashed")
        q.cli("enqueue",ident);q.status(ident,"Done",{"Failed":75})
        require(not (q.root/"executions.txt").exists() and [p.read_bytes() for p in (lease,launch,waiting)]==original
                and not (state_root/"resource-outcomes"/(token+"-exit.json")).exists(),
                "claimed attempt replayed or changed original evidence")
        scan(q);q.stop();scan(q)
        print("Source direct abrupt claim-boundary exit PASS: no replay or payload",flush=True)
        return
    if wrong_key:
        require(observed is not None and observed["status"]["Done"]["result"]=={"Failed":75}
                and not (q.root/"executions.txt").exists()
                and not (q.root/"envelopes"/(token+".claimed")).exists()
                and not (q.root/"home/.local/state/resource-outcomes"/(token+"-exit.json")).exists(),
                "replaced key allowed payload claim or execution")
        scan(q)
        q.stop()
        scan(q)
        print("Source direct wrong key after wait PASS: hold/no claim/no payload exit",flush=True)
        return
    require(observed is not None and observed["status"]["Done"]["result"] == "Success"
            and observed["created_at"] == row["created_at"], "existing worker did not finish once")
    require((q.root / "executions.txt").read_bytes() == b"executed\n",
            "unexpected payload count after resource admission")
    require(json.loads(waiting.read_text())["phase"] == "terminal"
            and not (q.root / "home/.local/state" / ("resource-v2-" + token + "-lease.json")).exists(),
            "existing receipt/lease lifecycle not completed")
    state_root=q.root/"home/.local/state"
    outcome=json.loads((state_root/"resource-outcomes"/(token+"-exit.json")).read_text())
    launch=json.loads((state_root/"resource-outcomes"/(token+"-launch.json")).read_text())
    final_wait=json.loads(waiting.read_text())
    require(outcome["exit_code"]==0 and all(outcome[k]==v for k,v in launch.items())
            and outcome["native_start"]==observed["status"]["Done"]["start"]
            and outcome["native_enqueued_at"]==observed["status"]["Done"]["enqueued_at"]
            and outcome["task"]==ident and final_wait["result"]==0,
            "#40 outcome evidence did not match actual payload and native attempt")
    q.cli("restart","--in-place","--stashed",ident)
    q.status(ident,"Stashed")
    q.cli("enqueue",ident)
    q.status(ident,"Done",{"Failed":75})
    require((q.root/"executions.txt").read_bytes()==b"executed\n"
            and json.loads((state_root/"resource-outcomes"/(token+"-exit.json")).read_text())==outcome,
            "replay changed outcome or reran payload")
    POC["persisted"](q, ident, "Done")
    visible = q.cli("status", "--json").encode("utf-8")
    absent_metadata(visible)
    scan(q)
    q.stop()
    scan(q)
    print("Source direct build PASS: actual CLI/v2-run, #40 original outcome, existing "
          "resource wait and same-job resume, exact input, terminal receipt, lease cleanup; "
          "duplicate request blocked and synthetic history canaries absent.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
        scenario(q)
    with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
        scenario(q, wrong_key=True)
    with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
        scenario(q, no_release=True)
    with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
        scenario(q,cancelled=True)
    with POC["queue"](POC["executable"](args.pueue), POC["executable"](args.pueued)) as q:
        scenario(q,claim_crash=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as err:
        # Test diagnostics only: no exception message, payload or raw output.
        where = ":".join(f"{Path(frame.filename).name}/{frame.lineno}"
                         for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated direct lane held ({type(err).__name__}, {where})", file=sys.stderr)
        sys.exit(75)
