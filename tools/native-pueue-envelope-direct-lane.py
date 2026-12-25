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
from resource_payload import Binding, Payload
from resource_payload import FixtureLane, BoundAttempt, KIND, DISK, FLOOR, APPROVAL, PARK_APPROVAL, FIXTURE_REQUEST, reject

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


def allowed_root(location):
    fixture_root(location)
    require(Path.home() == location / "home", "not an isolated fixture Home")
    require(location / "home" == Path(os.environ["HOME"]), "invalid isolated Home")


def runtime(root):
    allowed_root(root)
    import resource_runtime as rt
    import resource_admission as ad
    import resource_park as park
    require(rt.CONFIG.is_default and rt.S == root / "home" / ".local/state"
            and rt.B == root / "home" / ".local/bin", "unexpected runtime authority")
    # All native reads must go through snapshot() with the fixture's private
    # config and endpoint. An accidental ordinary CLI call must fail, not
    # reach the default Pueue socket. No live tools are imported or invoked.
    rt.P = park.P = str(root / "intentionally-unavailable-native-client")
    return rt, ad


def policy_digest(config):
    import resource_config as rc
    policy = rc._fields(config.policy)
    for key in ("class_caps", "disk_mib", "free_floor_gib", "minimum_disk_mib", "minimum_floor_gib"):
        policy[key] = dict(policy[key])
    policy["thresholds"] = rc._fields(config.policy.thresholds)
    policy["review_profile"] = rc._fields(config.policy.review_profile)
    return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode("ascii")).hexdigest()


class IsolatedTestKeyProvider:
    def __init__(self, root):
        allowed_root(root)
        self.root = root

    def open(self):
        return FixtureLane(self.root / "envelopes",
                           read_private(self.root / "vault" / "test-key", 32))


def authority(root):
    allowed_root(root)
    meta = json.loads(read_private(root / "worker-authority.json", 4096))
    config_digest(root)
    require(POC["HARNESS"]["endpoint_owned"](root / "p.sock", root / "p.pid", meta["pid"]),
            "private fixture endpoint not owned")
    return meta


def cli(root, args):
    meta = authority(root)
    env = {
        "HOME": str(root / "home"), "PATH": "/usr/bin:/bin", "LC_ALL": "C",
        "SHELL": "/bin/sh", "TMPDIR": str(root / "tmp"),
        **{("XDG_" + key.upper() + "_HOME"): str(root / folder) for key, folder in (
            ("config", "conf"), ("data", "data"), ("state", "state"), ("cache", "cache"))},
        "XDG_RUNTIME_DIR": str(root / "run"),
    }
    result = subprocess.run([meta["client"], "--config", str(root / "queue.yml"), "--color",
                             "never", *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=4, check=False)
    require(result.returncode == 0, "isolated native client rejected request")
    return result.stdout


def wire(token, parked=False):
    return [PYTHON, "-B", str(HERE), "--park-worker" if parked else "--worker", token]


def native(root, token, phase, snapshot, parked=False):
    matches = []
    for ident, row in snapshot["tasks"].items():
        require(type(row["id"]) is int and str(row["id"]) == ident, "native key mismatch")
        require(isinstance(row["status"], dict) and len(row["status"]) == 1,
                "native status shape mismatch")
        words = shlex.split(row["command"])
        if token not in words:
            continue
        require(words == wire(token, parked) and row["command"] == row["original_command"]
                and row["group"] == "heavy" and row["path"] == str(root)
                and row["label"] == GENERIC and phase in row["status"], "native stub identity mismatch")
        if phase == "Stashed":
            require(row["status"] == {"Stashed": {"enqueue_at": None}}, "stub no longer stashed")
        stamp = datetime.fromisoformat(row["created_at"])
        require(stamp.utcoffset() is not None, "native timestamp lacks timezone")
        matches.append((ident, row))
    require(len(matches) == 1, "expected one native stub")
    ident, row = matches[0]
    return Binding(authority(root)["queue"], token, ident, row["created_at"], config_digest(root)), row


def expected(root):
    return Payload(tuple(map(os.fsencode, [PYTHON, "-B", str(POC["HERE"]), "--payload"])) + ARGS,
                   os.fsencode(root / CWD), ENV)


def worker(token, parked=True):
    require(parked, "only the remaining park experiment uses this adapter")
    root = Path.cwd()
    allowed_root(root)
    rt, ad = runtime(root)
    raw = json.loads(cli(root, ["status", "--json"]))
    native_binding, _ = native(root, token, "Running", raw, parked)
    lane = IsolatedTestKeyProvider(root).open()
    bound = lane.bound_attempt(native_binding)
    require(bound.context.approval == (PARK_APPROVAL if parked else APPROVAL)
            and bound.context.manager_config == rt.CONFIG.identity_digest
            and bound.context.policy == policy_digest(rt.CONFIG), "configuration/policy changed")
    prepared = lane.inspect(bound)
    require(prepared == expected(root), "only the fixed synthetic input may execute")
    # Do not introduce a production profile, credential, or group bypass.
    # The exact class/estimates are validated by the existing worker parser.
    require(ad.valid_estimates(KIND, DISK, FLOOR), "resource estimate invalid")
    virtual_argv = [str(rt.B / "resource-submit"), "v2-run", "--class", KIND, "--token", token,
                    "--disk-mib", str(DISK), "--min-free-gib", str(FLOOR),
                    *(["--parked", "v2"] if parked else []), "--", *list(map(os.fsdecode, prepared.argv))]
    if parked:
        import resource_dispatch as dispatch
        dispatch.fingerprint = lane.fingerprint
    original_supervise = rt.supervise
    # Adapt only the private native observation seam for the authenticated
    # own row. A second opaque peer is not interpreted; the existing
    # active_jobs and admission code fail closed on unknown peers.
    def projected_state(*, env=None, timeout=10):
        observed = json.loads(cli(root, ["status", "--json"]))
        current, row = native(root, token, "Running", observed, parked)
        if current != native_binding:
            raise rt.Deferred("fixture identity changed")
        projected = {**row, "command": shlex.join(virtual_argv),
                     "original_command": shlex.join(virtual_argv),
                     "path": os.fsdecode(prepared.cwd)}
        return {**observed, "tasks": {**observed["tasks"], current.task_id: projected}}

    def safe_supervise(cmd, slot, fd, gate, monitor, task, created, **kwargs):
        require(task == native_binding.task_id and created == native_binding.created_at
                and slot == "v2-" + token and tuple(map(os.fsencode, cmd)) == prepared.argv
                and os.fsencode(Path.cwd()) == prepared.cwd and not kwargs.get("review_profile"),
                "pre-spawn payload or authorization mismatch")
        rt.ensure_current_config()
        projected_state()
        require(bound.context.manager_config == rt.CONFIG.identity_digest
                and bound.context.policy == policy_digest(rt.CONFIG), "context changed before claim")
        actual = lane.consume(bound, prepared)
        # The real supervisor still writes its ordinary starting/running
        # fences and checks final_admission before its actual Popen.
        return original_supervise(cmd, slot, fd, gate, monitor, task, created,
                                  exec_env=actual.env, quiet_child=True, **kwargs)

    rt.state = projected_state
    rt.supervise = safe_supervise
    # The outer managed job enforces actual host capacity. Cover the actual
    # admission decision with deterministic samples, then raise headroom by
    # a fixture marker (never affect real host or services).
    ad.snapshot = lambda: (10 if (root / "fixture-low-headroom").exists() else 30, 1, (1, 1))
    require(native_binding.task_id in projected_state()["tasks"], "own projection unavailable")
    os.chdir(prepared.cwd)
    sys.argv = virtual_argv
    main = runpy.run_path(str(REPO / "resource-submit"))["main"]
    return main()


def setup(q):
    root = q.root
    for folder in ("vault", "envelopes", CWD, "home/.local/bin", "home/.local/state", "home/Library/Logs"):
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


def absent_metadata(raw):
    POC["absent"](raw)
    require(all(v not in raw and base64.b64encode(v) not in raw for v in (LABEL.encode(), REQUEST_ID.encode(), FIXTURE_REQUEST)),
            "raw label or request identity persisted")


def scan(q):
    POC["scan"](q.root)
    for p in q.root.glob("daemon-*.log"):
        absent_metadata(p.read_bytes())
    for directory in ("data", "state", "home/.local/state", "home/Library/Logs", "envelopes"):
        for p in (q.root / directory).rglob("*"):
            if not p.is_file() or p.is_symlink():
                continue
            raw = p.read_bytes()
            if raw.startswith(b"\x1f\x8b"):
                import gzip
                raw = gzip.decompress(raw)
            absent_metadata(raw)


def scenario(q, wrong_key=False, no_release=False):
    setup(q)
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
    return 0


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "--park-worker":
            sys.exit(worker(sys.argv[2]))
        sys.exit(main())
    except Exception as err:
        # Test diagnostics only: no exception message, payload or raw output.
        where = ":".join(f"{Path(frame.filename).name}/{frame.lineno}"
                         for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated direct lane held ({type(err).__name__}, {where})", file=sys.stderr)
        sys.exit(75)
