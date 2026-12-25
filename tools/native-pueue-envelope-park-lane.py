#!/usr/bin/env python3
"""Isolated keyed build park seam; no production install or new authority."""
import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
from types import SimpleNamespace
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from resource_payload import BoundAttempt, PARK_APPROVAL

HERE = Path(__file__).resolve()
D = runpy.run_path(str(HERE.with_name("native-pueue-envelope-direct-lane.py")))
POC = D["POC"]
require, private_file = D["require"], D["private_file"]
KIND, DISK, FLOOR, LABEL, REQUEST_ID, CWD, ENV, PYTHON = (
    D[name] for name in ("KIND", "DISK", "FLOOR", "LABEL", "REQUEST_ID", "CWD", "ENV", "PYTHON")
)


class ParkLane:
    """Actual park intake/dispatch with explicit synthetic wire adaptation.

    The stock source files remain untouched. Raw payload appears only on
    the in-process side of this adapter. The old registration hash,
    fingerprint and request key are replaced here, not in live code.
    """

    def __init__(self, root):
        self.root = root
        self.rt, self.ad = D["runtime"](root)
        import resource_park as park
        import resource_dispatch as dispatch
        self.park = park
        self.lane = D["IsolatedTestKeyProvider"](root).open()
        self.payload = D["expected"](root)
        self.ctx = self.lane.context(os.fsencode(REQUEST_ID), self.payload,
                                     self.rt.CONFIG.identity_digest,
                                     D["policy_digest"](self.rt.CONFIG),
                                     approval=PARK_APPROVAL)
        self.cmd = list(map(os.fsdecode, self.payload.argv))
        self.cwd = Path(os.fsdecode(self.payload.cwd))
        self.rt.state = self.projected_state
        self.ad.snapshot = lambda: (10 if (root / "fixture-low-headroom").exists() else 30,
                                    1, (1, 1))
        dispatch.fingerprint = self.lane.fingerprint
        park.request_hash = self.request_hash
        write_intent = park.write_registration_intent

        def safe_intent(intent):
            require(intent.get("request_id") == self.ctx.request_alias
                    and intent.get("class") == KIND and intent.get("group") == "heavy",
                    "unexpected park intent")
            # Never retain the old raw payload's unkeyed hash.
            return write_intent({**intent, "payload_hash": self.ctx.payload_proof})
        park.write_registration_intent = safe_intent
        park.subprocess = SimpleNamespace(check_output=self.add, run=self.enqueue)

    def request_hash(self, kind, label, disk, floor, cmd, cwd):
        require((kind, label, disk, floor, list(cmd), Path(cwd)) ==
                (KIND, LABEL, DISK, FLOOR, self.cmd, self.cwd), "request payload changed")
        return self.ctx.payload_proof

    def virtual(self, token):
        return [str(self.rt.B / "resource-submit"), "v2-run", "--class", KIND,
                "--token", token, "--disk-mib", str(DISK), "--min-free-gib", str(FLOOR),
                "--parked", "v2", "--", *self.cmd]

    def projected_state(self, *, env=None, timeout=10):
        raw = json.loads(D["cli"](self.root, ["status", "--json"]))
        require(len(raw["tasks"]) <= 1, "single fixture task only")
        result = {}
        for ident, row in raw["tasks"].items():
            words = shlex.split(row["command"])
            require(len(words) == 5, "unexpected native command")
            token = words[-1]
            phase = next(iter(row["status"]))
            require(phase in ("Stashed", "Queued", "Running", "Done"), "unsupported native phase")
            native, observed = D["native"](self.root, token, phase, raw, True)
            bound = self.lane.bound_attempt(native)
            require(bound.context == self.ctx and self.lane.inspect(bound) == self.payload,
                    "park context or payload changed")
            projected = shlex.join(self.virtual(token))
            result[ident] = {**observed, "command": projected, "original_command": projected,
                             "path": str(self.cwd)}
        return {**raw, "tasks": result}

    def add(self, args, *, env, text, timeout):
        # This is the one synthetic native wire seam. It intercepts only the
        # stock register_locked stashed add, verifies its full virtual request,
        # and sends an opaque stub with a private cwd and safe environment.
        require(args[:10] == [self.park.P, "add", "-s", "-g", "heavy", "-p",
                              "-l", LABEL, "-e", "--"], "unexpected add options")
        virtual = args[10:]
        token = virtual[5]
        require(virtual == self.virtual(token), "unexpected raw parked payload")
        self.lane.reserve(self.ctx, token)
        before = datetime.now().astimezone()
        ident = D["cli"](self.root, ["add", "--stashed", "--group", "heavy",
                         "--label", D["GENERIC"], "--print-task-id", "--escape",
                         "--", *D["wire"](token, True)]).strip().decode("ascii")
        raw = json.loads(D["cli"](self.root, ["status", "--json"]))
        native, _ = D["native"](self.root, token, "Stashed", raw, True)
        require(native.task_id == ident and before <= datetime.fromisoformat(native.created_at)
                <= datetime.now().astimezone(), "add identity uncertain")
        self.lane.bind_stashed(BoundAttempt(native, self.ctx), self.payload)
        if (self.root / "fixture-drop-add-ack").exists():
            raise subprocess.TimeoutExpired("isolated add", 3)
        return ident

    def enqueue(self, args, *, check, env, timeout, capture_output):
        require(len(args) == 3 and args[:2] == [self.park.P, "enqueue"],
                "unexpected native enqueue")
        ident = args[2]
        self.rt.ensure_current_config()
        projected = self.projected_state()
        row = projected["tasks"][ident]
        rec = self.park.read()[ident]
        require(rec["phase"] == "dispatching" and rec["fingerprint"] == self.lane.fingerprint(row)
                and row["status"] == {"Stashed": {"enqueue_at": None}},
                "missing dispatch fence")
        D["cli"](self.root, ["enqueue", ident])
        if (self.root / "fixture-drop-enqueue-ack").exists():
            raise subprocess.TimeoutExpired("isolated enqueue", 3)

    def submit(self, args):
        require(Path.cwd() == self.cwd and args[:5] == ["--label", LABEL, "--request-id",
                REQUEST_ID, "--"] and args[5:] == self.cmd, "fixed synthetic intake only")
        require({k: os.environb[k] for k in ENV} == ENV, "unexpected synthetic env")
        require(self.ad.valid_estimates(KIND, DISK, FLOOR), "resource estimate invalid")
        with self.rt.Gate(wait=2), self.park.tick_budget(seconds=15):
            self.rt.ensure_current_config()
            ident = self.park.auto_intake(KIND, LABEL, DISK, FLOOR, self.cmd,
                                         self.cwd, self.rt.state(),
                                         request_id=self.ctx.request_alias)
        require(ident is not None, "unexpected direct fallback")
        print(ident, flush=True)

    def tick(self):
        ident = self.park.tick()
        if ident is not None:
            print(ident, flush=True)


def setup(q):
    D["setup"](q)
    private_file(q.root / "home/.local/state/resource-auto-intake-enabled", b"enabled\n")


def restart(q):
    q.stop()
    D["scan"](q)
    q.start()
    orig = q.root / "worker-authority.json"
    current = json.loads(D["read_private"](orig, 4096))
    fresh = q.root / "worker-authority.tmp"
    private_file(fresh, json.dumps({**current, "pid": q.child.pid}).encode("ascii"))
    os.replace(fresh, orig)


def invoke(q, action, expected_code=0, *, different=False):
    args = [PYTHON, "-B", str(HERE), action]
    if action == "--submit":
        args += ["--label", LABEL, "--request-id", REQUEST_ID, "--",
                 *map(os.fsdecode, D["expected"](q.root).argv)]
        if different:
            args[-1] = "different-synthetic-payload"
    env = {**q.env, **{os.fsdecode(k): os.fsdecode(v) for k, v in ENV.items()}}
    result = subprocess.run(args, cwd=q.root / (CWD if action == "--submit" else ""),
                            env=env, capture_output=True, timeout=20)
    D["absent_metadata"](result.stdout + result.stderr)
    require(result.returncode == expected_code, "isolated keyed command exit mismatch")
    return result.stdout.strip().decode("ascii")


def rec(q, ident):
    return json.loads((q.root / "home/.local/state/resource-parked" / (ident + ".json")).read_text())


def done(q, ident, created):
    row = q.status(ident, "Done", "Success")
    require(row["created_at"] == created, "terminal native identity changed")
    require((q.root / "executions.txt").read_bytes() == b"executed\n",
            "parked payload execution count changed")
    token = shlex.split(row["command"])[-1]
    waiting = q.root / "home/.local/state/resource-waiting" / (token + ".json")
    require(json.loads(waiting.read_text())["phase"] == "terminal"
            and not (q.root / "home/.local/state" / ("resource-v2-" + token + "-lease.json")).exists(),
            "existing receipt/lease lifecycle did not complete")
    D["absent_metadata"](POC["persisted"](q, ident, "Done"))
    D["absent_metadata"](q.cli("status", "--json").encode())


def ordinary(q):
    setup(q)
    marker = q.root / "fixture-low-headroom"
    private_file(marker, b"low\n")
    ident = invoke(q, "--submit")
    initial = q.status(ident, "Stashed")
    require(rec(q, ident)["phase"] == "parked", "stock registry not parked")
    require(invoke(q, "--tick") == "", "low headroom dispatched")
    restart(q)
    require(q.status(ident, "Stashed")["created_at"] == initial["created_at"],
            "stashed identity not retained")
    require(invoke(q, "--submit") == ident and len(q.tasks()) == 1,
            "same request did not return the same registered ID")
    invoke(q, "--submit", 75, different=True)
    require(invoke(q, "--tick") == "" and not (q.root / "executions.txt").exists(),
            "resource hold lost after daemon restart")
    marker.unlink()
    require(invoke(q, "--tick") == ident, "existing dispatcher did not release")
    done(q, ident, initial["created_at"])
    require(rec(q, ident)["phase"] == "dispatched", "dispatch not made durable")
    restart(q)
    require(invoke(q, "--submit") == ident and len(q.tasks()) == 1
            and invoke(q, "--tick") == "", "completed request replayed")
    q.cli("restart", "--in-place", "--stashed", ident)
    q.status(ident, "Stashed")
    q.cli("enqueue", ident)
    q.status(ident, "Done", {"Failed": 75})
    require((q.root / "executions.txt").read_bytes() == b"executed\n", "native replay executed")
    q.stop()
    D["scan"](q)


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
    D["scan"](q)


def lost_enqueue(q):
    setup(q)
    ident = invoke(q, "--submit")
    initial = q.status(ident, "Stashed")
    marker = q.root / "fixture-drop-enqueue-ack"
    private_file(marker, b"drop\n")
    invoke(q, "--tick", 75)
    done(q, ident, initial["created_at"])
    require(rec(q, ident)["phase"] == "dispatching", "unknown enqueue not retained")
    restart(q)
    marker.unlink()
    require(invoke(q, "--submit") == ident and len(q.tasks()) == 1
            and invoke(q, "--tick") == "", "uncertain enqueue replayed")
    done(q, ident, initial["created_at"])
    q.stop()
    D["scan"](q)


def unauthorized(q):
    setup(q)
    ident = invoke(q, "--submit")
    row = q.status(ident, "Stashed")
    token = shlex.split(row["command"])[-1]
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
    D["scan"](q)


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
        if len(sys.argv) >= 2 and sys.argv[1] in ("--submit", "--tick"):
            action, *args = sys.argv[1:]
            cwd = Path.cwd()
            lane = ParkLane(cwd.parent if action == "--submit" else cwd)
            if action == "--submit":
                lane.submit(args)
            else:
                require(not args, "invalid tick invocation")
                lane.tick()
        else:
            main()
    except Exception as err:
        # Never print payload-containing exceptions or child output.
        where = ":".join(f"{Path(frame.filename).name}/{frame.lineno}"
                         for frame in traceback.extract_tb(err.__traceback__))
        print(f"isolated park lane held ({type(err).__name__}, {where})", file=sys.stderr)
        sys.exit(75)
