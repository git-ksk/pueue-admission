#!/usr/bin/env python3
"""Cancellation and cooperative orphan recovery, on an owned Pueue 4.0.5 only."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shlex
import stat
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve()
HOST_TMP = Path("/tmp").resolve()
sys.path.insert(0, str(HERE.parents[1]))
import resource_admission as ad
import resource_recovery as recovery
import resource_runtime as rt

HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, executable, require, wait_for = (
    HARNESS[name] for name in ("NativeQueue", "executable", "require", "wait_for")
)
PYTHON = str(Path(sys.executable).resolve())
GROUP = "unit"


def owned_root(root):
    info = root.lstat()
    require(root.parent == HOST_TMP and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700 and Path.cwd() == root,
            "not an owned private native fixture directory")


def configure_fixture(q):
    home = Path(q.env["HOME"])
    (home / ".local").mkdir(mode=0o700)
    (home / ".local/bin").mkdir(mode=0o700)
    (home / ".local/state").mkdir(mode=0o700)
    wrapper = home / ".local/bin/resource-submit"
    # This is a fixture launcher, never an installed resource-submit. The
    # production identity classifier still reads the actual native argv.
    command = shlex.join([PYTHON, "-B", str(HERE), "--fixture-worker", str(q.root)])
    wrapper.write_text("#!/bin/sh\nexec " + command + ' "$@"\n', encoding="utf-8")
    wrapper.chmod(0o700)
    return wrapper


def private_runtime(q):
    # The production client hardcodes the default endpoint. Bind only this
    # test process to NativeQueue's explicit owned-config round trip; production
    # recovery, lease I/O, process sampling, locking and identity remain real.
    # Do not call or retain fallback to the original default state function.
    owned_root(q.root)
    rt.B = Path(q.env["HOME"]) / ".local/bin"
    rt.S = Path(q.env["HOME"]) / ".local/state"
    rt.START = rt.S / "resource-start.lock"
    rt.state = lambda: json.loads(q.cli("status", "--json"))


def fixture_worker(root, worker_args):
    owned_root(root)
    require(Path.home() == root / "home" and rt.S == root / "home/.local/state",
            "fixture worker HOME does not match the owned queue")
    require(len(worker_args) in (10, 11) and worker_args[:4] == ["v2-run", "--class", GROUP, "--token"]
            and ad.TOKEN.fullmatch(worker_args[4])
            and worker_args[5:10] == ["--disk-mib", "32", "--min-free-gib", "10", "--"]
            and (len(worker_args) == 10 or worker_args[10] == str(uuid.UUID(hex=worker_args[4]))),
            "unsupported fixture worker command")
    token = worker_args[4]
    meta = json.loads((root / (token + "-native-task.json")).read_text(encoding="utf-8"))
    require(meta["token"] == token and meta["id"].isascii() and meta["id"].isdecimal()
            and type(meta["seconds"]) is int and meta["seconds"] in (0, 10),
            "fixture worker identity changed")
    command = [
        PYTHON, "-B", "-c",
        "import pathlib,sys,time; "
        "pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n'); time.sleep(int(sys.argv[2]))",
        str(root / (token + "-launch-marker")), str(meta["seconds"]),
    ]
    slot = "v2-" + token
    with rt.lock(rt.S / ("resource-" + slot + ".lock")) as fd, rt.Gate() as gate:
        return rt.supervise(command, slot, fd, gate, task=meta["id"],
                            created=meta["created_at"], admitted_leases=set())


def run_recovery():
    with rt.Gate():
        return recovery.recover_locked()


def register_managed(q, wrapper, seconds):
    token = uuid.uuid4().hex
    command = [str(wrapper), "v2-run", "--class", GROUP, "--token", token,
               "--disk-mib", "32", "--min-free-gib", "10", "--"]
    task = q.add(*command, options=("--stashed", "--group", GROUP))
    original = q.status(task, "Stashed")
    require(ad.task_info(original) == (GROUP, token, 32, 10), "native task is not recognized")
    (q.root / (token + "-native-task.json")).write_text(json.dumps({
        "id": task, "token": token, "created_at": original["created_at"], "seconds": seconds,
    }), encoding="utf-8")
    return token, task, original


def scenario(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "fresh fixture queue is not empty")
    private_runtime(q)
    wrapper = configure_fixture(q)
    q.cli("group", "add", GROUP, "--parallel", "1")
    manual = q.add("/usr/bin/true", options=("--stashed", "--group", GROUP))
    manual_row = q.status(manual, "Stashed")

    token, task, original = register_managed(q, wrapper, 10)
    q.cli("enqueue", task)
    q.status(task, "Running")

    slot = "v2-" + token
    lease = rt.lease_path(slot)
    marker = q.root / (token + "-launch-marker")

    def observed():
        try:
            data = json.loads(lease.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        return data if (data["phase"] == "running" and data.get("leader_birth")
                        and marker.exists()) else None

    live = wait_for(observed, "runtime did not record the real running fixture lease")
    require(live["task"] == task and live["created_at"] == original["created_at"]
            and rt.health_live(slot) and marker.read_bytes() == b"run\n",
            "live lease, owned supervisor or payload identity is not established")
    require(run_recovery() == [] and lease.is_file(), "recovery removed a live fixture lease")

    # Plain Pueue native cancellation, not a PID from state nor a group kill.
    q.cli("kill", task)
    terminal = q.status(task, "Done", "Killed")
    require(terminal["created_at"] == original["created_at"], "cancel changed task identity")
    raw = lease.read_bytes()
    require(json.loads(raw)["task"] == task, "lost the real orphan lease on cancellation")

    # Native terminal status may arrive before the worker/descendants go away.
    # First prove that the unmodified lease *would* be recoverable while the
    # target slot is lockable. A negative result before that proves nothing
    # about whether the mismatched generation is actually rejected.
    lock_path = rt.S / ("resource-" + slot + ".lock")
    deadline = time.monotonic() + 12
    with rt.Gate(wait=2):
        while True:
            eligible = None
            try:
                with rt.lock(lock_path):
                    require(lease.read_bytes() == raw, "original lease changed while waiting")
                    state, rows = rt.state(), recovery.snapshot()
                    eligible = recovery.check(lease, raw, state, rows)
                    if eligible is not None:
                        require(eligible["task"] == task and eligible["result"] == "Killed"
                                and eligible["created_at"] == original["created_at"],
                                "unexpected recovery eligibility for the original lease")
                        mismatch = {**json.loads(raw), "created_at": "mismatched fixture generation"}
                        rt.write_lease(lease, mismatch)
                        mismatch_raw = lease.read_bytes()
                        # Compare on the very same native queue and process
                        # sample. Only the creation identity differs.
                        require(recovery.check(lease, mismatch_raw, state, rows) is None,
                                "wrong generation passed on the same eligible sample")
            except rt.LockBusy:
                pass
            if eligible is not None:
                break
            require(time.monotonic() < deadline, "authentic orphan lease never became eligible")
            time.sleep(0.15)

        require(recovery.recover_locked() == [] and lease.read_bytes() == mismatch_raw,
                "recovery rewrote or archived a mismatched lease")
        with rt.lock(lock_path):
            lease.write_bytes(raw)
        require(recovery.recover_locked() == [task],
                "restored original did not reconcile as exactly the cancelled task")

    archives = list(rt.S.glob("resource-v2-lease-recovered-*.json"))
    evidence = [p for p in archives if p.name.endswith("-evidence.json")]
    original_copy = [p for p in archives if p not in evidence]
    require(not lease.exists() and len(evidence) == len(original_copy) == 1
            and original_copy[0].read_bytes() == raw,
            "recovery failed to preserve the original orphan evidence")
    checks = json.loads(evidence[0].read_text(encoding="utf-8"))["checks"]
    require(len(checks) == 2 and checks[0] == checks[1]
            and checks[0]["task"] == task and checks[0]["result"] == "Killed"
            and checks[0]["created_at"] == original["created_at"],
            "archive does not prove two native terminal identity observations")
    require(run_recovery() == [], "recovery repeated a terminal decision")
    rt.check_lease(slot)
    witness_token, witness, _ = register_managed(q, wrapper, 0)
    q.cli("enqueue", witness)
    q.status(witness, "Done", "Success")
    require((q.root / (witness_token + "-launch-marker")).read_bytes() == b"run\n"
            and not rt.lease_path("v2-" + witness_token).exists(),
            "next managed fixture did not pass the runtime launch and cleanup boundary")
    q.cli("enqueue", task, want=1)
    require(q.status(manual, "Stashed") == manual_row
            and q.status(task, "Done", "Killed") == terminal
            and marker.read_bytes() == b"run\n",
            "manual stash, terminal identity or observed launch count changed")
    q.stop()


def main():
    if sys.argv[1:2] == ["--fixture-worker"]:
        return fixture_worker(Path(sys.argv[2]), sys.argv[3:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    client, daemon = executable(args.pueue), executable(args.pueued)
    with tempfile.TemporaryDirectory(prefix="pueue-native-", dir="/tmp") as work:
        q = NativeQueue(Path(work).resolve(), client, daemon)
        try:
            # All parent-side recovery paths likewise run only in this root.
            before = Path.cwd()
            os.chdir(q.root)
            try:
                scenario(q)
            finally:
                os.chdir(before)
        finally:
            q.cleanup()
    print("Native cancellation/recovery PASS: live and mismatched leases held; "
          "proven cancelled lease archived once; next job ran; manual stash unchanged.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
