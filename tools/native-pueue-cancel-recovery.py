#!/usr/bin/env python3
"""Cancellation and cooperative orphan recovery, on an owned Pueue 4.0.5 only."""
import argparse
import contextlib
import io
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
import resource_park as park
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
    # Idle recovery should never reach enqueue. Remove even the possibility
    # of an accidental fallback to the default native client in this fixture.
    park.P = str(q.root / "unexpected-dispatch-client")
    park.ROOT = rt.S / "resource-parked"
    park.REGISTRATION = rt.S / "resource-park-registration.json"
    park.JOURNAL = rt.S / "resource-park-reconcile.json"
    park.FREEZE = rt.S / "resource-park-dispatch-frozen"



# An owned test helper uses its own fresh session, accepts only a fixture
# rendezvous, and exits by itself even if the harness stops unexpectedly.
DETACHED_PAYLOAD = r"""
import pathlib, subprocess, sys, time
launch, quit_parent, quit_helper, ready = map(pathlib.Path, sys.argv[1:5])
subprocess.Popen([sys.executable, "-B", "-c", sys.argv[5], str(ready), str(quit_helper)],
                 start_new_session=True, stdin=subprocess.DEVNULL,
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
launch.write_bytes(b"run\n")
end=time.monotonic()+10
while not quit_parent.exists() and time.monotonic()<end:
    time.sleep(.05)
"""
DETACHED_HELPER = """
import os, pathlib, sys, time
ready, stop = map(pathlib.Path, sys.argv[1:])
ready.write_text(str(os.getpid()))
end = time.monotonic() + 40
while stop.parent.is_dir() and not stop.exists() and time.monotonic() < end:
    time.sleep(.05)
"""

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
    if meta.get("detached") is True:
        command = [PYTHON, "-B", "-c", DETACHED_PAYLOAD,
                   *(str(root / (token + "-" + name))
                     for name in ("launch-marker", "quit-parent", "quit-helper", "helper-ready")),
                   DETACHED_HELPER]
    slot = "v2-" + token
    with rt.lock(rt.S / ("resource-" + slot + ".lock")) as fd, rt.Gate() as gate:
        return rt.supervise(command, slot, fd, gate, task=meta["id"],
                            created=meta["created_at"], admitted_leases=set())


def run_recovery():
    with rt.Gate():
        return recovery.recover_locked()


def register_managed(q, wrapper, seconds, *, detached=False):
    token = uuid.uuid4().hex
    command = [str(wrapper), "v2-run", "--class", GROUP, "--token", token,
               "--disk-mib", "32", "--min-free-gib", "10", "--"]
    task = q.add(*command, options=("--stashed", "--group", GROUP))
    original = q.status(task, "Stashed")
    require(ad.task_info(original) == (GROUP, token, 32, 10), "native task is not recognized")
    (q.root / (token + "-native-task.json")).write_text(json.dumps({
        "id": task, "token": token, "created_at": original["created_at"], "seconds": seconds, "detached": detached,
    }), encoding="utf-8")
    return token, task, original



def detached_scenario(q, wrapper):
    token, task, original = register_managed(q, wrapper, 0, detached=True)
    slot = "v2-" + token
    lease = rt.lease_path(slot)
    marker, quit_parent, quit_helper, ready = (
        q.root / (token + "-" + name)
        for name in ("launch-marker", "quit-parent", "quit-helper", "helper-ready")
    )
    q.cli("enqueue", task)
    try:
        def recorded_identity():
            if not ready.exists() or not lease.exists():
                return None
            helper = ready.read_text().strip()
            if not helper.isascii() or not helper.isdecimal() or not marker.exists():
                return None
            live = json.loads(lease.read_text())
            row = recovery.snapshot().get(int(helper))
            if (live.get("phase") == "running" and row and row[1] == int(helper)
                    and live.get("known", {}).get(helper) == row[2]
                    and live["pgid"] != row[1] and rt.health_live(slot)):
                return int(helper), row[2]
            return None

        pid, birth = wait_for(recorded_identity, "detached helper was not observed in its own session")
        quit_parent.touch()
        # The generic 8-second transition budget is shorter than the
        # supervisor's orderly grace plus TERM/KILL cleanup deadlines.
        terminal = None
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            observed = q.tasks().get(task, {})
            if "Done" in observed.get("status", {}):
                terminal = observed
                break
            time.sleep(.1)
        require(terminal and terminal["created_at"] == original["created_at"]
                and terminal["status"]["Done"]["result"] == {"Failed":75}
                and not rt.health_live(slot), "detached helper must leave a terminal hold, not success")
        # Exercise the CLI parser and fixed safe JSON output, using the
        # same already-bound private native adapter and actual process sample.
        output = io.StringIO()
        argv = sys.argv
        try:
            sys.argv = [str(recovery.__file__), "--inspect", token]
            with contextlib.redirect_stdout(output):
                recovery.main()
        finally:
            sys.argv = argv
        diagnostic = json.loads(output.getvalue())
        rows = recovery.snapshot()
        require(rows.get(pid) and rows[pid][2] == birth
                and set(diagnostic) == {"status","reason","task","observed_detached_pids","residual_pids","reused_pids"}
                and diagnostic["status"] == "held" and diagnostic["reason"] == "residual_process_evidence"
                and diagnostic["task"] == task and diagnostic["observed_detached_pids"] == [pid]
                and pid in diagnostic["residual_pids"] and not diagnostic["reused_pids"]
                and lease.exists() and run_recovery() == [],
                "exact detached helper not reported and held without signalling")
        try:
            ad.active_jobs(rt.state(), "-1")
        except rt.Deferred:
            pass
        else:
            raise RuntimeError("uncertain detached lease should fence new work")
    finally:
        # Never send a signal to a PID read from a receipt. Only the existing
        # cooperative source can request its own helper shutdown.
        quit_helper.touch(exist_ok=True)
        quit_parent.touch(exist_ok=True)
    wait_for(lambda: True if pid not in recovery.snapshot() else None,
             "cooperative helper did not exit")
    raw = lease.read_bytes()
    require(park.read() == {}, "idle tick must have no registered work")
    require(park.tick() is None and not lease.exists() and not park.journal_exists(),
            "detached fixture did not archive on the idle tick")
    archives = list(rt.S.glob(f"resource-v2-lease-recovered-{task}-{token}-*.json"))
    evidence = [item for item in archives if item.name.endswith("-evidence.json")]
    originals = [item for item in archives if item not in evidence]
    require(len(evidence) == len(originals) == 1 and originals[0].read_bytes() == raw,
            "idle tick did not preserve the original lease and evidence")
    checks = json.loads(evidence[0].read_text(encoding="utf-8"))["checks"]
    require(len(checks) == 2 and checks[0] == checks[1]
            and checks[0]["task"] == task and checks[0]["result"] == {"Failed": 75}
            and checks[0]["created_at"] == original["created_at"],
            "idle tick did not corroborate terminal identity twice")
    require(park.tick() is None and park.read() == {} and marker.read_bytes() == b"run\n",
            "idle tick adopted work or replayed the terminal attempt")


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
                                and eligible["created_at"] == original["created_at"] and not rt.health_live(slot),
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
    detached_scenario(q, wrapper)
    require(q.status(manual, "Stashed") == manual_row, "manual stash changed during detached recovery")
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
          "proven cancelled lease archived once; next job ran; detached helper held "
          "until cooperative shutdown; idle tick recovered the lease; manual stash unchanged.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
