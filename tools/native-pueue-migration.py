#!/usr/bin/env python3
"""Rehearse staged freeze, drain, one canary and compatibility routing privately."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shlex
import stat
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
import resource_admission as ad
import resource_markers as markers
import resource_park as park
import resource_runtime as rt

HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, executable, require, wait_for = (
    HARNESS[name] for name in ("NativeQueue", "executable", "require", "wait_for")
)
PYTHON = str(Path(sys.executable).resolve())
HOST_TMP = Path("/tmp").resolve()
CANARY_KEY = "migration-fixture-canary"


def fixture_root(root):
    info = root.lstat()
    require(root.parent == HOST_TMP and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700
            and Path.home() == root / "home" and Path.cwd() == root / "work",
            "not an owned private migration fixture")


def private_client(root, client, pid, args):
    fixture_root(root)
    require(args and args[0] in ("add", "status", "enqueue") and pid.isdecimal(),
            "unsupported private migration client command")
    config = root / "queue.yml"
    HARNESS["check_private_config"](config, HARNESS["config_payload"](root))
    require(HARNESS["endpoint_owned"](root / "p.sock", root / "p.pid", int(pid)),
            "private migration endpoint is unavailable")
    os.execv(client, [client, "--config", str(config), "--color", "never", *args])


def migration_observation():
    """Fixture-only conservative quiescence decision; not an operator command."""
    if not markers.present(park.FREEZE) or not markers.present(
            rt.S / "resource-build-route-frozen"):
        return "FREEZE_NOT_VERIFIED", {}
    if rt.exists_strict(park.REGISTRATION) or park.journal_exists():
        return "RECONCILIATION_REQUIRED", {}
    state = rt.state()
    if not ad.group_ok(state):
        return "GROUP_CONFIGURATION_UNVERIFIED", {}
    if any(not isinstance(t.get("status"), dict) or len(t["status"]) != 1
           or not set(t["status"]) <= {"Running", "Queued", "Paused", "Stashed", "Done"}
           for t in state["tasks"].values()):
        return "QUEUE_OBSERVATION_UNVERIFIED", {}
    if any(set(t["status"]) & {"Running", "Queued", "Paused"}
           for t in state["tasks"].values()):
        return "QUEUE_NOT_DRAINED", {}
    names = rt.state_names()
    if rt.lease_names(names=names) or any(
            name.startswith("resource-") and name.endswith("-emergency.json")
            for name in names):
        return "RECONCILIATION_REQUIRED", {}
    records = park.read()
    if any(r["phase"] not in ("parked", "dispatched") for r in records.values()):
        return "RECONCILIATION_REQUIRED", {}
    for task, record in records.items():
        if record["phase"] != "dispatched":
            continue
        row = state["tasks"].get(task, {})
        info = ad.task_info(row)
        done = row.get("status", {}).get("Done")
        # This drill approves only its one known successful canary. A
        # missing, stale or differently terminated request needs review.
        if (record.get("version") != 2 or record.get("request_id") != CANARY_KEY
                or not info or info[1] != record.get("token")
                or park.dispatch.fingerprint(row) != record.get("fingerprint")
                or not isinstance(done, dict) or done.get("result") != "Success"):
            return "RECONCILIATION_REQUIRED", {}
    ids = {i: r for i, r in records.items() if r["phase"] == "parked"}
    if any(not park.dispatch.eligible_record(r, state["tasks"].get(i, {}))
           for i, r in ids.items()):
        return "RECONCILIATION_REQUIRED", {}
    return ("PARKED_REVIEW_REQUIRED", ids) if ids else ("DRAINED", {})


def fixture_checkpoint(root, args):
    fixture_root(root)
    rt.P = park.P = str(root / "pueue-client")
    require(args == [] or (len(args) == 1 and args[0].isascii() and args[0].isdecimal()),
            "unexpected fixture checkpoint options")
    with rt.Gate(wait=2):
        outcome, parked = migration_observation()
        if not args:
            print(outcome)
            return 0
        (approved,) = args
        require(outcome == "PARKED_REVIEW_REQUIRED" and set(parked) == {approved}
                and parked[approved].get("request_id") == CANARY_KEY,
                "only the already accepted fixture canary may be released")
        require(markers.present(park.AUTO_INTAKE)
                and not rt.exists_strict(rt.S / "fixture-park-freeze-before-canary"),
                "fixture enablement or retained marker is not as expected")
        # This is an explicit choice by the sole producer in the fixture.
        # Preserve the prior marker inside the same private state directory.
        park.FREEZE.rename(rt.S / "fixture-park-freeze-before-canary")
        park.sync_state()
        print("ONE_FIXTURE_CANARY_APPROVED")
    return 0


def entrypoint(root, args):
    fixture_root(root)
    allowed = {"submit": {"unit", "build", "freeze-build", "v2-run"},
               "park": {"freeze", "service-tick", "status"}, "status": {"--json"}}
    require(len(args) >= 2 and args[0] in allowed and args[1] in allowed[args[0]],
            "unsupported private migration entrypoint")
    role, *opts = args
    private = str(root / "pueue-client")
    rt.P = park.P = private
    # Real inner admission/leases and queue; host headroom is checked by the
    # outer managed job, not the test. No busy/pressure race is inferred here.
    ad.snapshot = lambda: (30, 1, (1, 1))
    if role == "submit":
        main = runpy.run_path(str(REPO / "resource-submit"))["main"]
        main.__globals__["P"] = private
    elif role == "park":
        main = park.main
    else:
        main = runpy.run_path(str(REPO / "resource-status"))["main"]
    sys.argv = [str(HERE), *opts]
    try:
        return main()
    except rt.Deferred as exc:
        return rt.refuse(exc)


def launcher(path, action, root, *fixed):
    argv = shlex.join([PYTHON, "-B", str(HERE), action, str(root), *fixed])
    path.write_text("#!/bin/sh\nexec " + argv + ' "$@"\n', encoding="utf-8")
    path.chmod(0o700)


def task_id(result):
    require(result.isascii() and result.isdecimal(), "unexpected private task identifier")
    return result


def action(marker, release=None):
    # Foreground, harmless and bounded even on harness failure.
    body = ("import pathlib,sys,time; marker=pathlib.Path(sys.argv[1]); "
            "marker.open('ab').write(b'run\\n'); "
            "deadline=time.monotonic()+20; "
            "release=pathlib.Path(sys.argv[2]) if len(sys.argv)>2 else None\n"
            "while release is not None and not release.exists():\n"
            " if time.monotonic()>deadline: sys.exit(77)\n"
            " time.sleep(.025)\n")
    return [PYTHON, "-B", "-c", body, str(marker), *([str(release)] if release else [])]


def file_bytes(path):
    return path.read_bytes() if path.exists() else None


def scenario(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "private migration queue unexpectedly has tasks")
    for name, capacity in ad.CAP.items():
        if name == "default":
            q.cli("parallel", str(capacity))
        else:
            q.cli("group", "add", name, "--parallel", str(capacity))

    home = q.root / "home"
    work = q.root / "work"
    work.mkdir(mode=0o700)
    (home / ".local/bin").mkdir(mode=0o700, parents=True)
    state = home / ".local/state"
    state.mkdir(mode=0o700)
    wrapper = home / ".local/bin/resource-submit"
    launcher(wrapper, "--entry", q.root, "submit")

    def bind_client():
        launcher(q.root / "pueue-client", "--client", q.root, q.client, str(q.child.pid))

    def invoke(role, *args, want=0):
        if role == "submit":
            argv = [str(wrapper), *args]
        else:
            mode = "--checkpoint" if role == "checkpoint" else "--entry"
            argv = [PYTHON, "-B", str(HERE), mode, str(q.root)]
            argv.extend(args if role == "checkpoint" else [role, *args])
        result = subprocess.run(argv, cwd=work, env=q.env, check=False, text=True,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
        require(result.returncode == want,
                f"fixture {role} {args[0] if args else '-'} exit {result.returncode}; "
                f"expected {want}: {(result.stdout + result.stderr).strip()[-600:]}")
        return result.stdout.strip()

    def observe():
        return json.loads(invoke("status", "--json"))

    def unit(label, marker, *, key=None, want=0):
        head = ["unit", "--label", label]
        if key:
            head += ["--request-id", key]
        return invoke("submit", *head, "--", *action(marker), want=want)

    bind_client()
    enabled = state / "resource-auto-intake-enabled"
    fd = os.open(enabled, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("fixture enabled\n")
    manual_marker, unrelated_marker = q.root / "manual.txt", q.root / "unrelated.txt"
    manual = q.add(*action(manual_marker), options=("--stashed",))
    manual_row = q.status(manual, "Stashed")
    unrelated = q.add(*action(unrelated_marker))
    unrelated_row = q.status(unrelated, "Done", "Success")
    require(file_bytes(unrelated_marker) == b"run\n", "unrelated witness never ran")

    build_marker, build_release = q.root / "old-build.txt", q.root / "release-build"
    build = task_id(invoke("submit", "build", "--label", "pre-freeze-build",
                           "--disk-mib", "32", "--", *action(build_marker, build_release)))
    build_row = q.status(build, "Running")
    require(build_row["group"] == "build", "expected original dedicated build routing")
    wait_for(lambda: file_bytes(build_marker), "accepted build payload never started")

    canary_marker = q.root / "canary.txt"
    canary = task_id(unit("approved-canary", canary_marker, key=CANARY_KEY))
    parked_row = q.status(canary, "Stashed")
    require(parked_row["group"] == "unit", "canary must occupy the managed unit class")
    park_record = state / "resource-parked" / (canary + ".json")

    try:
        invoke("park", "freeze")
        invoke("submit", "freeze-build")
        require(invoke("checkpoint") == "QUEUE_NOT_DRAINED",
                "accepted active work must prevent a rollback checkpoint")
        require(q.status(build, "Running") == build_row,
                "freezing changed the running task")
        status = {row["id"]: row["state"] for row in observe()["jobs"]}
        require(status.get(build) == "EXECUTING" and status.get(canary) == "PARKED"
                and status.get(manual) == "MANUAL_OR_UNVERIFIED_STASH",
                "native status did not distinguish active, parked and manual tasks")
        require(unit("approved-canary", canary_marker, key=CANARY_KEY) == canary,
                "frozen intake must still return the exact accepted request's ID")
        blocked_marker = q.root / "not-approved.txt"
        result = unit("not-approved", blocked_marker, key="not-approved", want=75)
        require("keyed intake disabled or frozen" in result
                and set(q.tasks()) == {build, canary, manual, unrelated}
                and not blocked_marker.exists(), "frozen intake unexpectedly accepted new work")
        saved = park_record.read_bytes()
        require(invoke("park", "service-tick") == "" and park_record.read_bytes() == saved
                and q.status(canary, "Stashed") == parked_row
                and q.status(manual, "Stashed") == manual_row
                and not manual_marker.exists() and not canary_marker.exists(),
                "frozen tick changed a job or lost its accepted request")
    finally:
        build_release.touch()

    drained = q.status(build, "Done", "Success")
    require(drained["created_at"] == build_row["created_at"]
            and drained["group"] == "build" and file_bytes(build_marker) == b"run\n",
            "pre-freeze work did not drain to its original identity exactly once")
    require(invoke("checkpoint") == "PARKED_REVIEW_REQUIRED",
            "retained parked requests must be reviewed before the checkpoint")
    require(invoke("checkpoint", canary) == "ONE_FIXTURE_CANARY_APPROVED",
            "fixture canary was not explicitly approved")
    require(invoke("park", "service-tick") == "DISPATCH " + canary,
            "exact previously accepted canary was not dispatched")
    invoke("park", "freeze")
    completed = q.status(canary, "Done", "Success")
    require(completed["created_at"] == parked_row["created_at"]
            and completed["command"] == parked_row["command"]
            and file_bytes(canary_marker) == b"run\n"
            and json.loads(park_record.read_bytes())["phase"] == "dispatched"
            and (state / "fixture-park-freeze-before-canary").is_file(),
            "fixture canary did not leave same-ID launch and freeze evidence")

    # Rollback of selection only: no installed binary/config rollback. The
    # existing CLI uses the shared heavy group with freeze-build still set.
    require(invoke("checkpoint") == "DRAINED", "expected drained, frozen fixture")
    fallback_marker, direct_marker = q.root / "fallback.txt", q.root / "unkeyed.txt"
    fallback = task_id(invoke("submit", "build", "--label", "compatibility-build",
                              "--disk-mib", "32", "--", *action(fallback_marker)))
    require(q.status(fallback, "Done", "Success")["group"] == "heavy"
            and file_bytes(fallback_marker) == b"run\n",
            "freeze-build did not route a future build through compatibility group")
    direct = task_id(unit("ordinary-unkeyed", direct_marker))
    require(q.status(direct, "Done", "Success")["group"] == "unit"
            and file_bytes(direct_marker) == b"run\n",
            "unkeyed compatibility route is not globally frozen by parked freeze")
    before_restart = q.tasks()
    receipt = state / "resource-waiting" / (json.loads(park_record.read_bytes())["token"] + ".json")
    evidence = park_record.read_bytes(), receipt.read_bytes()
    require(json.loads(evidence[1])["phase"] == "terminal", "lost canary terminal receipt")
    q.stop()
    q.start()
    bind_client()
    require(invoke("checkpoint") == "DRAINED"
            and invoke("park", "service-tick") == ""
            and unit("approved-canary", canary_marker, key=CANARY_KEY) == canary
            and q.tasks() == before_restart and q.status(manual, "Stashed") == manual_row
            and q.status(unrelated, "Done", "Success") == unrelated_row
            and not manual_marker.exists() and file_bytes(canary_marker) == b"run\n"
            and (park_record.read_bytes(), receipt.read_bytes()) == evidence,
            "private daemon restart changed accepted, manual or unrelated work or replayed a child")

    # Deliberate fixture-only interrupted registration record. Do not
    # resubmit, repair, clear or reset; leave it for private teardown only.
    journal = state / "resource-park-registration.json"
    fd = os.open(journal, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write('{"phase":"registering"}\n')
    original = journal.read_bytes()
    require(invoke("checkpoint") == "RECONCILIATION_REQUIRED"
            and "uncertain registration" in unit("approved-canary", canary_marker,
                                                 key=CANARY_KEY, want=75)
            and journal.read_bytes() == original and q.tasks() == before_restart
            and file_bytes(canary_marker) == b"run\n",
            "uncertain registration was reported drained, retried or lost")
    q.stop()


def cleanup(q):
    # Normal failure cleanup is also cooperative: release our only waiting
    # fixture payload, let owned workers exit, then stop only this daemon.
    try:
        if q.child is not None and q.child.poll() is None:
            (q.root / "release-build").touch()
            deadline = time.monotonic() + 22
            while time.monotonic() < deadline:
                if not any(set(row["status"]) & {"Running", "Queued", "Paused"}
                           for row in q.tasks().values()):
                    q.stop()
                    break
                time.sleep(.10)
    finally:
        q.cleanup()


def main():
    if sys.argv[1:2] in (["--entry"], ["--client"], ["--checkpoint"]):
        role, root, *args = sys.argv[1:]
        root = Path(root)
        if role == "--entry":
            return entrypoint(root, args)
        if role == "--checkpoint":
            return fixture_checkpoint(root, args)
        return private_client(root, args[0], args[1], args[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    client, daemon = executable(args.pueue), executable(args.pueued)
    with tempfile.TemporaryDirectory(prefix="pueue-native-", dir="/tmp") as root:
        q = NativeQueue(Path(root).resolve(strict=True), client, daemon)
        try:
            scenario(q)
        finally:
            cleanup(q)
    print("Native migration PASS: freeze preserved accepted/manual work, active build "
          "drained, one approved same-ID canary ran, compatibility routes worked, "
          "private daemon restart did not replay, and uncertain registration held.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
