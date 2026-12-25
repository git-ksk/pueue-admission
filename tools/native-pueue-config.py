#!/usr/bin/env python3
"""Check admission config cutover against a private Pueue 4.0.5 daemon."""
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

HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, executable, require = (
    HARNESS[name] for name in ("NativeQueue", "executable", "require")
)
PYTHON = str(Path(sys.executable).resolve())
HOST_TMP = Path("/tmp").resolve()
KEY = "config-fixture-stable-key"
# Match the established native fixture's group topology, not the configured
# workload policy. The private daemon is the only target of these mutations.
NATIVE_GROUPS = {"default": 1, "unit": 4, "cloud-review": 4, "build": 2,
                 "heavy": 1, "opportunistic": 1}


def fixture_root(root):
    info = root.lstat()
    require(root.parent == HOST_TMP and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700
            and Path.home() == root / "home" and Path.cwd() == root / "work",
            "not an owned private configuration fixture")


def private_client(root, client, pid, args):
    fixture_root(root)
    require(args and args[0] in ("add", "status", "enqueue") and pid.isdecimal(),
            "unsupported private configuration client command")
    config = root / "queue.yml"
    HARNESS["check_private_config"](config, HARNESS["config_payload"](root))
    require(HARNESS["endpoint_owned"](root / "p.sock", root / "p.pid", int(pid)),
            "private configuration endpoint is unavailable")
    os.execv(client, [client, "--config", str(config), "--color", "never", *args])


def entrypoint(root, args):
    fixture_root(root)
    require(len(args) >= 2 and
            ((args[0] == "submit" and args[1] in ("unit", "review", "build", "heavy", "emulator", "simulator", "deploy", "v2-run"))
             or args == ["park", "service-tick"]), "unsupported fixture entrypoint")
    import resource_admission as ad
    import resource_park as park
    import resource_runtime as rt

    private = str(root / "pueue-client")
    require(rt.S == root / "home/.local/state", "configuration moved state authority")
    if rt.CONFIG.is_default:
        require(rt.P == park.P == "/opt/homebrew/bin/pueue"
                and rt.B == root / "home/.local/bin", "unconfigured paths changed")
        # Adapt only the native client to the fixture socket without opting in.
        # Verify default path identity before doing so; no live CLI is invoked.
        rt.P = park.P = private
    else:
        require(rt.P == park.P == private and rt.B == root / "home/fixture-bin",
                "configured client or worker path was not selected")

    # The outer managed job measures physical resources. Only host probes
    # here are simulated, to exercise deterministic floor behavior. The actual
    # submitter, scheduler, supervisor, lease checks and private Pueue are real.
    ad.snapshot = lambda: (45 if (root / "more-headroom").is_file() else 30, 1, (1, 1))
    role, *opts = args
    if role == "submit":
        main = runpy.run_path(str(REPO / "resource-submit"))["main"]
        require(main.__globals__["P"] == private, "submitter did not use private client")
    else:
        main = park.main
    sys.argv = [str(HERE), *opts]
    try:
        return main()
    except rt.Deferred as exc:
        return rt.refuse(exc)


def launcher(path, role, root, *fixed):
    with path.open("x", encoding="utf-8") as f:
        f.write("#!/bin/sh\nexec " + shlex.join([PYTHON, "-B", str(HERE), role,
                                                   str(root), *fixed]) + ' "$@"\n')
    path.chmod(0o700)


def fixture_note(path, note):
    with path.open("xb") as f:
        f.write(note)
    path.chmod(0o600)


def action(marker):
    # One append per invocation proves absence and at-most-once launch.
    return [PYTHON, "-B", "-c",
            "import pathlib,sys; pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n')",
            str(marker)]


def same_native_identity(a, b):
    return all(a[field] == b[field] for field in ("created_at", "command", "path", "group"))


def options(row, wrapper, kind, marker):
    argv = shlex.split(row["command"])
    cutoff = argv.index("--")
    require(argv[:3] == [str(wrapper), "v2-run", "--class"]
            and argv[3] == kind and argv[cutoff+1:] == action(marker),
            "native task wire format changed unexpectedly")
    return argv[:cutoff]


def option(argv, name):
    require(argv.count(name) == 1, f"expected exactly one native option {name}")
    return argv[argv.index(name)+1]


def scenario(q):
    from resource_config import load_config

    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "private config queue unexpectedly has tasks")
    for name, capacity in NATIVE_GROUPS.items():
        if name == "default":
            q.cli("parallel", str(capacity))
        else:
            q.cli("group", "add", name, "--parallel", str(capacity))

    home = q.root / "home"
    work = q.root / "work"
    private = q.root / "pueue-client"
    state = home / ".local/state"
    default_bin = home / ".local/bin"
    configured_bin = home / "fixture-bin"
    cfg_path = home / ".config/pueue-admission/config.json"
    for directory in (work, state, default_bin, configured_bin, cfg_path.parent):
        directory.mkdir(mode=0o700, parents=True)
    launcher(private, "--client", q.root, q.client, str(q.child.pid))
    legacy_worker = default_bin / "resource-submit"
    configured_worker = configured_bin / "resource-submit"
    for wrapper in (legacy_worker, configured_worker):
        launcher(wrapper, "--entry", q.root, "submit")

    def invoke(*args):
        argv = [PYTHON, "-B", str(HERE), "--entry", str(q.root), *args]
        result = subprocess.run(argv, cwd=work, env=q.env, check=False, text=True,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=12)
        require(result.returncode == 0,
                f"fixture {args[0]} {args[1]} failed ({result.returncode}): "
                f"{(result.stderr + result.stdout).strip()[-600:]}")
        return result.stdout.strip()

    def submit(kind, label, marker, *, key=None):
        argv = ["submit", kind, "--label", label]
        if key:
            argv += ["--request-id", key]
        task = invoke(*argv, "--", *action(marker))
        require(task.isascii() and task.isdecimal(), "unexpected native task identifier")
        return task

    def config(deploy_floor):
        # Atomically replace only the private fixture file; subcommands always
        # get a separate process which selects the same conventional HOME.
        temp = cfg_path.with_suffix(".next")
        fixture_note(temp, json.dumps({
            "version": 1,
            "paths": {"bin_dir": str(configured_bin), "pueue": str(private)},
            "policy": {"free_floor_gib": {"deploy": deploy_floor}},
        }).encode())
        temp.replace(cfg_path)
        return load_config(home).identity_digest

    def log(task):
        return (q.root / "data/task_logs" / (task + ".log")).read_bytes()

    legacy_marker = q.root / "legacy.launched"
    q.cli("pause", "--group", "unit", "--wait")
    legacy_id = submit("unit", "legacy-config-free", legacy_marker)
    legacy_before = q.status(legacy_id, "Queued")
    legacy = options(legacy_before, legacy_worker, "unit", legacy_marker)
    require(legacy[4:] == ["--token", option(legacy, "--token"),
                          "--disk-mib", "512", "--min-free-gib", "10"]
            and not cfg_path.exists() and not legacy_marker.exists(),
            "missing config changed historical worker argv")
    q.cli("start", "--group", "unit")
    require(same_native_identity(legacy_before, q.status(legacy_id, "Done", "Success"))
            and legacy_marker.read_bytes() == b"run\n" and b"RESULT COMPLETED child_exit=0" in log(legacy_id),
            "historical worker wire form did not complete once")
    start_lock = state / "resource-start.lock"
    lock_before = start_lock.stat()

    initial = config(35)
    fixture_note(state / "resource-auto-intake-enabled", b"test enabled\n")
    parked_marker = q.root / "configured-parked.launched"
    parked = submit("unit", "configured-parked", parked_marker, key=KEY)
    parked_before = q.status(parked, "Stashed")
    parked_argv = options(parked_before, configured_worker, "unit", parked_marker)
    require(option(parked_argv, "--config-digest") == initial and
            option(parked_argv, "--parked") == "v2", "configured stash lost worker identity")
    record = state / "resource-parked" / (parked + ".json")
    record_before = record.read_bytes()
    token = json.loads(record_before)["token"]
    receipt = state / "resource-waiting" / (token + ".json")

    manual_marker = q.root / "manual.launched"
    manual = q.add(*action(manual_marker), options=("--stashed",))
    manual_before = q.status(manual, "Stashed")

    changed = config(36)
    require(changed != initial, "changed policy did not change configured identity")
    for _ in range(2):
        require(invoke("park", "service-tick") == ""
                and q.status(parked, "Stashed") == parked_before
                and record.read_bytes() == record_before and not receipt.exists()
                and not parked_marker.exists()
                and q.status(manual, "Stashed") == manual_before and not manual_marker.exists(),
                "configuration drift rewrote, ran, or adopted a parked task")
    require(config(35) == initial and invoke("park", "service-tick") == "DISPATCH " + parked,
            "restoring exact configuration did not release the same parked task")
    require(same_native_identity(parked_before, q.status(parked, "Done", "Success"))
            and parked_marker.read_bytes() == b"run\n"
            and b"RESULT COMPLETED child_exit=0" in log(parked)
            and json.loads(record.read_bytes())["phase"] == "dispatched"
            and json.loads(receipt.read_bytes())["phase"] == "terminal",
            "restored configuration did not complete the same native task exactly once")
    require(invoke("park", "service-tick") == ""
            and submit("unit", "configured-parked", parked_marker, key=KEY) == parked
            and parked_marker.read_bytes() == b"run\n",
            "restored task replayed or keyed identity changed")

    durable_ids = set()
    from concurrent.futures import ThreadPoolExecutor
    for kind in ("review", "build", "heavy", "emulator", "simulator"):
        marker = q.root / (kind + ".launched")
        task = submit(kind, kind, marker, key="durable-" + kind)
        durable_ids.add(task)
        before = q.status(task, "Stashed")
        require(submit(kind, kind, marker, key="durable-" + kind) == task
                and not marker.exists(), "duplicate or premature launch")
        with ThreadPoolExecutor(max_workers=2) as pool:
            ticks = [pool.submit(invoke, "park", "service-tick") for _ in range(2)]
            require(sorted(tick.result() for tick in ticks) == ["", "DISPATCH " + task],
                    "racing dispatchers did not yield exactly one enqueue for " + kind)
        require(same_native_identity(before, q.status(task, "Done", "Success"))
                and marker.read_bytes() == b"run\n", "unexpected durable result")

    floor_marker = q.root / "tight-floor.launched"
    floor_task = submit("deploy", "tight-floor", floor_marker)
    floor_done = q.status(floor_task, "Done", {"Failed": 75})
    floor_argv = options(floor_done, configured_worker, "deploy", floor_marker)
    require(float(option(floor_argv, "--min-free-gib")) == 35
            and option(floor_argv, "--config-digest") == initial
            and b"projected disk reserve insufficient" in log(floor_task)
            and not floor_marker.exists(), "tightened disk floor was not enforced before launch")
    fixture_note(q.root / "more-headroom", b"deterministic host sample\n")
    allowed_marker = q.root / "tight-floor-positive.launched"
    allowed = submit("deploy", "tight-floor-positive", allowed_marker)
    require(q.status(allowed, "Done", "Success")
            and allowed_marker.read_bytes() == b"run\n"
            and b"RESULT COMPLETED child_exit=0" in log(allowed),
            "same configuration did not launch when fixture surpassed the tightened floor")
    import resource_waiting as waiting
    allowed_done = q.status(allowed, "Done", "Success")
    allowed_token = option(options(allowed_done, configured_worker, "deploy", allowed_marker), "--token")
    floor_token = option(floor_argv, "--token")
    require(waiting.observe_payload_exit(state, waiting.read_waiting_for_outcome(state, allowed_token),
                task=allowed, created=allowed_done["created_at"], token=allowed_token, kind="deploy",native=waiting.native_attempt(allowed_done["status"])) == 0
            and not (state / "resource-outcomes" / (floor_token + "-launch.json")).exists(),
            "deploy payload success evidence or pre-launch deferral distinction missing")

    # Force only the owned harmless task through native restart --in-place.
    # The existing launch receipt must prevent actual replay and the old
    # exit record must not bind to the changed native start attempt.
    old_attempt=waiting.native_attempt(allowed_done["status"])
    q.cli("restart","--in-place",allowed)
    restarted=HARNESS["wait_for"](
        lambda: (row if "Done" in (row:=q.tasks().get(allowed,{})).get("status",{})
                 and waiting.native_attempt(row["status"])!=old_attempt else None),
        "native restart did not produce a different attempt")
    require(same_native_identity(allowed_done,restarted)
            and restarted["status"]["Done"]["result"]=={"Failed":75}
            and allowed_marker.read_bytes()==b"run\n",
            "restarted native task was replayed or lost its identity")
    try:
        waiting.observe_payload_exit(state,waiting.read_waiting_for_outcome(state,allowed_token),
                task=allowed,created=restarted["created_at"],token=allowed_token,kind="deploy",
                native=waiting.native_attempt(restarted["status"]))
    except ValueError:
        pass
    else:
        raise RuntimeError("old exit was attributed to a different native attempt")


    stale_marker = q.root / "configured-direct-drift.launched"
    q.cli("pause", "--group", "heavy", "--wait")
    stale = submit("deploy", "configured-direct-drift", stale_marker)
    stale_before = q.status(stale, "Queued")
    require(option(options(stale_before, configured_worker, "deploy", stale_marker),
                   "--config-digest") == initial, "direct queue omitted generation identity")
    config(36)
    q.cli("start", "--group", "heavy")
    require(same_native_identity(stale_before, q.status(stale, "Done", {"Failed": 75}))
            and b"resource configuration differs from queued worker" in log(stale)
            and not stale_marker.exists(), "native worker did not refuse stale configuration")
    lock_after = start_lock.stat()
    require((lock_before.st_dev, lock_before.st_ino) == (lock_after.st_dev, lock_after.st_ino)
            and q.status(manual, "Stashed") == manual_before and not manual_marker.exists()
            and set(q.tasks()) == durable_ids | {legacy_id, parked, manual, floor_task, allowed, stale},
            "config selection replaced authority, created extra work, or changed manual stash")
    q.stop()


def main():
    if sys.argv[1:2] in (["--entry"], ["--client"]):
        role, raw_root, *args = sys.argv[1:]
        root = Path(raw_root)
        if role == "--entry":
            return entrypoint(root, args)
        return private_client(root, args[0], args[1], args[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pueue-native-", dir="/tmp") as work:
        q = NativeQueue(Path(work).resolve(), executable(args.pueue), executable(args.pueued))
        try:
            scenario(q)
        finally:
            q.cleanup()
    print("Native configuration PASS: historical argv, shared private authority, "
          "drift-fenced parked/direct jobs, one restored dispatch, and launch-time disk floor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
