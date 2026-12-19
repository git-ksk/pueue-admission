#!/usr/bin/env python3
"""Reference-only Cloud Run submission on private Pueue, using a fake local SDK."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO))
import resource_admission as ad
import resource_runtime as rt

HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, executable, require, wait_for = (
    HARNESS[name] for name in ("NativeQueue", "executable", "require", "wait_for")
)
PYTHON = str(Path(sys.executable).resolve())
HOST_TMP = Path("/tmp").resolve()
NAME = "FIXTURE_SERVICE_TOKEN"
REFERENCE = "native-proof-reference"
OPTION = "--update-secrets=" + NAME + "=" + REFERENCE + ":7"
STDOUT = "FAKE_NATIVE_SDK_STDOUT_SENTINEL"
STDERR = "FAKE_NATIVE_SDK_STDERR_SENTINEL"
ENV_MARKER = "PRIVATE_FIXTURE_INHERITANCE_SENTINEL"
EXPECTED_SDK = {
    "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
    "CLOUDSDK_CORE_DISABLE_FILE_LOGGING": "true",
    "CLOUDSDK_CORE_LOG_HTTP": "false",
}
CASES = {"example-ok": 0, "example-fail": 19}


def fixture_root(root):
    info = root.lstat()
    require(root.parent == HOST_TMP and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700
            and Path.cwd() == root / "work" and Path.home() == root / "home",
            "not an owned isolated fixture")


def private_client(root, client, pid, args):
    fixture_root(root)
    require(args and args[0] in ("add", "status") and pid.isdecimal(),
            "unsupported private submit client command")
    config = root / "queue.yml"
    HARNESS["check_private_config"](config, HARNESS["config_payload"](root))
    require(HARNESS["endpoint_owned"](root / "p.sock", root / "p.pid", int(pid)),
            "private endpoint is unavailable")
    os.execv(client, [client, "--config", str(config), "--color", "never", *args])


def entrypoint(root, args):
    fixture_root(root)
    require(args and args[0] in ("deploy", "v2-run", "audit"),
            "unsupported fixture entrypoint")
    require(shutil.which("gcloud") == str(root / "fake-sdk" / "gcloud"),
            "fixture PATH did not resolve its own fake SDK")
    main = runpy.run_path(str(REPO / "resource-submit"))["main"]
    # Bind clients exclusively to the owned queue's config; all admission,
    # receipts, audit, launch argv, process checks and supervision stay real.
    private = str(root / "pueue-client")
    main.__globals__["P"] = rt.P = private
    main.__globals__["resource_park"].P = private
    # Host pressure metrics are not part of this test; the outer managed job
    # handles physical admission. Keep the inner fixture deterministic.
    ad.snapshot = lambda: (30, 1, (1, 1))
    sys.argv = [str(Path.home() / ".local/bin/resource-submit"), *args]
    return main()


def deploy_command(service):
    return ["gcloud", "run", "deploy", service, "--project", "example-project",
            "--region", "us-central1", "--source", ".", "--no-traffic"]


def fake_sdk(root, args):
    fixture_root(root)
    service = args[2]
    require(service in CASES and args == deploy_command(service)[1:] + [OPTION],
            "fake SDK received unexpected reference-only argv")
    require(all(os.environ.get(k) == v for k, v in EXPECTED_SDK.items())
            and "FIXTURE_INHERITED" not in os.environ
            and sys.stdin.read(1) == "", "fake SDK environment or stdin mismatch")
    print(STDOUT, flush=True)
    print(STDERR, file=sys.stderr, flush=True)
    # Created only after all assertions and both writes to the actual child
    # streams; do not store any argv, environment, or reference data.
    with (root / (service + ".launched")).open("x", encoding="utf-8") as f:
        f.write("launched\n")
    return CASES[service]


def launcher(path, action, root, *fixed):
    argv = shlex.join([PYTHON, "-B", str(HERE), action, str(root), *fixed])
    path.write_text("#!/bin/sh\nexec " + argv + ' "$@"\n', encoding="utf-8")
    path.chmod(0o700)


def require_absent(data, purpose):
    denied = (NAME, REFERENCE, OPTION, STDOUT, STDERR, ENV_MARKER, "FIXTURE_INHERITED")
    require(all(item.encode() not in data for item in denied),
            f"fake SDK-only data persisted in {purpose}")


def persisted_tasks(q, ids, kind):
    # Pinned Pueue 4.0.5 atomically writes either state.json or state.json.gz.
    # Wait for the actual serialized task state, not only a status snapshot.
    def read():
        try:
            raw = (q.root / "data/state.json").read_bytes()
        except FileNotFoundError:
            path = q.root / "data/state.json.gz"
            if not path.exists():
                return None
            raw = gzip.decompress(path.read_bytes())
        state = json.loads(raw)
        tasks = state["tasks"]
        if not all(kind in tasks.get(task, {}).get("status", {}) for task in ids):
            return None
        require_absent(raw, "Pueue serialized state")
        return tasks
    return wait_for(read, f"native state did not persist {kind} tasks")


def scenario(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "private fixture unexpectedly contains jobs")
    for group, capacity in ad.CAP.items():
        if group == "default":
            q.cli("parallel", str(capacity))
        else:
            q.cli("group", "add", group, "--parallel", str(capacity))
    q.cli("pause", "--group", "heavy", "--wait")

    home = Path(q.env["HOME"])
    for directory in (q.root / "work", q.root / "fake-sdk",
                      home / ".local/bin", home / "Library/Logs"):
        directory.mkdir(mode=0o700, parents=True)
    state = home / ".local/state"
    manifests = state / "resource-cloud-run-refs"
    manifests.mkdir(mode=0o700, parents=True)
    launcher(q.root / "pueue-client", "--client", q.root, q.client, str(q.child.pid))
    wrapper = home / ".local/bin/resource-submit"
    launcher(wrapper, "--entry", q.root)
    launcher(q.root / "fake-sdk/gcloud", "--sdk", q.root)

    # Only this caller sees the arbitrary fixture value; the actual queue
    # submission filters it out. The install/global HOME is not involved.
    env = {**q.env, "PATH": str(q.root / "fake-sdk") + ":/usr/bin:/bin",
           "FIXTURE_INHERITED": ENV_MARKER}

    def invoke(*args):
        result = subprocess.run([str(wrapper), *args], cwd=q.root / "work", env=env,
                                text=True, capture_output=True, check=False,
                                stdin=subprocess.DEVNULL, timeout=10)
        require(result.returncode == 0, "private entrypoint did not accept fixture request")
        require_absent((result.stdout + result.stderr).encode(), "submit/audit diagnostics")
        return result.stdout.strip()

    ids = {}
    raw = json.dumps({"env": [{"name": NAME, "secret": REFERENCE, "version": "7"}]}).encode()
    digest = hashlib.sha256(raw).hexdigest()
    for service in CASES:
        manifest = manifests / ("example-project.us-central1." + service + ".json")
        manifest.write_bytes(raw)
        manifest.chmod(0o600)
        task = invoke("deploy", "--label", service, "--cloud-run-secret-refs",
                      "--", *deploy_command(service))
        require(task.isascii() and task.isdecimal() and task not in ids,
                "unexpected private task identifier")
        ids[task] = service

    rows = persisted_tasks(q, ids, "Queued")
    for task, service in ids.items():
        row = q.status(task, "Queued")
        native = shlex.split(rows[task]["command"])
        require(rows[task]["command"] == row["command"] and
                native[-len(deploy_command(service)):] == deploy_command(service)
                and native[native.index("--cloud-run-ref-digest") + 1] == digest
                and not (q.root / (service + ".launched")).exists(),
                "serialized pre-launch identity/argv changed or started early")

    q.cli("start", "--group", "heavy")
    for task, service in ids.items():
        code = CASES[service]
        expected = "Success" if code == 0 else {"Failed": code}
        row = q.status(task, "Done", expected)
        require((q.root / (service + ".launched")).read_text() == "launched\n",
                "expected exactly one checked SDK fixture launch")
        log = (q.root / "data/task_logs" / (task + ".log")).read_bytes()
        result = "RESULT COMPLETED" if code == 0 else "RESULT FAILED"
        require(f"{result} child_exit={code}".encode() in log,
                "native task log did not preserve the supervisor result")
        require_absent(log, "Pueue native task log")
        require(row["command"] == rows[task]["command"], "native terminal argv changed")

    require(invoke("audit") == "", "audit emitted findings for known managed tasks")
    audit = (state / "resource-queue-audit.json").read_bytes()
    require_absent(audit, "resource audit")
    expected_audit = []
    for task, service in ids.items():
        row = rows[task]
        expected_audit.append(task + ":" + row["created_at"] + ":heavy:"
                              + hashlib.sha256(row["command"].encode()).hexdigest())
    require(json.loads(audit) == {"seen": sorted(expected_audit)} and
            not (home / "Library/Logs/resource-queue-audit.log").exists(),
            "unexpected native audit fields or text log")

    q.stop()
    finished = persisted_tasks(q, ids, "Done")
    require(all(finished[task]["command"] == rows[task]["command"] for task in ids),
            "persisted terminal argv changed")


def main():
    if sys.argv[1:2] in (["--entry"], ["--client"], ["--sdk"]):
        role, root, *args = sys.argv[1:]
        root = Path(root)
        if role == "--entry":
            return entrypoint(root, args)
        if role == "--client":
            return private_client(root, args[0], args[1], args[2:])
        return fake_sdk(root, args)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    client, daemon = executable(args.pueue), executable(args.pueued)
    with tempfile.TemporaryDirectory(prefix="pueue-native-", dir="/tmp") as work:
        q = NativeQueue(Path(work).resolve(), client, daemon)
        try:
            scenario(q)
        finally:
            q.cleanup()
    print("Native Cloud Run reference PASS: private Pueue state, task logs and audit "
          "exclude fixture-only data; fake SDK ran once per task; exit 0 and 19 preserved.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
