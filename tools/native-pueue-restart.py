#!/usr/bin/env python3
"""Bounded native Pueue 4.0.5 checks; never use the default daemon."""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time

VERSION = "4.0.5"
CLI_TIMEOUT = 4
TRANSITION_TIMEOUT = 8
CLEANUP_TIMEOUT = 5
FIXTURE_SLEEP = 15


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def executable(value):
    path = Path(value)
    require(path.is_absolute(), "supply an absolute path to each Pueue binary")
    path = path.resolve(strict=True)
    require(path.is_file() and os.access(path, os.X_OK), "Pueue binary is not executable")
    return str(path)


def wait_for(check, message):
    deadline = time.monotonic() + TRANSITION_TIMEOUT
    while time.monotonic() < deadline:
        result = check()
        if result is not None:
            return result
        time.sleep(0.075)
    raise RuntimeError(message)


def config_payload(root):
    # JSON is valid YAML; paths are explicit, private, and not inherited.
    return json.dumps({"shared": {
        "pueue_directory": str(root / "data"),
        "runtime_directory": str(root / "run"),
        "unix_socket_path": str(root / "p.sock"),
        "unix_socket_permissions": 0o700,
        "pid_path": str(root / "p.pid"),
        "alias_file": str(root / "aliases.yml"),
        "use_unix_socket": True,
    }})


def check_private_config(path, payload):
    entry = path.lstat()
    require(stat.S_ISREG(entry.st_mode) and entry.st_uid == os.getuid()
            and stat.S_IMODE(entry.st_mode) == 0o600
            and path.read_text(encoding="utf-8") == payload,
            "isolated config changed; refusing to issue Pueue commands")


def endpoint_owned(socket, pid_file, expected_pid):
    try:
        socket_info = socket.lstat()
        pid_info = pid_file.lstat()
    except FileNotFoundError:
        return False
    require(stat.S_ISSOCK(socket_info.st_mode) and socket_info.st_uid == os.getuid()
            and stat.S_IMODE(socket_info.st_mode) == 0o700
            and stat.S_ISREG(pid_info.st_mode) and pid_info.st_uid == os.getuid(),
            "isolated native socket or PID file has unexpected ownership/type")
    # PID can still be empty while pueued writes it during startup.
    pid = pid_file.read_text(encoding="utf-8").strip()
    if not pid:
        return False
    require(pid == str(expected_pid), "isolated endpoint is not owned by this daemon")
    return True


class NativeQueue:
    def __init__(self, root, client, daemon):
        self.root, self.client, self.daemon = root, client, daemon
        self.socket = root / "p.sock"
        self.pid_file = root / "p.pid"
        self.config = root / "queue.yml"
        self.child = None
        self.starts = 0
        for name in ("home", "conf", "data", "state", "cache", "run", "tmp"):
            (root / name).mkdir(mode=0o700)
        self.env = {
            "PATH": "/usr/bin:/bin", "SHELL": "/bin/sh", "LC_ALL": "C",
            "HOME": str(root / "home"), "XDG_CONFIG_HOME": str(root / "conf"),
            "XDG_DATA_HOME": str(root / "data"), "XDG_STATE_HOME": str(root / "state"),
            "XDG_CACHE_HOME": str(root / "cache"), "XDG_RUNTIME_DIR": str(root / "run"),
            "TMPDIR": str(root / "tmp"),
        }
        self.payload = config_payload(root)
        with self.config.open("x", encoding="utf-8") as stream:
            stream.write(self.payload)
        self.config.chmod(0o600)

    def check_config(self):
        check_private_config(self.config, self.payload)

    def run(self, argv):
        return subprocess.run(argv, cwd=self.root, env=self.env, text=True,
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=CLI_TIMEOUT, check=False)

    def verify_versions(self):
        for binary, name in ((self.client, "pueue"), (self.daemon, "pueued")):
            self.check_config()
            result = self.run([binary, "--config", str(self.config), "--version"])
            require(result.returncode == 0 and result.stdout.strip() == f"{name} {VERSION}",
                    f"expected native {name} {VERSION}: {result.stdout.strip()}")

    def owns_endpoint(self):
        require(self.child is not None and self.child.poll() is None,
                "owned native daemon is not running")
        return endpoint_owned(self.socket, self.pid_file, self.child.pid)

    def start(self):
        require(self.child is None, "prior isolated daemon was not reaped")
        self.check_config()
        require(not os.path.lexists(self.socket) and not os.path.lexists(self.pid_file),
                "isolated endpoint was left behind; refusing to reuse it")
        self.starts += 1
        with (self.root / f"daemon-{self.starts}.log").open("xb") as log:
            self.child = subprocess.Popen(
                [self.daemon, "--config", str(self.config)], cwd=self.root, env=self.env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
            )
        wait_for(lambda: True if self.owns_endpoint() else None,
                 "isolated native daemon did not publish an owned endpoint")
        self.tasks()  # Require an actual authenticated protocol round trip.

    def cli(self, *args, want=0):
        self.check_config()
        require(self.owns_endpoint(), "isolated native endpoint is not ready")
        r = self.run([self.client, "--config", str(self.config), "--color", "never", *args])
        require(r.returncode == want,
                f"isolated pueue {args[0]}: expected exit {want}, got {r.returncode}: "
                f"{(r.stderr + r.stdout).strip()[-600:]}")
        return r.stdout

    def tasks(self):
        return json.loads(self.cli("status", "--json"))["tasks"]

    def add(self, *argv, options=()):
        task_id = self.cli("add", "--print-task-id", "--escape", *options, "--", *argv).strip()
        require(task_id.isascii() and task_id.isdecimal(), "invalid native task ID")
        return task_id

    def status(self, task_id, kind, result=None):
        def matches():
            row = self.tasks().get(task_id, {})
            status = row.get("status", {})
            if kind not in status:
                return None
            if result is not None:
                require(status[kind].get("result") == result,
                        f"unexpected native terminal result for fixture task {task_id}")
            return row
        return wait_for(matches, f"fixture task {task_id} never reached {kind}")

    def stop(self):
        self.cli("shutdown")
        require(self.child.wait(timeout=CLEANUP_TIMEOUT) == 0,
                "isolated pueued failed during graceful shutdown")
        self.child = None
        require(not os.path.lexists(self.socket) and not os.path.lexists(self.pid_file),
                "isolated daemon left its runtime endpoint behind")

    def cleanup(self):
        # Popen retains the handle to the child we spawned. Never read a PID
        # from external state and never signal a process group or live daemon.
        if self.child is not None and self.child.poll() is None:
            self.child.terminate()
            try:
                self.child.wait(timeout=CLEANUP_TIMEOUT)
            except subprocess.TimeoutExpired:
                self.child.kill()
                self.child.wait(timeout=CLEANUP_TIMEOUT)


def acceptance(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")

    blocker = q.add("/bin/sleep", str(FIXTURE_SLEEP))
    q.status(blocker, "Running")
    # The default concurrency is one; a second task must initially queue.
    marker = q.root / "exec-count.txt"
    target = q.add(str(Path(sys.executable).resolve()), "-B", "-c",
                   "import pathlib,sys; pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n')",
                   str(marker))
    before = q.status(target, "Queued")
    q.cli("stash", target)
    stashed = q.status(target, "Stashed")
    require(stashed["created_at"] == before["created_at"] and not marker.exists(),
            "queued task identity changed or payload launched before enqueue")
    q.cli("stash", blocker, want=1)
    q.status(blocker, "Running")  # Running → Stashed is not supported.
    q.cli("kill", blocker)
    q.status(blocker, "Done", "Killed")

    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(q.status(target, "Stashed") == stashed and not marker.exists(),
            "stashed fixture occupied the slot or started while another task ran")
    q.stop()

    q.start()
    require(q.status(target, "Stashed") == stashed and not marker.exists(),
            "daemon restart changed a stashed fixture or launched it")
    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(not marker.exists(), "stashed task replayed after restart")

    q.cli("enqueue", target)
    finished = q.status(target, "Done", "Success")
    require(finished["created_at"] == before["created_at"] and marker.read_bytes() == b"run\n",
            "same-ID enqueue did not produce exactly one observed launch")
    q.stop()

    q.start()
    require(q.status(target, "Done", "Success") == finished,
            "terminal fixture state changed after daemon restart")
    q.cli("enqueue", target, want=1)  # A terminal ID cannot be enqueued as stashed.
    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(q.status(target, "Done", "Success") == finished and marker.read_bytes() == b"run\n",
            "terminal fixture replayed after daemon restart")
    q.stop()



def record(q, marker, entry, *, options=()):
    return q.add(str(Path(sys.executable).resolve()), "-B", "-c",
                 "import pathlib,sys; "
                 "pathlib.Path(sys.argv[1]).open('ab').write(sys.argv[2].encode()+bytes([10]))",
                 str(marker), entry, options=options)


def dependency_and_priority(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")

    order = q.root / "dependency-order.txt"
    prerequisite = record(q, order, "prerequisite", options=("--stashed",))
    stash = q.status(prerequisite, "Stashed")
    dependent = record(q, order, "dependent", options=("--after", prerequisite))
    q.status(dependent, "Queued")
    # A witness proves the group is runnable even while this pair waits.
    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(q.status(prerequisite, "Stashed") == stash and not order.exists(),
            "stashed prerequisite or its dependent ran without explicit enqueue")
    q.status(dependent, "Queued")
    q.cli("enqueue", prerequisite)
    finished = q.status(prerequisite, "Done", "Success")
    q.status(dependent, "Done", "Success")
    require(finished["created_at"] == stash["created_at"]
            and order.read_bytes() == b"prerequisite\ndependent\n",
            "explicit enqueue did not yield one ordered launch each")

    failing = q.add("/usr/bin/false", options=("--stashed",))
    q.status(failing, "Stashed")
    forbidden = q.root / "failed-dependent.txt"
    skipped = record(q, forbidden, "must not start", options=("--after", failing))
    q.status(skipped, "Queued")
    q.cli("enqueue", failing)
    failed = q.status(failing, "Done")["status"]["Done"]["result"]
    require(failed == {"Failed": 1}, f"unexpected prerequisite result: {failed!r}")
    skipped_result = q.status(skipped, "Done")["status"]["Done"]["result"]
    require(skipped_result == "DependencyFailed" and not forbidden.exists(),
            f"failed dependency did not prevent launch: {skipped_result!r}")

    # Pause first so both runnable tasks compete for the same free slot.
    # The manually stashed job has the highest priority but is not runnable.
    q.cli("pause", "--wait")
    priority = q.root / "priority-order.txt"
    manual_marker = q.root / "manual-stash.txt"
    manual = record(q, manual_marker, "manually stashed",
                    options=("--stashed", "--priority", "100"))
    manual_stash = q.status(manual, "Stashed")
    lower = record(q, priority, "lower", options=("--priority", "10"))
    higher = record(q, priority, "higher", options=("--priority", "90"))
    q.status(lower, "Queued")
    q.status(higher, "Queued")
    require(not priority.exists() and not manual_marker.exists(),
            "a fixture ran while its group was paused")
    q.cli("start")  # Group resume, not force-start by task ID.
    q.status(higher, "Done", "Success")
    q.status(lower, "Done", "Success")
    require(priority.read_bytes() == b"higher\nlower\n", "native priority order changed")
    require(q.status(manual, "Stashed") == manual_stash and not manual_marker.exists(),
            "resuming a group launched or rewrote a manual stash")
    q.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    require(os.name == "posix", "this test requires Unix domain sockets")
    client, daemon = executable(args.pueue), executable(args.pueued)
    for scenario, summary in (
        (acceptance, "stash frees slot; running stash rejected; owned blocker killed; "
         "restart preserves stashed ID and terminal status; one observed launch, no replay."),
        (dependency_and_priority, "stashed prerequisite blocks its dependent until release; "
         "failed dependency stays unexecuted; runnable priority wins without waking a manual stash."),
    ):
        with tempfile.TemporaryDirectory(prefix="pueue-native-", dir="/tmp") as root:
            # Keep the absolute socket name short on macOS (sockaddr_un).
            q = NativeQueue(Path(root).resolve(strict=True), client, daemon)
            try:
                scenario(q)
            finally:
                q.cleanup()
        print(f"Pueue {VERSION} native PASS: {summary}", flush=True)


if __name__ == "__main__":
    main()
