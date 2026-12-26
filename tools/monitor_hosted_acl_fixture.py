"""Bounded, private progress reader for the disposable hosted ACL experiment."""
import os
import pwd
import stat
import re
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path

OPS = frozenset("""
session ui-disable ui-check metadata-path search-copy search-restore default-copy
default-restore item-access acl-select acl-read challenge open item-search item-next
item-copy item-free access-create acl-remove acl-append acl-tags item-create acl-edit
acl-set random create trusted-app lock lock-status unlock delete child-spawn child-wait final-restore
""".split())
LABELS = frozenset(f"{role}.{op}" for role in ("driver", "reader") for op in OPS)
STAGES = frozenset("""runner create enroll allowed-A same-id-B other-id-C same-path
acl-shape rotation lock revoke revoke-unsupported restore""".split())
PASS = b"HOSTED_ACL_PASS: OS A/B/C identity and path replacement, ACL rejection, rotation, lock, revoke and metadata restored"
SESSION = re.compile(rb"HOSTED_ACL_SESSION (driver|reader) (graphical|headless) (remote|local) (tty|no-tty)")
MARKER = re.compile(rb"HOSTED_ACL_PROGRESS (START|OK) ([a-z.-]+)")
HOLD = re.compile(rb"HOSTED_ACL_HOLD: ([A-Za-z-]+)")


def kill_owned(proc):
    # The child was started in our new session; never signal an unverified
    # numeric PID or a process group after its known leader is gone.
    if proc.poll() is None:
        try:
            if os.getpgid(proc.pid) == proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        pass


def monitor_command(argv, *, idle=25, total=150, budget=65536):
    start = last_progress = time.monotonic()
    last_start = last_ok = stage = session = "none"
    deleted = restored = False
    unknown = False
    pass_count = 0
    reason = ""
    used = 0
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
    except OSError:
        return False, "HOSTED_ACL_DIAG launch-error start=none ok=none stage=none session=none cleanup=unconfirmed"
    pending = {"stdout": bytearray(), "stderr": bytearray()}
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ, "stdout")
            sel.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while sel.get_map() and not reason:
                now = time.monotonic()
                if now >= start + total:
                    reason = "total-timeout"
                    break
                if now >= last_progress + idle:
                    reason = "idle-timeout"
                    break
                for key, _ in sel.select(min(start+total-now,last_progress+idle-now)):
                    stream = key.data
                    chunk = os.read(key.fd, 4096)
                    if not chunk:
                        if pending[stream]:
                            unknown = True
                        sel.unregister(key.fileobj)
                        continue
                    used += len(chunk)
                    if used > budget:
                        reason = "output-limit"
                        break
                    pending[stream].extend(chunk)
                    while b"\n" in pending[stream]:
                        line, _, rest = pending[stream].partition(b"\n")
                        pending[stream] = bytearray(rest)
                        marker = MARKER.fullmatch(line)
                        sess = SESSION.fullmatch(line)
                        hold = HOLD.fullmatch(line)
                        if stream == "stdout" and marker and marker[2].decode() in LABELS:
                            label = marker[2].decode()
                            if marker[1] == b"START":
                                last_start = label
                            else:
                                last_ok = label
                                deleted |= label == "driver.delete"
                                restored |= label == "driver.final-restore"
                            last_progress = time.monotonic()
                        elif stream == "stdout" and sess:
                            session = ".".join(v.decode() for v in sess.groups())
                            last_progress = time.monotonic()
                        elif stream == "stdout" and line == PASS:
                            pass_count += 1
                        elif stream == "stderr" and hold and hold[1].decode() in STAGES:
                            stage = hold[1].decode()
                        else:
                            unknown = True
            if not reason:
                try:
                    proc.wait(timeout=max(0.01,min(start+total-time.monotonic(),last_progress+idle-time.monotonic())))
                except subprocess.TimeoutExpired:
                    reason = "idle-timeout"
            if not reason and (proc.returncode != 0 or pass_count != 1 or unknown or not deleted or not restored or stage != "none"):
                reason = "native-error"
    except (OSError, ValueError):
        reason = "monitor-error"
    finally:
        if proc.poll() is None:
            kill_owned(proc)
        proc.stdout.close()
        proc.stderr.close()
    if reason:
        # A timeout or error never implies that original metadata was restored,
        # even if the delete call returned. Private raw output is not replayed.
        return False, (f"HOSTED_ACL_DIAG {reason} start={last_start} ok={last_ok} "
                       f"stage={stage} session={session} cleanup=unconfirmed")
    return True, PASS.decode("ascii")


def main():
    if len(sys.argv) != 2:
        return 70
    try:
        root = Path(sys.argv[1]).resolve(strict=True)
        temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
        entry = root.stat()
        valid = (sys.platform == "darwin" and os.getuid()==os.geteuid()!=0 and
                 pwd.getpwuid(os.getuid()).pw_name=="runner" and
                 os.environ.get("GITHUB_ACTIONS")=="true" and
                 os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
                 os.environ.get("RUNNER_ARCH")=="ARM64" and
                 root.parent==temp and root.name.startswith("pueue-kc-ci.") and
                 entry.st_uid==os.getuid() and stat.S_IMODE(entry.st_mode)==0o700)
    except (OSError,KeyError,ValueError):
        valid=False
    if not valid:
        return 70
    ok, message = monitor_command([str(root/"A"),"driver",str(root)])
    print(message)
    return 0 if ok else 70


if __name__ == "__main__":
    raise SystemExit(main())
