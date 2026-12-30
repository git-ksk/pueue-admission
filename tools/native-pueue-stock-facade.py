"""Isolated account and durable inventory checks for hosted fixtures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import plistlib
import pwd
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from unittest.mock import patch

HERE = Path(__file__).resolve()
REPO = HERE.parents[1]
OLD = "b4f31e766b2e3d7ee99da8ce7de1bb25cd0a4730"
OLD_SHA = "01257f8c9ef4c9d480e24d2f0e60f084edbd76ad8757caa72029a72a8a36d09e"
BIN_SHA = ("7b3bedb2ea9903250a741eb41fba29c6e5a066b34ae34d43eefaeb9713585c45",
           "18c377cdccb7714c5545d90cf18fcc592b17ae15d5900fe8dab2f8ca9288d6f1")
ENV_KEYS = frozenset(b"HOME USER LOGNAME PATH SHELL TMPDIR LANG LC_ALL LC_CTYPE TERM".split())
PATH = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
CANARY = "synthetic-stock-argv-λ-'\"-line\nend"
TERM = "synthetic-stock-term-canary"
UNLISTED = "synthetic-stock-unlisted-canary"
HOME_CANARY = b"synthetic-stock-home-canary\n"
ROUTE_HOLD = b"HOLD: migration route unavailable\n"
ROUTES = {"deploy": "heavy", "review": "cloud-review", "unit": "unit",
          "build": "heavy", "heavy": "heavy", "emulator": "heavy", "simulator": "heavy"}


def need(ok):
    if not ok:
        raise RuntimeError("stock facade fixture held")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ordinary_dir(path):
    st = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path
         and stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid()
         and not st.st_mode & 0o022)
    return st.st_dev, st.st_ino, st.st_uid, stat.S_IMODE(st.st_mode)


def absent(path):
    need(not os.path.lexists(path))


def registered_runner():
    need(platform.system() == "Darwin" and platform.machine() == "arm64"
         and os.getuid() == os.geteuid() != 0)
    record = pwd.getpwuid(os.geteuid())
    login = Path(record.pw_dir)
    need(record.pw_name == "runner" and login == Path("/Users/runner")
         and Path.home() == login and os.environ.get("HOME") == str(login))
    ordinary_dir(login)
    return login


def runner_home():
    # These are defense-in-depth configuration checks, not cryptographic
    # hosted-runner attestation. The CI job must be GitHub-hosted (never
    # self-hosted); do not set these variables manually to run elsewhere.
    required = {"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64"}
    need(all(os.environ.get(k) == v for k, v in required.items()))
    login = registered_runner()
    temp = Path(os.environ["RUNNER_TEMP"])
    work = Path(os.environ["GITHUB_WORKSPACE"])
    ordinary_dir(temp)
    ordinary_dir(work)
    need(temp.is_relative_to(login/"work") and work.is_relative_to(login/"work") and work == REPO)
    return login, temp


class OwnedHome:
    """Track only newly created exact paths; never chmod/remove an existing directory."""
    def __init__(self, login, shim_names, label):
        self.login = login
        self.local = login/".local"
        self.bin = self.local/"bin"
        self.state = self.local/"state"
        self.route = self.local/"pueue-admission-route"
        self.shims = self.local/("fixture-stock-shims-"+label)
        self.canary_root = self.local/("fixture-stock-home-"+label)
        self.canary = self.canary_root/"canary"
        self.launch = login/"Library/LaunchAgents"
        self.names = tuple(shim_names)
        self.parents = {}
        self.parent_pins = {}
        self.trees = {}
        self.links = {}
        self.plists = {}
        # Before any write, require all product-specific roots/names absent.
        ordinary_dir(login)
        for path in (self.local, self.bin, login/"Library", self.launch):
            if os.path.lexists(path):
                ordinary_dir(path)
        for path in (self.state, self.route, self.shims, self.canary_root,
                     *(self.bin/name for name in self.names)):
            absent(path)

    def parent(self, path):
        created = not os.path.lexists(path)
        if created:
            path.mkdir(mode=0o700)
        pin = ordinary_dir(path)
        self.parent_pins[path] = pin
        if created:
            self.parents[path] = pin

    def tree(self, path):
        absent(path)
        path.mkdir(mode=0o700)
        self.trees[path] = ordinary_dir(path)

    def setup(self):
        for path in (self.local, self.bin, self.login/"Library", self.launch):
            self.parent(path)
        for path in (self.state, self.route, self.shims, self.canary_root):
            self.tree(path)
        put(self.canary, HOME_CANARY)
        self.canary_pin = file_pin(self.canary, HOME_CANARY)

    def shim(self, name, raw):
        need(name in self.names)
        target = self.shims/name
        put(target, raw, 0o700)
        link = self.bin/name
        link.symlink_to(target)
        st = link.lstat()
        self.links[link] = ((st.st_dev, st.st_ino, st.st_uid), target)

    def plist(self, path, old):
        need(path.parent == self.launch)
        put(path, old)
        self.plists[path] = (old, file_pin(path, old))

    def repin_plist(self, path, replacement, observed_pin):
        previous, previous_pin = self.plists[path]
        need(replacement != previous and observed_pin[:2] != previous_pin[:2]
             and file_pin(path, replacement) == observed_pin)
        self.plists[path] = (replacement, observed_pin)

    def cleanup(self):
        # No deletion on changed identities or unowned paths. New trees
        # contain only this dedicated fixture's state and are private roots.
        for p, pin in {**self.parent_pins, **self.trees}.items():
            need(ordinary_dir(p) == pin)
        for p, (pin, target) in self.links.items():
            st = p.lstat()
            need(stat.S_ISLNK(st.st_mode) and (st.st_dev, st.st_ino, st.st_uid) == pin
                 and Path(os.readlink(p)) == target)
        for p, (expected, pin) in self.plists.items():
            need(file_pin(p, expected) == pin)
        need(file_pin(self.canary, HOME_CANARY) == self.canary_pin)
        for p in self.links:
            p.unlink()
        for p in self.plists:
            p.unlink()
        for p in self.trees:
            shutil.rmtree(p)
        for p in reversed(self.parents):
            p.rmdir()  # never recursively remove a general-purpose parent


def stat_pin(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_private(path, limit):
    before = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
         and before.st_uid == os.getuid() and before.st_nlink == 1
         and not before.st_mode & 0o077 and 0 <= before.st_size <= limit)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        pin = stat_pin(before)
        need(stat_pin(os.fstat(f.fileno())) == pin)
        raw = f.read(limit+1)
        need(len(raw) == before.st_size and stat_pin(os.fstat(f.fileno())) == pin
             and stat_pin(path.lstat()) == pin)
    return raw, pin


def file_pin(path, expected):
    raw, pin = read_private(path, 65536)
    need(raw == expected and stat.S_IMODE(pin[3]) == 0o600)
    return pin


def durable_fingerprint(f):
    """Bounded private fixture-only proof, no raw evidence printed."""
    shadow = f.q/"history-v6"
    anchor = f.state/"resource-history-anchor-v1"
    needed = (shadow/"hot-registry", shadow/"index", shadow/"hot-envelopes", anchor, f.q/"custody")
    for path in needed:
        ordinary_dir(path)
    absent(f.state/"resource-park-registration.json")
    absent(f.state/"resource-park-reconcile.json")
    absent(anchor/"history-index-intent.json")
    for i, path in enumerate(f.state.iterdir()):
        need(i < 8192 and not (path.name.startswith("resource-") and
             path.name.endswith(("-lease.json", "-emergency.json"))))
    index = shadow/"hot-registration-index.json"
    need(index.is_file())
    paths = [shadow, anchor, f.q/"custody",
             f.state/"resource-history-active-v1.json",
             f.manager/".local/resource-history-required-v1.json",
             f.state/"resource-registration-index.json"]
    records = {}
    total = 0
    while paths:
        path = paths.pop()
        st = path.lstat()
        need(len(records) < 8192 and path not in records)
        if stat.S_ISDIR(st.st_mode):
            records[path] = ordinary_dir(path)
            for child in path.iterdir():
                need(len(paths)+len(records) < 8192)
                paths.append(child)
        else:
            raw, pin = read_private(path, min(32*1024*1024, 64*1024*1024-total))
            total += len(raw)
            records[path] = (pin, digest(raw))
    return records


def absent_actor(label):
    # Observation only, no bootstrap/bootout. Unknown diagnostic fails closed.
    r = subprocess.run(["/bin/launchctl", "print", "gui/"+str(os.getuid())+"/"+label],
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    need(r.returncode != 0 and not r.stdout and b"Could not find service" in r.stderr
         and label.encode() in r.stderr)


def no_open_refs(paths):
    for p in paths:
        st = p.lstat()
        need(p.resolve(strict=True) == p and st.st_uid == os.getuid())
        argv = ["/usr/sbin/lsof", "-nP", "-t"]
        if stat.S_ISDIR(st.st_mode):
            argv += ["+D", str(p)]
        else:
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
            argv += ["--", str(p)]
        r = subprocess.run(argv, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        need(r.returncode == 1 and not r.stdout and not r.stderr)


def stop_failed_daemon(f):
    # Own Popen handle only; no retry or cleanup if reaping is unverified.
    try:
        if f.child is not None:
            if f.child.poll() is None:
                f.child.terminate()
            f.child.wait(timeout=8)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return True


def put(path, value, mode=0o600):
    data = value if type(value) is bytes else json.dumps(value).encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
