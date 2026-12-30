#!/usr/bin/env python3
"""Dedicated GitHub-hosted macos-15 stock facade acceptance; not a local test.

Real registered login HOME, installed shim/route, protected manager and worker.
Only launchd actor-loaded reporting is simulated; no service is bootstrapped.
Never run on an existing user/self-hosted Mac.
"""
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


def env_digest(env):
    return digest(b"\0".join(k+b"="+v for k, v in sorted(env.items()) if k in ENV_KEYS))


def payload(group, expected, cwd, homefile, canary):
    # Called only through the actual installed worker. It touches one
    # synthetic fixture marker, never looks for credentials under login HOME.
    login = registered_runner()
    file = Path(homefile)
    need(file.parent.parent == login/".local"
         and file.parent.name.startswith("fixture-stock-home-") and file.name == "canary"
         and ordinary_dir(file.parent)[-1] == 0o700)
    file_pin(file, HOME_CANARY)
    work = Path(cwd)
    root = work.parent
    need(root.parent == Path("/tmp").resolve() and root.name.startswith("pahome-stock-")
         and ordinary_dir(root)[-1] == 0o700 and ordinary_dir(work)[-1] == 0o700
         and (root/"stock-fixture").read_bytes() == b"stock-facade-fixture\n"
         and Path.cwd() == work and canary == CANARY)
    need(Path.home() == login
         and env_digest(os.environb) == expected
         and os.environb.get(b"PUEUE_GROUP") == group.encode()
         and os.environb.get(b"PUEUE_WORKER_ID", b"").isdigit()
         and b"UNLISTED_CANARY" not in os.environb)
    with (work/"executions").open("ab") as f:
        f.write(b"run\n")
    return 0


def git(*args):
    return subprocess.check_output(["/usr/bin/git", *args], cwd=REPO, stderr=subprocess.DEVNULL, timeout=30)


def validate_inputs(a, temp, package):
    need(a.old_revision == OLD and a.old_sha256 == OLD_SHA
         and git("rev-parse", "HEAD").strip().decode() == a.revision
         and not git("status", "--porcelain", "--untracked-files=normal"))
    for value in (a.pueue, a.pueued, a.old_artifact, a.artifact):
        p = Path(value)
        st = p.lstat()
        need(p.resolve(strict=True) == p and p.is_relative_to(temp)
             and stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid() and st.st_nlink == 1
             and not st.st_mode & 0o022)
    for value, sha in zip((a.pueue, a.pueued), BIN_SHA, strict=True):
        need(Path(value).stat().st_size <= 128*1024*1024 and digest(Path(value).read_bytes()) == sha)
    for value, sha, revision, version in (
            (a.old_artifact, a.old_sha256, OLD, "0.1.5"),
            (a.artifact, a.sha256, a.revision, "0.1.6")):
        need(Path(value).stat().st_size <= package.MAX_ARCHIVE)
        manifest, files = package.parse_artifact(Path(value).read_bytes(), sha, revision)
        need(manifest["version"] == version)
        for name in manifest["source"]:
            need(files[name] == git("show", revision+":"+name))


def scenario(f, home, a, update, route, legacy, cfg, install):
    # Genuine old rows via the existing private manager/native fixture, not
    # the synthetic-login or worker-prefix helper. No fake clock.
    f.stage = "old-install"
    (f.root/"producer-tmp").mkdir(mode=0o700)
    put(f.root/"stock-fixture", b"stock-facade-fixture\n")
    f.run([sys.executable, "-B", str(REPO/"install.py"), "install", "--target", str(f.manager),
           "--artifact", a.old_artifact, "--artifact-sha256", a.old_sha256, "--revision", a.old_revision,
           "--confirm-offline"], env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    old = (f.manager/".local/bin").resolve()
    setup = str(old/"resource-protected-setup")
    f.run([setup, "prepare", "--confirm-private"])
    f.start()
    for group, cap in (("unit", 4), ("cloud-review", 4), ("build", 2), ("heavy", 1), ("opportunistic", 1)):
        f.cli("group", "add", group, "--parallel", str(cap))
    f.cli("parallel", "1")
    f.run([setup, "activate", "--confirm-private", "--client", f.client,
           "--daemon-pid", str(f.child.pid), "--enable-dispatch"])
    f.stage = "genuine-old103"
    # One actual old keyed terminal + 102 old direct native rows (100
    # actual started, two actual dependency failures).
    (f.root/"work-old").mkdir(mode=0o700)
    terminal = f.direct("stock-legacy-seed", "old")
    f.tick()
    f.terminal(terminal, "old")
    # The base Fixture.run has a 35s bound; seed has its own longer bounded
    # subprocess in the existing history acceptance. Keep exact same seam.
    r = subprocess.run([sys.executable, "-I", "-B", str(HERE.with_name("native-pueue-history-upgrade.py")),
                        "--seed", str(f.root), str(old), "102"], env=f.runtime, cwd=f.root,
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=1800)
    f.absent(r.stdout+r.stderr)
    need(r.returncode == 0 and not r.stderr and json.loads(r.stdout)["seeded"] == 102)
    before = f.rows()
    need(len(before) == 103 and all("Done" in row["status"] for row in before.values()))
    daemon = f.child.pid
    stable = {p: p.read_bytes() for p in (f.state/"resource-protected-delivery-v1.json",
              f.state/"resource-registration-index.json", f.q/"custody/keys-v1.json",
              f.q/"queue.yml", f.manager/".config/pueue-admission/config.json")}
    orig = {p: digest(p.read_bytes()) for folder in ("envelopes", "diagnostics")
            for p in (f.q/folder).iterdir() if p.is_file()}
    f.stage = "host-facade-setup"
    home.setup()
    (home.state/"resource-parked").mkdir(mode=0o700)
    put(home.state/"resource-registration-index.json", {})
    put(home.state/"resource-park-dispatch-frozen", b"frozen\n")
    lock = home.route/"handoff.lock"
    put(lock, b"")
    view = legacy.build_view(legacy.read_registry(home.state), ())
    need(view.drained)
    put(home.route/"legacy-native.json", [])
    selection = {"schema": 1, "state": "PROTECTED_ACTIVE",
                 "lock": [lock.stat().st_dev, lock.stat().st_ino],
                 "manager_home": str(f.manager), "generation": old.name,
                 "revision": a.old_revision, "artifact_sha256": a.old_sha256,
                 "manager_config": cfg.load_config(f.manager).identity_digest,
                 "activation_digest": digest(stable[f.state/"resource-protected-delivery-v1.json"]),
                 "legacy_digest": view.digest, "quarantine_digest": None, "legacy_fenced": True}
    selector = home.route/"selector.json"
    put(selector, selection)
    pins = {}
    for name, role in update.SHIMS.items():
        raw = update.shim_bytes(old, role)
        home.shim(name, raw)
        pins[name] = {"sha256": digest(raw), "mode": 0o700}
    # Candidate generation name is not known until stage switch. Verify
    # rewritten plist bytes later from exact installed generation.
    timer_pins = {}
    for role, (args, interval) in update.TIMERS.items():
        label = "fixture.stock."+home.shims.name.rsplit("-", 1)[1]+"."+role
        raw = plistlib.dumps({"Label": label, "ProgramArguments": [str(old/"resource-migration-route"), *args],
                              "StartInterval": interval, "RunAtLoad": True})
        path = home.launch/(label+".plist")
        absent_actor(label)
        home.plist(path, raw)
        timer_pins[role] = {"label": label, "sha256": digest(raw)}
    plan = {"schema": 2, "old_generation": old.name, "old_revision": a.old_revision,
            "old_artifact_sha256": a.old_sha256, "new_revision": a.revision,
            "new_artifact_sha256": a.sha256, "selector_sha256": digest(selector.read_bytes()),
            **{k: selection[k] for k in ("manager_home", "manager_config", "activation_digest", "legacy_digest")},
            "shim_dir": str(home.shims), "shims": pins, "timers": timer_pins, "pending": None,
            "history_migration": {"kind": "authenticated-history-index-v1", "source_version": "0.1.5",
                                  "target_version": "0.1.6"}}
    planpath = f.root/"stock-plan.json"
    put(planpath, plan)
    plan_sha = digest(planpath.read_bytes())
    loaded = False

    def actors(login, planned, generation, active):
        need(login == home.login and planned == plan and active == loaded)

    f.stage = "stock-real-closed-switch"
    # ONLY actor load reporting patched; actual registered login, Path.home,
    # previous/native observations, history subprocess and borrowed locks.
    need(route.login_home() == home.login and Path.home() == home.login)
    with patch.object(update, "actor_state", side_effect=actors):
        install.manage("upgrade-protected-compatible", f.manager, artifact=Path(a.artifact),
                       artifact_sha256=a.sha256, revision=a.revision, compatible_plan=planpath,
                       compatible_plan_sha=plan_sha, compatible_phase="switch")
        progress = json.loads((home.route/update.PROGRESS).read_bytes())
        parity = progress["history"]["parity"]
        need(json.loads(selector.read_bytes())["state"] == "CLOSED"
             and parity["native_count"] == 103 and parity["cold_count"] == 0 and parity["hot_count"] == 103)
        new = (f.manager/".local/bin").resolve()
        # Public shim (not a direct manager command) must deny new work
        # while CLOSED. The command is a harmless marker-free dummy.
        closed = subprocess.run([str(home.bin/"resource-submit"), "unit", "--label", "fixture",
                                 "--request-id", "stock-closed-denied", "--", "/bin/sh", "-c", "exit 99"],
                                cwd=f.root, env={"HOME": str(home.login), "PATH": PATH, "LC_ALL": "C"},
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=15)
        need(closed.returncode == 75 and not closed.stdout and closed.stderr == ROUTE_HOLD and f.rows() == before)
        actor_files, _ = update.actor_files(home.login, plan, old, new, updated=True)
        for path, (raw, _) in tuple(home.plists.items()):
            replacement = raw.replace(str(old/"resource-migration-route").encode(),
                                      str(new/"resource-migration-route").encode(), 1)
            current, expected, mode, actor_pin = actor_files[path]
            need(current == expected == replacement and mode == 0o600)
            home.repin_plist(path, replacement, actor_pin)
        loaded = True
        install.manage("upgrade-protected-compatible", f.manager, compatible_plan=planpath,
                       compatible_plan_sha=plan_sha, compatible_phase="finalize")
    need(json.loads(selector.read_bytes())["schema"] == 2 and json.loads(selector.read_bytes())["state"] == "PROTECTED_ACTIVE"
         and f.rows() == before and f.child.pid == daemon and all(p.read_bytes() == v for p, v in stable.items()))
    for name, role in update.SHIMS.items():
        need((home.shims/name).read_bytes() == update.shim_bytes(new, role))
    f.stage = "stock-facade-matrix"
    environ = {"HOME": str(home.login), "PATH": PATH, "SHELL": "/bin/sh",
               "TMPDIR": str(f.root/"producer-tmp"), "LANG": "C", "LC_ALL": "C",
               "TERM": TERM, "UNLISTED_CANARY": UNLISTED}
    expected = env_digest({os.fsencode(k): os.fsencode(v) for k, v in environ.items()})

    def call(name, args, cwd, rc=0, fixed_error=None):
        start = time.monotonic()
        r = subprocess.run([str(home.bin/name), *args], cwd=cwd, env=environ,
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=40)
        elapsed = time.monotonic()-start
        f.absent(r.stdout+r.stderr)
        need(r.returncode == rc and (not r.stderr if rc == 0 else not r.stdout)
             and (fixed_error is None or r.stderr == fixed_error))
        return r.stdout, elapsed

    call("resource-guard", ["check"], f.root)
    results = {}
    f.stock_completed = results
    for kind, group in ROUTES.items():
        work = f.root/("work-stock-"+kind)
        work.mkdir(mode=0o700)
        key = "stock-"+kind
        args = [kind, "--label", "stock-facade-fixture"]
        if kind != "deploy":
            args += ["--request-id", key]
        args += ["--", sys.executable, "-I", "-B", str(HERE), "--payload", group, expected,
                 str(work), str(home.canary), CANARY]
        peer = f.rows()
        out, elapsed = call("resource-submit", args, work)
        ident = out.strip().decode()
        need(ident.isascii() and ident.isdecimal() and elapsed < 15
             and set(f.rows()) == set(peer)|{ident})
        if kind != "deploy":
            stashed = f.rows()
            custody = durable_fingerprint(f)
            need(stashed[ident]["status"] == {"Stashed": {"enqueue_at": None}})
            same, _ = call("resource-submit", args, work)
            need(same == out and f.rows() == stashed and durable_fingerprint(f) == custody)
            call("resource-submit", [*args[:-1], CANARY+"-changed"], work, rc=75)
            need(f.rows() == stashed and durable_fingerprint(f) == custody and not (work/"executions").exists())
            tick, dispatch = call("resource-park.py", ["service-tick"], work)
            need(tick.strip().decode() == "DISPATCH "+ident and dispatch < 8)
        else:
            dispatch = None
        row = f.terminal(ident, "stock-"+kind)
        receipt, _ = call("resource-migration-route", ["observe", "protected", "status", ident], work)
        receipt = json.loads(receipt)
        need(row["group"] == group and receipt["task_id"] == ident and receipt["native_state"] == "Done"
             and receipt["wrapper_result"] == "Success" and receipt["payload_state"] == "EXIT_OBSERVED"
             and receipt["payload_exit_code"] == 0 and receipt["cleanup_fence"] == "NO_FENCE_OBSERVED")
        after = f.rows()
        custody = durable_fingerprint(f)
        if kind != "deploy":
            same, _ = call("resource-submit", args, work)
            need(same == out and f.rows() == after and durable_fingerprint(f) == custody)
            call("resource-submit", [*args[:-1], CANARY+"-changed"], work, rc=75)
        need(f.rows() == after and durable_fingerprint(f) == custody and all(after[i] == v for i, v in peer.items())
             and (work/"executions").read_bytes() == b"run\n")
        results[kind] = {"prior_rows": len(peer), "intake_seconds": round(elapsed, 3),
                         "dispatch_seconds": None if dispatch is None else round(dispatch, 3),
                         "group": group, "native_done_payload_zero_no_fence": True}
    f.stage = "stock-special-denials"
    work = f.root/"work-stock-unit"
    unchanged = f.rows()
    custody = durable_fingerprint(f)
    command = ["--", "/bin/sh", "-c", "exit 99"]
    for args in (["deploy", "--label", "fixture", "--request-id", "denied-deploy", *command],
                 *([kind, "--label", "fixture", *command] for kind in ROUTES if kind != "deploy"),
                 ["review", "--label", "fixture", "--request-id", "denied-review", "--review-profile", "astra-readonly", *command],
                 ["deploy", "--label", "fixture", "--cloud-run-secret-refs", *command],
                 ["unit", "--label", "fixture", "--request-id", "denied-home", "--payload-home", str(home.login), *command],
                 ["parallel", "--label", "fixture", *command]):
        call("resource-submit", args, work, rc=75, fixed_error=ROUTE_HOLD)
        need(f.rows() == unchanged and durable_fingerprint(f) == custody)
    call("resource-parallel", ["check"], work, rc=75, fixed_error=b"")
    # Valid public commands still work after the grammar-denial cases; do
    # not count a completely unavailable facade as successful rejection.
    call("resource-guard", ["check"], work)
    status, _ = call("resource-status", ["--json"], work)
    status = json.loads(status)
    recovery = status["recovery"]
    need(recovery["state"] == "NO_FENCE_OBSERVED" and recovery["queue_observation"] == "available"
         and recovery["state_observation"] == "available"
         and all(recovery[k] == 0 for k in ("lease_entries", "unmatched_lease_entries", "emergency_entries")))
    final, _ = call("resource-migration-route", ["observe", "protected", "status", ident], work)
    need(json.loads(final) == receipt)
    need(f.rows() == unchanged and durable_fingerprint(f) == custody and f.child.pid == daemon and all(p.read_bytes() == v for p, v in stable.items())
         and all(digest(p.read_bytes()) == v for p, v in orig.items()))
    f.stage = "stock-cleanup"
    f.stop()
    f.scan()
    for timer in timer_pins.values():
        absent_actor(timer["label"])
    no_open_refs([f.root, *home.trees, *home.plists])
    return {"stock_facade_current_hot": 103, "same_daemon": True, "routes": results,
            "special_denials_no_native_add": True, "synthetic_actor_load_only": True}


def main():
    login, temp = runner_home()  # mandatory before any path creation or daemon
    os.umask(0o077)
    sys.path.insert(0, str(REPO))
    import resource_compatible_upgrade as update
    import resource_migration_route as route
    import resource_package as package
    import resource_legacy_routing as legacy
    import resource_config as cfg
    import install
    route.fixed_python()
    parser = argparse.ArgumentParser()
    for name in ("pueue", "pueued", "old-artifact", "old-sha256", "old-revision", "artifact", "sha256", "revision"):
        parser.add_argument("--"+name, required=True)
    a = parser.parse_args()
    validate_inputs(a, temp, package)
    home = OwnedHome(login, update.SHIMS, uuid.uuid4().hex)
    history = runpy.run_path(str(HERE.with_name("native-pueue-history-upgrade.py")))
    root = Path(tempfile.mkdtemp(prefix="pahome-stock-", dir="/tmp")).resolve()
    root_pin = ordinary_dir(root)
    f = history["HistoryFixture"](root, a.pueue, a.pueued)
    f.normal = login
    f.canaries = (b"synthetic-stock-argv", TERM.encode(), UNLISTED.encode(), HOME_CANARY.strip())
    try:
        proof = scenario(f, home, a, update, route, legacy, cfg, install)
        need(f.child is None and ordinary_dir(root) == root_pin)
        home.cleanup()
        shutil.rmtree(root)
    except BaseException as exc:
        # If a stage is uncertain, stop only our exact daemon handle. Keep
        # all fixture state for disposable runner teardown; do not silently
        # delete possibly referenced state or replay a partially accepted job.
        if not stop_failed_daemon(f):
            print(json.dumps({"stage": f.stage, "failure_type": "daemon_stop_unverified"}), flush=True)
            raise SystemExit(1) from None
        import traceback
        print(json.dumps({"stage": f.stage, "failure_type": type(exc).__name__,
                          "completed_routes": getattr(f, "stock_completed", {}),
                          "frames": [(Path(x.filename).name, x.lineno)
                                     for x in traceback.extract_tb(exc.__traceback__)]}), flush=True)
        raise SystemExit(1) from None
    print(json.dumps({"actual_stock_facade": proof}, sort_keys=True), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 7 and sys.argv[1] == "--payload":
        raise SystemExit(payload(*sys.argv[2:]))
    try:
        main()
    except (RuntimeError, OSError, KeyError, ValueError):
        print("stock facade runner preflight HOLD", file=sys.stderr)
        raise SystemExit(75) from None
