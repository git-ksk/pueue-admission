"""Offline installer. No daemon commands, shell startup edits or queue mutations."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import sys
import uuid

SOURCE = Path(__file__).resolve().parent
COMMANDS = ("resource-submit", "resource-status", "resource-guard",
            "resource-telemetry", "resource-parallel")


MODULES = ("resource_admission.py", "resource_cloud_run.py", "resource_config.py",
           "resource_dispatch.py", "resource_ledger.py", "resource_m1_dispatch.py",
           "resource_markers.py", "resource_park.py", "resource_platform.py",
           "resource_recovery.py", "resource_runtime.py", "resource_waiting.py")


def private(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("expected private owner directory")


def inventory(folder):
    result = {}
    for item in folder.iterdir():
        if item.name == "manifest.json":
            continue
        if item.name == "__pycache__":
            private(item)
            continue
        st = item.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid():
            raise ValueError("unexpected package entry")
        result[item.name] = [stat.S_IMODE(st.st_mode), hashlib.sha256(item.read_bytes()).hexdigest()]
    return result


def verify(folder):
    private(folder)
    manifest = folder / "manifest.json"
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("missing manifest")
    files = inventory(folder)
    if set(COMMANDS + MODULES) != files.keys() or files != json.loads(manifest.read_text()):
        raise ValueError("modified installation")


def manage(action, home, generation=None):
    if not home.is_absolute() or home.resolve() != home or home == Path.home().resolve():
        raise ValueError("use a separate absolute canonical HOME")
    local = home / ".local"
    packages = local / "admission-versions"
    link = local / "bin"
    if action == "install":
        home.mkdir(mode=0o700)
        for directory in (local, packages, local / "state", home / "Library", home / "Library/Logs",
                          home / ".config", home / ".config/pueue-admission"):
            directory.mkdir(mode=0o700)
        (local / "state/resource-parked").mkdir(mode=0o700)
        index = local / "state/resource-registration-index.json"
        with index.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({}, stream)
        # No fallback to the user's ordinary client before private endpoint setup.
        cfg = home / ".config/pueue-admission/config.json"
        with cfg.open("x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            json.dump({"version": 1, "paths": {"pueue": str(home / "private-client")}}, stream)
    for path in (home, local, packages):
        private(path)
    fd = os.open(packages, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action != "install":
            target = os.readlink(link)
            if not re.fullmatch(r"admission-versions/[0-9a-f]{32}", target):
                raise ValueError("foreign bin link")
            verify(local / target)
            if action == "doctor":
                print("Verified package", target)
                print("Private client executable:", os.access(home / "private-client", os.X_OK))
                print("Required: macOS arm64, Python 3.14, Pueue 4.0.5")
                print("Observed:", platform.system(), platform.machine(), platform.python_version())
                return
            if action == "uninstall":
                link.unlink()
                print("Commands detached. Offline versions, configuration and state retained.")
                return
        if action == "rollback":
            if not re.fullmatch("[0-9a-f]{32}", generation or ""):
                raise ValueError("specify the previously printed generation")
            version = packages / generation
        elif action in ("install", "upgrade"):
            version = packages / uuid.uuid4().hex
            version.mkdir(mode=0o700)
            (version / "__pycache__").mkdir(mode=0o700)
            for name in COMMANDS + MODULES:
                source = SOURCE / name
                dest = version / source.name
                dest.write_bytes(source.read_bytes())
                dest.chmod(0o700 if source.name in COMMANDS else 0o600)
            (version / "manifest.json").write_text(json.dumps(inventory(version)))
        else:
            raise ValueError("unknown operation")
        verify(version)
        temp = local / (".switch-" + uuid.uuid4().hex)
        temp.symlink_to(version.relative_to(local))
        temp.replace(link)
        print("Active generation", version.name)
    finally:
        os.close(fd)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["doctor", "install", "upgrade", "rollback", "uninstall"])
    parser.add_argument("--target", type=Path, required=True)
    parser.add_argument("--generation")
    parser.add_argument("--confirm-offline", action="store_true")
    args = parser.parse_args()
    if args.action != "doctor" and not args.confirm_offline:
        parser.error("freeze producers, drain, stop the private namespace and pass --confirm-offline")
    os.umask(0o077)
    try:
        manage(args.action, args.target, args.generation)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Installer stopped: {exc}\n")
