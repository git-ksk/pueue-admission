"""Versioned, owner-controlled configuration for cooperative admission.

Configuration never grants a new queue identity or a broader authorization.
Defaults are the existing runtime behavior; integrators apply overrides only
on the same trusted queue and treat any selection error as a hold.
"""
from dataclasses import dataclass, fields, replace
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from types import MappingProxyType
from typing import Mapping


CLASSES = ("review", "unit", "build", "heavy", "emulator", "simulator", "deploy")
MAX_BYTES = 16 * 1024
CAP_DEFAULT = MappingProxyType(dict(zip(CLASSES, (4, 4, 2, 1, 1, 1, 1))))
DISK_DEFAULT = MappingProxyType(dict(zip(CLASSES, (128, 512, 3072, 3072, 2048, 3072, 1024))))
FLOOR_DEFAULT = MappingProxyType(dict(zip(CLASSES, (5., 10., 15., 15., 10., 15., 10.))))
LEGACY_MIN_FLOOR = MappingProxyType({key: 5. if key == "review" else 10. for key in CLASSES})
PROFILE_MODEL = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", re.ASCII)
PROFILE_EFFORTS = frozenset(("low", "medium", "high", "xhigh", "max"))
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


class ConfigError(ValueError):
    """Unsafe or unavailable exact configuration; do not continue with defaults."""


def invalid():
    # Do not include the selected path, unsafe values, or OS exception strings.
    return ConfigError("resource configuration is invalid or unavailable")


@dataclass(frozen=True)
class Paths:
    bin_dir: Path
    state_dir: Path
    pueue: Path
    audit_log: Path
    disk_volume: Path


@dataclass(frozen=True)
class Thresholds:
    critical_free_gib: float = 5.
    local_free_gib: float = 10.
    local_load_max: float = 20.
    review_reserve_gib: float = 5.
    shared_reserve_gib: float = 10.
    second_build_reserve_gib: float = 20.
    extra_unit_reserve_gib: float = 15.
    overlap_reserve_gib: float = 20.
    extra_review_reserve_gib: float = 10.
    expansion_load_max: float = 10.
    swap_min_samples: int = 6
    swap_min_span_seconds: float = 180.
    swap_max_gap_seconds: float = 45.
    swap_max_age_seconds: float = 60.
    swap_rise_limit_mib: float = 512.


@dataclass(frozen=True)
class ReviewProfile:
    name: str = "astra-readonly"
    enabled: bool = True
    model: str = "example-readonly-model"
    reasoning_effort: str = "medium"


@dataclass(frozen=True)
class Policy:
    class_caps: Mapping[str, int]
    disk_mib: Mapping[str, int]
    free_floor_gib: Mapping[str, float]
    minimum_disk_mib: Mapping[str, int]
    minimum_floor_gib: Mapping[str, float]
    thresholds: Thresholds
    review_profile: ReviewProfile


@dataclass(frozen=True)
class Config:
    paths: Paths
    policy: Policy
    identity_digest: str
    is_default: bool


def _fields(value):
    return {f.name: getattr(value, f.name) for f in fields(value)}


def _config(paths, policy, *, is_default):
    record = _fields(policy)
    record.update({k: dict(v) for k, v in record.items() if isinstance(v, Mapping)})
    record["thresholds"] = _fields(policy.thresholds)
    record["review_profile"] = _fields(policy.review_profile)
    payload = {"version": 1, "configured": not is_default, "paths": {k: str(v) for k, v in _fields(paths).items()}, "policy": record}
    canon = json.dumps(payload, ensure_ascii=True, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return Config(paths, policy, hashlib.sha256(canon.encode("utf-8")).hexdigest(), is_default)


def default_config(home=None):
    """Create defaults without filesystem access (does not read any config)."""
    home = Path.home() if home is None else Path(home)
    paths = Paths(home / ".local/bin", home / ".local/state", Path("/opt/homebrew/bin/pueue"),
                  home / "Library/Logs/resource-queue-audit.log", Path("/System/Volumes/Data"))
    policy = Policy(CAP_DEFAULT, DISK_DEFAULT, FLOOR_DEFAULT,
                    MappingProxyType(dict.fromkeys(CLASSES, 0)), LEGACY_MIN_FLOOR,
                    Thresholds(), ReviewProfile())
    return _config(paths, policy, is_default=True)


def _object(value, allowed):
    if type(value) is not dict or value.keys() - set(allowed):
        raise invalid()
    return value


def _constant(value):
    # CPython accepts NaN and Infinity as an extension; this format does not.
    raise invalid()


def _pairs(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise invalid()
        obj[key] = value
    return obj


def _absolute(value, *, root_ok=False):
    if (type(value) is not str or not value.startswith("/") or len(value) > 4096
        or any(ord(c) < 32 or 127 <= ord(c) <= 159 or 0xd800 <= ord(c) <= 0xdfff for c in value)):
        raise invalid()
    if value == "/" and root_ok:
        return Path(value)
    if any(part in ("", ".", "..") for part in value.split("/")[1:]):
        raise invalid()
    return Path(value)


def _overlaps(a, b):
    return a == b or a in b.parents or b in a.parents


def _integer(value, lo, hi):
    if type(value) is not int or not lo <= value <= hi:
        raise invalid()
    return value


def _number(value, lo, hi):
    if type(value) not in (int, float) or not lo <= value <= hi:
        raise invalid()
    return float(value)


def _parse(data, default):
    root = _object(json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_constant),
                   ("version", "paths", "policy"))
    if type(root.get("version")) is not int or root["version"] != 1:
        raise invalid()
    old_paths, old = default.paths, default.policy
    raw_paths = _object(root.get("paths", {}), ("bin_dir", "pueue", "audit_log", "disk_volume"))
    paths = replace(old_paths, **{key: _absolute(value, root_ok=key == "disk_volume") for key, value in raw_paths.items()})
    # HOME authority, executable search, and writable audit logs are
    # separate. This is the lexical check; the configured audit writer also
    # establishes ownership and identity of its actual filesystem targets.
    home = old_paths.state_dir.parent.parent
    state = old_paths.state_dir
    config_dir = home / ".config/pueue-admission"
    log_dir = old_paths.audit_log.parent
    if (log_dir not in paths.audit_log.parents
        or any(_overlaps(paths.bin_dir, item) for item in (state, config_dir, log_dir))
        or any(_overlaps(paths.pueue, item) for item in (state, config_dir, log_dir))
        or paths.pueue == paths.bin_dir):
        raise invalid()

    raw_policy = _object(root.get("policy", {}), ("class_caps", "disk_mib", "free_floor_gib", "thresholds", "review_profile"))
    raw_caps = _object(raw_policy.get("class_caps", {}), CLASSES)
    raw_disk = _object(raw_policy.get("disk_mib", {}), CLASSES)
    raw_floor = _object(raw_policy.get("free_floor_gib", {}), CLASSES)
    caps = {**old.class_caps, **{k: _integer(v,1,old.class_caps[k]) for k,v in raw_caps.items()}}
    disk = {k: _integer(v,old.disk_mib[k],100*1024) for k,v in raw_disk.items()}
    floor = {k: _number(v,old.free_floor_gib[k],9999.) for k,v in raw_floor.items()}

    limits = {
        "critical_free_gib": (5., 9999.),
        "local_free_gib": (10., 9999.),
        "local_load_max": (0.01, 20.),
        "review_reserve_gib": (5., 9999.),
        "shared_reserve_gib": (10., 9999.),
        "second_build_reserve_gib": (20., 9999.),
        "extra_unit_reserve_gib": (15., 9999.),
        "overlap_reserve_gib": (20., 9999.),
        "extra_review_reserve_gib": (10., 9999.),
        "expansion_load_max": (0.01, 10.),
        "swap_min_span_seconds": (180., 330.),
        "swap_max_gap_seconds": (0.01, 45.),
        "swap_max_age_seconds": (0.01, 60.),
        "swap_rise_limit_mib": (0.01, 512.),
    }
    tuned = {}
    for key, value in _object(raw_policy.get("thresholds", {}), _fields(old.thresholds)).items():
        tuned[key] = _integer(value, 6, 31) if key == "swap_min_samples" else _number(value, *limits[key])
    thresholds = replace(old.thresholds, **tuned)
    if (thresholds.critical_free_gib > thresholds.local_free_gib
        or thresholds.review_reserve_gib > thresholds.shared_reserve_gib
        or thresholds.expansion_load_max > thresholds.local_load_max
        or thresholds.swap_min_span_seconds > 30 * thresholds.swap_max_gap_seconds):
        raise invalid()

    raw_profile = _object(raw_policy.get("review_profile", {}), ("enabled", "model", "reasoning_effort"))
    profile = replace(old.review_profile, **raw_profile)
    if (type(profile.enabled) is not bool or type(profile.model) is not str
        or not PROFILE_MODEL.fullmatch(profile.model) or type(profile.reasoning_effort) is not str
        or profile.reasoning_effort not in PROFILE_EFFORTS):
        raise invalid()

    policy = Policy(MappingProxyType(caps), MappingProxyType({**old.disk_mib, **disk}),
                    MappingProxyType({**old.free_floor_gib, **floor}),
                    MappingProxyType({**old.minimum_disk_mib, **disk}),
                    MappingProxyType({**old.minimum_floor_gib, **floor}),
                    thresholds, profile)
    return _config(paths, policy, is_default=False)


def _stable(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _directory_identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode)


def _directory(st):
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not (st.st_mode & 0o022)


def _file(st):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
            and stat.S_IMODE(st.st_mode) in (0o400, 0o600) and st.st_nlink == 1
            and 0 <= st.st_size <= MAX_BYTES)


def _read(path, *, home=None):
    """Open by directory descriptor and keep all default ancestors anchored.

    A conventional file/directory genuinely absent is optional; invalid or
    unusable metadata is different. An explicitly selected path is required.
    """
    fds = []
    try:
        anchor = home if home is not None else path.parent
        fd = os.open(anchor, DIR_FLAGS)
        fds.append(fd)
        # A conventional HOME can be 0755, but must not permit other writers.
        initial = os.fstat(fd)
        if not _directory(initial):
            raise invalid()
        observed = []

        def check_directories():
            if _directory_identity(initial) != _directory_identity(os.lstat(anchor)):
                raise invalid()
            for parent, name, info in observed:
                current = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if _directory_identity(info) != _directory_identity(current):
                    raise invalid()

        dirs = path.parent.relative_to(home).parts if home is not None else ()
        for name in dirs:
            try:
                child = os.open(name, DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                check_directories()
                return None
            fds.append(child)
            info = os.fstat(child)
            if not _directory(info):
                raise invalid()
            observed.append((fd, name, info))
            fd = child

        try:
            lst = os.stat(path.name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            if home is None:
                raise
            check_directories()
            return None
        if not _file(lst):
            raise invalid()
        opened = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        fds.append(opened)
        fst = os.fstat(opened)
        if not _file(fst) or _stable(fst) != _stable(lst):
            raise invalid()

        buf = bytearray()
        while len(buf) <= MAX_BYTES:
            block = os.read(opened, min(4096, MAX_BYTES + 1 - len(buf)))
            if not block:
                break
            buf.extend(block)
        if len(buf) != fst.st_size or _stable(fst) != _stable(os.fstat(opened)):
            raise invalid()
        if _stable(lst) != _stable(os.stat(path.name, dir_fd=fd, follow_symlinks=False)):
            raise invalid()
        check_directories()
        return bytes(buf)
    except OSError:
        raise invalid() from None
    finally:
        for item in reversed(fds):
            os.close(item)


def load_config(home=None, *, path=None):
    """Load the conventional owner-only file, or explicitly require *path*.

    The entry points select only the HOME-relative conventional file. The
    explicit argument is a programmatic seam for isolated tools/tests, not
    a caller-supplied environment flag or a worker argv capability.
    """
    try:
        home = Path.home() if home is None else Path(home)
        if not home.is_absolute():
            raise invalid()
        default = default_config(home)
        optional = path is None
        path = home / ".config/pueue-admission/config.json" if optional else _absolute(os.fspath(path))
        data = _read(path, home=home if optional else None)
        return default if data is None else _parse(data, default)
    except (TypeError, ValueError, RecursionError, OverflowError, RuntimeError):
        raise invalid() from None
