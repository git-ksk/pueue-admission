"""Authenticated payload candidate; source-only until packaging and custody acceptance.

The caller supplies an authenticated native identity and an externally
managed fixture key. The native queue must never see Payload fields.
"""
import base64
import hashlib
import hmac
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import datetime
import json
import os
import re
import secrets
import stat

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"pueue-payload-poc-v1\0"
NONCE_SIZE = 12
MAX_RECORD = 256 * 1024
_HEX32 = re.compile(r"[0-9a-f]{32}", re.ASCII)
_HEX64 = re.compile(r"[0-9a-f]{64}", re.ASCII)
_ID = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)
_TIMESTAMP = re.compile(r"[0-9TZz:.\-+]{1,80}", re.ASCII)


class PayloadUnavailable(RuntimeError):
    """No launch authority; do not fall back to plaintext or retry."""


def _fail():
    return PayloadUnavailable("sealed payload unavailable; hold")


def _json(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True)
class Binding:
    queue: str
    token: str
    task_id: str
    created_at: str
    config_digest: str

    def aad(self):
        values = [
            (self.queue, _HEX32), (self.token, _HEX32), (self.task_id, _ID),
            (self.created_at, _TIMESTAMP), (self.config_digest, _HEX64),
        ]
        if not all(isinstance(v, str) and pattern.fullmatch(v) for v, pattern in values):
            raise _fail()
        try:
            stamp = datetime.fromisoformat(self.created_at)
            if stamp.utcoffset() is None:
                raise ValueError
        except ValueError:
            raise _fail() from None
        # Schema/route are deliberately distinct from any future production
        # wire format. Keep actual argv, env and cwd out of unencrypted AAD.
        return MAGIC + _json(["native-fixture", *(v for v, _ in values)])


@dataclass(frozen=True, repr=False)
class Payload:
    argv: tuple
    cwd: bytes
    env: dict


def _bytes_arg(value):
    return isinstance(value, bytes) and b"\x00" not in value


def _encode_payload(payload):
    if (not isinstance(payload, Payload) or not isinstance(payload.argv, tuple)
            or not payload.argv or not all(_bytes_arg(x) for x in payload.argv)
            or not payload.argv[0] or not _bytes_arg(payload.cwd)
            or not os.path.isabs(payload.cwd) or not isinstance(payload.env, dict)
            or not all(_bytes_arg(k) and k and b"=" not in k and _bytes_arg(v)
                       for k, v in payload.env.items())):
        raise _fail()

    def b64(data):
        return base64.b64encode(data).decode("ascii")

    encoded = _json([
        [b64(a) for a in payload.argv], b64(payload.cwd),
        [[b64(k), b64(v)] for k, v in payload.env.items()],
    ])
    if len(encoded) > MAX_RECORD - len(MAGIC) - NONCE_SIZE - 16:
        raise _fail()
    return encoded


def _decode_payload(encoded):
    def b64(text):
        if not isinstance(text, str):
            raise _fail()
        return base64.b64decode(text, validate=True)

    argv, cwd, pairs = json.loads(encoded)
    if not isinstance(argv, list) or not isinstance(pairs, list):
        raise _fail()
    env = {}
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 2:
            raise _fail()
        key, value = map(b64, pair)
        if key in env:
            raise _fail()
        env[key] = value
    result = Payload(tuple(map(b64, argv)), b64(cwd), env)
    if _encode_payload(result) != encoded:
        raise _fail()
    return result


class Store:
    """Private, pre-created directory; key custody is outside this module."""

    def __init__(self, root, key):
        if not isinstance(key, bytes) or len(key) != 32:
            raise _fail()
        self.root = os.fspath(root)
        self._cipher = AESGCM(key)

    @contextmanager
    def _directory(self):
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                raise _fail()
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _open_new(fd, name):
        return os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                       0o600, dir_fd=fd)

    @staticmethod
    def _write_private(file_fd, contents):
        with os.fdopen(file_fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())

    def _publish_record(self, fd, name, contents):
        temp = ".pending-" + secrets.token_hex(16)
        file_fd = self._open_new(fd, temp)
        try:
            self._write_private(file_fd, contents)
            # A private same-directory link publishes a fully written file
            # without replacing a prior token's record. An interrupted
            # publish (extra link/ambiguous commit) must fail closed.
            os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=fd)
        os.fsync(fd)

    def seal(self, binding, payload):
        try:
            aad = binding.aad()
            encoded = _encode_payload(payload)
            nonce = os.urandom(NONCE_SIZE)
            record = MAGIC + nonce + self._cipher.encrypt(nonce, encoded, aad)
            with self._directory() as fd:
                self._publish_record(fd, binding.token + ".sealed", record)
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError):
            raise _fail() from None

    def _read(self, fd, token):
        record_fd = os.open(token + ".sealed", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                            dir_fd=fd)
        with os.fdopen(record_fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or not len(MAGIC) + NONCE_SIZE + 16 <= info.st_size <= MAX_RECORD):
                raise _fail()
            value = stream.read(MAX_RECORD + 1)
            after = os.fstat(stream.fileno())
            if (len(value) != info.st_size or info.st_size != after.st_size
                    or info.st_mtime_ns != after.st_mtime_ns
                    or info.st_ctime_ns != after.st_ctime_ns
                    or after.st_nlink != 1 or not value.startswith(MAGIC)):
                raise _fail()
        return value

    def inspect(self, binding):
        """Authenticated preflight only; no authority to launch."""
        try:
            aad = binding.aad()
            with self._directory() as fd:
                record = self._read(fd, binding.token)
                start = len(MAGIC)
                end = start + NONCE_SIZE
                return _decode_payload(self._cipher.decrypt(record[start:end], record[end:], aad))
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError):
            raise _fail() from None

    def claim(self, binding):
        """Authenticate and consume once before launch, even if launch later fails.

        A marker is a replay fence, not a successful execution receipt.
        Uncertain marker or fsync failures are HOLD, not permission to retry.
        """
        try:
            aad = binding.aad()
            with self._directory() as fd:
                record = self._read(fd, binding.token)
                start = len(MAGIC)
                end = start + NONCE_SIZE
                payload = _decode_payload(self._cipher.decrypt(record[start:end], record[end:], aad))
                self._write_private(self._open_new(fd, binding.token + ".claimed"), b"claimed\n")
                os.fsync(fd)
                return payload
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError):
            raise _fail() from None


APPROVAL = "isolated-synthetic-direct-build-v1"
PARK_APPROVAL = "isolated-synthetic-keyed-park-build-v1"
KIND = "build"
DISK = 512
FLOOR = 15
_SHA = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[0-9a-f]{32}")


def reject():
    return PayloadUnavailable("isolated delivery held")


@dataclass(frozen=True)
class Context:
    request_alias: str
    payload_proof: str
    manager_config: str
    policy: str
    kind: str = KIND
    disk_mib: int = DISK
    floor_gib: int = FLOOR
    approval: str = APPROVAL
    native_group: str = "heavy"

    def record(self):
        if (not all(type(x) is str and _SHA.fullmatch(x) for x in (
                self.request_alias, self.payload_proof, self.manager_config, self.policy))
                or self.kind != KIND or type(self.disk_mib) is not int or self.disk_mib != DISK
                or type(self.floor_gib) is not int or self.floor_gib != FLOOR
                or self.approval not in (APPROVAL, PARK_APPROVAL)
                or self.native_group not in ("heavy", "build")
                or (self.approval == PARK_APPROVAL and self.native_group != "heavy")):
            raise reject()
        return asdict(self)


@dataclass(frozen=True)
class BoundAttempt:
    native: Binding
    context: Context

    @property
    def token(self):
        return self.native.token

    def aad(self):
        return self.native.aad() + b"\0opaque-direct-lane-v2\0" + _json(self.context.record())


def _derive(master, name):
    if type(master) is not bytes or len(master) != 32:
        raise reject()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pueue-admission/isolated-direct-lane-v2/" + name).derive(master)


class FixtureLane:
    """Testing helper; injected key only, no live credential lookup or install."""

    def __init__(self, path, fixture_key):
        self.store = Store(path, _derive(fixture_key, b"envelope"))
        self._alias_key = _derive(fixture_key, b"request-alias")
        self._payload_key = _derive(fixture_key, b"payload-proof")
        self._native_key = _derive(fixture_key, b"park-fingerprint")
        self._release_key = _derive(fixture_key, b"direct-release")

    def _proof(self, payload):
        return hmac.new(self._payload_key, _encode_payload(payload), hashlib.sha256).hexdigest()

    def context(self, request_id, payload, config_digest, policy_digest, *, approval=APPROVAL):
        if type(request_id) is not bytes or not request_id or len(request_id) > 256:
            raise reject()
        alias = hmac.new(self._alias_key, request_id, hashlib.sha256).hexdigest()
        ctx = Context(alias, self._proof(payload), config_digest, policy_digest, approval=approval)
        ctx.record()
        return ctx

    def reserve(self, ctx, token):
        """One reservation per alias; unknown native add outcome stays held."""
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise reject()
        data = _json({"schema": 2, "token": token, "context": ctx.record()})
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd, ctx.request_alias + ".intent", data)
        except OSError:
            raise reject() from None

    def fingerprint(self, virtual_row):
        # The old park registry fingerprint would expose an unkeyed digest
        # of the actual command/path. Retain its identity fields, but use a
        # separate fixture-specific, keyed digest.
        identity = [virtual_row.get(k) for k in ("created_at", "group", "path", "command")]
        return hmac.new(self._native_key, _json(identity), hashlib.sha256).hexdigest()

    def _read_record(self, name, maximum=4096):
        if type(name) is not str or not re.fullmatch(r"(?:[0-9a-f]{64}\.intent|[0-9a-f]{32}\.(?:bound|release))", name):
            raise reject()
        try:
            with self.store._directory() as fd:
                handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                with os.fdopen(handle, "rb") as src:
                    info = os.fstat(src.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                            or not 0 < info.st_size <= maximum):
                        raise reject()
                    value = src.read(maximum + 1)
                    after = os.fstat(src.fileno())
                    if (len(value) != info.st_size or after.st_size != info.st_size
                            or after.st_mtime_ns != info.st_mtime_ns
                            or after.st_ctime_ns != info.st_ctime_ns or after.st_nlink != 1):
                        raise reject()
                    return json.loads(value)
        except (OSError, ValueError, TypeError):
            raise reject() from None

    def check_intent(self, bound):
        ctx = bound.context
        bound.aad()  # validate both context and native identity before any path access
        recorded = self._read_record(ctx.request_alias + ".intent")
        if recorded != {"schema": 2, "token": bound.token, "context": ctx.record()}:
            raise reject()

    def bind_stashed(self, bound, payload):
        self.check_intent(bound)
        if not hmac.compare_digest(bound.context.payload_proof, self._proof(payload)):
            raise reject()
        self.store.seal(bound, payload)
        # A caller enqueues only after both the sealed record and this
        # release witness were synced. Not an authority for manual starts.
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd, bound.token + ".bound",
                                           _json({"schema": 2, "context": bound.context.record(),
                                                  "native": asdict(bound.native)}))
        except OSError:
            raise reject() from None

    def bound_attempt(self, native):
        native.aad()  # validate token before constructing any path
        try:
            data = self._read_record(native.token + ".bound")
            if (set(data) != {"schema", "context", "native"} or data["schema"] != 2
                    or data["native"] != asdict(native)):
                raise reject()
            ctx = Context(**data["context"])
        except (TypeError, KeyError, ValueError):
            raise reject() from None
        bound = BoundAttempt(native, ctx)
        self.check_intent(bound)
        return bound

    def _release_record(self,bound):
        if bound.context.approval!=APPROVAL:
            raise reject()
        tag=hmac.new(self._release_key,bound.aad(),hashlib.sha256).hexdigest()
        return {"schema":1,"tag":tag}

    def authorize_release(self,bound):
        if self.bound_attempt(bound.native)!=bound:
            raise reject()
        self.inspect(bound)
        record=self._release_record(bound)
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd,bound.token+".release",_json(record))
        except OSError:
            raise reject() from None

    def verify_release(self,bound):
        if self.bound_attempt(bound.native)!=bound:
            raise reject()
        expected=self._release_record(bound)
        actual=self._read_record(bound.token+".release")
        if (type(actual) is not dict or set(actual)!=set(expected)
                or type(actual.get("schema")) is not int or actual["schema"]!=expected["schema"]
                or type(actual.get("tag")) is not str
                or not hmac.compare_digest(actual["tag"],expected["tag"])):
            raise reject()

    def _verify_payload(self, bound, payload):
        if not hmac.compare_digest(bound.context.payload_proof, self._proof(payload)):
            raise reject()
        return payload

    def inspect(self, bound):
        self.check_intent(bound)
        return self._verify_payload(bound, self.store.inspect(bound))

    def consume(self, bound, prepared):
        if self.bound_attempt(bound.native) != bound:
            raise reject()
        actual = self._verify_payload(bound, self.store.claim(bound))
        if actual != prepared:
            raise reject()
        return actual


# Source-only test provider. No package install dependency, no live key
# lookup, no generic arbitrary command interface. The public CLI's default
# route is unchanged. These constants identify the exact disposable fixture.
FIXTURE_LABEL = "SEALED_SYNTHETIC_LABEL_CANARY"
FIXTURE_REQUEST = b"isolated-source-build-fixture-v1"
FIXTURE_CWD = "SEALED_SYNTHETIC_CWD_CANARY"
FIXTURE_ARGS = (b"", b"SEALED_SYNTHETIC_ARG_CANARY", b"--token=synthetic\n \xff ' $PATH",
                "日本語".encode("utf-8"))
FIXTURE_ENV = {b"LC_ALL": b"C", b"PYTHONCOERCECLOCALE": b"0",
               b"ENVELOPE_TEST_VALUE": b"SEALED_SYNTHETIC_ENV_CANARY",
               b"ENVELOPE_TEST_EMPTY": b""}
NATIVE_LABEL = "opaque-source-build-fixture"


class SourceFixture:
    """Explicit native test delivery lane, restricted to isolated source."""
    def __init__(self, rt, ad):
        from pathlib import Path
        import subprocess
        import sys
        self.rt, self.ad = rt, ad
        self.root = rt.H.parent
        self.source = Path(__file__).resolve().parent
        self.python = os.path.abspath(sys.executable)
        self.subprocess = subprocess
        self._check_root()
        self.authority_snapshot=None
        self._authority()
        key=self._private(self.root / "vault" / "test-key", 32)
        self.key_digest=hashlib.sha256(key).digest()
        self.lane = FixtureLane(self.root / "envelopes", key)
        self.payload = Payload(tuple(map(os.fsencode, (
            self.python, "-B", str(self.source / "tools/native-pueue-payload-envelope-poc.py"),
            "--payload"))) + FIXTURE_ARGS, os.fsencode(self.root / FIXTURE_CWD), FIXTURE_ENV)
        self.ctx = self.lane.context(FIXTURE_REQUEST, self.payload, rt.CONFIG.identity_digest,
                                     self._policy_digest())
        # No ordinary native call can escape from the fixture.
        import resource_park
        rt.P = resource_park.P = str(self.root / "intentionally-unavailable-native-client")

    def _check_root(self):
        from pathlib import Path
        rt, root = self.rt, self.root
        if (rt.INSTALLED or not rt.CONFIG.is_default or root.parent != Path("/tmp").resolve()
                or not root.name.startswith("pqenv-") or root.resolve() != root
                or rt.H != root / "home" or Path.home() != rt.H
                or rt.B != rt.H / ".local/bin" or rt.S != rt.H / ".local/state"):
            raise reject()
        for path in (root, rt.H, rt.H / ".local", rt.B, rt.S, root / "vault",
                     root / "envelopes", root / FIXTURE_CWD,
                     *(root / name for name in ("data","run","tmp","conf","cache","state"))):
            st = path.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o700 or path.resolve() != path):
                raise reject()

    def _private(self, path, limit):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1
                    or not 0 < st.st_size <= limit):
                raise reject()
            raw = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
            if (len(raw) != st.st_size or after.st_size != st.st_size
                    or after.st_mtime_ns != st.st_mtime_ns or after.st_ctime_ns != st.st_ctime_ns
                    or after.st_nlink != 1):
                raise reject()
            return raw

    def _current_lane(self):
        current=self._private(self.root / "vault" / "test-key", 32)
        if not hmac.compare_digest(hashlib.sha256(current).digest(),self.key_digest):
            raise reject()
        return FixtureLane(self.root / "envelopes",current)

    def _policy_digest(self):
        import resource_config as rc
        policy = rc._fields(self.rt.CONFIG.policy)
        for key in ("class_caps", "disk_mib", "free_floor_gib", "minimum_disk_mib", "minimum_floor_gib"):
            policy[key] = dict(policy[key])
        policy["thresholds"] = rc._fields(self.rt.CONFIG.policy.thresholds)
        policy["review_profile"] = rc._fields(self.rt.CONFIG.policy.review_profile)
        return hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(",", ":"),
                                         allow_nan=False).encode("ascii")).hexdigest()

    def _authority(self):
        self._check_root()
        root = self.root
        config = json.dumps({"shared": {"pueue_directory": str(root / "data"),
                            "runtime_directory": str(root / "run"),
                            "unix_socket_path": str(root / "p.sock"),
                            "unix_socket_permissions": 0o700, "pid_path": str(root / "p.pid"),
                            "alias_file": str(root / "aliases.yml"), "use_unix_socket": True}}).encode()
        if self._private(root / "queue.yml", 8192) != config:
            raise reject()
        meta = json.loads(self._private(root / "worker-authority.json", 4096))
        from pathlib import Path
        if (type(meta) is not dict or set(meta)!={"queue","pid","client"}
                or type(meta["queue"]) is not str or not _TOKEN.fullmatch(meta["queue"])
                or type(meta["pid"]) is not int or meta["pid"]<=1
                or type(meta["client"]) is not str):
            raise reject()
        client=Path(meta["client"])
        if (not client.is_absolute() or client.resolve()!=client or client.name!="pueue"):
            raise reject()
        cs=client.lstat()
        if not stat.S_ISREG(cs.st_mode) or not os.access(client,os.X_OK):
            raise reject()
        sock, pidfile = (root / "p.sock").lstat(), (root / "p.pid").lstat()
        if (not stat.S_ISSOCK(sock.st_mode) or sock.st_uid != os.getuid()
                or stat.S_IMODE(sock.st_mode) != 0o700 or not stat.S_ISREG(pidfile.st_mode)
                or pidfile.st_uid != os.getuid() or pidfile.st_nlink!=1):
            raise reject()
        fd=os.open(root/"p.pid",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if ((st.st_dev,st.st_ino)!=(pidfile.st_dev,pidfile.st_ino)
                    or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                    or st.st_nlink!=1 or not 0<st.st_size<=32
                    or f.read(33).strip()!=str(meta["pid"]).encode()):
                raise reject()
        os.kill(meta["pid"], 0)
        digest=hashlib.sha256(config).hexdigest()
        snapshot=(meta,digest,(sock.st_dev,sock.st_ino),(pidfile.st_dev,pidfile.st_ino),
                  (cs.st_dev,cs.st_ino,cs.st_size,cs.st_mtime_ns,cs.st_ctime_ns))
        if self.authority_snapshot is None:
            self.authority_snapshot=snapshot
        elif self.authority_snapshot!=snapshot:
            raise reject()
        return meta,digest

    def _cli(self, args):
        meta, _ = self._authority()
        root = self.root
        env = {"HOME": str(root / "home"), "PATH": "/usr/bin:/bin", "LC_ALL": "C",
               "SHELL": "/bin/sh", "TMPDIR": str(root / "tmp"),
               **{f"XDG_{name.upper()}_HOME": str(root / folder) for name, folder in (
                   ("config", "conf"), ("data", "data"), ("state", "state"), ("cache", "cache"))},
               "XDG_RUNTIME_DIR": str(root / "run")}
        r = self.subprocess.run([meta["client"], "--config", str(root / "queue.yml"),
                                 "--color", "never", *args], cwd=root, env=env,
                                stdin=self.subprocess.DEVNULL, capture_output=True, timeout=4)
        if r.returncode:
            raise reject()
        return r.stdout

    def _wire(self, token):
        # No raw input, label, env, cwd, or key is forwarded.
        return [self.python, "-B", str(self.source / "resource-submit"), "v2-run",
                "--class", KIND, "--token", token, "--disk-mib", str(DISK),
                "--min-free-gib", str(FLOOR), "--fixture-opaque-worker"]

    def _raw(self):
        return json.loads(self._cli(["status", "--json"]))

    def _native(self, raw, token, phase):
        import shlex
        meta, digest = self._authority()
        matches = []
        for ident, row in raw["tasks"].items():
            if type(row["id"]) is not int or str(row["id"]) != ident:
                raise reject()
            words = shlex.split(row["command"])
            if token not in words:
                continue
            group = row["group"]
            if (group not in self.ad.allowed_groups(KIND) or words != self._wire(token)
                    or row["command"] != row["original_command"] or row["path"] != str(self.root)
                    or row["label"] != NATIVE_LABEL or type(row["status"]) is not dict
                    or set(row["status"])!={phase}
                    or (phase == "Stashed" and row["status"] != {"Stashed": {"enqueue_at": None}})):
                raise reject()
            bind = Binding(meta["queue"], token, ident, row["created_at"], digest)
            bind.aad()
            matches.append((bind, row))
        if len(matches) != 1:
            raise reject()
        return matches[0]

    def submit(self, label, cmd, disk, floor):
        from pathlib import Path
        import secrets
        if (label != FIXTURE_LABEL or tuple(map(os.fsencode, cmd)) != self.payload.argv
                or os.fsencode(Path.cwd()) != self.payload.cwd or disk != DISK or floor != FLOOR
                or not self.ad.valid_estimates(KIND, disk, floor)
                or any(os.environb.get(k) != v for k, v in FIXTURE_ENV.items())):
            raise reject()
        self.rt.ensure_current_config()
        token=secrets.token_hex(16)
        with self.rt.Gate(wait=2):
            snap=self._raw()
            if snap["tasks"] or not self.ad.group_ok(snap):
                raise reject()
            group=self.ad.submit_group(KIND, snap)
            self.ctx=replace(self.ctx,native_group=group)
            self.lane=self._current_lane()
            self.lane.reserve(self.ctx, token)
            before=datetime.now().astimezone()
            ident=self._cli(["add","--stashed","--group",group,"--label",NATIVE_LABEL,
                            "--print-task-id","--escape","--",*self._wire(token)]).strip().decode("ascii")
            bind,row=self._native(self._raw(),token,"Stashed")
            if (bind.task_id != ident or group != row["group"]
                    or not before <= datetime.fromisoformat(bind.created_at) <= datetime.now().astimezone()):
                raise reject()
            self.lane.bind_stashed(BoundAttempt(bind,self.ctx),self.payload)
            self.rt.ensure_current_config()
            fresh, row=self._native(self._raw(),token,"Stashed")
            if fresh != bind or row["group"] != group:
                raise reject()
            # A bound stash is not release authorization. The negative
            # fixture deliberately stops before the durable release intent.
            if (self.root/"fixture-stop-before-release").exists():
                raise reject()
            self.rt.ensure_current_config()
            current=self._current_lane()
            current.authorize_release(BoundAttempt(bind,self.ctx))
            self._cli(["enqueue",ident])
        print(ident,flush=True)
        return 0

    def worker(self, token, main):
        import shlex,sys
        from pathlib import Path
        import resource_waiting as waiting
        if Path.cwd()!=self.root:
            raise reject()
        native,row=self._native(self._raw(),token,"Running")
        self.ctx=replace(self.ctx,native_group=row["group"])
        bound=self.lane.bound_attempt(native)
        self.lane.verify_release(bound)
        prepared=self.lane.inspect(bound)
        if bound.context!=self.ctx or prepared!=self.payload:
            raise reject()
        group=row["group"]
        attempt=waiting.native_attempt(row["status"])
        if attempt is None:
            raise reject()
        virtual=[str(self.rt.B/"resource-submit"),"v2-run","--class",KIND,"--token",token,
                 "--disk-mib",str(DISK),"--min-free-gib",str(FLOOR),"--",*map(os.fsdecode,prepared.argv)]
        def project(*,env=None,timeout=10):
            raw=self._raw()
            fresh,current=self._native(raw,token,"Running")
            if (fresh!=native or current["group"]!=group
                    or waiting.native_attempt(current["status"])!=attempt):
                raise reject()
            projected=shlex.join(virtual)
            return {**raw,"tasks":{**raw["tasks"],native.task_id:{**current,
                    "command":projected,"original_command":projected,"path":os.fsdecode(prepared.cwd)}}}
        self.rt.state=project
        self.ad.snapshot=lambda:(10 if (self.root/"fixture-low-headroom").exists() else 30,1,(1,1))
        self.rt.ensure_current_config()
        project()
        os.chdir(prepared.cwd)
        sys.argv=virtual
        self.bound,self.prepared,self.project=bound,prepared,project
        return main(self)

    def claim(self):
        # Called at the existing post-outcome, pre-spawn verification hook
        # while launch_serial and the start gate remain held.
        self.rt.ensure_current_config()
        self.project()
        if self.bound.context!=self.ctx or self._policy_digest()!=self.ctx.policy:
            raise reject()
        current=self._current_lane()
        current.verify_release(self.bound)
        actual=current.consume(self.bound,self.prepared)
        if actual!=self.payload or os.fsencode(os.getcwd())!=actual.cwd:
            raise reject()
