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

from pathlib import Path
_generation=Path(__file__).resolve().parent
if _generation.parent.name=="admission-versions":
    from resource_package import activate_dependencies
    activate_dependencies(_generation)

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"pueue-payload-poc-v2\0"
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


def _strict_json(value):
    def object_pairs(pairs):
        result={}
        for key,item in pairs:
            if key in result:
                raise ValueError("ambiguous metadata")
            result[key]=item
        return result
    return json.loads(value,object_pairs_hook=object_pairs)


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
    label: bytes = b""


def _bytes_arg(value):
    return isinstance(value, bytes) and b"\x00" not in value


def _encode_payload(payload):
    if (not isinstance(payload, Payload) or not isinstance(payload.argv, tuple)
            or not payload.argv or not all(_bytes_arg(x) for x in payload.argv)
            or not payload.argv[0] or not _bytes_arg(payload.cwd)
            or not os.path.isabs(payload.cwd) or not _bytes_arg(payload.label) or not isinstance(payload.env, dict)
            or not all(_bytes_arg(k) and k and b"=" not in k and _bytes_arg(v)
                       for k, v in payload.env.items())):
        raise _fail()

    def b64(data):
        return base64.b64encode(data).decode("ascii")

    encoded = _json([
        [b64(a) for a in payload.argv], b64(payload.cwd),
        [[b64(k), b64(v)] for k, v in sorted(payload.env.items())], b64(payload.label),
    ])
    if len(encoded) > MAX_RECORD - len(MAGIC) - NONCE_SIZE - 16:
        raise _fail()
    return encoded


def _decode_payload(encoded):
    def b64(text):
        if not isinstance(text, str):
            raise _fail()
        return base64.b64decode(text, validate=True)

    argv, cwd, pairs, label = json.loads(encoded)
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
    result = Payload(tuple(map(b64, argv)), b64(cwd), env, b64(label))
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


APPROVAL = "isolated-synthetic-direct-v2"
PARK_APPROVAL = "isolated-synthetic-keyed-park-v2"
KIND = "build"
DISK = 512
FLOOR = 15
_SHA = re.compile(r"[0-9a-f]{64}")
_TOKEN = re.compile(r"[0-9a-f]{32}")


def reject():
    return PayloadUnavailable("isolated delivery held")


def valid_key_reference(key_id,version):
    return type(key_id) is str and type(version) is int and (
        (key_id,version) in (("isolated-test-key",1),("isolated-rotated-key",2)))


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
    key_id: str = "isolated-test-key"
    key_version: int = 1
    review_profile: str = ""
    cloud_ref_digest: str = ""

    def record(self):
        if (not all(type(x) is str and _SHA.fullmatch(x) for x in (
                self.request_alias, self.payload_proof, self.manager_config, self.policy))
                or self.kind not in ("build","heavy","unit","review","emulator","simulator","deploy")
                or type(self.disk_mib) is not int or not 0 < self.disk_mib <= 102400
                or type(self.floor_gib) not in (int,float) or not 10 <= self.floor_gib < 10000
                or self.approval not in (APPROVAL, PARK_APPROVAL)
                or type(self.review_profile) is not str or type(self.cloud_ref_digest) is not str
                or (self.review_profile and (self.kind!="review" or self.approval!=APPROVAL
                                             or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}",self.review_profile)))
                or (self.kind=="deploy" and (self.approval!=APPROVAL or not _SHA.fullmatch(self.cloud_ref_digest)))
                or (self.kind!="deploy" and self.cloud_ref_digest)
                or not valid_key_reference(self.key_id,self.key_version)
                or self.native_group not in ((("heavy","build") if self.approval==APPROVAL else ("heavy",))
                    if self.kind=="build" else ({"unit":"unit","review":"cloud-review"}.get(self.kind,"heavy"),))):
            raise reject()
        return asdict(self)


def decode_context(raw):
    if type(raw) is not dict:
        raise reject()
    try:
        ctx=Context(**raw)
        expected=ctx.record()
        if set(raw)!=set(expected) or any(type(raw[k]) is not type(v) or raw[k]!=v
                                          for k,v in expected.items()):
            raise reject()
        return ctx
    except (TypeError,ValueError,KeyError):
        raise reject() from None


@dataclass(frozen=True)
class BoundAttempt:
    native: Binding
    context: Context

    @property
    def token(self):
        return self.native.token

    def aad(self):
        return self.native.aad() + b"\0opaque-delivery-v3\0" + _json(self.context.record())


def _derive(master, name):
    if type(master) is not bytes or len(master) != 32:
        raise reject()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"pueue-admission/isolated-direct-lane-v2/" + name).derive(master)


class FixtureLane:
    """Testing helper; injected key only, no live credential lookup or install."""

    def __init__(self, path, fixture_key, provider=None):
        self.provider=provider
        self.store = Store(path, _derive(fixture_key, b"envelope"))
        self._alias_key = _derive(fixture_key, b"request-alias")
        self._payload_key = _derive(fixture_key, b"payload-proof")
        self._native_key = _derive(fixture_key, b"park-fingerprint")
        self._release_key = _derive(fixture_key, b"delivery-release")
        self._request_key = _derive(fixture_key, b"request-contract")
        self._entry_key = _derive(fixture_key, b"accepted-entry")
        self._telemetry_key = _derive(fixture_key,b"telemetry-identity")

    def _payload_store(self,bound):
        ctx=bound.context
        ctx.record()
        if self.provider is None:
            if (ctx.key_id,ctx.key_version)!=("isolated-test-key",1):
                raise reject()
            return self.store
        key=self.provider.get_decrypt_key(ctx.key_id,ctx.key_version)
        return Store(self.store.root,_derive(key,b"envelope"))

    def select_key(self,ctx):
        # Stable alias/contract identity survives encryption rotation. An
        # accepted or uncertain request always refers to its original key.
        ctx.record()
        try:
            with self.store._directory() as fd:
                os.stat(ctx.request_alias+".intent",dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            key=self.provider.current_encrypt_key()
            return replace(ctx,key_id=key.key_id,key_version=key.version)
        value=self._read_record(ctx.request_alias+".intent")
        try:
            if (type(value) is not dict or set(value)!={"schema","token","context"}
                    or type(value["schema"]) is not int or value["schema"]!=2 or type(value["token"]) is not str
                    or not _TOKEN.fullmatch(value["token"])):
                raise reject()
            previous=decode_context(value["context"])
            previous.record()
            if previous.request_alias!=ctx.request_alias:
                raise reject()
            self.provider.get_decrypt_key(previous.key_id,previous.key_version)
            return replace(ctx,key_id=previous.key_id,key_version=previous.key_version)
        except (TypeError,ValueError,KeyError):
            raise reject() from None

    def _proof(self, payload):
        return hmac.new(self._payload_key, _encode_payload(payload), hashlib.sha256).hexdigest()

    def context(self, request_id, payload, config_digest, policy_digest, *, approval=APPROVAL,
                kind=KIND,disk=DISK,floor=FLOOR,group="heavy",key_id="isolated-test-key",key_version=1,review_profile="",cloud_ref_digest=""):
        if type(request_id) is not bytes or not request_id or len(request_id) > 256:
            raise reject()
        alias = hmac.new(self._alias_key, request_id, hashlib.sha256).hexdigest()
        ctx = Context(alias, self._proof(payload), config_digest, policy_digest, kind=kind,disk_mib=disk,
                      floor_gib=floor,approval=approval,native_group=group,key_id=key_id,key_version=key_version,
                      review_profile=review_profile,cloud_ref_digest=cloud_ref_digest)
        ctx.record()
        return ctx

    def request_digest(self,ctx):
        return hmac.new(self._request_key,_json(ctx.record()),hashlib.sha256).hexdigest()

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

    def telemetry_digests(self,row,argv):
        return tuple(hmac.new(self._telemetry_key,scope+b"\0"+_json(value),hashlib.sha256).hexdigest()
                     for scope,value in ((b"cwd",row["path"]),(b"argv",argv)))

    def fingerprint(self, virtual_row):
        # The old park registry fingerprint would expose an unkeyed digest
        # of the actual command/path. Retain its identity fields, but use a
        # separate fixture-specific, keyed digest.
        identity = [virtual_row.get(k) for k in ("created_at", "group", "path", "command")]
        return hmac.new(self._native_key, _json(identity), hashlib.sha256).hexdigest()

    def _read_record(self, name, maximum=4096):
        if type(name) is not str or not re.fullmatch(r"(?:[0-9a-f]{64}\.intent|[0-9a-f]{32}\.(?:bound|release|attempt-observed|entered))", name):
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
                    return _strict_json(value)
        except (OSError, ValueError, TypeError, RecursionError):
            raise reject() from None

    def check_intent(self, bound):
        ctx = bound.context
        bound.aad()  # validate both context and native identity before any path access
        recorded = self._read_record(ctx.request_alias + ".intent")
        if (type(recorded) is not dict or set(recorded)!={"schema","token","context"}
                or type(recorded["schema"]) is not int or recorded["schema"]!=2
                or type(recorded["token"]) is not str or recorded["token"]!=bound.token
                or _json(decode_context(recorded["context"]).record())!=_json(ctx.record())):
            raise reject()

    def bind_stashed(self, bound, payload):
        self.check_intent(bound)
        if not hmac.compare_digest(bound.context.payload_proof, self._proof(payload)):
            raise reject()
        self._payload_store(bound).seal(bound, payload)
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
            if (type(data) is not dict or set(data) != {"schema", "context", "native"}
                    or type(data["schema"]) is not int or data["schema"] != 2
                    or type(data["native"]) is not dict or data["native"] != asdict(native)
                    or any(type(data["native"][k]) is not type(v) for k,v in asdict(native).items())):
                raise reject()
            ctx = decode_context(data["context"])
        except (TypeError, KeyError, ValueError):
            raise reject() from None
        bound = BoundAttempt(native, ctx)
        self.check_intent(bound)
        return bound

    def _release_record(self,bound):
        if bound.context.approval not in (APPROVAL,PARK_APPROVAL):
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

    def _entry_record(self,bound,attempt):
        self.verify_release(bound)
        record=attempt_record(bound.native,attempt)
        if self._read_record(bound.token+".attempt-observed")!=record:
            raise reject()
        tag=hmac.new(self._entry_key,bound.aad()+b"\0"+_json(record),hashlib.sha256).hexdigest()
        return {**record,"tag":tag}

    def enter(self,bound,attempt):
        record=self._entry_record(bound,attempt)
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd,bound.token+".entered",_json(record))
        except OSError:
            raise reject() from None

    def verify_entered(self,bound,attempt):
        expected=self._entry_record(bound,attempt)
        actual=self._read_record(bound.token+".entered")
        if (type(actual) is not dict or set(actual)!=set(expected)
                or any(type(actual[k]) is not type(v) for k,v in expected.items())
                or any(actual[k]!=v for k,v in expected.items() if k!="tag")
                or not hmac.compare_digest(actual["tag"],expected["tag"])):
            raise reject()

    def _verify_payload(self, bound, payload):
        if not hmac.compare_digest(bound.context.payload_proof, self._proof(payload)):
            raise reject()
        return payload

    def inspect(self, bound):
        self.check_intent(bound)
        return self._verify_payload(bound, self._payload_store(bound).inspect(bound))

    def consume(self, bound, prepared):
        if self.bound_attempt(bound.native) != bound:
            raise reject()
        actual = self._verify_payload(bound, self._payload_store(bound).claim(bound))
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
FIXTURE_REVIEW_PROMPT="SEALED_SYNTHETIC_ARG_CANARY-readonly-review"
FIXTURE_DEPLOY_SERVICE="fixture-opaque-service"
FIXTURE_DEPLOY_PROJECT="fixture-opaque-project"
FIXTURE_DEPLOY_REGION="us-central1"


def attempt_record(native,attempt):
    native.aad()
    if (type(attempt) is not tuple or len(attempt)!=2
            or any(type(x) is not str or not _TIMESTAMP.fullmatch(x) for x in attempt)):
        raise reject()
    try:
        if any(datetime.fromisoformat(x).utcoffset() is None for x in attempt):
            raise reject()
    except ValueError:
        raise reject() from None
    return {"schema":1,"token":native.token,"task":native.task_id,
            "created_at":native.created_at,"native_enqueued_at":attempt[0],"native_start":attempt[1]}


@dataclass(frozen=True,repr=False)
class KeyMaterial:
    key_id: str
    version: int
    key: bytes


class IsolatedKeyProvider:
    """Explicit two-generation mock; read-only worker, no host custody.

    Existing v1 remains the immutable compatibility identity anchor. The
    private owner-prepared mock rotation record is not an installation or
    Keychain interface. Missing/ambiguous/unavailable records hold.
    """
    key_id="isolated-test-key"
    version=1
    rotated_id="isolated-rotated-key"

    def __init__(self,reader,path,history=None):
        from pathlib import Path
        self.reader,self.path=reader,Path(path)
        self.history=Path(history) if history is not None else None

    def _anchor(self):
        key=self.reader(self.path,32)
        if type(key) is not bytes or len(key)!=32:
            raise reject()
        return key

    @staticmethod
    def anchor_witness(key):
        return {"schema":1,"key_id":"isolated-test-key","version":1,
                "proof":hmac.new(key,b"pueue-admission/source-fixture-key-continuity-v1",hashlib.sha256).hexdigest()}

    def verify_anchor(self):
        if self.history is None:
            raise reject()
        try:
            key=self._anchor()
            expected=self.anchor_witness(key)
            record=_strict_json(self.reader(self.history/".key-continuity",4096))
            if (type(record) is not dict or set(record)!=set(expected)
                    or any(type(record[k]) is not type(v) for k,v in expected.items())
                    or any(record[k]!=expected[k] for k in ("schema","key_id","version"))
                    or not hmac.compare_digest(record["proof"],expected["proof"])):
                raise reject()
            return key
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    @staticmethod
    def rotation_witness(anchor,rotated):
        if type(rotated) is not bytes or len(rotated)!=32 or rotated==anchor:
            raise reject()
        tag=hmac.new(_derive(anchor,b"rotation-continuity"),rotated,hashlib.sha256).hexdigest()
        return {"schema":1,"key_id":"isolated-rotated-key","version":2,"proof":tag}

    def _assert_legacy_history(self):
        """No v1 fallback over unknown, incomplete or v2 delivery history."""
        if self.history is None:
            raise reject()
        try:
            fd=os.open(self.history,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                names=set(os.listdir(fd))
            finally:
                os.close(fd)
            intents={};bounds={};artifacts={}
            for name in names:
                if name==".key-continuity":
                    continue
                if re.fullmatch(r"[0-9a-f]{64}\.intent",name):
                    saved=_strict_json(self.reader(self.history/name,4096))
                    if (type(saved) is not dict or set(saved)!={"schema","token","context"}
                            or type(saved["schema"]) is not int or saved["schema"]!=2
                            or type(saved["token"]) is not str or not _TOKEN.fullmatch(saved["token"])):
                        raise reject()
                    ctx=decode_context(saved["context"])
                    ctx.record()
                    if (ctx.key_version!=1 or ctx.request_alias+".intent"!=name
                            or saved["token"] in intents):
                        raise reject()
                    intents[saved["token"]]=ctx
                elif re.fullmatch(r"[0-9a-f]{32}\.bound",name):
                    saved=_strict_json(self.reader(self.history/name,4096))
                    if (type(saved) is not dict or set(saved)!={"schema","native","context"}
                            or type(saved["schema"]) is not int or saved["schema"]!=2):
                        raise reject()
                    bound=BoundAttempt(Binding(**saved["native"]),decode_context(saved["context"]))
                    bound.aad()
                    if bound.token+".bound"!=name or bound.context.key_version!=1:
                        raise reject()
                    bounds[bound.token]=bound.context
                else:
                    match=re.fullmatch(r"([0-9a-f]{32})\.(sealed|release|invoked|attempt-observed|entered|claimed)",name)
                    if match is None:
                        raise reject()
                    artifacts.setdefault(match[1],set()).add(match[2])
            for token,ctx in bounds.items():
                if token not in intents or _json(ctx.record())!=_json(intents[token].record()) or "sealed" not in artifacts.get(token,()):
                    raise reject()
            if set(artifacts)-set(bounds):
                raise reject()
            diagnostic_dir=self.history.parent/"diagnostics"
            if os.path.lexists(diagnostic_dir):
                fd=os.open(diagnostic_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    st=os.fstat(fd)
                    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                        raise reject()
                    for name in os.listdir(fd):
                        match=re.fullmatch(r"([0-9a-f]{32})\.(?:diagnostic-(?:stdout|stderr|index)|read-permit)",name)
                        if match is None or match[1] not in bounds:
                            raise reject()
                finally:
                    os.close(fd)
            # Reserve-first v1 intent without any payload/binding is the
            # existing registration transaction (including uncertain add).
            # It is not execution authority; the journal/reservation fence
            # prevents duplicate registration and a missing bound holds.
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    def _rotation(self):
        if self.history is None:
            return None
        witness=self.history/".key-v2-continuity"
        manifest=self.path.parent/"rotation.json"
        # Legacy v1 is permitted ONLY in an unambiguously pre-rotation
        # namespace. The independently durable witness prevents missing
        # selection metadata from silently reverting to v1.
        if not os.path.lexists(witness) and not os.path.lexists(manifest):
            if os.path.lexists(self.path.parent/"test-key-v2"):
                raise reject()
            # Keep the pre-rotation lane only if all surviving delivery
            # metadata can be interpreted as the exact v1 schema. A bound
            # record with its intent missing is not unused space.
            self._assert_legacy_history()
            return None
        try:
            observed=_strict_json(self.reader(witness,4096))
            state=_strict_json(self.reader(manifest,4096))
            if (type(observed) is not dict or set(observed)!={"schema","key_id","version","proof"}
                    or type(observed["schema"]) is not int or observed["schema"]!=1
                    or observed["key_id"]!=self.rotated_id or type(observed["version"]) is not int
                    or observed["version"]!=2 or type(observed["proof"]) is not str
                    or not _SHA.fullmatch(observed["proof"])
                    or type(state) is not dict or set(state)!={"schema","current","keys"}
                    or type(state["schema"]) is not int or state["schema"]!=1
                    or type(state["current"]) is not int or state["current"]!=2
                    or type(state["keys"]) is not list or len(state["keys"])!=2):
                raise reject()
            mapping={}
            for rec in state["keys"]:
                if (type(rec) is not dict or set(rec)!={"key_id","version","status"}
                        or not valid_key_reference(rec["key_id"],rec["version"])
                        or rec["version"] in mapping or rec["status"] not in ("active","locked","revoked")):
                    raise reject()
                mapping[rec["version"]]=rec["status"]
            if set(mapping)!={1,2}:
                raise reject()
            return observed,mapping
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            raise reject() from None

    def get_decrypt_key(self,key_id,version):
        if not valid_key_reference(key_id,version):
            raise reject()
        try:
            anchor=self._anchor()
            rotation=self._rotation()
            if rotation is None:
                if version!=1:
                    raise reject()
                return anchor
            witness,states=rotation
            if states[1]!="active" or states[version]!="active":
                raise reject()
            if version==1:
                return anchor
            key=self.reader(self.path.parent/"test-key-v2",32)
            expected=self.rotation_witness(anchor,key)
            if not hmac.compare_digest(witness["proof"],expected["proof"]):
                raise reject()
            return key
        except (OSError,ValueError,TypeError,RecursionError):
            raise reject() from None

    def current_encrypt_key(self):
        rotated=self._rotation() is not None
        key_id,version=(self.rotated_id,2) if rotated else (self.key_id,1)
        return KeyMaterial(key_id,version,self.get_decrypt_key(key_id,version))

    def get(self,key_id,version):
        return self.get_decrypt_key(key_id,version)

    def assert_retirable(self,key_id,version):
        """No destructive key operation. Conservatively retain all evidence."""
        if not valid_key_reference(key_id,version) or version==1 or self.history is None:
            raise reject()
        # Pending, completed, malformed, and unknown states all retain the
        # old key while a reference or unresolved durable artifact exists.
        # This mock deliberately does not prove safe history compaction.
        if list(self.history.iterdir()):
            raise reject()
        # This fixed two-generation experiment has no inactive generation
        # with zero references and the mock has no deletion authority.
        raise reject()




class SourceFixture:
    """Explicit native test delivery lane, restricted to isolated source."""
    def __init__(self, rt, ad, worker_spec=None):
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
        self.fake_identity={}
        self.observed=None
        if worker_spec is not None:
            self.observed=self._observe_attempt(worker_spec)
        self.provider=IsolatedKeyProvider(self._private,self.root/"vault"/"test-key",self.root/"envelopes")
        key=self.provider.get(self.provider.key_id,self.provider.version)
        self.key_digest=hashlib.sha256(key).digest()
        self._key_history(key,allow_empty=True)
        self.lane = FixtureLane(self.root / "envelopes", key,self.provider)
        self.ctx=self.payload=None
        # No ordinary native call can escape from the fixture.
        import resource_park
        rt.P = resource_park.P = str(self.root / "intentionally-unavailable-native-client")
        rt.activate_source_delivery(self)

    def _check_root(self):
        from pathlib import Path
        rt, root = self.rt, self.root
        if (rt.INSTALLED or not rt.CONFIG.is_default or root.parent != Path("/tmp").resolve()
                or not root.name.startswith("pqenv-") or root.resolve() != root
                or rt.H != root / "home" or Path.home() != rt.H
                or rt.B != rt.H / ".local/bin" or rt.S != rt.H / ".local/state"):
            raise reject()
        for path in (root, rt.H, rt.H / ".local", rt.B, rt.S, root / "vault",
                     root / "envelopes", root / "diagnostics", root / FIXTURE_CWD,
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

    def _key_record(self,key):
        return self.provider.anchor_witness(key)

    def _key_history(self,key,*,allow_empty=False):
        root=self.root/"envelopes"
        expected=self._key_record(key)
        try:
            observed=_strict_json(self._private(root/".key-continuity",4096))
        except FileNotFoundError:
            # Absence is not permission to adopt a different key generation
            # if durable envelope/registry/receipt evidence already exists.
            state=self.rt.S
            history=("resource-park-registration.json","resource-park-reconcile.json",
                     "resource-registration-index.json")
            dirs=("resource-parked","resource-waiting","resource-outcomes")
            if (not allow_empty or list(root.iterdir())
                    or list((self.root/"diagnostics").iterdir()) or any(os.path.lexists(state/x) for x in history)
                    or any(os.path.lexists(state/x) and (not (state/x).is_dir() or list((state/x).iterdir())) for x in dirs)
                    or any(p.name.endswith("-lease.json") for p in state.iterdir())):
                raise reject()
            return False
        if (type(observed) is not dict or set(observed)!=set(expected)
                or any(type(observed[k]) is not type(v) for k,v in expected.items())
                or any(observed[k]!=expected[k] for k in ("schema","key_id","version"))
                or not hmac.compare_digest(observed["proof"],expected["proof"])):
            raise reject()
        return True

    def _establish_key(self):
        # Submitter only, under the existing start gate. Workers and
        # dispatchers never create/replace a key or its continuity witness.
        key=self.provider.get(self.provider.key_id,self.provider.version)
        if not hmac.compare_digest(hashlib.sha256(key).digest(),self.key_digest):
            raise reject()
        if self._key_history(key,allow_empty=True):
            return
        lane=FixtureLane(self.root/"envelopes",key)
        try:
            with lane.store._directory() as fd:
                lane.store._publish_record(fd,".key-continuity",_json(self._key_record(key)))
        except OSError:
            raise reject() from None
        self._key_history(key)

    def _current_lane(self):
        current=self.provider.get(self.provider.key_id,self.provider.version)
        if not hmac.compare_digest(hashlib.sha256(current).digest(),self.key_digest):
            raise reject()
        self._key_history(current)
        return FixtureLane(self.root/"envelopes",current,self.provider)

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

    def _wire_spec(self,token,kind,disk,floor,parked):
        return [self.python,"-B",str(self.source/"resource-submit"),"v2-run",
                "--class",kind,"--token",token,"--disk-mib",str(disk),
                "--min-free-gib",str(float(floor)),*(["--parked","v2"] if parked else []),
                "--fixture-opaque-worker"]

    def _wire(self,token,ctx):
        return self._wire_spec(token,ctx.kind,ctx.disk_mib,ctx.floor_gib,ctx.approval==PARK_APPROVAL)

    def _invocation(self,spec):
        # A worker invocation is itself uncertain execution evidence even
        # if the native status lookup that follows never succeeds. Publish
        # a denial-only marker before that lookup. No token alone authorizes
        # execution. The exact native row/release/claim still gate launch.
        token,kind,disk,floor,parked=spec
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise reject()
        meta,digest=self._authority()
        record={"schema":1,"token":token,"queue":meta["queue"],"queue_config":digest,
                "kind":kind,"disk_mib":disk,"floor_gib":float(floor),"parked":parked}
        try:
            fd=os.open(self.root/"envelopes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                handle=Store._open_new(fd,token+".invoked")
                if (self.root/"fixture-stop-after-invocation-create").exists():
                    os.close(handle)
                    os._exit(75)
                Store._write_private(handle,_json(record))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            raise reject() from None
        # Simulated lost response AFTER both fsyncs only in this disposable
        # namespace. The invocation fence remains; no automatic retry.
        if (self.root/"fixture-unavailable-native-attempt").exists():
            raise reject()

    def _observe_attempt(self,spec):
        # Before key lookup, after strict private endpoint and exact safe
        # native stub verification. This owner-only one-shot observation
        # is a conservative denial fence, NEVER launch authorization.
        import shlex
        from pathlib import Path
        import resource_waiting as waiting
        token,kind,disk,floor,parked=spec
        if Path.cwd()!=self.root or not self.ad.valid_estimates(kind,disk,floor):
            raise reject()
        self._invocation(spec)
        matches=[]
        for ident,row in self._raw()["tasks"].items():
            if token not in shlex.split(row["command"]):
                continue
            native,words=self._binding(ident,row)
            if (native.token!=token or words!=self._wire_spec(*spec)
                    or row["group"]!=os.environ.get("PUEUE_GROUP")
                    or row["group"] not in self.ad.allowed_groups(kind)
                    or (parked and row["group"]!=self.ad.GROUP[kind])
                    or set(row["status"])!={"Running"}):
                raise reject()
            pair=waiting.native_attempt(row["status"])
            if pair is None:
                raise reject()
            matches.append((native,pair))
        if len(matches)!=1:
            raise reject()
        native,pair=matches[0]
        record=attempt_record(native,pair)
        try:
            fd=os.open(self.root/"envelopes",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                st=os.fstat(fd)
                if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
                    raise reject()
                # O_EXCL and fsync; even an incomplete marker remains HOLD.
                Store._write_private(Store._open_new(fd,token+".attempt-observed"),_json(record))
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            raise reject() from None
        return native,pair

    def _virtual(self,token,ctx,payload):
        return [str(self.rt.B/"resource-submit"),"v2-run","--class",ctx.kind,
                "--token",token,"--disk-mib",str(ctx.disk_mib),"--min-free-gib",
                str(float(ctx.floor_gib)),*(["--parked","v2"] if ctx.approval==PARK_APPROVAL else []),
                *(["--review-profile",ctx.review_profile] if ctx.review_profile else []),
                *(["--cloud-run-ref-digest",ctx.cloud_ref_digest] if ctx.cloud_ref_digest else []),
                "--",*map(os.fsdecode,payload.argv)]

    def _raw(self):
        return json.loads(self._cli(["status","--json"]))

    def _binding(self,ident,row):
        import shlex
        meta,digest=self._authority()
        if (type(row.get("id")) is not int or str(row["id"])!=ident
                or row.get("command")!=row.get("original_command")
                or row.get("path")!=str(self.root) or row.get("label")!=NATIVE_LABEL
                or type(row.get("status")) is not dict or len(row["status"])!=1
                or next(iter(row["status"])) not in ("Stashed","Queued","Running","Paused","Done")):
            raise reject()
        words=shlex.split(row["command"])
        if "--token" not in words or words.count("--token")!=1:
            raise reject()
        token=words[words.index("--token")+1]
        bind=Binding(meta["queue"],token,ident,row["created_at"],digest)
        bind.aad()
        return bind,words

    def _fake_executable(self,path,action):
        import shlex
        expected=("#!/bin/sh\nexec "+shlex.join([self.python,"-B",
            str(self.source/"tools/native-pueue-payload-envelope-poc.py"),action])+' "$@"\n').encode()
        parent=path.parent.lstat()
        if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.getuid()
                or stat.S_IMODE(parent.st_mode)!=0o700 or path.resolve()!=path):
            raise reject()
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            st=os.fstat(stream.fileno())
            identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid()
                    or stat.S_IMODE(st.st_mode)!=0o700 or st.st_nlink!=1
                    or st.st_size!=len(expected) or stream.read(len(expected)+1)!=expected
                    or identity(os.fstat(stream.fileno()))!=identity(st)):
                raise reject()
            old=self.fake_identity.setdefault(str(path),identity(st))
            if old!=identity(st):
                raise reject()

    def _deploy_command(self):
        return ["gcloud","run","deploy",FIXTURE_DEPLOY_SERVICE,"--project",FIXTURE_DEPLOY_PROJECT,
                "--region",FIXTURE_DEPLOY_REGION,"--source",".","--no-traffic"]

    def _validate_payload(self,p,*,review_profile="",cloud_ref_digest="",cloud_refs=False):
        from pathlib import Path
        _encode_payload(p)
        if (not p.label.startswith(FIXTURE_LABEL.encode()) or len(p.label)>256
                or len(p.argv)>32 or any(len(x)>1024 for x in p.argv)
                or any(len(v)>4096 for v in p.env.values())):
            raise reject()
        cwd=Path(os.fsdecode(p.cwd)); st=cwd.lstat()
        if (cwd.parent!=self.root or not cwd.name.startswith(FIXTURE_CWD) or cwd.resolve()!=cwd
                or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700):
            raise reject()
        cmd=list(map(os.fsdecode,p.argv))
        if review_profile:
            if (review_profile!=self.ad.REVIEW_PROFILE or not self.ad.readonly_command(cmd)
                    or cmd[-1]!=FIXTURE_REVIEW_PROMPT or p.env!=FIXTURE_ENV):
                raise reject()
            self._fake_executable(self.rt.B/"codex","--fixture-codex")
        elif cloud_ref_digest or cloud_refs:
            expected_env={**FIXTURE_ENV,b"PATH":os.fsencode(self.root/"fake-sdk"),
                          b"HOME":os.fsencode(self.root/"home")}
            if cmd!=self._deploy_command() or p.env!=expected_env:
                raise reject()
            self._fake_executable(self.root/"fake-sdk"/"gcloud","--fixture-gcloud")
        else:
            prefix=tuple(map(os.fsencode,(self.python,"-B",
                        str(self.source/"tools/native-pueue-payload-envelope-poc.py"))))
            if (p.argv[:3]!=prefix or len(p.argv)<4 or p.argv[3] not in (b"--payload",b"--payload-generic",b"--payload-diagnostics")
                    or set(p.env)!=set(FIXTURE_ENV) or p.env[b"LC_ALL"]!=b"C"
                    or p.env[b"PYTHONCOERCECLOCALE"]!=b"0"):
                raise reject()
            if p.argv[3]==b"--payload" and (p.argv[4:]!=FIXTURE_ARGS or p.env!=FIXTURE_ENV
                                            or cwd!=self.root/FIXTURE_CWD):
                raise reject()
        return p

    def _fixture_ref_digest(self,p):
        import resource_cloud_run as cloud_run
        from pathlib import Path
        self._validate_payload(p,cloud_refs=True)
        cmd=list(map(os.fsdecode,p.argv))
        expected_root=self.rt.S/"resource-cloud-run-refs"
        if cloud_run.ROOT!=expected_root or expected_root.resolve()!=expected_root:
            raise reject()
        if any(cloud_run.CREDENTIAL.search(x) for x in cmd):
            raise reject()
        filename=cloud_run.check_command(cmd)
        digest,_=cloud_run.read_bindings(filename,Path(os.fsdecode(p.cwd)))
        return digest

    def _validate_context(self,ctx,row):
        ctx.record()
        if (ctx.manager_config!=self.rt.CONFIG.identity_digest or ctx.policy!=self._policy_digest()
                or ctx.native_group!=row["group"]
                or not self.ad.valid_estimates(ctx.kind,ctx.disk_mib,ctx.floor_gib)):
            raise reject()

    def _inspect_row(self,ident,row):
        native,words=self._binding(ident,row)
        current=self._current_lane()
        bound=current.bound_attempt(native)
        self._validate_context(bound.context,row)
        if words!=self._wire(native.token,bound.context):
            raise reject()
        return bound,self._validate_payload(current.inspect(bound),review_profile=bound.context.review_profile,
                                            cloud_ref_digest=bound.context.cloud_ref_digest)

    def _native(self,raw,token,ctx,phase):
        import shlex
        matches=[]
        for ident,row in raw["tasks"].items():
            if token not in shlex.split(row["command"]):
                continue
            native,words=self._binding(ident,row)
            self._validate_context(ctx,row)
            if native.token!=token or words!=self._wire(token,ctx) or set(row["status"])!={phase}:
                raise reject()
            if phase=="Stashed" and row["status"]!={"Stashed":{"enqueue_at":None}}:
                raise reject()
            matches.append((native,row))
        if len(matches)!=1:
            raise reject()
        return matches[0]

    def snapshot(self,raw=None):
        # Explicit source-only dual representation. A legacy row is never
        # converted or enqueued here; existing admission sees it unchanged.
        import shlex
        raw=self._raw() if raw is None else raw;rows={}
        for ident,row in raw["tasks"].items():
            if (type(row.get("id")) is not int or str(row["id"])!=ident or "_source_opaque" in row
                    or type(row.get("status")) is not dict or len(row["status"])!=1
                    or type(row.get("command")) is not str):
                raise reject()
            words=shlex.split(row["command"])
            opts=words[:words.index("--")] if "--" in words else words
            marked="--fixture-opaque-worker" in opts
            prefix=words[:4]==[self.python,"-B",str(self.source/"resource-submit"),"v2-run"]
            if not (marked or prefix or row.get("label")==NATIVE_LABEL):
                rows[ident]=row
                continue
            if not marked or not prefix:
                raise reject()
            bound,payload=self._inspect_row(ident,row)
            virtual=self._virtual(bound.token,bound.context,payload)
            projected=shlex.join(virtual)
            rows[ident]={**row,"command":projected,"original_command":projected,
                         "path":os.fsdecode(payload.cwd),"_source_opaque":bound.token}
        return {**raw,"tasks":rows}

    def sample(self):
        return (10 if (self.root/"fixture-low-headroom").exists() else 30,1,(1,1))

    def telemetry_digests(self,row,argv):
        if not row.get("_source_opaque"):
            raise reject()
        return self._current_lane().telemetry_digests(row,argv)

    def diagnostics(self):
        from resource_payload_diagnostics import Capture
        self._current_lane()
        return Capture(self.root/"diagnostics",self.provider,self.bound,self.attempt,
                       key_guard=self._current_lane,prepare_hook=self._diagnostic_prepare_hook,
                       fail_publish=(self.root/"fixture-diagnostics-fail-publish").exists())

    def _diagnostic_prepare_hook(self):
        # Only exact disposable source fixtures invoke these faults.
        if (self.root/"fixture-diagnostics-prepare-fail").exists():
            raise reject()
        if (self.root/"fixture-diagnostics-prepare-signal").exists():
            import signal
            os.kill(os.getpid(),signal.SIGTERM)
        if (self.root/"fixture-diagnostics-prepare-fence").exists():
            fd=os.open(self.rt.S,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                Store._write_private(Store._open_new(fd,"resource-fixture-diagnostics-emergency.json"),b"fixture fence\n")
                os.fsync(fd)
            finally:
                os.close(fd)

    def fingerprint(self,row):
        if not row.get("_source_opaque"):
            return self.ad.command_digest(row)
        return self._current_lane().fingerprint(row)

    def request_hash(self,kind,label,disk,floor,cmd,cwd):
        if self.ctx is None or self.ctx.approval!=PARK_APPROVAL:
            raise reject()
        p=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),self.payload.env,os.fsencode(label))
        if ((kind,disk,float(floor))!=(self.ctx.kind,self.ctx.disk_mib,self.ctx.floor_gib)
                or p!=self.payload):
            raise reject()
        return self._current_lane().request_digest(self.ctx)

    def _add(self,token,ctx,payload):
        self.rt.ensure_current_config()
        current=self._current_lane()
        current.reserve(ctx,token)
        before=datetime.now().astimezone()
        ident=self._cli(["add","--stashed","--group",ctx.native_group,"--label",NATIVE_LABEL,
                        "--print-task-id","--escape","--",*self._wire(token,ctx)]).strip().decode("ascii")
        bind,row=self._native(self._raw(),token,ctx,"Stashed")
        if (bind.task_id!=ident or not before<=datetime.fromisoformat(bind.created_at)<=datetime.now().astimezone()):
            raise reject()
        current.bind_stashed(BoundAttempt(bind,ctx),payload)
        if (self.root/"fixture-drop-add-ack").exists():
            raise self.subprocess.TimeoutExpired("isolated add",3)
        return bind

    def add_parked(self,token,kind,label,disk,floor,cmd,cwd,argv):
        self.request_hash(kind,label,disk,floor,cmd,cwd)
        if argv!=self._virtual(token,self.ctx,self.payload):
            raise reject()
        return self._add(token,self.ctx,self.payload).task_id

    def _release(self,bind,ctx):
        self.rt.ensure_current_config()
        fresh,_=self._native(self._raw(),bind.token,ctx,"Stashed")
        if fresh!=bind or (self.root/"fixture-stop-before-release").exists():
            raise reject()
        self.rt.ensure_current_config()
        current=self._current_lane()
        current.authorize_release(BoundAttempt(bind,ctx))
        self._cli(["enqueue",bind.task_id])
        if (self.root/"fixture-drop-enqueue-ack").exists():
            raise self.subprocess.TimeoutExpired("isolated enqueue",3)

    def _verify_park_record(self,rec,bound,row,phases):
        ctx=bound.context
        current=self._current_lane()
        if (ctx.approval!=PARK_APPROVAL or rec.get("phase") not in phases
                or rec.get("authorized") is not True or rec.get("token")!=bound.token
                or rec.get("id")!=bound.native.task_id or rec.get("task_created_at")!=bound.native.created_at
                or rec.get("request_id")!=ctx.request_alias or rec.get("request_hash")!=current.request_digest(ctx)
                or rec.get("fingerprint")!=current.fingerprint(row)):
            raise reject()

    def enqueue_parked(self,ident):
        import resource_park as park
        snap=self.snapshot();row=snap["tasks"][ident]
        rec=park.read()[ident]
        raw=self._raw()["tasks"][ident]
        bound,payload=self._inspect_row(ident,raw)
        self._verify_park_record(rec,bound,row,("dispatching",))
        self._release(bound.native,bound.context)

    def submit(self,kind,label,cmd,disk,floor,request_id=None,review_profile="",cloud_refs=False):
        import resource_park as park
        from pathlib import Path
        if not self.ad.valid_estimates(kind,disk,floor):
            raise reject()
        cwd=Path.cwd()
        env={k:os.environb[k] for k in FIXTURE_ENV}
        if cloud_refs:
            env[b"PATH"]=os.environb[b"PATH"]
            env[b"HOME"]=os.environb[b"HOME"]
        payload=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),env,os.fsencode(label))
        self._validate_payload(payload,review_profile=review_profile,cloud_refs=cloud_refs)
        ref_digest=self._fixture_ref_digest(payload) if cloud_refs else ""
        if request_id is not None and (not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",request_id)
                or re.search(r"(?i)^(?:sk-|ghp_|github_pat_|xox[baprs]-|AKIA|ASIA)",request_id)):
            raise reject()
        with self.rt.Gate(wait=2),park.tick_budget(seconds=15):
            self.rt.ensure_current_config()
            snap=self.snapshot()
            if not self.ad.group_ok(snap):
                raise reject()
            if request_id is None and any(row.get("_source_opaque") for row in snap["tasks"].values()):
                raise reject()  # direct fixture has one deliberately bounded opaque request
            group=self.ad.GROUP[kind] if request_id is not None else self.ad.submit_group(kind,snap)
            self._establish_key()
            lane=self._current_lane()
            self.ctx=lane.context(os.fsencode(request_id) if request_id is not None else FIXTURE_REQUEST,
                    payload,self.rt.CONFIG.identity_digest,self._policy_digest(),
                    approval=PARK_APPROVAL if request_id is not None else APPROVAL,
                    kind=kind,disk=disk,floor=float(floor),group=group,
                    key_id=self.provider.key_id,key_version=self.provider.version,review_profile=review_profile,
                    cloud_ref_digest=ref_digest)
            self.ctx=lane.select_key(self.ctx)
            self.payload=payload
            if request_id is not None:
                ident=park.auto_intake(kind,label,disk,float(floor),cmd,cwd,snap,request_id=self.ctx.request_alias)
                if ident is None:
                    raise reject()
            else:
                bind=self._add(secrets.token_hex(16),self.ctx,payload)
                self._release(bind,self.ctx)
                ident=bind.task_id
        print(ident,flush=True)
        return 0

    def tick(self):
        import resource_park as park
        ident=park.tick()
        if ident is not None:
            print(ident,flush=True)
        return 0

    def worker(self,token,main,kind,disk,floor,parked):
        import sys
        from pathlib import Path
        import resource_waiting as waiting
        if Path.cwd()!=self.root:
            raise reject()
        matches=[]
        for ident,row in self._raw()["tasks"].items():
            import shlex
            if token in shlex.split(row["command"]):
                bound,prepared=self._inspect_row(ident,row)
                matches.append((bound,prepared,row))
        if len(matches)!=1:
            raise reject()
        bound,prepared,row=matches[0];ctx=bound.context
        if (bound.token!=token or (kind,disk,float(floor))!=(ctx.kind,ctx.disk_mib,ctx.floor_gib)
                or parked!=(ctx.approval==PARK_APPROVAL) or set(row["status"])!={"Running"}):
            raise reject()
        self._current_lane().verify_release(bound)
        attempt=waiting.native_attempt(row["status"])
        if attempt is None or self.observed!=(bound.native,attempt):
            raise reject()
        self._current_lane().enter(bound,attempt)
        self.ctx,self.payload,self.bound,self.prepared,self.attempt=ctx,prepared,bound,prepared,attempt
        self.rt.ensure_current_config()
        os.chdir(prepared.cwd)
        sys.argv=self._virtual(token,ctx,prepared)
        return main(self)

    def deploy_launch(self,argv):
        # The virtual argv keeps the original typed SDK command for the
        # existing worker validation. The actual source-only executable
        # is ALWAYS the absolute, checked fake SDK; PATH lookup cannot
        # fall back to a host gcloud if the fixture disappears.
        if not self.ctx.cloud_ref_digest or not argv or argv[0]!="gcloud":
            raise reject()
        self._validate_payload(self.prepared,cloud_ref_digest=self.ctx.cloud_ref_digest)
        return [str(self.root/"fake-sdk"/"gcloud"),*argv[1:]]

    def project(self):
        import resource_waiting as waiting
        raw=self._raw()
        fresh,row=self._native(raw,self.bound.token,self.ctx,"Running")
        if fresh!=self.bound.native or waiting.native_attempt(row["status"])!=self.attempt:
            raise reject()
        return self.snapshot(raw)["tasks"][fresh.task_id]

    def claim(self):
        self.rt.ensure_current_config()
        row=self.project()
        if self.bound.context!=self.ctx or self._policy_digest()!=self.ctx.policy:
            raise reject()
        if self.ctx.approval==PARK_APPROVAL:
            import resource_park as park
            park.worker_authorized(self.bound.native.task_id,row,list(map(os.fsdecode,self.prepared.argv)),
                                   self.ctx.kind,self.bound.token)
            self._verify_park_record(park.read()[self.bound.native.task_id],self.bound,row,
                                     ("dispatching","dispatched"))
        self._validate_payload(self.prepared,review_profile=self.ctx.review_profile,cloud_ref_digest=self.ctx.cloud_ref_digest)
        if self.ctx.cloud_ref_digest and self._fixture_ref_digest(self.prepared)!=self.ctx.cloud_ref_digest:
            raise reject()
        current=self._current_lane()
        current.verify_entered(self.bound,self.attempt)
        actual=current.consume(self.bound,self.prepared)
        if actual!=self.payload or os.fsencode(os.getcwd())!=actual.cwd:
            raise reject()
        if (self.root/"fixture-stop-after-claim").exists():
            # The disposable native worker deliberately disappears without
            # normal supervision cleanup after the durable claim.
            os._exit(75)
