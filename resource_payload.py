"""Protected payload primitives and managed delivery contract.

No key lookup, creation, transport activation or execution at import.
Production custody and installed delivery remain unavailable by default.
"""
import base64
import hashlib
import hmac
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, replace
from datetime import datetime
from typing import Protocol
import math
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

MAGIC = b"pueue-payload-envelope-v4\0"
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
    def nonfinite(_):
        raise ValueError("nonfinite metadata")
    return json.loads(value,object_pairs_hook=object_pairs,parse_constant=nonfinite)


@dataclass(frozen=True, repr=False)
class Payload:
    argv: tuple
    cwd: bytes
    env: dict
    label: bytes = b""
    route_options: tuple = ()


def _bytes_arg(value):
    return isinstance(value, bytes) and b"\x00" not in value


def _encode_payload(payload):
    if (not isinstance(payload, Payload) or type(payload.route_options) is not tuple or payload.route_options
            or not isinstance(payload.argv, tuple)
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
    if len(encoded) > MAX_RECORD - len(b"pueue-payload-poc-v2\0") - NONCE_SIZE - 16:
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


def _encode_managed_payload(payload):
    if type(payload) is not Payload or type(payload.route_options) is not tuple:
        raise _fail()
    if not payload.route_options:
        return _encode_payload(payload)
    # Route-specific fields remain inside AEAD, never native options.
    if len(payload.route_options)>16 or not all(_bytes_arg(v) and len(v)<=8192 for v in payload.route_options):
        raise _fail()
    original=json.loads(_encode_payload(replace(payload,route_options=())))
    return _json([*original,[base64.b64encode(v).decode("ascii") for v in payload.route_options]])


def _decode_managed_payload(raw):
    parts=json.loads(raw)
    if type(parts) is not list:raise _fail()
    if len(parts)==4:return _decode_payload(raw)
    if len(parts)!=5 or type(parts[4]) is not list or not parts[4]:raise _fail()
    original=_decode_payload(_json(parts[:4]))
    options=tuple(base64.b64decode(v,validate=True) for v in parts[4])
    result=replace(original,route_options=options)
    if _encode_managed_payload(result)!=raw:raise _fail()
    return result


class PrivateRecords:
    """Owner-only atomic metadata; never opens a cipher or accesses custody."""

    def __init__(self, root):
        self.root = os.fspath(root)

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
    def _basename(name):
        if (type(name) is not str or name in ("",".","..") or len(name)>255
                or "/" in name or "\\" in name or "\x00" in name):
            raise _fail()
        return name

    @staticmethod
    def _open_new(fd, name):
        PrivateRecords._basename(name)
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
        self._basename(name)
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

class Store(PrivateRecords):
    """AEAD payload storage with an explicit authenticated wire domain."""
    def __init__(self, root, key, *, magic=MAGIC,encode=_encode_payload,decode=_decode_payload):
        super().__init__(root)
        if type(key) is not bytes or len(key) != 32 or type(magic) is not bytes or not magic:
            raise _fail()
        self.magic=magic
        self._encode,self._decode=encode,decode
        self._cipher=AESGCM(key)

    def seal(self, binding, payload):
        try:
            aad = binding.aad()
            if type(binding.token) is not str or not _HEX32.fullmatch(binding.token): raise _fail()
            encoded = self._encode(payload)
            nonce = os.urandom(NONCE_SIZE)
            record = self.magic + nonce + self._cipher.encrypt(nonce, encoded, aad)
            if len(record)>MAX_RECORD:
                raise _fail()
            with self._directory() as fd:
                self._publish_record(fd, binding.token + ".sealed", record)
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            raise _fail() from None

    def _read(self, fd, token):
        if type(token) is not str or not _HEX32.fullmatch(token): raise _fail()
        record_fd = os.open(token + ".sealed", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                            dir_fd=fd)
        with os.fdopen(record_fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                    or not len(self.magic) + NONCE_SIZE + 16 <= info.st_size <= MAX_RECORD):
                raise _fail()
            value = stream.read(MAX_RECORD + 1)
            after = os.fstat(stream.fileno())
            if (len(value) != info.st_size or info.st_size != after.st_size
                    or info.st_mtime_ns != after.st_mtime_ns
                    or info.st_ctime_ns != after.st_ctime_ns
                    or after.st_nlink != 1 or not value.startswith(self.magic)):
                raise _fail()
        return value

    def inspect(self, binding):
        """Authenticated preflight only; no authority to launch."""
        try:
            aad = binding.aad()
            with self._directory() as fd:
                record = self._read(fd, binding.token)
                start = len(self.magic)
                end = start + NONCE_SIZE
                return self._decode(self._cipher.decrypt(record[start:end], record[end:], aad))
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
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
                start = len(self.magic)
                end = start + NONCE_SIZE
                payload = self._decode(self._cipher.decrypt(record[start:end], record[end:], aad))
                self._write_private(self._open_new(fd, binding.token + ".claimed"), b"claimed\n")
                os.fsync(fd)
                return payload
        except (OSError, InvalidTag, ValueError, TypeError, AttributeError, OverflowError, RecursionError):
            raise _fail() from None



_SHA = re.compile(r"[0-9a-f]{64}",re.ASCII)
_TOKEN = re.compile(r"[0-9a-f]{32}",re.ASCII)

def reject():
    return PayloadUnavailable("protected delivery held")


def derive_key(master,name,*,domain=b"pueue-admission/managed-envelope-v4/"):
    if type(master) is not bytes or len(master)!=32 or type(name) is not bytes:
        raise reject()
    return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=domain+name).derive(master)

def attempt_record(native,attempt):
    native.aad()
    pattern=_MANAGED_TIMESTAMP if type(native) is ManagedBinding else _TIMESTAMP
    if (type(attempt) is not tuple or len(attempt)!=2
            or any(type(x) is not str or not pattern.fullmatch(x) for x in attempt)):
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


class EnvelopeLane:
    """Shared immutable registration/authorization/claim machinery; codec injected."""

    def __init__(self, path, identity_key, provider, *, derive, decode, bound_factory, schema):
        self.provider=provider
        self.store = PrivateRecords(path)
        self.decode_context=decode
        self.make_bound=bound_factory
        self.record_schema=schema
        self._alias_key = derive(identity_key, b"request-alias")
        self._payload_key = derive(identity_key, b"payload-proof")
        self._native_key = derive(identity_key, b"park-fingerprint")
        self._release_key = derive(identity_key, b"delivery-release")
        self._request_key = derive(identity_key, b"request-contract")
        self._entry_key = derive(identity_key, b"accepted-entry")
        self._telemetry_key = derive(identity_key,b"telemetry-identity")

    def _payload_store(self,bound):
        raise NotImplementedError

    def _attach_key(self,ctx,key):
        return replace(ctx,key_id=key.key_id,key_version=key.version)

    def _existing_key(self,ctx,previous):
        self.provider.get_decrypt_key(previous.key_id,previous.key_version)
        return replace(ctx,key_id=previous.key_id,key_version=previous.key_version)

    def _encode_record(self,name,data):
        return _json(data)

    def _decode_record(self,name,raw):
        return _strict_json(raw)

    def select_key(self,ctx):
        # Stable alias/contract identity survives encryption rotation. An
        # accepted or uncertain request always refers to its original key.
        ctx.record()
        try:
            with self.store._directory() as fd:
                os.stat(ctx.request_alias+".intent",dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            key=self.provider.current_encrypt_key()
            return self._attach_key(ctx,key)
        value=self._read_record(ctx.request_alias+".intent")
        try:
            if (type(value) is not dict or set(value)!={"schema","token","context"}
                    or type(value["schema"]) is not int or value["schema"]!=self.record_schema or type(value["token"]) is not str
                    or not _TOKEN.fullmatch(value["token"])):
                raise reject()
            previous=self.decode_context(value["context"])
            previous.record()
            if previous.request_alias!=ctx.request_alias:
                raise reject()
            return self._existing_key(ctx,previous)
        except (TypeError,ValueError,KeyError):
            raise reject() from None

    def _proof(self, payload):
        return hmac.new(self._payload_key, _encode_payload(payload), hashlib.sha256).hexdigest()

    def request_digest(self,ctx):
        return hmac.new(self._request_key,_json(ctx.record()),hashlib.sha256).hexdigest()

    def reserve(self, ctx, token):
        """One reservation per alias; unknown native add outcome stays held."""
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise reject()
        name=ctx.request_alias + ".intent"
        data = self._encode_record(name,{"schema": self.record_schema, "token": token, "context": ctx.record()})
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd, name, data)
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

    def _read_record(self, name, maximum=4096, *, directory=None):
        if type(name) is not str or not re.fullmatch(r"(?:[0-9a-f]{64}\.intent|[0-9a-f]{32}\.(?:bound|release|attempt-observed|entered|reserved|direct-returned)|\.generation-[1-9][0-9]{0,9})", name):
            raise reject()
        try:
            with (self.store._directory() if directory is None else nullcontext(directory)) as fd:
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
                    return self._decode_record(name,value)
        except (OSError, ValueError, TypeError, RecursionError):
            raise reject() from None

    def check_intent(self, bound):
        ctx = bound.context
        bound.aad()  # validate both context and native identity before any path access
        recorded = self._read_record(ctx.request_alias + ".intent")
        if (type(recorded) is not dict or set(recorded)!={"schema","token","context"}
                or type(recorded["schema"]) is not int or recorded["schema"]!=self.record_schema
                or type(recorded["token"]) is not str or recorded["token"]!=bound.token
                or _json(self.decode_context(recorded["context"]).record())!=_json(ctx.record())):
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
                                           self._encode_record(bound.token+".bound",{"schema": self.record_schema, "context": bound.context.record(),
                                                  "native": asdict(bound.native)}))
        except OSError:
            raise reject() from None

    def bound_attempt(self, native):
        native.aad()  # validate token before constructing any path
        try:
            data = self._read_record(native.token + ".bound")
            if (type(data) is not dict or set(data) != {"schema", "context", "native"}
                    or type(data["schema"]) is not int or data["schema"] != self.record_schema
                    or type(data["native"]) is not dict or data["native"] != asdict(native)
                    or any(type(data["native"][k]) is not type(v) for k,v in asdict(native).items())):
                raise reject()
            ctx = self.decode_context(data["context"])
        except (TypeError, KeyError, ValueError):
            raise reject() from None
        bound = self.make_bound(native,ctx)
        self.check_intent(bound)
        return bound

    def _release_record(self,bound):
        tag=hmac.new(self._release_key,bound.aad(),hashlib.sha256).hexdigest()
        return {"schema":1,"tag":tag}

    def authorize_release(self,bound):
        if self.bound_attempt(bound.native)!=bound:
            raise reject()
        self.inspect(bound)
        record=self._release_record(bound)
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd,bound.token+".release",self._encode_record(bound.token+".release",record))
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
        observed=self._read_record(bound.token+".attempt-observed")
        if (type(observed) is not dict or set(observed)!=set(record)
                or any(type(observed[k]) is not type(v) or observed[k]!=v for k,v in record.items())):
            raise reject()
        tag=hmac.new(self._entry_key,bound.aad()+b"\0"+_json(record),hashlib.sha256).hexdigest()
        return {**record,"tag":tag}

    def enter(self,bound,attempt):
        record=self._entry_record(bound,attempt)
        try:
            with self.store._directory() as fd:
                self.store._publish_record(fd,bound.token+".entered",self._encode_record(bound.token+".entered",record))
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



# Managed v4 has a disjoint namespace from the compatibility fixture.
_KEY_ID=re.compile(r"[0-9a-f]{32}",re.ASCII)
_GROUPS={"build":("heavy","build"),"heavy":("heavy",),"unit":("unit",),
         "review":("cloud-review",),"emulator":("heavy",),"simulator":("heavy",),"deploy":("heavy",),
         "parallel":("opportunistic",)}
_ROUTES=frozenset(("direct","park","legacy","readonly","parallel","deploy","cloud-run"))
_MANAGED_TIMESTAMP=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})",re.ASCII)
_APP="pueue-admission"


@dataclass(frozen=True)
class CustodyScope:
    owner: int
    application: str
    deployment: str

    def record(self):
        if (type(self.owner) is not int or self.owner<0 or self.owner!=os.geteuid()
                or type(self.application) is not str or self.application!=_APP
                or type(self.deployment) is not str or not _HEX32.fullmatch(self.deployment)):
            raise reject()
        return asdict(self)


@dataclass(frozen=True)
class KeyRef:
    key_id: str
    version: int

    def record(self):
        if (type(self.key_id) is not str or not _KEY_ID.fullmatch(self.key_id)
                or type(self.version) is not int or not 1<=self.version<=2**31-1):
            raise reject()
        return asdict(self)


class Custody(Protocol):
    """All methods are scoped; consumers must not call mutation methods.

    Production must implement owner/application authorization, durable
    lineage, lock/revoke failure, and secure storage, with no fallback.
    """
    def identity(self, scope: CustodyScope) -> KeyMaterial: ...
    def current_encrypt_key(self, scope: CustodyScope) -> KeyMaterial: ...
    def decrypt_key(self, scope: CustodyScope, ref: KeyRef) -> bytes: ...
    def create(self, scope: CustodyScope) -> None: ...
    def rotate(self, scope: CustodyScope) -> KeyRef: ...
    def retire(self, scope: CustodyScope, ref: KeyRef) -> None: ...


class UnavailableCustody:
    """Default provider: no OS item lookup or implicit key generation."""
    def identity(self,scope): raise reject()
    def current_encrypt_key(self,scope): raise reject()
    def decrypt_key(self,scope,ref): raise reject()
    def create(self,scope): raise reject()
    def rotate(self,scope): raise reject()
    def retire(self,scope,ref): raise reject()


class DeliveryAuthority(Protocol):
    """Injected route checks, NOT authority granted by metadata alone."""
    def release(self,bound) -> bool: ...
    def claim(self,bound,attempt) -> bool: ...


class UnavailableAuthority:
    def release(self,bound): return False
    def claim(self,bound,attempt): return False


@dataclass(frozen=True)
class ManagedBinding:
    queue: str
    token: str
    task_id: str
    created_at: str
    config_digest: str

    def aad(self):
        fields=((self.queue,_HEX32),(self.token,_HEX32),(self.task_id,_ID),
                (self.created_at,_MANAGED_TIMESTAMP),(self.config_digest,_HEX64))
        if not all(type(v) is str and pattern.fullmatch(v) for v,pattern in fields):
            raise reject()
        try:
            if datetime.fromisoformat(self.created_at).utcoffset() is None: raise ValueError
        except ValueError:
            raise reject() from None
        return MAGIC+_json(["managed-native-v4",*(v for v,_ in fields)])


@dataclass(frozen=True)
class ManagedContext:
    schema: int
    owner: int
    deployment: str
    identity_key_id: str
    identity_key_version: int
    request_alias: str
    payload_proof: str
    manager_config: str
    policy: str
    route: str
    kind: str
    disk_mib: int
    floor_gib: float
    approval: str
    native_group: str
    key_id: str
    key_version: int
    key_proof: str
    review_profile: str
    cloud_ref_digest: str
    primary_binding: str
    child_binding: str

    def record(self):
        if (type(self.schema) is not int or self.schema!=4
                or type(self.owner) is not int or self.owner!=os.geteuid()
                or type(self.deployment) is not str or not _HEX32.fullmatch(self.deployment)
                or not all(type(x) is str and _SHA.fullmatch(x) for x in (
                    self.request_alias,self.payload_proof,self.manager_config,self.policy,
                    self.approval,self.key_proof))
                or type(self.route) is not str or self.route not in _ROUTES
                or type(self.kind) is not str or self.kind not in _GROUPS
                or type(self.native_group) is not str or self.native_group not in _GROUPS[self.kind]
                or self.route=="park" and (self.kind in ("deploy","parallel") or self.native_group!=_GROUPS[self.kind][0])
                or type(self.disk_mib) is not int
                or (self.route=="parallel" and not 0<=self.disk_mib<=2048)
                or (self.route!="parallel" and not 0<self.disk_mib<=102400)
                or type(self.floor_gib) is not float or not math.isfinite(self.floor_gib) or not 5<=self.floor_gib<10000
                or type(self.review_profile) is not str or type(self.cloud_ref_digest) is not str
                or type(self.primary_binding) is not str or type(self.child_binding) is not str):
            raise reject()
        if self.route=="readonly":
            if self.kind!="review" or self.review_profile!="astra-readonly": raise reject()
        elif self.review_profile:
            raise reject()
        if (self.kind=="deploy")!=(self.route in ("deploy","cloud-run")):
            raise reject()
        if self.route=="cloud-run":
            if not _SHA.fullmatch(self.cloud_ref_digest): raise reject()
        elif self.cloud_ref_digest: raise reject()
        if (self.route=="parallel")!=(self.kind=="parallel"):raise reject()
        if self.route=="parallel":
            if (not _SHA.fullmatch(self.primary_binding) or not _SHA.fullmatch(self.child_binding)
                    or self.primary_binding==self.child_binding): raise reject()
        elif self.primary_binding or self.child_binding: raise reject()
        KeyRef(self.identity_key_id,self.identity_key_version).record()
        KeyRef(self.key_id,self.key_version).record()
        if self.identity_key_id==self.key_id: raise reject()
        # All fields above are validated immutable scalars. Do not deep
        # copy each one every time we authenticate a record.
        return {name:getattr(self,name) for name in ManagedContext.__dataclass_fields__}


def decode_managed_context(raw):
    if type(raw) is not dict:
        raise reject()
    try:
        ctx=ManagedContext(**raw)
        expected=ctx.record()
        if set(raw)!=set(expected) or any(type(raw[k]) is not type(v) or raw[k]!=v
                                            for k,v in expected.items()):
            raise reject()
        return ctx
    except (TypeError,KeyError,ValueError):
        raise reject() from None


@dataclass(frozen=True)
class ManagedAttempt:
    native: ManagedBinding
    context: ManagedContext

    @property
    def token(self):
        return self.native.token

    def aad(self):
        if type(self.native) is not ManagedBinding or type(self.context) is not ManagedContext:
            raise reject()
        return self.native.aad()+b"\0managed-delivery-v4\0"+_json(self.context.record())


class ManagedLane(EnvelopeLane):
    """Common v4 core; an explicit scoped provider and route authority required.

    Caller owns the existing manager gate/native endpoint/final resource
    checks. This module supplies cryptographic binding, not native launch
    authority by itself. No implicit legacy migration or key fallback.
    """
    def __init__(self,path,scope,provider=None,authority=None):
        scope.record()
        self.scope=scope
        self.custody=provider if provider is not None else UnavailableCustody()
        self.authority=authority if authority is not None else UnavailableAuthority()
        identity=self._identity()
        self._identity_ref=KeyRef(identity.key_id,identity.version)
        self._identity_pin=identity.key
        self._domain=b"pueue-admission/managed-envelope-v4/"+_json(scope.record())+b"/"
        self._record_key=self._derive(identity.key,b"metadata-authentication")
        self._commit_key=self._derive(identity.key,b"generation-commitment")
        self._approval_key=self._derive(identity.key,b"approval-context")
        super().__init__(path,identity.key,self.custody,derive=self._derive,
            decode=decode_managed_context,bound_factory=ManagedAttempt,schema=4)

    def _derive(self,key,name):
        return derive_key(key,name,domain=self._domain)

    def _identity(self):
        try:
            material=self.custody.identity(self.scope)
            if type(material) is not KeyMaterial or type(material.key) is not bytes or len(material.key)!=32:
                raise reject()
            KeyRef(material.key_id,material.version).record()
            return material
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            raise reject() from None

    def _identity_current(self):
        identity=self._identity()
        if (KeyRef(identity.key_id,identity.version)!=self._identity_ref
                or not hmac.compare_digest(identity.key,self._identity_pin)):
            raise reject()

    def _tag(self,name,data):
        self._identity_current()
        return hmac.new(self._record_key,_json([self.scope.record(),name,data]),hashlib.sha256).hexdigest()

    def _witness(self):
        return {"schema":4,"scope":self.scope.record(),"identity":self._identity_ref.record()}

    def initialize(self):
        """Submitter only, under manager gate; empty namespace required.
        No attempt to repair missing history or adopt a replacement key.
        """
        self._no_snapshot_mutation()
        try:
            with self.store._directory() as fd:
                if not os.listdir(fd):
                    self.store._publish_record(fd,".identity-v4",self._encode_record(".identity-v4",self._witness()))
            self._continuity()
        except OSError:
            raise reject() from None

    def _continuity(self):
        self._identity_current()
        try:
            with self.store._directory() as fd:
                handle=os.open(".identity-v4",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                with os.fdopen(handle,"rb") as stream:
                    st=os.fstat(stream.fileno())
                    identity=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
                    if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid()
                            or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or not 0<st.st_size<=4096):
                        raise reject()
                    raw=stream.read(4097)
                    if len(raw)!=st.st_size or identity(os.fstat(stream.fileno()))!=identity(st):
                        raise reject()
            if _json(self._decode_record(".identity-v4",raw))!=_json(self._witness()):
                raise reject()
        except (OSError,ValueError,TypeError,RecursionError):
            raise reject() from None

    def _encode_record(self,name,data):
        return _json({"data":data,"tag":self._tag(name,data)})

    def _decode_record(self,name,raw):
        value=_strict_json(raw)
        # Native observation is denial-only, written before custody lookup.
        # It is never release authority; entry and claim bind exact times.
        if name.endswith(".attempt-observed"):
            return value
        if (type(value) is not dict or set(value)!={"data","tag"}
                or type(value["tag"]) is not str or not _SHA.fullmatch(value["tag"])
                or not hmac.compare_digest(value["tag"],self._tag(name,value["data"]))):
            raise reject()
        return value["data"]

    def _validate_scope(self,ctx):
        ctx.record()
        self._check_scope_identity(ctx)
        self._continuity()

    def _check_scope_identity(self,ctx):
        if (ctx.owner!=self.scope.owner or ctx.deployment!=self.scope.deployment
                or KeyRef(ctx.identity_key_id,ctx.identity_key_version)!=self._identity_ref):
            raise reject()

    def _commitment(self,ref,key):
        self._identity_current()
        ref.record()
        if (type(key) is not bytes or len(key)!=32 or ref.key_id==self._identity_ref.key_id
                or hmac.compare_digest(key,self._identity_pin)):
            raise reject()
        return hmac.new(self._commit_key,_json(ref.record())+b"\0"+key,hashlib.sha256).hexdigest()

    def _decrypt(self,ctx):
        self._validate_scope(ctx)
        ref=KeyRef(ctx.key_id,ctx.key_version)
        # Exact historic decryption is allowed only while the current
        # provider generation is consistent with surviving lineage.
        self._current()
        try:
            key=self.custody.decrypt_key(self.scope,ref)
            if not hmac.compare_digest(ctx.key_proof,self._commitment(ref,key)):
                raise reject()
            return key
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            raise reject() from None

    def _generation_history(self,current,proposed_token=None,*,project=False):
        """Never silently select an older or different generation.

        Surviving authenticated registration or generation evidence is
        authoritative for the minimum observed generation. Entire-directory
        rollback by the same UID is outside this storage contract.
        """
        # One private descriptor per scan, never shared with another
        # snapshot or writer. Reject replacement or metadata drift even
        # for non-projecting lineage checks.
        try:
            with self.store._directory() as fd:
                before=os.fstat(fd)
                result=self._scan_generation(fd,current,proposed_token,project)
                with self.store._directory() as fresh:
                    after=os.fstat(fresh)
                    if (not os.path.samestat(before,after) or before.st_ctime_ns!=after.st_ctime_ns
                            or before.st_mtime_ns!=after.st_mtime_ns):
                        raise reject()
                return result
        except OSError:
            raise reject() from None

    def _scan_generation(self,directory,current,proposed_token,project):
        ref=KeyRef(current.key_id,current.version)
        proof=self._commitment(ref,current.key)
        try:
            names=os.listdir(directory)
            seen={};intents={};bounds={};artifacts={};reservations={};bindings={}
            before=self._history_pin(names)
            self._continuity()
            for name in names:
                if name==".identity-v4": continue
                if name.startswith(".generation-"):
                    raw=self._read_record(name,directory=directory)
                    if (type(raw) is not dict or set(raw)!={"key_id","version","proof"}
                            or type(raw["proof"]) is not str or not _SHA.fullmatch(raw["proof"])):
                        raise reject()
                    observed=KeyRef(raw["key_id"],raw["version"])
                    observed.record()
                    if name!=".generation-"+str(observed.version): raise reject()
                    actual=raw["proof"]
                elif re.fullmatch(r"(?:[0-9a-f]{64}\.intent|[0-9a-f]{32}\.bound)",name):
                    raw=self._read_record(name,directory=directory)
                    ctx=self.decode_context(raw["context"])
                    # decode_context validated all scalar types. Each tag
                    # checks current custody. Recheck the pinned identity
                    # file at both ends of this single read-only scan.
                    self._check_scope_identity(ctx)
                    if name.endswith(".intent"):
                        if (set(raw)!={"schema","token","context"} or type(raw["schema"]) is not int or raw["schema"]!=4
                                or type(raw["token"]) is not str or not _TOKEN.fullmatch(raw["token"])
                                or name!=ctx.request_alias+".intent" or raw["token"] in intents): raise reject()
                        intents[raw["token"]]=ctx
                    else:
                        if set(raw)!={"schema","native","context"} or type(raw["schema"]) is not int or raw["schema"]!=4:
                            raise reject()
                        bind=ManagedBinding(**raw["native"]);bind.aad()
                        if name!=bind.token+".bound" or bind.queue!=self.scope.deployment:
                            raise reject()
                        bounds[bind.token]=ctx
                        if project:bindings[bind.token]=bind
                    observed=KeyRef(ctx.key_id,ctx.key_version)
                    actual=ctx.key_proof
                elif re.fullmatch(r"[0-9a-f]{32}\.reserved",name):
                    raw=self._read_record(name,directory=directory)
                    if (type(raw) is not dict or set(raw)!={"schema","token","request_alias","contract"}
                            or type(raw["schema"]) is not int or raw["schema"]!=4
                            or type(raw["token"]) is not str or name!=raw["token"]+".reserved"
                            or not all(type(raw[k]) is str and _SHA.fullmatch(raw[k]) for k in ("request_alias","contract"))):
                        raise reject()
                    reservations[raw["token"]]=raw
                    continue
                elif re.fullmatch(r"[0-9a-f]{32}\.(?:sealed|release|invoked|attempt-observed|entered|claimed|direct-returned)",name):
                    token,ext=name.split(".",1)
                    artifacts.setdefault(token,set()).add(ext)
                    continue
                else:
                    raise reject()
                previous=seen.setdefault(observed.version,(observed.key_id,actual))
                if (previous!=(observed.key_id,actual) or observed.version>ref.version
                        or observed.version==ref.version and previous!=(ref.key_id,proof)):
                    raise reject()
            if set(intents)!=set(reservations):
                raise reject() # interrupted token/alias transaction, never self-repair
            for token,ctx in intents.items():
                if _json(reservations[token])!=_json(self._reservation(ctx,token)): raise reject()
            if proposed_token is not None and proposed_token in set(intents)|set(bounds)|set(artifacts)|set(reservations):
                raise reject()
            for token,ctx in bounds.items():
                if token not in intents or ctx!=intents[token] or "sealed" not in artifacts.get(token,()):
                    raise reject()
            if set(artifacts)-set(bounds): raise reject()
            self._continuity()
            if self._history_pin(names)!=before:raise reject()
            if project:
                return [(token,ctx,bindings.get(token)) for token,ctx in intents.items()]
            return {"key_id":ref.key_id,"version":ref.version,"proof":proof}
        except (OSError,TypeError,ValueError,KeyError,RecursionError,AttributeError):
            raise reject() from None

    @contextmanager
    def snapshot_generation(self,*,project_first=False):
        """One verified lineage view for one read-only, gate-held snapshot.

        No mutation or launch authority: the caller pins directory entries
        and revalidates fresh custody before returning its snapshot.
        """
        self._no_snapshot_mutation()
        # Indexed snapshots start with a fully authenticated projection.
        # Let that first scan establish the pin. Until it succeeds, ordinary
        # reads still verify lineage and mutations remain forbidden.
        if project_first:
            self._await_projection=True
        else:
            self._snapshot_generation=self._current()
        try:
            yield
            if project_first and self._await_projection:raise reject()
        finally:
            self._await_projection=False
            self._projected_attempts=None
            self._snapshot_generation=None

    def _no_snapshot_mutation(self):
        if getattr(self,"_snapshot_generation",None) is not None or getattr(self,"_await_projection",False):raise reject()

    def _history_pin(self,names):
        def pin(st):
            return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_nlink,
                    st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        with self.store._directory() as fd:
            return (pin(os.fstat(fd)),{n:pin(os.stat(n,dir_fd=fd,follow_symlinks=False)) for n in names})

    def current_projection(self):
        """One authenticated read. Never retain a view for a later write."""
        return self._current(project=True)

    def _current(self,*,project=False):
        self._continuity()
        try:
            key=self.custody.current_encrypt_key(self.scope)
            if type(key) is not KeyMaterial:
                raise reject()
            ref=KeyRef(key.key_id,key.version)
            if not hmac.compare_digest(self._commitment(ref,key.key),
                                      self._commitment(ref,self.custody.decrypt_key(self.scope,ref))):
                raise reject()
            pin=getattr(self,"_snapshot_generation",None)
            if pin is not None and (KeyRef(pin.key_id,pin.version)!=ref or not hmac.compare_digest(pin.key,key.key)):
                raise reject()
            if project:
                entries=self._generation_history(key,project=True)
                if getattr(self,"_await_projection",False):
                    # Projection checked all three authenticated records
                    # (intent, reservation and binding) and both directory
                    # pins. Only this read can use the immutable matches.
                    self._projected_attempts={token:ManagedAttempt(native,ctx)
                        for token,ctx,native in entries if native is not None}
                    self._snapshot_generation=key
                    self._await_projection=False
                return entries
            if pin is None:self._generation_history(key)
            return key
        except (OSError,ValueError,TypeError,AttributeError,KeyError):
            raise reject() from None

    def _proof(self,payload):
        encoded=_encode_managed_payload(payload)
        if len(encoded)>MAX_RECORD-len(MAGIC)-NONCE_SIZE-16:
            raise reject()
        return hmac.new(self._payload_key,encoded,hashlib.sha256).hexdigest()

    def _verify_payload(self,bound,payload):
        if bool(payload.route_options)!=(bound.context.route=="parallel"):
            raise reject()
        return super()._verify_payload(bound,payload)

    def bind_stashed(self,bound,payload):
        self._no_snapshot_mutation()
        self._verify_payload(bound,payload)
        return super().bind_stashed(bound,payload)

    def _payload_store(self,bound):
        if type(bound) is not ManagedAttempt:
            raise reject()
        bound.aad()
        return Store(self.store.root,self._derive(self._decrypt(bound.context),b"envelope"),
                     encode=_encode_managed_payload,decode=_decode_managed_payload)

    def _attach_key(self,ctx,key):
        return replace(ctx,key_id=key.key_id,key_version=key.version,
                       key_proof=self._commitment(KeyRef(key.key_id,key.version),key.key))

    def _existing_key(self,ctx,previous):
        self._decrypt(previous)
        return replace(ctx,key_id=previous.key_id,key_version=previous.key_version,key_proof=previous.key_proof)

    def select_key(self,ctx):
        self._validate_scope(ctx)
        try:
            with self.store._directory() as fd:
                os.stat(ctx.request_alias+".intent",dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:
            return self._attach_key(ctx,self._current())
        except OSError:
            raise reject() from None
        # Once a reservation was observed, a vanished record must HOLD,
        # not become a new request/generation through a second stat.
        saved=self._read_record(ctx.request_alias+".intent")
        if (type(saved) is not dict or set(saved)!={"schema","token","context"}
                or type(saved["schema"]) is not int or saved["schema"]!=4
                or type(saved["token"]) is not str or not _TOKEN.fullmatch(saved["token"])):
            raise reject()
        previous=self.decode_context(saved["context"])
        if previous.request_alias!=ctx.request_alias: raise reject()
        return self._existing_key(ctx,previous)

    def request_alias(self,request_id):
        if type(request_id) is not bytes or not 0<len(request_id)<=256:raise reject()
        return hmac.new(self._alias_key,request_id,hashlib.sha256).hexdigest()

    def context(self,request_id,payload,config_digest,policy_digest,*,approval_context,
                route,kind,disk,floor,group,review_profile="",cloud_ref_digest="",
                primary_binding="",child_binding=""):
        if (type(request_id) is not bytes or not 0<len(request_id)<=256
                or type(approval_context) is not bytes or not 0<len(approval_context)<=4096):
            raise reject()
        if not isinstance(payload,Payload) or bool(payload.route_options)!=(route=="parallel"):
            raise reject()
        key=self._current()
        ref=KeyRef(key.key_id,key.version)
        alias=self.request_alias(request_id)
        approval=hmac.new(self._approval_key,_json([route,kind,group])+b"\0"+approval_context,hashlib.sha256).hexdigest()
        ctx=ManagedContext(4,self.scope.owner,self.scope.deployment,
                self._identity_ref.key_id,self._identity_ref.version,alias,self._proof(payload),
                config_digest,policy_digest,route,kind,disk,floor,approval,group,
                ref.key_id,ref.version,self._commitment(ref,key.key),review_profile,cloud_ref_digest,
                primary_binding,child_binding)
        return self.select_key(ctx)

    def _reservation(self,ctx,token):
        return {"schema":4,"token":token,"request_alias":ctx.request_alias,"contract":self.request_digest(ctx)}

    def reserve(self,ctx,token):
        self._no_snapshot_mutation()
        if type(token) is not str or not _TOKEN.fullmatch(token): raise reject()
        self._decrypt(ctx)
        # A new reservation uses only the current generation. Existing
        # reservation is never rewritten or replayed, even under rotation.
        current=self._current()
        if self.select_key(ctx)!=ctx or self._attach_key(ctx,current)!=ctx:
            raise reject()
        generation=self._generation_history(current,proposed_token=token)
        name=".generation-"+str(current.version)
        reservation=token+".reserved"
        try:
            with self.store._directory() as fd:
                try:
                    os.stat(ctx.request_alias+".intent",dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise reject()
                try:
                    os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:
                    self.store._publish_record(fd,name,self._encode_record(name,generation))
            if _json(self._read_record(name))!=_json(generation): raise reject()
            with self.store._directory() as fd:
                self.store._publish_record(fd,reservation,self._encode_record(reservation,self._reservation(ctx,token)))
            # If publication of the alias fails after token reservation
            # it is a durable uncertainty, never a new native add.
        except OSError:
            raise reject() from None
        return super().reserve(ctx,token)

    def check_intent(self,bound):
        if type(bound) is not ManagedAttempt or bound.native.queue!=self.scope.deployment: raise reject()
        self._validate_scope(bound.context)
        projected=getattr(self,"_projected_attempts",None)
        if projected is not None:
            bound.aad()
            if projected.get(bound.token)!=bound:raise reject()
            return
        super().check_intent(bound)
        if _json(self._read_record(bound.token+".reserved"))!=_json(self._reservation(bound.context,bound.token)):
            raise reject()

    def bound_attempt(self,native):
        if type(native) is not ManagedBinding or native.queue!=self.scope.deployment: raise reject()
        self._continuity()
        projected=getattr(self,"_projected_attempts",None)
        if projected is not None:
            native.aad()
            bound=projected.get(native.token)
            if bound is None or bound.native!=native:raise reject()
            self.check_intent(bound)
            return bound
        return super().bound_attempt(native)

    def authorize_release(self,bound):
        self._no_snapshot_mutation()
        self.check_intent(bound)
        if self.authority.release(bound) is not True: raise reject()
        return super().authorize_release(bound)

    def enter(self,bound,attempt):
        self._no_snapshot_mutation()
        return super().enter(bound,attempt)

    def consume(self,bound,prepared,attempt=None):
        self._no_snapshot_mutation()
        self.check_intent(bound)
        if attempt is None or self.authority.claim(bound,attempt) is not True:
            raise reject()
        self.verify_entered(bound,attempt)
        return super().consume(bound,prepared)

    def assert_retirable(self,ref):
        """Retain any record-bearing or ambiguous generation.

        No destructive key operation until a complete transport/output
        retention ledger and checked maintenance protocol exist.
        """
        ref.record()
        self._continuity()
        raise reject()
