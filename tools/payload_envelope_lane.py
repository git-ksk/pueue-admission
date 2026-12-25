"""Versioned synthetic-only direct lane contract, no production key provider."""
from dataclasses import asdict, dataclass
import hmac
import hashlib
import json
import os
import re
import stat

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from payload_envelope_poc import Binding, PayloadUnavailable, Store, _encode_payload, _json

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

    def record(self):
        if (not all(type(x) is str and _SHA.fullmatch(x) for x in (
                self.request_alias, self.payload_proof, self.manager_config, self.policy))
                or self.kind != KIND or type(self.disk_mib) is not int or self.disk_mib != DISK
                or type(self.floor_gib) is not int or self.floor_gib != FLOOR
                or self.approval not in (APPROVAL, PARK_APPROVAL)):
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
        if type(name) is not str or not re.fullmatch(r"(?:[0-9a-f]{64}\.intent|[0-9a-f]{32}\.bound)", name):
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
