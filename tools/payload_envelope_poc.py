"""Isolated #41 experiment; not installed and not an admission authority.

The caller supplies an authenticated native identity and an externally
managed fixture key. The native queue must never see Payload fields.
"""
import base64
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
import json
import os
import re
import secrets
import stat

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
