"""Isolated M1 ledger prototype. No native actions or live integration."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import uuid
import time
import fcntl
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE meta(namespace TEXT PRIMARY KEY, version INTEGER NOT NULL);
CREATE TABLE accepted(id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL);
CREATE TABLE events(op TEXT PRIMARY KEY, id TEXT NOT NULL REFERENCES accepted(id),
 generation INTEGER NOT NULL, kind TEXT NOT NULL, payload TEXT NOT NULL,
 digest TEXT NOT NULL, UNIQUE(id,generation));
CREATE TABLE projection(id TEXT PRIMARY KEY REFERENCES accepted(id),
 generation INTEGER NOT NULL, op TEXT NOT NULL REFERENCES events(op));
CREATE TRIGGER accepted_no_delete BEFORE DELETE ON accepted BEGIN SELECT RAISE(ABORT,'immutable acceptance'); END;
CREATE TRIGGER accepted_no_update BEFORE UPDATE ON accepted BEGIN SELECT RAISE(ABORT,'immutable acceptance'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'append-only events'); END;
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'append-only events'); END;
"""

MANIFEST_LIMIT = 4096
MAX_GENERATION = (1 << 63) - 1  # SQLite signed INTEGER

class Held(RuntimeError):
    """Authority unavailable; do not perform external actions."""

class Busy(Held):
    """Ordinary contention or exhausted operation budget."""

class CommitUncertain(Held):
    """Resolve the original operation before any external action."""

def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def validate_json(value):
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is list:
        for item in value:
            validate_json(item)
        return
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError('JSON keys must be strings')
            validate_json(item)
        return
    raise ValueError('unsupported JSON value')

def canonical(value):
    validate_json(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False)

def digest(value):
    return hashlib.sha256(canonical(value).encode('utf-8')).hexdigest()

def schema_signature(conn):
    return conn.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()

def expected_schema():
    conn = sqlite3.connect(':memory:')
    try:
        conn.executescript(SCHEMA)
        return schema_signature(conn)
    finally:
        conn.close()

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def valid_uuid(value):
    if type(value) is not str:
        raise ValueError('canonical UUIDv4 required')
    parsed = uuid.UUID(value)
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError('canonical UUIDv4 required')
    return value

def valid_fingerprint(value):
    if type(value) is not str or len(value) != 64 or any(c not in '0123456789abcdef' for c in value):
        raise ValueError('SHA-256 fingerprint required')
    return value

def event_evidence(rid, op, prior, kind, payload, *, allow_accept=False):
    valid_uuid(rid)
    valid_uuid(op)
    if type(prior) is not int or type(kind) is not str or not kind:
        raise ValueError('invalid transition')
    if kind == 'accepted':
        if not allow_accept or prior != -1:
            raise ValueError('invalid acceptance generation')
    elif not 0 <= prior < MAX_GENERATION:
        raise ValueError('invalid prior generation')

    encoded = canonical(payload)
    snapshot = json.loads(encoded)
    if kind == 'accepted':
        if type(snapshot) is not dict or snapshot.keys() != {'fingerprint'}:
            raise ValueError('invalid acceptance payload')
        valid_fingerprint(snapshot['fingerprint'])
    generation = prior + 1
    return (rid, generation, kind, encoded, digest([op,rid,generation,kind,snapshot]))

class Ledger:
    def __init__(self, root, namespace, *, budget=10):
        self.namespace = valid_uuid(namespace)
        self.budget = budget
        self.root = Path(root)
        self.db = self.root / 'ledger.sqlite'
        self.manifest = self.root / 'manifest.json'

    @classmethod
    def initialize(cls, root, namespace):
        """Explicit offline initialization of a NEW directory only."""
        valid_uuid(namespace)
        ledger = cls(root, namespace)
        ledger.root.mkdir(mode=0o700)
        sync_dir(ledger.root.parent)
        (ledger.root / 'authority.lock').touch(mode=0o600, exist_ok=False)
        with ledger.connection(create=True) as conn:
            conn.executescript(SCHEMA)
            conn.execute('INSERT INTO meta VALUES (?,1)', (namespace,))
        with ledger.manifest.open('x', encoding='utf-8') as stream:
            stream.write(canonical({'namespace': namespace, 'fenced': False}))
            stream.flush()
            os.fsync(stream.fileno())
        sync_dir(ledger.root)
        return ledger

    @contextmanager
    def connection(self, create=False):
        conn = None
        lock = None
        deadline = time.monotonic() + self.budget
        try:
            lock = os.open(self.root / 'authority.lock', os.O_RDONLY | os.O_NOFOLLOW)
            try:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Busy('authority maintenance') from exc
            uri = self.db.absolute().as_uri() + ('?mode=rwc' if create else '?mode=rw')
            conn = sqlite3.connect(uri, uri=True, timeout=max(0,min(0.5,deadline-time.monotonic())), isolation_level=None)
            conn.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            conn.execute('PRAGMA foreign_keys=ON')
            conn.execute('PRAGMA recursive_triggers=ON')
            conn.execute('PRAGMA synchronous=EXTRA')
            if sys.platform == 'darwin':
                conn.execute('PRAGMA fullfsync=ON')
            if create:
                conn.execute('PRAGMA journal_mode=DELETE')
            expected = {'journal_mode': 'delete', 'foreign_keys': 1, 'synchronous': 3, 'recursive_triggers': 1}
            if sys.platform == 'darwin':
                expected['fullfsync'] = 1
            for key, value in expected.items():
                if conn.execute('PRAGMA ' + key).fetchone()[0] != value:
                    raise Held('unsafe SQLite settings')
            yield conn
        except sqlite3.Error as exc:
            if getattr(exc,'sqlite_errorcode',0) & 255 in (sqlite3.SQLITE_BUSY,sqlite3.SQLITE_LOCKED,sqlite3.SQLITE_INTERRUPT):
                raise Busy('ledger busy or deadline') from exc
            raise Held('ledger unavailable') from exc
        except OSError as exc:
            raise Held('authority unavailable') from exc
        finally:
            try:
                if conn is not None:
                    try:
                        conn.close()
                    except sqlite3.Error as exc:
                        raise Held('connection close failed; resolve original operation') from exc
            finally:
                if lock is not None:
                    os.close(lock)

    def commit(self, conn):
        try:
            conn.execute('COMMIT')
        except sqlite3.Error as exc:
            raise CommitUncertain('resolve original operation') from exc

    def read_manifest(self):
        """Check the authoritative manifest without opening the database."""
        try:
            fd = os.open(self.manifest, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ValueError('manifest is not a regular file')
                raw = stream.read(MANIFEST_LIMIT + 1)
            if len(raw) > MANIFEST_LIMIT:
                raise ValueError('manifest too large')
            manifest = json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)
            if (type(manifest) is not dict or manifest.keys() != {'namespace','fenced'}
                    or type(manifest['fenced']) is not bool):
                raise ValueError('invalid manifest schema')
            if valid_uuid(manifest['namespace']) != self.namespace:
                raise Held('manifest namespace mismatch')
            return manifest
        except (OSError, ValueError, RecursionError) as exc:
            raise Held('invalid authority manifest') from exc

    def fence_offline(self):
        """Permanently fence a verified namespace after stopping external owners."""
        try:
            fd = os.open(self.root / 'authority.lock', os.O_RDONLY | os.O_NOFOLLOW)
            try:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError as exc:
                    raise Busy('authority maintenance') from exc
                # The separately retained manifest is authoritative. The
                # database may be missing during recovery; do not create or
                # replace authority on the basis of an unverified manifest.
                manifest = self.read_manifest()
                manifest['fenced'] = True
                temp = self.root / ('manifest-' + str(uuid.uuid4()))
                with temp.open('x', encoding='utf-8') as stream:
                    stream.write(canonical(manifest))
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temp,self.manifest)
                sync_dir(self.root)
            finally:
                os.close(fd)
        except OSError as exc:
            raise Held('authority fence unavailable') from exc

    def verify(self, conn):
        try:
            manifest = self.read_manifest()
            if manifest['fenced']:
                raise Held('namespace fenced')
            if conn.execute('SELECT namespace,version FROM meta').fetchall() != [(manifest['namespace'], 1)]:
                raise Held('namespace/schema mismatch')
            if conn.execute('PRAGMA integrity_check').fetchall() != [('ok',)] or conn.execute('PRAGMA foreign_key_check').fetchone():
                raise Held('integrity failure')
            if schema_signature(conn) != expected_schema():
                raise Held('schema mismatch')
            ids = conn.execute('SELECT id,fingerprint FROM accepted').fetchall()
            for rid, fingerprint in ids:
                valid_uuid(rid)
                if len(fingerprint) != 64 or any(c not in '0123456789abcdef' for c in fingerprint):
                    raise Held('invalid fingerprint')
                events = conn.execute('SELECT op,generation,kind,payload,digest FROM events WHERE id=? ORDER BY generation', (rid,)).fetchall()
                projection = conn.execute('SELECT generation,op FROM projection WHERE id=?', (rid,)).fetchone()
                if not events or projection != (events[-1][1], events[-1][0]):
                    raise Held('missing projection or events')
                for index, (op, generation, kind, payload, checksum) in enumerate(events):
                    valid_uuid(op)
                    if not kind or (index > 0 and kind == 'accepted') or canonical(json.loads(payload)) != payload:
                        raise Held('invalid event semantics')
                    if generation != index or checksum != digest([op,rid,generation,kind,json.loads(payload)]):
                        raise Held('event sequence or digest mismatch')
                if events[0][2] != 'accepted' or json.loads(events[0][3]) != {'fingerprint': fingerprint}:
                    raise Held('acceptance mismatch')
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise Held('invalid authority evidence') from exc

    def accept(self, rid, fingerprint, op):
        valid_uuid(rid)
        valid_uuid(op)
        valid_fingerprint(fingerprint)
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self.verify(conn)
            existing = conn.execute('SELECT fingerprint FROM accepted WHERE id=?', (rid,)).fetchone()
            operation = conn.execute('SELECT id,generation,kind FROM events WHERE op=?', (op,)).fetchone()
            if operation is not None and operation != (rid,0,'accepted'):
                raise Held('operation collision')
            if existing:
                if existing != (fingerprint,):
                    raise ValueError('fingerprint conflict')
                return 'existing'
            payload = {'fingerprint': fingerprint}
            conn.execute('INSERT INTO accepted VALUES (?,?)', (rid,fingerprint))
            conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',
                         (op,rid,0,'accepted',canonical(payload),digest([op,rid,0,'accepted',payload])))
            conn.execute('INSERT INTO projection VALUES (?,0,?)', (rid,op))
            self.commit(conn)
            return 'accepted'

    def status(self, rid):
        valid_uuid(rid)
        with self.connection() as conn:
            conn.execute('BEGIN')
            self.verify(conn)
            return conn.execute('SELECT fingerprint FROM accepted WHERE id=?', (rid,)).fetchone()

    def transition(self, rid, op, prior, kind, payload):
        """Ledger-only transition primitive; callers must enforce state policy."""
        expected = event_evidence(rid, op, prior, kind, payload)
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self.verify(conn)
            return self._append_verified(conn, op, prior, expected)

    def _append_verified(self, conn, op, prior, expected):
        """Append and commit within the caller's verified write transaction."""
        rid, generation, kind, encoded, checksum = expected
        existing = conn.execute('SELECT id,generation,kind,payload,digest FROM events WHERE op=?', (op,)).fetchone()
        current = conn.execute('SELECT generation,op FROM projection WHERE id=?', (rid,)).fetchone()
        if existing:
            if existing == expected and current == (generation,op):
                return 'committed'
            raise Held('operation or generation conflict')
        if current is None or current[0] != prior:
            raise Held('prior generation mismatch')
        conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',
                     (op,rid,generation,kind,encoded,checksum))
        conn.execute('UPDATE projection SET generation=?,op=? WHERE id=?',
                     (generation,op,rid))
        self.commit(conn)
        return 'committed'

    def resolve(self, rid, op, prior, kind, payload):
        """Read-only exact commit resolution; never performs a native action."""
        expected = event_evidence(rid, op, prior, kind, payload, allow_accept=True)
        generation = expected[1]
        with self.connection() as conn:
            conn.execute('BEGIN')
            self.verify(conn)
            event = conn.execute('SELECT id,generation,kind,payload,digest FROM events WHERE op=?', (op,)).fetchone()
            current = conn.execute('SELECT generation,op FROM projection WHERE id=?', (rid,)).fetchone()
            if event == expected and current == (generation,op):
                return 'committed'
            if event is None and ((prior == -1 and current is None) or
                                  (current is not None and current[0] == prior)):
                return 'absent'
            raise Held('uncertain transition')
