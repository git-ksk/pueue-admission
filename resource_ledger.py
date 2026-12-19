"""Isolated M1 ledger prototype. No native actions or live integration."""
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import uuid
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

class Held(RuntimeError):
    """Authority unavailable; do not perform external actions."""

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
    with sqlite3.connect(':memory:') as conn:
        conn.executescript(SCHEMA)
        return schema_signature(conn)

def sync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def valid_uuid(value):
    parsed = uuid.UUID(value)
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError('canonical UUIDv4 required')
    return value

class Ledger:
    def __init__(self, root):
        self.root = Path(root)
        self.db = self.root / 'ledger.sqlite'
        self.manifest = self.root / 'manifest.json'

    @classmethod
    def initialize(cls, root, namespace):
        """Explicit offline initialization of a NEW directory only."""
        valid_uuid(namespace)
        ledger = cls(root)
        ledger.root.mkdir(mode=0o700)
        sync_dir(ledger.root.parent)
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
        try:
            uri = self.db.absolute().as_uri() + ('?mode=rwc' if create else '?mode=rw')
            conn = sqlite3.connect(uri, uri=True, timeout=0.5, isolation_level=None)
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
        except (sqlite3.Error, OSError) as exc:
            raise Held('ledger unavailable or commit uncertain') from exc
        finally:
            if conn is not None:
                conn.close()

    def verify(self, conn):
        try:
            manifest = json.loads(self.manifest.read_text(encoding='utf-8'))
            valid_uuid(manifest['namespace'])
            if manifest['fenced'] is not False:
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
        if not isinstance(fingerprint, str) or len(fingerprint) != 64 or any(c not in '0123456789abcdef' for c in fingerprint):
            raise ValueError('SHA-256 fingerprint required')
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
            conn.execute('COMMIT')
            return 'accepted'

    def status(self, rid):
        valid_uuid(rid)
        with self.connection() as conn:
            conn.execute('BEGIN')
            self.verify(conn)
            return conn.execute('SELECT fingerprint FROM accepted WHERE id=?', (rid,)).fetchone()

    def transition(self, rid, op, prior, kind, payload):
        """Ledger-only transition primitive; callers must enforce state policy."""
        valid_uuid(rid)
        valid_uuid(op)
        if type(prior) is not int or prior < 0 or type(kind) is not str or not kind or kind == 'accepted':
            raise ValueError('invalid transition')
        encoded = canonical(payload)
        checksum = digest([op,rid,prior+1,kind,json.loads(encoded)])
        with self.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            self.verify(conn)
            existing = conn.execute('SELECT id,generation,kind,payload,digest FROM events WHERE op=?', (op,)).fetchone()
            current = conn.execute('SELECT generation,op FROM projection WHERE id=?', (rid,)).fetchone()
            if existing:
                if existing == (rid,prior+1,kind,encoded,checksum) and current == (prior+1,op):
                    return 'committed'
                raise Held('operation or generation conflict')
            if current is None or current[0] != prior:
                raise Held('prior generation mismatch')
            conn.execute('INSERT INTO events VALUES (?,?,?,?,?,?)',
                         (op,rid,prior+1,kind,encoded,checksum))
            conn.execute('UPDATE projection SET generation=?,op=? WHERE id=?',
                         (prior+1,op,rid))
            conn.execute('COMMIT')
            return 'committed'

    def resolve(self, rid, op, prior, kind, payload):
        """Read-only exact commit resolution; never performs a native action."""
        valid_uuid(rid)
        valid_uuid(op)
        expected = (rid,prior+1,kind,canonical(payload),
                    digest([op,rid,prior+1,kind,payload]))
        with self.connection() as conn:
            conn.execute('BEGIN')
            self.verify(conn)
            event = conn.execute('SELECT id,generation,kind,payload,digest FROM events WHERE op=?', (op,)).fetchone()
            current = conn.execute('SELECT generation,op FROM projection WHERE id=?', (rid,)).fetchone()
            if event == expected and current == (prior+1,op):
                return 'committed'
            if event is None and ((prior == -1 and current is None) or
                                  (current is not None and current[0] == prior)):
                return 'absent'
            raise Held('uncertain transition')
