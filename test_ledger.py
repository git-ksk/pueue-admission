import tempfile
import unittest
import uuid
from pathlib import Path
from resource_ledger import Ledger, Held, digest

def uid():
    return str(uuid.uuid4())

class LedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = Ledger.initialize(Path(self.tmp.name)/'isolated', uid())
        self.rid, self.op = uid(), uid()
        self.fp = digest(['test'])
        self.ledger.accept(self.rid,self.fp,self.op)

    def test_acceptance(self):
        self.assertEqual(self.ledger.accept(self.rid,self.fp,uid()), 'existing')
        self.assertEqual(self.ledger.resolve(self.rid,self.op,-1,'accepted',{'fingerprint':self.fp}), 'committed')
        with self.assertRaises(ValueError):
            self.ledger.accept(self.rid,digest(['different']),uid())

    def test_transition_resolution(self):
        op = uid()
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',{}), 'absent')
        self.assertEqual(self.ledger.transition(self.rid,op,0,'intent',{}), 'committed')
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',{}), 'committed')
        self.assertEqual(self.ledger.transition(self.rid,op,0,'intent',{}), 'committed')
        self.ledger.transition(self.rid,uid(),1,'observed',{})
        with self.assertRaises(Held):
            self.ledger.resolve(self.rid,op,0,'intent',{})

    def test_missing_projection(self):
        with self.ledger.connection() as conn:
            conn.execute('DELETE FROM projection')
        with self.assertRaises(Held):
            self.ledger.status(uid())

    def test_tampered_event(self):
        with self.ledger.connection() as conn:
            conn.execute("DROP TRIGGER events_no_update")
            conn.execute("UPDATE events SET payload='{}'")
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_missing_database(self):
        self.ledger.db.unlink()
        with self.assertRaises(Held):
            self.ledger.status(self.rid)
        self.assertFalse(self.ledger.db.exists())

    def test_missing_manifest(self):
        self.ledger.manifest.unlink()
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_rollback(self):
        with self.ledger.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            conn.execute('DELETE FROM projection')
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))

    def test_concurrent_accept(self):
        from concurrent.futures import ThreadPoolExecutor
        rid = uid()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.ledger.accept(rid,self.fp,uid()), range(8)))
        self.assertEqual(results.count('accepted'),1)
        self.assertEqual(results.count('existing'),7)

    def test_process_death_before_commit(self):
        import subprocess
        import sys
        code = """
import os,sys
from resource_ledger import Ledger
with Ledger(sys.argv[1],sys.argv[2]).connection() as conn:
    conn.execute('BEGIN IMMEDIATE')
    conn.execute('DELETE FROM projection')
    os._exit(91)
"""
        result = subprocess.run([sys.executable,'-B','-c',code,str(self.ledger.root),self.ledger.namespace], timeout=10)
        self.assertEqual(result.returncode,91)
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))

    def test_process_death_after_commit(self):
        import subprocess
        import sys
        op = uid()
        code = """
import os,sys
from resource_ledger import Ledger
Ledger(sys.argv[1],sys.argv[4]).transition(sys.argv[2],sys.argv[3],0,'intent',{})
os._exit(92)
"""
        result = subprocess.run([sys.executable,'-B','-c',code,str(self.ledger.root),self.rid,op,self.ledger.namespace], timeout=10)
        self.assertEqual(result.returncode,92)
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',{}),'committed')

    def test_missing_event(self):
        with self.ledger.connection() as conn:
            conn.execute('DELETE FROM projection')
            conn.execute('DROP TRIGGER events_no_delete')
            conn.execute('DELETE FROM events')
        with self.assertRaises(Held):
            self.ledger.status(uid())

    def test_operation_collision(self):
        with self.assertRaises(Held):
            self.ledger.transition(self.rid,self.op,0,'intent',{})

    def test_fenced_manifest(self):
        import json
        manifest = json.loads(self.ledger.manifest.read_text())
        manifest['fenced'] = True
        self.ledger.manifest.write_text(json.dumps(manifest))
        with self.assertRaises(Held):
            self.ledger.status(uid())

    def test_immutable_acceptance(self):
        with self.assertRaises(Held):
            with self.ledger.connection() as conn:
                conn.execute('UPDATE accepted SET fingerprint=?', (digest(['other']),))
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))

    def test_accept_operation_collision(self):
        with self.assertRaises(Held):
            self.ledger.accept(uid(),self.fp,self.op)

    def test_ineffective_trigger(self):
        with self.ledger.connection() as conn:
            conn.execute('DROP TRIGGER events_no_update')
            conn.execute('CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT 1; END')
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_replace_protection(self):
        for sql in ('INSERT OR REPLACE INTO accepted SELECT * FROM accepted',
                    'INSERT OR REPLACE INTO events SELECT * FROM events'):
            with self.assertRaises(Held):
                with self.ledger.connection() as conn:
                    conn.execute(sql)
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))

    def test_invalid_transition(self):
        for kind,payload in [(123,{}),('intent',{1:'bad'}),('intent',{'x':1.5})]:
            with self.assertRaises(ValueError):
                self.ledger.transition(self.rid,uid(),0,kind,payload)
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))

    def test_digest_corruption_with_restored_schema(self):
        with self.ledger.connection() as conn:
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE name='events_no_update'").fetchone()[0]
            conn.execute('DROP TRIGGER events_no_update')
            conn.execute("UPDATE events SET digest='bad'")
            conn.execute(sql)
        with self.assertRaisesRegex(Held,'digest mismatch'):
            self.ledger.status(self.rid)

    def test_missing_middle_event(self):
        self.ledger.transition(self.rid,uid(),0,'intent',{})
        self.ledger.transition(self.rid,uid(),1,'observed',{})
        with self.ledger.connection() as conn:
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE name='events_no_delete'").fetchone()[0]
            conn.execute('DROP TRIGGER events_no_delete')
            conn.execute('DELETE FROM events WHERE generation=1')
            conn.execute(sql)
        with self.assertRaisesRegex(Held,'sequence'):
            self.ledger.status(self.rid)

    def test_competing_transitions(self):
        from concurrent.futures import ThreadPoolExecutor
        def attempt(_):
            try:
                return self.ledger.transition(self.rid,uid(),0,'intent',{})
            except Held:
                return 'held'
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt,range(2)),['committed','held'])

    def test_conflicting_acceptance(self):
        from concurrent.futures import ThreadPoolExecutor
        rid = uid()
        def attempt(i):
            try:
                return self.ledger.accept(rid,digest([i]),uid())
            except ValueError:
                return 'conflict'
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(attempt,range(2)),['accepted','conflict'])

    def test_wrong_namespace(self):
        with self.assertRaises(Held):
            Ledger(self.ledger.root,uid()).status(self.rid)

    def test_offline_fence(self):
        self.ledger.fence_offline()
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_duplicate_manifest_keys(self):
        self.ledger.manifest.write_text('{"namespace":"'+self.ledger.namespace+'","fenced":true,"fenced":false}')
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_commit_ack_loss(self):
        from resource_ledger import CommitUncertain
        from unittest.mock import patch
        op = uid()
        original = self.ledger.commit
        def lost(conn):
            original(conn)
            raise CommitUncertain('injected acknowledgement loss')
        with patch.object(self.ledger,'commit',lost):
            with self.assertRaises(CommitUncertain):
                self.ledger.transition(self.rid,op,0,'intent',{})
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',{}),'committed')

    def test_sqlite_full(self):
        import sqlite3
        from unittest.mock import patch
        from contextlib import contextmanager
        original = self.ledger.connection
        @contextmanager
        def limited(*args, **kwargs):
            with original(*args, **kwargs) as conn:
                pages = conn.execute('PRAGMA page_count').fetchone()[0]
                conn.execute('PRAGMA max_page_count='+str(pages))
                yield conn
        op = uid()
        payload = {'data':'x'*1048576}
        with patch.object(self.ledger,'connection',limited):
            with self.assertRaises(Held) as caught:
                self.ledger.transition(self.rid,op,0,'intent',payload)
        self.assertEqual(caught.exception.__cause__.sqlite_errorcode & 255,sqlite3.SQLITE_FULL)
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',payload),'absent')

    def test_injected_io_commit_failure(self):
        import sqlite3
        from unittest.mock import patch
        from resource_ledger import CommitUncertain
        class FailedCommit:
            def execute(self, sql):
                raise sqlite3.OperationalError('injected disk I/O error')
        op = uid()
        original = self.ledger.commit
        with patch.object(self.ledger,'commit',lambda conn: original(FailedCommit())):
            with self.assertRaises(CommitUncertain):
                self.ledger.transition(self.rid,op,0,'intent',{})
        self.assertEqual(self.ledger.resolve(self.rid,op,0,'intent',{}),'absent')

    def test_restore_fenced(self):
        import shutil
        backup = Path(self.tmp.name)/'backup.sqlite'
        shutil.copyfile(self.ledger.db,backup)
        self.ledger.transition(self.rid,uid(),0,'intent',{})
        self.ledger.fence_offline()
        shutil.copyfile(backup,self.ledger.db)
        with self.assertRaises(Held):
            self.ledger.status(self.rid)

    def test_all_evidence_missing(self):
        self.ledger.db.unlink()
        self.ledger.manifest.unlink()
        with self.assertRaises(Held):
            self.ledger.status(self.rid)
        with self.assertRaises(Held):
            self.ledger.accept(self.rid,self.fp,uid())

    def test_busy_writer(self):
        from resource_ledger import Busy
        with self.ledger.connection() as conn:
            conn.execute('BEGIN IMMEDIATE')
            with self.assertRaises(Busy):
                self.ledger.transition(self.rid,uid(),0,'intent',{})
        self.assertEqual(self.ledger.status(self.rid),(self.fp,))
