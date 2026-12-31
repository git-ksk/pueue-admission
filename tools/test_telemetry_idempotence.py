"""Synthetic telemetry event identity and retention, using the real SQLite writer."""
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import runpy
import sqlite3
import unittest

TELEMETRY = runpy.run_path(str(Path(__file__).resolve().parents[1] / "resource-telemetry"))
HOST = (7_000_000_000, 16_000_000_000, 1, 2.5, 1.25, .75)
DAY = 86400
HASHES = ("a1" * 32, "d4" * 32)


def stamp(seconds):
    return datetime.fromtimestamp(seconds, timezone.utc).isoformat()


def fact(task_id, created, fields):
    birth = stamp(created)
    key = TELEMETRY["job_key"](task_id, {"created_at": birth})
    # Match current inventory() shape, including text numeric ID and exact
    # birth-derived timestamp; the token is not persisted into SQLite.
    return task_id, birth, created, key, ("unit", "f" * 32, *HASHES), fields


class TelemetryIdempotenceTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.addCleanup(self.conn.close)
        self.conn.executescript(TELEMETRY["SCHEMA"])

    def jobs(self):
        return self.conn.execute("SELECT * FROM jobs ORDER BY created").fetchall()

    def samples(self):
        return self.conn.execute("SELECT * FROM samples ORDER BY ts,key").fetchall()

    def host(self):
        return self.conn.execute("SELECT * FROM host ORDER BY ts").fetchall()

    def prepare(self, now, facts, active=0, queued=0):
        # Only terminal/queued rows here; Running sample below is the
        # real writer's tuple contract, not a fabricated process observation.
        return TELEMETRY["prepare"]((active, queued, facts), {}, HOST, now, None)

    def test_replay_upserts_and_done_preserves_running_payload_first(self):
        now = 1_800_000_000.0
        task, birth, created, key, info, fields = fact(
            "7001", now - 600, ("Running", now - 500, now - 400, None, None, None)
        )
        self.assertEqual(key, hashlib.sha256((task + "|" + birth).encode()).hexdigest())
        payload_first = now - 300
        running = (key, task, created, info[0], *info[2:], *fields, payload_first, now)
        first_host = (now, *HOST, 1, 0)
        first_sample = (now,key,1111,2.5,7)
        cutoff = now - 14 * DAY
        TELEMETRY["write_sample"](self.conn,(cutoff,first_host,[running],[first_sample]))
        self.assertEqual((self.host(), self.jobs(), self.samples()),
                         ([first_host], [running], [first_sample]))

        # Repeated logical sample (same timestamp and job identity) updates
        # exact host/sample rows, not count or first observed payload time.
        second_host = (now,7_500_000_000,*HOST[1:],1,0)
        second_sample = (now,key,2222,44.5,9)
        second_running = (*running[:-2], now-200, now)
        TELEMETRY["write_sample"](self.conn,(cutoff,second_host,[second_running],[second_sample]))
        self.assertEqual((self.host(),self.jobs(),self.samples()),
                         ([second_host],[running],[second_sample]))

        later = now+10
        done = fact(task,created,("Done",None,None,later,"Success",None))
        batch = self.prepare(later,[done])
        self.assertEqual(batch[3],[])
        expected_done=(key,task,created,info[0],*info[2:],"Done",
                       fields[1],fields[2],later,"Success",None,payload_first,later)
        for _ in range(2):
            TELEMETRY["write_sample"](self.conn,batch)
            self.assertEqual(self.jobs(),[expected_done])
            self.assertEqual(self.samples(),[second_sample])
            self.assertEqual(self.host(),[second_host,(later,*HOST,0,0)])

    def test_same_task_id_with_distinct_births_keeps_separate_jobs(self):
        now=1_810_000_000.0
        cutoff=now-14*DAY
        # Sequential native observations, not two impossible native rows
        # sharing the same ID in one snapshot. The old Done metric persists.
        old=fact("4242",cutoff+100,("Done",cutoff+120,cutoff+150,cutoff+600,"Success",None))
        new=fact("4242",now-120,("Queued",now-60,None,None,None,None))
        old_key,new_key=old[3],new[3]
        for f in (old,new):
            self.assertEqual(f[3],hashlib.sha256((f[0]+"|"+f[1]).encode()).hexdigest())
        self.assertNotEqual(old_key,new_key)

        prior=self.prepare(now-1,[old])
        self.assertEqual(prior[3],[])
        TELEMETRY["write_sample"](self.conn,prior)
        old_row=(old_key,old[0],old[2],old[4][0],*old[4][2:],*old[5],None,now-1)
        self.assertEqual(self.jobs(),[old_row])

        batch=self.prepare(now,[new],queued=1)
        new_row=(new_key,new[0],new[2],new[4][0],*new[4][2:],*new[5],None,now)
        self.assertEqual(batch,(cutoff,(now,*HOST,0,1),[new_row],[]))
        TELEMETRY["write_sample"](self.conn,batch)
        self.assertEqual(self.jobs(),[old_row,new_row])
        self.assertEqual(self.samples(),[])
        self.assertEqual(self.host(),[(now-1,*HOST,0,0),(now,*HOST,0,1)])

    def test_exact_cutoff_done_is_kept_and_expired_done_is_removed(self):
        now=1_820_000_000.0
        cutoff=now-14*DAY
        boundary=fact("9201",cutoff-1000,("Done",cutoff-900,cutoff-500,cutoff,"Success",None))
        expired=fact("9202",cutoff-4000,("Done",cutoff-3900,cutoff-3500,cutoff-1,"Failed",1))
        # Existing writer first persists both at the previous exact
        # inclusive cutoff, no direct SQL insertion bypass.
        prior=self.prepare(now-1,[boundary,expired])
        self.assertEqual(len(prior[2]),2)
        TELEMETRY["write_sample"](self.conn,prior)
        self.assertEqual(len(self.jobs()),2)

        batch=self.prepare(now,[boundary,expired])
        expected=(boundary[3],boundary[0],boundary[2],boundary[4][0],*boundary[4][2:],*boundary[5],None,now)
        self.assertEqual(batch,(cutoff,(now,*HOST,0,0),[expected],[]))
        TELEMETRY["write_sample"](self.conn,batch)
        self.assertEqual(self.jobs(),[expected])
        self.assertEqual(self.samples(),[])
        self.assertEqual(self.host(),[(now-1,*HOST,0,0),(now,*HOST,0,0)])

        later=self.prepare(now+1,[boundary,expired])
        self.assertEqual(later[2],[])
        TELEMETRY["write_sample"](self.conn,later)
        self.assertEqual(self.jobs(),[])


if __name__ == "__main__":
    unittest.main()
