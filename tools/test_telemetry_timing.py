"""Timestamp-only telemetry report, using synthetic queue and SQLite."""
from contextlib import closing
from datetime import datetime, timedelta
import json
import sqlite3
import time
import unittest
import test_telemetry_snapshot as fixture


class TelemetryTiming(unittest.TestCase):
    setUp_fixture=fixture.TelemetrySnapshot.setUp_fixture
    put=fixture.TelemetrySnapshot.put
    seed=fixture.TelemetrySnapshot.seed
    fresh_transport=fixture.TelemetrySnapshot.fresh_transport
    read_rows=fixture.TelemetrySnapshot.read_rows
    setUp=fixture.TelemetrySnapshot.setUp

    def offsets(self,ident,phase,**values):
        row=self.queue["tasks"][str(ident)]
        birth=datetime.fromisoformat(row["created_at"])
        row["status"]={phase:{k:(birth+timedelta(seconds=v)).isoformat()
                              for k,v in values.items()}}
    def report_class(self,name="unit"):
        return next(row for row in self.telemetry["report"](self.root)["classes"] if row["class"]==name)
    def assert_timing(self,row,native,enqueue,wrapper):
        for mean,count,pair in (
            ("mean_queue_seconds","native_queue_samples",native),
            ("mean_created_to_enqueue_seconds","created_to_enqueue_samples",enqueue),
            ("mean_created_to_wrapper_start_seconds","created_to_wrapper_start_samples",wrapper)):
            expected,samples=pair
            self.assertEqual(row[count],samples)
            if expected is None:self.assertIsNone(row[mean])
            else:self.assertAlmostEqual(row[mean],expected,places=5)

    def test_six_hundred_seconds_before_enqueue_and_immediate_dispatch(self):
        self.seed(0,1)
        self.offsets(1000,"Done",enqueued_at=600,start=600.1,end=605)
        self.telemetry["sample"](self.root)
        self.assert_timing(self.report_class(),(.1,1),(600,1),(600.1,1))
        self.seed(1,2)
        self.offsets(1001,"Done",enqueued_at=0,start=0,end=2)
        self.telemetry["sample"](self.root)
        row=self.report_class()
        self.assertEqual(row["jobs"],2)
        self.assert_timing(row,(.05,2),(300,2),(300.05,2))
        with closing(sqlite3.connect(self.root/"metrics.sqlite3")) as c:
            old=c.execute("SELECT AVG(started-enqueued),AVG(ended-started),AVG(payload_first-started) FROM jobs").fetchone()
        self.assertEqual((row["mean_queue_seconds"],row["mean_wrapper_seconds"],row["mean_observed_admission_seconds"]),old)

    def test_stashed_schedule_does_not_establish_an_actual_interval(self):
        self.seed(0,1)
        self.offsets(1000,"Stashed",enqueue_at=600)
        self.telemetry["sample"](self.root)
        row=self.report_class()
        self.assertEqual(row["jobs"],1)
        self.assert_timing(row,(None,0),(None,0),(None,0))

    def test_independent_pairs_partial_and_reversed_with_restart(self):
        self.seed(0,5)
        self.offsets(1000,"Stashed")
        self.offsets(1001,"Queued",enqueued_at=10)
        self.offsets(1002,"Running",start=20)
        self.offsets(1003,"Done",enqueued_at=-5,start=10,end=12)
        self.offsets(1004,"Done",enqueued_at=4,start=2,end=6)
        self.telemetry["sample"](self.root)
        self.assert_timing(self.report_class(),(15,1),(7,2),(32/3,3))
        self.fresh_transport()
        # The earlier actual enqueued_at remains in the same SQLite job
        # after the later native sample omits it. No new job/count invented.
        self.offsets(1001,"Running",start=11)
        self.telemetry["sample"](self.root)
        report=self.report_class()
        self.assertEqual(report["jobs"],5)
        self.assert_timing(report,(8,2),(7,2),(43/4,4))
        self.fresh_transport()
        self.telemetry["sample"](self.root)
        self.assertEqual(self.report_class(),report)

    def test_invalid_stored_timestamps_do_not_count_or_break_json(self):
        self.seed(0,1)
        self.offsets(1000,"Done",enqueued_at=1,start=3,end=4)
        self.telemetry["sample"](self.root)
        cases=(None,"invalid timestamp",b"blob",float("nan"),float("inf"),float("-inf"),-1.,253402300800.,1e308)
        db=self.root/"metrics.sqlite3"
        with closing(sqlite3.connect(db)) as c:
            template=list(c.execute("SELECT * FROM jobs").fetchone())
            with c:
                for i,invalid in enumerate(cases):
                    row=template.copy()
                    row[0]=f"legacy-synthetic-{i}";row[1]=str(50+i)
                    row[2]=row[7]=row[8]=invalid
                    row[3]="legacy";row[10]="Success"
                    c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",row)
                    c.execute("INSERT INTO samples VALUES(?,?,?,?,?)",(time.time(),row[0],1024,1.,1))
                # Separate profile with a single infinite old wrapper
                # interval: no cancellation by opposite infinities.
                row=template.copy();row[0]="legacy-infinite";row[1]="99";row[3]="legacy-infinite"
                row[8]=float("inf");row[10]="Success"
                c.execute("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",row)
                c.execute("INSERT INTO samples VALUES(?,?,?,?,?)",(time.time(),row[0],1024,1.,1))
        invalid=self.report_class("legacy")
        self.assertEqual(invalid["jobs"],len(cases))
        self.assert_timing(invalid,(None,0),(None,0),(None,0))
        valid=self.report_class()
        self.assert_timing(valid,(2,1),(1,1),(3,1))
        infinite=self.report_class("legacy-infinite")
        self.assertIsNone(infinite["mean_wrapper_seconds"])
        self.assert_timing(infinite,(None,0),(1,1),(None,0))
        body=self.telemetry["report"](self.root)
        json.dumps(body,allow_nan=False)
        profiles=[row for row in body["workload_profiles"] if row["class"]=="legacy-infinite"]
        self.assertEqual(len(profiles),1)
        self.assertIsNone(profiles[0]["mean_wrapper_seconds"])

if __name__=="__main__":unittest.main()
