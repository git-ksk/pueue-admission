"""Synthetic sequencing/proof checks only, no installed package or daemon."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

M=runpy.run_path(str(Path(__file__).with_name("native-pueue-history-upgrade.py")))
Fixture=M["HistoryFixture"]


class OldFixtureOrder(unittest.TestCase):
    def fixture(self,folder,count,*,drift=False,park_error=None):
        f=object.__new__(Fixture)
        f.root=Path(folder);f.state=f.root/"state";f.state.mkdir()
        f.runtime={};f.canaries=()
        f.put(f.state/"resource-protected-delivery-v1.json",
              {"deployment":"fixture","queue_config":"fixture","manager_config":"fixture"})
        state={};events=[]
        f.rows=lambda:json.loads(json.dumps(state))
        def direct(key,mode):
            events.append((mode,len(state)))
            if mode=="parked" and park_error is not None:raise park_error
            ident=str(len(state))
            state[ident]={"status":{"Stashed":{"enqueue_at":None}},"label":"protected-resource-task-v4"}
            return ident
        f.direct=direct
        f.tick=lambda:None
        def terminal(ident,mode):
            self.assertEqual(mode,"terminal")
            state[ident]={"status":{"Done":{"result":"Success"}},"label":"protected-resource-task-v4"}
        f.terminal=terminal
        def maintenance():
            events.append(("maintenance",len(state)))
            self.assertEqual(len(state),1)
            ident=str(len(state))
            state[ident]={"status":{"Done":{"result":"Success"}},"label":"local-disk-maintenance"}
            (f.state/"dummy-maintenance-runs").write_bytes(b"run\n")
            return ident
        f.maintenance=maintenance
        f.absent=lambda raw:None
        def seed(argv,**kw):
            events.append(("seed",len(state)))
            self.assertEqual(len(state),2)
            self.assertEqual(argv[-1],str(count-4))
            self.assertEqual(argv[-4],"--seed")
            self.assertEqual(kw["timeout"],2400 if count==128 else 1800)
            for n in range(count-4):
                result={"Failed":1} if n==0 else "DependencyFailed" if n>=count-6 else "Success"
                state[str(len(state))]={"status":{"Done":{"result":result}},"label":"protected-resource-task-v4"}
            if drift:state["1"]["label"]="changed"
            return SimpleNamespace(returncode=0,stderr=b"",stdout=json.dumps(
              {"seeded":count-4,"started":count-6,"dependency_failed":2,"seconds":5.0}).encode())
        return f,events,seed

    def test_maintenance_is_early_and_high_history_parks_are_late(self):
        for count in (7,103,128,200):
            with self.subTest(count=count),tempfile.TemporaryDirectory() as folder:
                f,events,seed=self.fixture(folder,count)
                with patch("subprocess.run",side_effect=seed):
                    terminal,maintenance,parked,revoke,rows,proof=f.old_history_inventory(f.root/"old",count)
                self.assertEqual(events,[("terminal",0),("maintenance",1),("seed",2),
                                         ("parked",count-2),("revoke-old",count-1)])
                self.assertEqual(len(rows),count)
                self.assertEqual(rows[maintenance]["label"],"local-disk-maintenance")
                self.assertEqual(rows[maintenance]["status"]["Done"]["result"],"Success")
                self.assertEqual(rows[terminal]["status"]["Done"]["result"],"Success")
                self.assertEqual(sorted(rows,key=int)[-2:],[parked,revoke])
                self.assertEqual(proof["started"],count-6)
                self.assertEqual([s["prior_rows"] for s in f.old_fixture_progress],[0,1,2,count-2,count-1])
                self.assertTrue(all(s["completed"] and s["wall_seconds"] is not None for s in f.old_fixture_progress))
                self.assertNotIn(str(f.root),json.dumps(f.old_fixture_progress))
                self.assertEqual(f.old_fixture_progress[2]["setup_timeout_seconds"],2400 if count==128 else 1800)
                self.assertEqual(f.old_fixture_progress[2]["seed_status_poll_seconds"],.25)

    def test_setup_budget_uses_n128_current_only_and_poll_is_bounded(self):
        budget=M["old_seed_setup_timeout"]
        self.assertEqual(budget(128,logical=False),2400)
        for count in (7,103,200):self.assertEqual(budget(count,logical=False),1800)
        for count in (103,200):self.assertEqual(budget(count,logical=True),1800)
        for count,logical in ((128,True),(7,True),(129,False),(True,False),(128,1)):
            with self.subTest(count=count,logical=logical),self.assertRaises(RuntimeError):
                budget(count,logical=logical)
        self.assertEqual(M["OLD_SEED_POLL_SECONDS"],.25)

    def test_seed_drift_does_not_admit_later_parked_controls(self):
        with tempfile.TemporaryDirectory() as folder:
            f,events,seed=self.fixture(folder,103,drift=True)
            with patch("subprocess.run",side_effect=seed),self.assertRaises(RuntimeError):
                f.old_history_inventory(f.root/"old",103)
            self.assertEqual(events,[("terminal",0),("maintenance",1),("seed",2)])
            self.assertEqual(f.old_fixture_progress[-1]["stage"],"old-native-genuine-started-scale")
            self.assertFalse(f.old_fixture_progress[-1]["completed"])

    def test_high_history_old_park_timeout_reports_stage_not_new_product(self):
        with tempfile.TemporaryDirectory() as folder:
            exc=subprocess.TimeoutExpired("synthetic private command",35)
            f,events,seed=self.fixture(folder,103,park_error=exc)
            with patch("subprocess.run",side_effect=seed),self.assertRaises(subprocess.TimeoutExpired) as result:
                f.old_history_inventory(f.root/"old",103)
            self.assertIs(result.exception,exc)
            self.assertEqual(events[-1],("parked",101))
            self.assertEqual(f.stage,"old-high-history-keyed-park")
            self.assertEqual(f.old_fixture_progress[-1]["prior_rows"],101)
            self.assertFalse(f.old_fixture_progress[-1]["completed"])
            self.assertIsNotNone(f.old_fixture_progress[-1]["wall_seconds"])
            self.assertNotIn("private command",json.dumps(f.old_fixture_progress))


if __name__=="__main__":unittest.main()
