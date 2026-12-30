"""Retirement selection must be conservative without starving other candidates."""
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

import resource_history_maintenance as actor
import resource_history_remove as removal
import resource_history_index as hi
import resource_waiting as waiting


class RetirementSelection(unittest.TestCase):
    def setUp(self):
        self.now=1800000000
        stamp=datetime.fromtimestamp(self.now-60,timezone.utc).isoformat()
        self.tasks={str(i):dict(id=i,dependencies=[],status={"Done":{"end":stamp}},created_at=stamp)
                    for i in range(1,5)}
        self.hot={i:format(int(i),"032x") for i in self.tasks}

    def choose(self,blocked=(),eligible=lambda *args:True):
        return actor.choose(self.tasks,self.hot,{},"4",blocked,eligible,self.now)

    def test_skip_blocked_dependency_and_tail(self):
        self.tasks["4"]["dependencies"]=[1]
        result,reason=self.choose([self.hot["2"]])
        self.assertEqual((result.ident,reason),("3","READY"))
        self.assertEqual(self.choose(eligible=lambda *args:False),(None,"NO_ELIGIBLE_TERMINAL"))

    def test_busy_across_repeated_ticks(self):
        for status in ("Paused","Queued","Running"):
            self.tasks["4"]["status"]={status:{}}
            for _ in range(3):self.assertEqual(self.choose(),(None,"BUSY"))
        self.tasks["4"]["status"]={"Stashed":{"enqueue_at":None}}
        self.assertEqual(self.choose()[0].ident,"1")

    def test_any_outcome_excludes_only_its_no_start_token(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);out=root/"resource-outcomes";out.mkdir()
            h=SimpleNamespace(envelopes=root,diagnostics=root)
            t=SimpleNamespace(rt=SimpleNamespace(S=root,exists_strict=Path.exists))
            def check(operation,ident,token,row):return actor.no_start_clear(t,h,token)
            for suffix in waiting.OUTCOME_SUFFIXES:
                path=out/(self.hot["1"]+suffix);path.touch()
                self.assertEqual(self.choose(eligible=check)[0].ident,"2")
                path.unlink()
                self.assertEqual(self.choose(eligible=check)[0].ident,"1")

    def test_removal_keeps_every_peer_and_rejects_dependency_tail_and_active(self):
        raw={"tasks":self.tasks,"groups":{}}
        tail={"task_id":"4","created_at":self.tasks["4"]["created_at"]}
        result=removal._expected_remove(raw,"2",tail)
        self.assertEqual(result["tasks"],{i:self.tasks[i] for i in ("1","3","4")})
        self.assertIn("2",raw["tasks"])
        with self.assertRaises(hi.HistoryHeld):removal._expected_remove(raw,"4",tail)
        self.tasks["3"]["dependencies"]=[2]
        with self.assertRaises(hi.HistoryHeld):removal._expected_remove(raw,"2",tail)
        self.tasks["3"]["dependencies"]=[]
        self.tasks["1"]["status"]={"Running":{}}
        with self.assertRaises(hi.HistoryHeld):removal._expected_remove(raw,"2",tail)
