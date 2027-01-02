"""Retirement selection must be conservative without starving other candidates."""
from datetime import datetime,timezone
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import resource_history_maintenance as actor
import resource_history_remove as removal
import resource_history_retirement as retirement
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

    def test_oldest_eligible_age_is_independent_of_removal_priority(self):
        for ident,age in (("2",300),("3",600)):
            self.tasks[ident]["status"]["Done"]["end"]=datetime.fromtimestamp(self.now-age,timezone.utc).isoformat()
        cold={"1":self.hot.pop("1")}
        choice,_=actor.choose(self.tasks,self.hot,cold,"4",(),lambda op,i,*args:i!="3",self.now)
        self.assertEqual((choice.ident,choice.age_seconds,choice.oldest_eligible_age_seconds),("1",60,300))

    def test_busy_across_repeated_ticks(self):
        for status in ("Paused","Queued","Running"):
            self.tasks["4"]["status"]={status:{}}
            for _ in range(3):self.assertEqual(self.choose(),(None,"BUSY"))
        self.tasks["4"]["status"]={"Stashed":{"enqueue_at":None}}
        self.assertEqual(self.choose()[0].ident,"1")

    def test_pressure_counts_all_debits_before_last_slot(self):
        import resource_runtime as rt
        import test_history_retirement_schema as schema
        policy={"enabled":True,"limits":actor.DEFAULT}
        for hot,native in ((111,111),(90,127)):
            runtime=schema.runtime()
            runtime["hot"]["count"]=hot
            runtime["native_count"]=native
            with patch.object(actor,"_read_policy",return_value=(policy,None)):
                actor.check_new_admission(None,{"runtime":runtime})
                with self.assertRaises(rt.Deferred):
                    actor.check_new_admission(None,{"runtime":runtime},count=2)

    def test_busy_backlog_resumes_at_production_threshold(self):
        from copy import deepcopy
        tasks={str(i):dict(deepcopy(self.tasks["1"]),id=i) for i in range(1,113)}
        hot={i:format(int(i),"032x") for i in tasks}
        cold={}
        for state in ("Running","Queued","Paused"):
            tasks["112"]["status"]={state:{}}
            self.assertEqual(actor.choose(tasks,hot,cold,"112",(),lambda *args:True,self.now),(None,"BUSY"))
        tasks["112"]["status"]=self.tasks["1"]["status"]
        for n in range(1,33):
            choice,_=actor.choose(tasks,hot,cold,"112",(),lambda *args:True,self.now)
            self.assertEqual((choice.operation,choice.ident),("archive",str(n)))
            cold[str(n)]=hot.pop(str(n))
            choice,_=actor.choose(tasks,hot,cold,"112",(),lambda *args:True,self.now)
            self.assertEqual((choice.operation,choice.ident),("remove",str(n)))
            del cold[str(n)],tasks[str(n)]
        self.assertEqual(len(hot),80)

    def test_batch_limits_and_rechecks(self):
        t=object()
        with patch.object(actor,"tick",side_effect=["ARCHIVED","REMOVED","BUSY"]) as tick:
            self.assertEqual(actor.batch(t),["ARCHIVED","REMOVED","BUSY"])
            self.assertEqual(len({c.kwargs["deadline"] for c in tick.call_args_list}),1)
        with patch.object(actor,"tick",return_value="REMOVED") as tick:
            self.assertEqual(len(actor.batch(t)),4)
        with patch.object(actor.time,"monotonic",side_effect=[0,0,9]), \
             patch.object(actor,"tick",return_value="ARCHIVED"):
            self.assertEqual(actor.batch(t),["ARCHIVED"])

    def test_selection_timeout_replaces_old_success_and_preserves_authority(self):
        class Expired(BaseException):pass
        with tempfile.TemporaryDirectory() as name:
            root={"epoch":"a"*32,"runtime":{}}
            h=SimpleNamespace(root=Path(name),keys={"mode":b"x"*32},read_root=lambda:(None,root))
            t=SimpleNamespace(history_runtime=h,rt=SimpleNamespace(
                ObservationExpired=Expired,observation_budget=lambda deadline:nullcontext(),
                Gate=lambda wait:nullcontext()))
            policy={"enabled":True,"limits":actor.DEFAULT}
            with patch.object(actor,"_actor_lock",return_value=nullcontext(lambda:True)), \
                 patch.object(actor,"_manager_selection",side_effect=Expired), \
                 patch.object(retirement,"_retirement_host_scope",return_value=nullcontext(lambda:True)) as scope, \
                 patch.object(actor,"_read_policy",return_value=(policy,None)), \
                 patch.object(actor,"pressure",return_value={}), \
                 patch.object(actor.time,"time",return_value=self.now) as clock:
                self.assertTrue(actor.status(t)["stale"])
                actor._health(h,root,"REMOVED",0,self.now-1)
                for count in (1,2):
                    self.assertEqual(actor.tick(t),"BUDGET")
                    status=actor.status(t)
                    self.assertFalse(status["stale"])
                    self.assertEqual(status["last"]["reason"],"BUDGET")
                    self.assertEqual(status["last"]["consecutive_deferred"],count)
                for reason in ("BUSY","BUSY","PENDING_RESERVATION","NO_ELIGIBLE_TERMINAL"):
                    actor._health(h,root,reason,None,self.now)
                    status=actor.status(t)
                    self.assertEqual(status["last"]["last_success"],self.now-1)
                    self.assertIsNone(status["last"]["oldest_eligible_age_seconds"])
                self.assertEqual(status["last"]["consecutive_deferred"],0)
                clock.return_value+=2*actor.INTERVAL+1
                self.assertTrue(actor.status(t)["stale"])
                scope.return_value=nullcontext(lambda:False)
                with self.assertRaises(hi.HistoryHeld):actor.tick(t)
                self.assertEqual(actor.status(t)["last"],status["last"])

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
