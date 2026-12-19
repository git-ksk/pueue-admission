"""Exercise only the explicitly supplied isolated M1 dispatch boundary."""
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid

from resource_ledger import CommitUncertain, Ledger, digest
from resource_m1_dispatch import dispatch_once


TIME = "2026-01-01T00:00:03+00:00"


def ident():
    return str(uuid.uuid4())


class PrivateAuthority:
    def __init__(self):
        self.depth = 0
        self.incarnation = (42, 7, 11)
        self.tasks = {}
        self.calls = []
        self.before_enqueue = lambda: None
        self.observations = 0
        self.mutate_observation = lambda: None

    @contextmanager
    def locked(self):
        assert self.depth == 0
        self.depth += 1
        try:
            yield
        finally:
            self.depth -= 1

    def observe(self):
        assert self.depth == 1
        self.observations += 1
        self.mutate_observation()
        return self.incarnation, {
            "groups": {"default": {"parallel_tasks": 1}}, "tasks": self.tasks,
        }

    def enqueue(self, target, incarnation):
        assert self.depth == 1 and incarnation == self.incarnation
        self.calls.append(target)
        self.before_enqueue()
        self.tasks[target]["status"] = {"Queued": {"enqueued_at": TIME}}
        return True


class M1Dispatch(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.namespace = ident()
        self.ledger = Ledger.initialize(self.root / "ledger", self.namespace)
        self.authority = PrivateAuthority()

    def stashed(self, task_id="0", *, token=None, label=None, bad_intent=False):
        rid, token = ident(), token or ident()
        argv = ["/usr/bin/true", token]
        doc = {"argv": argv, "cwd": str(self.root), "group": "default",
               "label": label or token, "token": token, "native_id": task_id,
               "started_at": "2026-01-01T00:00:00+00:00",
               "created_at": "2026-01-01T00:00:01+00:00"}
        self.ledger.accept(rid, digest([doc["cwd"], argv, doc["group"], doc["label"]]), ident())
        intent = {k: v for k, v in doc.items() if k not in {"native_id", "created_at"}}
        if bad_intent:
            intent["token"] = ident()
        self.ledger.transition(rid, ident(), 0, "registration_intent", intent)
        self.ledger.transition(rid, ident(), 1, "stashed", doc)
        command = " ".join(argv)
        self.authority.tasks[task_id] = {
            "id": int(task_id), "command": command, "original_command": command,
            "path": doc["cwd"], "label": doc["label"], "group": "default",
            "created_at": doc["created_at"], "status": {"Stashed": {"enqueue_at": None}},
        }
        return rid

    def phase(self, rid):
        with self.ledger.connection() as conn:
            conn.execute("BEGIN")
            self.ledger.verify(conn)
            phase, evidence = conn.execute(
                "SELECT e.kind,e.payload FROM projection p JOIN events e ON e.op=p.op "
                "WHERE p.id=?", (rid,)
            ).fetchone()
            return phase, json.loads(evidence)

    def dispatch(self, rid):
        return dispatch_once(self.ledger, rid, authority=self.authority)

    def test_durable_intent_and_namespace_hold(self):
        rid = self.stashed()
        other = self.stashed("1")

        def witness():
            phase, evidence = self.phase(rid)
            self.assertEqual(phase, "dispatch_intent")
            self.assertEqual(evidence["native_id"], "0")
            self.assertEqual(evidence["reservation"]["request"], rid)
            self.assertEqual(evidence["incarnation"], list(self.authority.incarnation))

        self.authority.before_enqueue = witness
        self.assertEqual(self.dispatch(rid).outcome, "observed")
        self.ledger = Ledger(self.root / "ledger", self.namespace)
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.dispatch(other).outcome, "hold")
        self.assertEqual(self.authority.calls, ["0"])
        self.assertEqual(self.phase(other)[0], "stashed")

    def test_recycled_and_multiple_native_matches_are_held_before_intent(self):
        rid = self.stashed()
        row = self.authority.tasks["0"]
        old_creation = row["created_at"]
        row["created_at"] = "2026-01-01T00:00:02+00:00"
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        row["created_at"] = old_creation
        self.authority.tasks["1"] = {**row, "id": 1}
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.phase(rid)[0], "stashed")
        self.assertEqual(self.authority.calls, [])

    def assert_ambiguous_ledger_ownership(self, rid):
        self.assertEqual(self.dispatch(rid), ("hold", "dispatch_unproven"))
        self.assertEqual(self.phase(rid)[0], "stashed")
        self.assertEqual(self.authority.calls, [])
        self.assertEqual(self.authority.observations, 0)

    def test_distinct_ledger_requests_claiming_same_native_id_hold(self):
        first = self.stashed()
        second = self.stashed()  # Exact native queue now matches the later valid row.
        self.assertNotEqual(first, second)
        self.assert_ambiguous_ledger_ownership(second)

    def test_distinct_ledger_requests_claiming_same_token_hold(self):
        token = ident()
        self.stashed(token=token)
        second = self.stashed("1", token=token, label=ident())
        self.assert_ambiguous_ledger_ownership(second)

    def test_distinct_ledger_requests_claiming_same_label_hold(self):
        label = ident()
        self.stashed(label=label)
        second = self.stashed("1", label=label)
        self.assert_ambiguous_ledger_ownership(second)

    def test_unrelated_timed_stash_and_malformed_states_are_not_idle(self):
        rid = self.stashed()
        self.stashed("1")
        for status in (
            {"Stashed": {"enqueue_at": TIME}},
            {"Stashed": {}},
            {"Done": {"result": "Success"}},
            {"Done": {"enqueued_at": TIME, "start": TIME, "end": TIME, "result": {"Failed": True}}},
            {"Locked": {"previous_status": {"Stashed": {"enqueue_at": None}}}},
        ):
            with self.subTest(status=status):
                self.authority.tasks["1"]["status"] = status
                self.assertEqual(self.dispatch(rid), ("hold", "dispatch_unproven"))
                self.assertEqual(self.phase(rid)[0], "stashed")
                self.assertEqual(self.authority.calls, [])

    def test_other_valid_terminal_and_indefinite_stash_do_not_occupy_slot(self):
        rid = self.stashed()
        self.stashed("1")
        self.stashed("2")
        done = {"enqueued_at": TIME, "start": TIME, "end": TIME, "result": {"Failed": 1}}
        self.authority.tasks["2"]["status"] = {"Done": done}
        self.assertEqual(self.dispatch(rid).outcome, "observed")
        self.assertEqual(self.authority.calls, ["0"])
        self.assertEqual(self.authority.tasks["1"]["status"], {"Stashed": {"enqueue_at": None}})
        self.assertEqual(self.authority.tasks["2"]["status"], {"Done": done})

    def test_receipt_mismatch_with_older_intent_never_enqueues(self):
        rid = self.stashed(bad_intent=True)
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.phase(rid)[0], "stashed")
        self.assertEqual(self.authority.calls, [])

    def test_uncertain_native_timeout_keeps_durable_reservation(self):
        rid = self.stashed()

        def timeout():
            raise subprocess.TimeoutExpired("isolated fixture", 1)

        self.authority.before_enqueue = timeout
        self.assertEqual(self.dispatch(rid), ("hold", "dispatch_uncertain"))
        self.assertEqual(self.phase(rid)[0], "dispatch_intent")
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.authority.calls, ["0"])

    def test_incarnation_change_after_intent_does_not_enqueue(self):
        rid = self.stashed()

        def swap():
            if self.authority.observations == 2:
                self.authority.incarnation = (43, 7, 12)

        self.authority.mutate_observation = swap
        self.assertEqual(self.dispatch(rid), ("hold", "dispatch_uncertain"))
        self.assertEqual(self.phase(rid)[0], "dispatch_intent")
        self.assertEqual(self.authority.calls, [])

    def test_commit_uncertainty_never_permits_native_action(self):
        rid = self.stashed()
        commit = self.ledger.commit

        def commit_without_ack(conn):
            commit(conn)
            raise CommitUncertain("isolated fault")

        self.ledger.commit = commit_without_ack
        self.assertEqual(self.dispatch(rid), ("hold", "dispatch_uncertain"))
        self.assertEqual(self.phase(rid)[0], "dispatch_intent")
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.authority.calls, [])

    def test_an_outstanding_registration_holds_other_native_actions(self):
        rid = self.stashed()
        other = ident()
        self.ledger.accept(other, digest(["fixture"]), ident())
        self.ledger.transition(other, ident(), 0, "registration_intent", {})
        self.assertEqual(self.dispatch(rid).outcome, "hold")
        self.assertEqual(self.phase(rid)[0], "stashed")
        self.assertEqual(self.authority.calls, [])
