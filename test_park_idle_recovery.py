"""Dispatcher tests with a private state directory and synthetic observations."""
from contextlib import ExitStack
import json
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest.mock import patch

import resource_park as park
import resource_recovery as recovery
import resource_runtime as rt

STAMP = "2026-12-19T13:03:34.987654321Z"
TOKEN = "a" * 32


class IdleRecovery(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.lease = self.root / f"resource-v2-{TOKEN}-lease.json"
        self.slot = self.root / f"resource-v2-{TOKEN}.lock"
        self.raw = json.dumps({
            "task": "42", "created_at": STAMP, "phase": "running",
            "supervisor": 100, "pgid": 101, "supervisor_birth": "birth",
            "leader_birth": "birth", "observed": {"102": "birth"},
            "known_groups": [102],
        }).encode()
        self.manual = {"id": 43, "command": "/usr/bin/true", "status": {"Stashed": {}}}
        self.native = {"tasks": {
            "42": {
                "id": 42, "created_at": STAMP, "group": "unit",
                "command": shlex.join([
                    str(rt.B / "resource-submit"), "v2-run", "--class", "unit",
                    "--token", TOKEN, "--disk-mib", "64", "--min-free-gib",
                    "10", "--", "true",
                ]),
                "status": {"Done": {
                    "enqueued_at": STAMP, "start": STAMP, "end": STAMP,
                    "result": {"Failed": 75},
                }},
            },
            "43": self.manual,
        }}
        for module, name, path in (
            (rt, "S", self.root),
            (rt, "START", self.root / "start.lock"),
            (park, "ROOT", self.root / "parked"),
            (park, "FREEZE", self.root / "freeze"),
            (park, "REGISTRATION", self.root / "registration.json"),
            (park, "JOURNAL", self.root / "reconcile.json"),
        ):
            stack.enter_context(patch.object(module, name, path))
        self.state = stack.enter_context(patch.object(rt, "state", return_value=self.native))
        self.rows = stack.enter_context(
            patch.object(recovery, "snapshot", return_value={999: (1, 999, "other", "S")})
        )
        self.dispatch = stack.enter_context(patch.object(park.dispatch, "dispatch_once"))
        self.enqueue = stack.enter_context(patch.object(park.subprocess, "run"))
        self.config = stack.enter_context(patch.object(rt, "ensure_current_config"))

    def put_lease(self):
        fd = self.lease.open("xb")
        with fd:
            fd.write(self.raw)
        self.lease.chmod(0o600)

    def assert_no_dispatch(self):
        self.dispatch.assert_not_called()
        self.enqueue.assert_not_called()
        self.assertEqual(self.manual["status"], {"Stashed": {}})
        self.assertFalse(park.JOURNAL.exists())

    def test_idle_tick_archives_once_without_adopting_manual_stash(self):
        self.put_lease()
        self.assertIsNone(park.tick())
        self.assertFalse(self.lease.exists(), "terminal lease stranded with no parked records")
        archive = next(self.root.glob("resource-v2-lease-recovered-*.json"))
        if archive.name.endswith("-evidence.json"):
            archive = archive.with_name(archive.name.replace("-evidence.json", ".json"))
        audit = archive.with_name(archive.stem + "-evidence.json")
        self.assertEqual(archive.read_bytes(), self.raw)
        evidence = json.loads(audit.read_text())
        self.assertEqual(len(evidence["checks"]), 2)
        self.assertEqual(evidence["checks"][0], evidence["checks"][1])
        self.assertEqual(evidence["checks"][0]["task"], "42")
        self.assertEqual(evidence["checks"][0]["result"], {"Failed": 75})
        self.assertEqual(self.state.call_count, 2)
        self.assertEqual(self.rows.call_count, 2)
        self.assertIsNone(park.tick())
        self.assertEqual(self.state.call_count, 2)
        self.assert_no_dispatch()

    def test_no_v2_lease_no_native_queries_or_gate(self):
        # An archive is not a live v2 lease; legacy leases use another path.
        (self.root / "resource-v2-lease-recovered-42-archive.json").touch()
        (self.root / "resource-heavy-lease.json").touch()
        self.assertIsNone(park.tick())
        self.state.assert_not_called()
        self.rows.assert_not_called()
        self.config.assert_not_called()
        self.assertFalse(rt.START.exists())
        self.assert_no_dispatch()

    def test_idle_tick_holds_live_reused_and_independent_group_processes(self):
        self.put_lease()
        for row in ({102: (1, 102, "birth", "S")},
                    {102: (1, 888, "reused", "S")},
                    {888: (1, 102, "different", "S")}):
            with self.subTest(row=row):
                self.rows.return_value = {999: (1, 999, "other", "S"), **row}
                self.assertIsNone(park.tick())
                self.assertEqual(self.lease.read_bytes(), self.raw)
                self.assertFalse(list(self.root.glob("*recovered*")))
        self.assertEqual(self.rows.call_count, 3)
        self.assert_no_dispatch()

    def test_held_slot_is_untouched(self):
        self.put_lease()
        with rt.lock(self.slot):
            self.assertIsNone(park.tick())
        self.assertEqual(self.lease.read_bytes(), self.raw)
        self.state.assert_not_called()
        self.rows.assert_not_called()
        self.assert_no_dispatch()

    def test_frozen_and_ambiguous_intake_block_idle_recovery(self):
        self.put_lease()
        park.markers.ensure_frozen(park.FREEZE, "frozen\n")
        self.assertIsNone(park.tick())
        park.FREEZE.unlink()
        park.REGISTRATION.touch()
        with self.assertRaises(rt.Deferred):
            park.tick()
        park.REGISTRATION.unlink()
        park.JOURNAL.touch()
        with self.assertRaises(rt.Deferred):
            park.tick()
        self.assertEqual(self.lease.read_bytes(), self.raw)
        self.assertTrue(park.JOURNAL.is_file())
        self.state.assert_not_called()
        self.rows.assert_not_called()
        self.dispatch.assert_not_called()
        self.enqueue.assert_not_called()

    def test_under_gate_journal_recheck_holds(self):
        self.put_lease()
        with patch.object(park, "journal_exists", side_effect=[False, True]):
            with self.assertRaises(rt.Deferred):
                park.tick()
        self.assertEqual(self.lease.read_bytes(), self.raw)
        self.state.assert_not_called()
        self.rows.assert_not_called()
        self.assert_no_dispatch()

    def test_idle_recovery_timeout_retains_lease(self):
        self.put_lease()
        self.rows.side_effect = park.TickExpired("injected timeout")
        with self.assertRaises(park.TickExpired):
            park.tick()
        self.assertEqual(self.lease.read_bytes(), self.raw)
        self.assert_no_dispatch()

    def test_idle_recovery_existing_emergency_fence_is_preserved(self):
        self.put_lease()
        emergency = rt.emergency_path(f"v2-{TOKEN}-recovery")
        emergency.write_bytes(b"owned recovery fence")
        self.assertIsNone(park.tick())
        self.assertEqual(self.lease.read_bytes(), self.raw)
        self.assertEqual(emergency.read_bytes(), b"owned recovery fence")
        self.rows.assert_not_called()
        self.state.assert_not_called()
        self.assert_no_dispatch()


if __name__ == "__main__":
    unittest.main()
