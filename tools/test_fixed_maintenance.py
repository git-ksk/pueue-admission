"""Fixed-lane parsing and invocation boundary; no real cleanup."""
import os
from pathlib import Path
import unittest
from unittest.mock import Mock,patch

from resource_maintenance import FixedMaintenance, encoding, unscheduled
from resource_payload import PayloadUnavailable


class FixedMaintenanceTests(unittest.TestCase):
    def test_only_unscheduled_stashes_or_done_are_idle(self):
        self.assertTrue(unscheduled({"status":{"Done":{}}}))
        self.assertTrue(unscheduled({"status":{"Stashed":{"enqueue_at":None}}}))
        for status in ({"Stashed":{"enqueue_at":"tomorrow"}},{"Stashed":{}},{"Queued":{}},{"Running":{}},{"Paused":{}},{}):
            self.assertFalse(unscheduled({"status":status}))

    def test_native_invocation_rechecks_process_cwd_and_environment(self):
        lane=object.__new__(FixedMaintenance)
        native={"HOME":"/private-owner","PATH":"/usr/bin","TMPDIR":"/private-owner/tmp"}
        lane.endpoint=Mock(cwd=Path("/private-owner/queue"))
        lane.endpoint.native_env.return_value=native
        env={**native,"PUEUE_GROUP":"heavy","PUEUE_WORKER_ID":"1"}
        row={"envs":env}
        with patch.object(Path,"cwd",return_value=lane.endpoint.cwd),patch.dict(os.environ,env,clear=True):
            lane.invocation(row)
            with patch.object(Path,"cwd",return_value=Path("/wrong")):
                with self.assertRaises(PayloadUnavailable):lane.invocation(row)
            for field in native:
                with patch.dict(os.environ,{field:"/wrong"}):
                    with self.assertRaises(PayloadUnavailable):lane.invocation(row)
            with patch.dict(os.environ,{"__CF_USER_TEXT_ENCODING":"invalid"}):
                with self.assertRaises(PayloadUnavailable):lane.invocation(row)
        self.assertTrue(encoding(f"0x{os.geteuid():x}:0x0:0x0"))
        self.assertFalse(encoding(f"0x{os.geteuid()+1:x}:0x0:0x0"))
        self.assertFalse(encoding("arbitrary"))


    def test_real_descendants_still_hold_when_only_probe_removed(self):
        lane=object.__new__(FixedMaintenance)
        lane.rt=Mock()
        pid=os.getpid()
        own=(1,pid,"birth","R")
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own}
        lane.no_children()
        child=pid+1
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own,child:(pid,pid,"birth","S")}
        with self.assertRaises(PayloadUnavailable):lane.no_children()
        lane.rt.HOST.process_rows_without_probe.return_value={pid:own,child:(pid,pid,"birth","Z"),child+1:(child,pid,"birth","S")}
        with self.assertRaises(PayloadUnavailable):lane.no_children()
