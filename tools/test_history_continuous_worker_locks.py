"""Synthetic ordinary dispatch FD scope; does not grant lock-file cleanup."""
from collections import Counter
import os
import unittest
from unittest.mock import patch

import install
import resource_delivery as delivery
import resource_runtime as rt
import test_intake_snapshot_scale as scale


class ContinuousWorkerLockFDTests(unittest.TestCase):
    setUp=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport

    def test_historical_lock_names_do_not_gain_ordinary_dispatch_open_fds(self):
        self.seed(0,2)
        task_ids=set(self.queue["tasks"])
        controller=self.state/"resource-park-controller.lock"
        actual=os.open
        def observation():
            opens=Counter()
            def capture(path,*args,**kwargs):
                opens[os.fspath(path)]+=1
                return actual(path,*args,**kwargs)
            with patch.object(delivery.os,"open",side_effect=capture):
                with rt.lock(controller) as fd,rt.Gate(wait=1) as gate:
                    view=self.transport.capture_dispatch(gate,fd)
                    self.assertEqual(set(view.state["tasks"]),task_ids)
                    self.assertEqual(set(view.evidence["rows"]),task_ids)
                    view.check()
            return opens
        baseline=observation()
        names=set()
        for i in range(1000,2000):
            for name in (f"resource-v2-{i:032x}.lock",f"resource-v2-{i:032x}-health.lock"):
                path=self.state/name
                with path.open("xb"):pass
                path.chmod(0o600);names.add(name)
        # Historical file names remain known to the separate offline fence
        # inventory; they are NOT deleted or declared permanently unneeded.
        self.assertEqual(names&install._worker_locks(os.listdir(self.state)),names)
        self.assertFalse(rt.lease_names())
        after=observation()
        self.assertEqual(after,baseline)
        self.assertFalse({os.path.basename(p) for p in after}&names)
        self.assertTrue(all((self.state/name).is_file() for name in names))
        print(f"WORKER_FD_SCOPE historical_names={len(names)} actual_open_calls={sum(after.values())}")
