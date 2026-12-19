"""Fault injection in subprocesses owned by this test; no installed daemon."""
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import resource_runtime as rt

TOKEN = "v2-" + "b" * 32
PAYLOAD = """
import pathlib, sys, time
marker, stop = map(pathlib.Path, sys.argv[1:])
marker.write_text('one-launch')
deadline = time.monotonic() + 12
while marker.parent.is_dir() and not stop.exists() and time.monotonic() < deadline:
    time.sleep(.05)
"""
SUPERVISOR = """
import os, pathlib, subprocess, sys, time
import resource_runtime as rt
slot, boundary, *command = sys.argv[1:]
launch = subprocess.Popen
def held_after_spawn(*args, **kwargs):
    p = launch(*args, **kwargs)
    pathlib.Path(boundary).write_text(str(p.pid))
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        time.sleep(.05)
    return p
# proc_table's own Popen happens before/between launch boundaries and remains real.
def fixture_popen(*args, **kwargs):
    return held_after_spawn(*args, **kwargs) if args[0] == command else launch(*args, **kwargs)
subprocess.Popen = fixture_popen
with rt.lock(rt.S / ('resource-'+slot+'.lock')) as fd, rt.Gate() as gate:
    sys.exit(rt.supervise(command, slot, fd, gate))
"""

def wait_for(check, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = check()
        if value:
            return value
        time.sleep(.05)
    raise AssertionError("owned fixture did not reach its expected boundary")

class SupervisionBoundary(unittest.TestCase):
    def test_sigkill_between_spawn_and_running_receipt_holds(self):
        with tempfile.TemporaryDirectory() as dirname:
            home = pathlib.Path(dirname)
            state = home / ".local/state"
            state.mkdir(parents=True, mode=0o700)
            marker, stop, boundary = (home / name for name in ("payload", "stop", "entered"))
            command = [sys.executable, "-B", "-c", PAYLOAD, str(marker), str(stop)]
            with patch.object(rt,"S",state), patch.object(rt,"START",state / "resource-start.lock"):
                worker = subprocess.Popen([sys.executable, "-B", "-c", SUPERVISOR,
                                           TOKEN, str(boundary), *command],
                                          env={**os.environ,"HOME":str(home)},
                                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                try:
                    wait_for(lambda: boundary.exists() and bool(boundary.read_text().strip()) and marker.exists())
                    pid = int(boundary.read_text())
                    lease = rt.lease_path(TOKEN)
                    self.assertEqual(json.loads(lease.read_bytes())["phase"],"starting")
                    self.assertTrue(rt.health_live(TOKEN))
                    # Popen's handle is for our direct fixture subprocess only.
                    worker.kill()
                    self.assertEqual(worker.wait(timeout=3),-signal.SIGKILL)
                    self.assertFalse(rt.health_live(TOKEN))
                    self.assertIn(pid,rt.proc_table())
                    with self.assertRaisesRegex(rt.Deferred,"unhealthy or unresolved"):
                        rt.final_admission(rt.lease_path("other"))
                    stop.touch()
                    wait_for(lambda: pid not in rt.proc_table() or rt.proc_table().get(pid,(0,0,"","Z"))[3].startswith("Z"))
                    with rt.Gate() as gate, patch.object(rt.subprocess,"Popen",side_effect=AssertionError("must not replay")):
                        with self.assertRaisesRegex(rt.Deferred,"unresolved"):
                            rt.supervise(command,TOKEN,0,gate)
                    self.assertEqual(marker.read_bytes(),b"one-launch")
                    self.assertEqual(json.loads(lease.read_bytes())["phase"],"starting")
                finally:
                    stop.touch(exist_ok=True)
                    if worker.poll() is None:
                        worker.kill()
                        worker.wait(timeout=3)
                    if worker.stderr is not None:
                        worker.stderr.close()

    def test_health_probe_not_queued_on_busy_start_gate(self):
        with tempfile.TemporaryDirectory() as dirname:
            state=pathlib.Path(dirname)
            with patch.object(rt,"S",state), patch.object(rt,"START",state/"start"):
                fd=rt.health_open(TOKEN)
                try:
                    with rt.Gate():
                        self.assertTrue(rt.health_live(TOKEN))
                        with self.assertRaises(rt.LockBusy):
                            rt.Gate()
                finally:
                    os.close(fd)
                self.assertFalse(rt.health_live(TOKEN))
