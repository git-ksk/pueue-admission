"""Fixture-only experiment: attempt-specific EOF can stop a cooperative helper.

No numeric PID/PGID read from the fixture is used for signalling. The harness
owns a direct supervisor Popen child and never signals detached helpers.
"""
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import unittest


HELPER = r"""
import json, os, select, sys
reader, report = map(int, sys.argv[1:])
def emit(value):
    os.write(report, (json.dumps(value) + "\n").encode())
emit({"event": "ready", "pid": os.getpid(), "pgid": os.getpgrp(),
      "sid": os.getsid(0)})
# This fixture is explicitly cooperative and bounded even if a bug keeps
# another writer alive. A timeout is not interpreted as a successful stop.
if not select.select([reader], [], [], 10)[0]:
    emit({"event": "timeout"})
    sys.exit(2)
if os.read(reader, 1) != b"":
    emit({"event": "invalid"})
    sys.exit(3)
emit({"event": "eof"})
"""

SUPERVISOR = r"""
import os, subprocess, sys
report = int(sys.argv[1])
reader, writer = os.pipe()
try:
    helper = subprocess.Popen(
        [sys.executable, "-B", "-c", sys.argv[2], str(reader), str(report)],
        pass_fds=(reader, report), start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.close(reader)
    os.close(report)
    # The writer remains solely here; it was not handed to the helper.
    # Normal "close" and this process dying both release it in the kernel.
    if sys.stdin.buffer.readline() != b"close\n":
        sys.exit(4)
finally:
    os.close(writer)
sys.exit(helper.wait(timeout=5))
"""


class CooperativeDetachedHelper(unittest.TestCase):
    def start_attempt(self):
        reader, writer = os.pipe()
        self.addCleanup(os.close, reader)
        try:
            parent = subprocess.Popen(
                [sys.executable, "-B", "-c", SUPERVISOR, str(writer), HELPER],
                pass_fds=(writer,), stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=Path(__file__).resolve().parent,
            )
        finally:
            # Otherwise this fixture process could falsely keep the report
            # channel open after the child closed it.
            os.close(writer)
        self.addCleanup(self.finish_direct_child, parent)
        ready = self.read_event(reader)
        self.assertEqual(ready["event"], "ready")
        self.assertEqual(ready["pid"], ready["pgid"])
        self.assertEqual(ready["pid"], ready["sid"])
        self.assertNotEqual(ready["sid"], os.getsid(0))
        return parent, reader, ready

    @staticmethod
    def finish_direct_child(parent):
        try:
            if parent.poll() is None:
                parent.stdin.close()
                try:
                    parent.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    parent.kill()  # Test-owned direct Popen child only.
                    parent.wait(timeout=2)
        finally:
            parent.stdin.close()

    def read_event(self, reader):
        self.assertTrue(select.select([reader], [], [], 5)[0], "missing fixture event")
        data = os.read(reader, 4096)
        self.assertTrue(data.endswith(b"\n"), "no complete fixture event")
        return json.loads(data)

    def assert_helper_acknowledged_eof(self, reader):
        self.assertEqual(self.read_event(reader), {"event": "eof"})
        self.assertTrue(select.select([reader], [], [], 5)[0])
        self.assertEqual(os.read(reader, 1), b"", "fixture held report channel open")

    def close_attempt(self, parent, reader):
        parent.stdin.write(b"close\n")
        parent.stdin.flush()
        self.assertEqual(parent.wait(timeout=5), 0)
        self.assert_helper_acknowledged_eof(reader)

    def test_normal_close_requests_only_its_own_helper_shutdown(self):
        parent, reader, _ = self.start_attempt()
        self.assertEqual(select.select([reader], [], [], 0.05)[0], [])
        self.close_attempt(parent, reader)

    def test_supervisor_death_ends_only_its_own_independent_session(self):
        parent, reader, ready = self.start_attempt()
        other, other_reader, other_ready = self.start_attempt()
        self.assertNotEqual(ready["sid"], other_ready["sid"])
        parent.kill()  # Direct child we created; never a recovered PID.
        self.assertLess(parent.wait(timeout=5), 0)
        self.assert_helper_acknowledged_eof(reader)
        self.assertIsNone(other.poll())
        self.assertEqual(select.select([other_reader], [], [], 0.05)[0], [])
        self.close_attempt(other, other_reader)


if __name__ == "__main__":
    unittest.main()
