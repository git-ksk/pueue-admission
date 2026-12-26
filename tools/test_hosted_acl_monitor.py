"""Only synthetic subprocesses, no Keychain operations."""
import sys
import unittest
from tools.monitor_hosted_acl_fixture import monitor_command, PASS


class MonitorTests(unittest.TestCase):
    def run_code(self, code, **limits):
        return monitor_command([sys.executable,"-u","-c",code], **limits)

    def test_timeout_reports_only_allowed_progress_and_unconfirmed_cleanup(self):
        ok, message = self.run_code(
            "import sys,time; print('HOSTED_ACL_PROGRESS START driver.create'); "
            "print('/private/fixture-sentinel',file=sys.stderr); time.sleep(30)",
            idle=0.3,total=2)
        self.assertFalse(ok)
        self.assertEqual(message,"HOSTED_ACL_DIAG idle-timeout start=driver.create ok=none "
                                 "stage=none session=none cleanup=unconfirmed")

    def test_fake_and_unexpected_output_never_accepted_or_echoed(self):
        ok,message=self.run_code("print('HOSTED_ACL_PROGRESS START private-name'); "
                                 f"print({PASS.decode()!r})",idle=1,total=3)
        self.assertFalse(ok)
        self.assertNotIn("private-name",message)

    def test_output_is_bounded_and_cannot_extend_idle(self):
        ok,message=self.run_code("print('/private/fixture-sentinel'*500)",idle=1,total=2,budget=512)
        self.assertFalse(ok)
        self.assertIn("output-limit",message)
        self.assertNotIn("fixture-sentinel",message)

    def test_explicit_completed_fixture_marker_not_timeout(self):
        ok,message=self.run_code(
            "print('HOSTED_ACL_PROGRESS START driver.delete'); "
            "print('HOSTED_ACL_PROGRESS OK driver.delete'); "
            "print('HOSTED_ACL_PROGRESS START driver.final-restore'); "
            "print('HOSTED_ACL_PROGRESS OK driver.final-restore'); "
            f"print({PASS.decode()!r})",idle=1,total=3)
        self.assertTrue(ok)
        self.assertEqual(message,PASS.decode())

    def test_missing_restore_prevents_pass(self):
        ok,message=self.run_code("print('HOSTED_ACL_PROGRESS OK driver.delete'); "
                                 f"print({PASS.decode()!r})",idle=1,total=3)
        self.assertFalse(ok)
        self.assertIn("cleanup=unconfirmed",message)

    def test_total_timeout_and_bounded_group_kill(self):
        ok,message=self.run_code("import time\nwhile True:\n print('HOSTED_ACL_PROGRESS OK driver.search-copy')\n time.sleep(.04)",
                                 idle=0.3,total=0.6)
        self.assertFalse(ok)
        self.assertIn("total-timeout",message)
