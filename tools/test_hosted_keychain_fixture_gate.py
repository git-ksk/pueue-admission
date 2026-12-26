"""Nonmutating subprocess tests of the hosted fixture shell output boundary."""
import os
from pathlib import Path
import subprocess
import unittest

SCRIPT = Path(__file__).resolve().with_name("hosted-keychain-acl-fixture.sh")


class HostedGateTests(unittest.TestCase):
    def test_failed_shell_command_has_only_fixed_diagnostic(self):
        result = subprocess.run(["/bin/bash", str(SCRIPT), "--diagnostic-test"],
                                capture_output=True, timeout=5, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (70, b"", b"HOSTED_ACL_HOLD: diagnostic-test\n"))

    def test_non_hosted_environment_refuses_before_mutation(self):
        env = dict(os.environ, GITHUB_ACTIONS="false",
                   RUNNER_TEMP="/nonexistent/pueue-fixture-path-not-for-public-output")
        result = subprocess.run(["/bin/bash", str(SCRIPT)], env=env,
                                capture_output=True, timeout=5, check=False)
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (70, b"", b"HOSTED_ACL_HOLD: runner\n"))


if __name__ == "__main__":
    unittest.main()
