"""Workflow routing checks with real, disposable git history."""
from pathlib import Path
import os
import tempfile
import unittest

from tools import ci_scope


class DocumentationScope(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(directory.name)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Fixture")
        Path("docs").mkdir()
        self.base = self.commit("service.py")
        self.git("update-ref", "refs/remotes/origin/main", self.base)

    def git(self, *args):
        return ci_scope.git(*args).decode().strip()

    def commit(self, name):
        Path(name).write_text("fixture\n")
        self.git("add", "-A")
        self.git("-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        return self.git("rev-parse", "HEAD")

    def test_documentation_push_and_merge(self):
        self.commit("docs/a file.md")
        self.assertEqual(ci_scope.docs_base("push", "refs/heads/docs", "0"*40, ""), self.base)
        self.assertEqual(ci_scope.docs_base("push", "refs/heads/main", self.base, ""), self.base)
        self.assertEqual(ci_scope.docs_base("pull_request", "refs/pull/1/merge", "", self.base), self.base)
        self.assertIsNone(ci_scope.docs_base("pull_request", "refs/pull/1/merge", "", "a"*40))

    def test_mixed_branch_and_code_renamed_to_docs(self):
        Path("service.py").rename("docs/renamed.md")
        code = self.commit("README.md")
        self.assertFalse(ci_scope.changed_docs(self.base))
        self.commit("CONTRIBUTING.md")
        self.assertTrue(ci_scope.changed_docs(code))
        self.assertIsNone(ci_scope.docs_base("push", "refs/heads/topic", code, ""))

    def test_tags_manual_empty_and_unknown(self):
        self.assertFalse(ci_scope.changed_docs(self.base))
        self.commit("README.md")
        for event, ref in (("workflow_dispatch", "refs/heads/main"), ("push", "refs/tags/v1")):
            self.assertIsNone(ci_scope.docs_base(event, ref, self.base, ""))
        for bad in ("", "0"*40, "HEAD", "--help"):
            self.assertFalse(ci_scope.changed_docs(bad))

    def test_non_documents_and_links(self):
        for path in ("docs/example.py", ".github/workflows/ci.yml", "tools/test.md"):
            with self.subTest(path=path):
                raw = b":000000 100644 0000000 b123456 A\0" + path.encode() + b"\0"
                self.assertFalse(ci_scope.docs_only(raw))
        Path("docs/link.md").symlink_to("../service.py")
        self.commit("SECURITY.md")
        self.assertFalse(ci_scope.changed_docs(self.base))
