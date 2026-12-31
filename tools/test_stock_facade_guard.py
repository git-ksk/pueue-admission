"""Synthetic guard/ownership tests only; never run a daemon or change real HOME."""
import os
from pathlib import Path
import runpy
import subprocess
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import Mock, patch

M = runpy.run_path(str(Path(__file__).with_name("native-pueue-stock-facade.py")))
runner_home = M["runner_home"]
registered_runner = M["registered_runner"]
OwnedHome = M["OwnedHome"]
ENV = {"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
       "RUNNER_OS": "macOS", "RUNNER_ARCH": "ARM64"}


class StockFacadeGuard(unittest.TestCase):
    def test_missing_or_nonhosted_never_reaches_registered_home(self):
        for changed in ENV:
            bad = {**ENV, changed: "wrong"}
            with self.subTest(changed=changed), patch.dict(os.environ, bad, clear=True), \
                    patch.dict(runner_home.__globals__, {"registered_runner": lambda: self.fail("home lookup")}):
                with self.assertRaises(RuntimeError):
                    runner_home()

    def test_non_darwin_or_root_never_looks_up_account(self):
        for machine, system, uid in (("arm64", "Linux", 501), ("x86_64", "Darwin", 501),
                                     ("arm64", "Darwin", 0)):
            with self.subTest(machine=machine, system=system, uid=uid), \
                    patch("platform.system", return_value=system), patch("platform.machine", return_value=machine), \
                    patch("os.getuid", return_value=uid), patch("os.geteuid", return_value=uid), \
                    patch("pwd.getpwuid", side_effect=AssertionError("account lookup")):
                with self.assertRaises(RuntimeError):
                    registered_runner()

    def test_runner_workspace_must_match_exact_owned_checkout(self):
        home = Path("/Users/runner")
        repo = home/"work/repo/repo"
        temp = home/"work/_temp"
        with patch.dict(os.environ, {**ENV, "RUNNER_TEMP": str(temp), "GITHUB_WORKSPACE": str(repo)}, clear=True), \
                patch.dict(runner_home.__globals__, {"registered_runner": lambda: home,
                           "ordinary_dir": lambda p: None, "REPO": repo}):
            self.assertEqual(runner_home(), (home, temp))
            for field, val in (("RUNNER_TEMP", "/tmp"), ("GITHUB_WORKSPACE", str(repo.parent))):
                with self.subTest(field=field), patch.dict(os.environ, {field: val}):
                    with self.assertRaises(RuntimeError):
                        runner_home()

    def test_existing_product_state_or_shim_refused_without_writes(self):
        for rel in (".local/state", ".local/pueue-admission-route", ".local/bin/resource-submit"):
            with self.subTest(rel=rel), tempfile.TemporaryDirectory() as d:
                home = Path(d).resolve()
                target = home/rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"existing")
                with self.assertRaises(RuntimeError):
                    OwnedHome(home, ["resource-submit"], "test")
                self.assertEqual(target.read_bytes(), b"existing")
                self.assertFalse((home/".local/fixture-stock-shims-test").exists())

    def test_symlink_parent_rejected_before_any_writes(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as other:
            home = Path(d).resolve()
            (home/".local").symlink_to(other)
            with self.assertRaises(RuntimeError):
                OwnedHome(home, ["resource-submit"], "test")
            self.assertEqual(list(Path(other).iterdir()), [])

    def test_success_cleanup_preserves_existing_parent_and_unrelated_entry(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            bin_dir = home/".local/bin"
            bin_dir.mkdir(parents=True)
            extra = bin_dir/"unrelated"
            extra.write_bytes(b"keep")
            owned = OwnedHome(home, ["resource-submit"], "test")
            owned.setup()
            owned.shim("resource-submit", b"safe synthetic shim")
            label = owned.launch/"fixture.plist"
            owned.plist(label, b"old")
            replacement = label.with_suffix(".new")
            M["put"](replacement, b"new")
            replacement.replace(label)
            owned.repin_plist(label, b"new", M["file_pin"](label, b"new"))
            owned.cleanup()
            self.assertEqual(extra.read_bytes(), b"keep")
            self.assertEqual(list(bin_dir.iterdir()), [extra])
            self.assertFalse(owned.state.exists())
            self.assertFalse((home/"Library").exists())

    def test_cleanup_refuses_changed_link_or_plist_before_deleting_any(self):
        for kind in ("link", "plist", "same-byte-plist", "same-byte-canary"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                home = Path(d).resolve()
                owned = OwnedHome(home, ["resource-submit"], "test")
                owned.setup()
                owned.shim("resource-submit", b"safe synthetic shim")
                label = owned.launch/"fixture.plist"
                owned.plist(label, b"old")
                link = owned.bin/"resource-submit"
                if kind == "link":
                    link.unlink()
                    link.symlink_to(home/"foreign")
                elif kind == "plist":
                    label.write_bytes(b"foreign")
                else:
                    target = label if kind == "same-byte-plist" else owned.canary
                    replacement = target.with_suffix(".new")
                    M["put"](replacement, target.read_bytes())
                    replacement.replace(target)
                with self.assertRaises(RuntimeError):
                    owned.cleanup()
                self.assertTrue(owned.state.is_dir())
                self.assertTrue(label.is_file())
                self.assertTrue(link.is_symlink())


    def test_cleanup_rejects_replaced_preexisting_parent(self):
        with tempfile.TemporaryDirectory() as d:
            home = Path(d).resolve()
            bindir = home/".local/bin"
            bindir.mkdir(parents=True)
            owned = OwnedHome(home, ["resource-submit"], "test")
            owned.setup()
            owned.shim("resource-submit", b"safe")
            previous = bindir.with_name("bin-old")
            bindir.rename(previous)
            bindir.mkdir()
            (previous/"resource-submit").rename(bindir/"resource-submit")
            with self.assertRaises(RuntimeError):
                owned.cleanup()
            self.assertTrue(owned.state.is_dir())
            self.assertTrue((bindir/"resource-submit").is_symlink())

    def test_fingerprint_detects_exact_shadow_drift_and_refuses_pending_or_lease(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d).resolve()
            manager = root/"h"
            state = manager/".local/state"
            queue = state/"resource-protected-v1"
            shadow = queue/"history-v6"
            anchor = state/"resource-history-anchor-v1"
            for path in (shadow/"hot-registry", shadow/"index", shadow/"hot-envelopes",
                         anchor, queue/"custody"):
                path.mkdir(parents=True)
            for path in (shadow/"hot-registration-index.json", shadow/"hot-registry/1.json",
                         queue/"custody/keys-v1.json", state/"resource-history-active-v1.json",
                         manager/".local/resource-history-required-v1.json",
                         state/"resource-registration-index.json"):
                M["put"](path, b"synthetic")
            f = SimpleNamespace(manager=manager, state=state, q=queue)
            proof = M["durable_fingerprint"](f)
            self.assertEqual(proof, M["durable_fingerprint"](f))
            (shadow/"hot-registry/1.json").write_bytes(b"changed")
            self.assertNotEqual(proof, M["durable_fingerprint"](f))
            for path in (state/"resource-park-registration.json", state/"resource-park-reconcile.json",
                         anchor/"history-index-intent.json", state/"resource-v2-fixture-lease.json"):
                with self.subTest(path=path.name):
                    M["put"](path, b"pending")
                    with self.assertRaises(RuntimeError):
                        M["durable_fingerprint"](f)
                    path.unlink()

    def test_unverified_daemon_reap_is_fixed_failure_and_never_retried(self):
        child = Mock()
        child.poll.return_value = None
        child.wait.side_effect = subprocess.TimeoutExpired("synthetic", 8)
        self.assertFalse(M["stop_failed_daemon"](SimpleNamespace(child=child)))
        child.terminate.assert_called_once()
        child.wait.assert_called_once_with(timeout=8)

    def test_actor_absence_rejects_generic_or_successful_launchctl_reply(self):
        for rc, stderr in ((0, b""), (1, b"unavailable"), (1, b"Could not find service different")):
            with self.subTest(rc=rc, stderr=stderr), patch("subprocess.run",
                    return_value=SimpleNamespace(returncode=rc, stdout=b"", stderr=stderr)):
                with self.assertRaises(RuntimeError):
                    M["absent_actor"]("fixture.stock.label")
        with patch("subprocess.run", return_value=SimpleNamespace(
                returncode=1, stdout=b"", stderr=b"Could not find service fixture.stock.label")):
            M["absent_actor"]("fixture.stock.label")


if __name__ == "__main__":
    unittest.main()
