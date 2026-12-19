from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import install
import resource_config
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt
import test_dispatch


class Release(unittest.TestCase):
    def test_offline_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            run = lambda action: install.manage(action, home)
            run("install")
            binary = home / ".local/bin"
            first = binary.resolve()
            cfg = resource_config.load_config(home)
            self.assertEqual(cfg.paths.pueue, home / "private-client")
            state = cfg.paths.state_dir / "existing"
            state.write_bytes(b"unchanged")
            with self.assertRaises(FileExistsError):
                run("install")
            run("doctor")
            run("upgrade")
            self.assertNotEqual(first, binary.resolve())
            install.manage("rollback", home, first.name)
            self.assertEqual(first, binary.resolve())
            run("uninstall")
            self.assertFalse(binary.is_symlink())
            self.assertEqual(state.read_bytes(), b"unchanged")
            self.assertEqual(resource_config.load_config(home), cfg)

    def test_foreign_changes_block_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            install.manage("install", home)
            script = home / ".local/bin/resource-submit"
            script.write_bytes(b"edited")
            with self.assertRaises(ValueError):
                install.manage("upgrade", home)
            self.assertEqual(script.read_bytes(), b"edited")

    def test_bounded_backfill_and_release(self):
        state, records = test_dispatch.Dispatch().fixture()
        sample = (40, 1, (1, 1))
        with patch.object(rt, "compatible", side_effect=lambda x, y: x != y):
            for i in range(3, 11):
                self.assertEqual(dispatch.choose(state, records, [("unit", 64, "/busy")], sample), "2")
                records[str(i)] = {"created": i, "phase": "dispatched"}
            self.assertIsNone(dispatch.choose(state, records, [("unit", 64, "/busy")], sample))
            self.assertEqual(dispatch.choose(state, records, [], sample), "1")

    def test_reservation_and_fresh_conflict(self):
        state, records = test_dispatch.Dispatch().fixture()
        calls = []
        dispatch.dispatch_once(state, records, [], (40, 1, (1, 1)), self.fail,
                               calls.append, refresh=lambda: state, recheck=lambda s: None)
        self.assertFalse(calls)
        state["tasks"]["1"]["status"] = {"Queued": {}}
        self.assertEqual(park.pending_groups(state), set(park.ad.CAP))

    def test_deploy_not_parkable(self):
        with self.assertRaises(rt.Deferred):
            park.register_locked("deploy", "deploy", 3072, 15, ["true"], Path("/work"), {}, {})
