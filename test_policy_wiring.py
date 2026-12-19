"""Opt-in configuration exercised only against a private, synthetic queue client."""
import contextlib
import io
import json
import os
import runpy
import shlex
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import resource_admission as ad
import resource_config as rc
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt


class PolicyWiring(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.work = self.home / "work"
        self.work.mkdir()
        self.state = self.home / ".local/state"
        self.state.mkdir(parents=True)
        self.client = self.home / "fixture-queue"
        self.client.write_text(f"#!{sys.executable}\n" + """
import json, pathlib, sys
home = pathlib.Path.home()
with (home / "fixture-observations").open("a") as calls:
    calls.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1:] == ["status", "-j"]:
    cap = {"cloud-review":4,"unit":4,"heavy":1,"default":1,"opportunistic":1,"build":2}
    tasks = {"9": {"group": "default", "command": "other-job", "status": {"Stashed": {}}, "created_at": "fixture"}} if (home / "audit-fixture").exists() else {}
    print(json.dumps({"groups": {g: {"parallel_tasks": n} for g,n in cap.items()}, "tasks":tasks}))
elif sys.argv[1:2] == ["add"]:
    print("7")
else:
    raise SystemExit(40)
""")
        self.client.chmod(0o700)
        self.settings = self.home / ".config/pueue-admission/config.json"
        self.settings.parent.parent.mkdir(mode=0o700)
        self.settings.parent.mkdir(mode=0o700)
        self.command = Path(__file__).resolve().with_name("resource-submit")
        self.data = {"version": 1, "paths": {"pueue": str(self.client)},
                     "policy": {"class_caps": {"review": 1}, "disk_mib": {"unit": 768},
                                "free_floor_gib": {"unit": 12}}}
        self.write_config()

    def write_config(self):
        self.settings.write_text(json.dumps(self.data))
        self.settings.chmod(0o600)

    def invoke(self, *args):
        return subprocess.run((sys.executable, "-B", str(self.command), *args),
                              cwd=self.work, env={**os.environ, "HOME": str(self.home)},
                              capture_output=True, text=True, timeout=10)

    def calls(self):
        path = self.home / "fixture-observations"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_real_cli_tags_current_config_and_rejects_stale_worker_before_queue_access(self):
        result = self.invoke("unit", "--label", "config-fixture", "--", "/usr/bin/true")
        self.assertEqual(result.returncode, 0, result.stderr)
        submitted = self.calls()[-1]
        self.assertEqual(submitted[:3], ["add", "-g", "unit"])
        run = submitted[submitted.index("--") + 1:]
        wanted = rc.load_config(self.home).identity_digest
        self.assertEqual(run[run.index("--config-digest") + 1], wanted)
        self.assertEqual(run[run.index("--disk-mib") + 1], "768")
        self.assertEqual(float(run[run.index("--min-free-gib") + 1]), 12)
        self.assertEqual(rc.load_config(self.home).paths.state_dir, self.state)
        self.assertTrue((self.state / "resource-start.lock").is_file())
        before = self.calls()
        self.data["policy"]["free_floor_gib"]["unit"] = 14
        self.write_config()
        stale = self.invoke(*run[1:])
        self.assertEqual(stale.returncode, 75, stale.stderr)
        self.assertIn("resource configuration differs", stale.stderr)
        self.assertNotIn(wanted, stale.stderr)
        self.assertEqual(self.calls(), before)
        untagged = list(run[1:])
        i = untagged.index("--config-digest")
        del untagged[i:i+2]
        self.assertEqual(self.invoke(*untagged).returncode, 75)
        self.assertEqual(self.calls(), before)
        self.settings.unlink()
        self.assertEqual(self.invoke(*run[1:]).returncode, 75)
        self.assertEqual(self.calls(), before)

    def test_invalid_settings_and_explicit_values_cannot_use_queue(self):
        override = self.invoke("unit", "--label", "config-fixture", "--disk-mib", "700",
                               "--min-free-gib", "11", "--", "/usr/bin/true")
        self.assertNotEqual(override.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.data["policy"]["class_caps"]["review"] = 5
        self.write_config()
        invalid = self.invoke("audit")
        self.assertEqual(invalid.returncode, 75)
        self.assertIn("resource configuration invalid or unavailable", invalid.stderr)
        self.assertNotIn(str(self.settings), invalid.stderr)
        self.assertEqual(self.calls(), [])

    def test_configured_audit_log_is_owner_anchored_and_prechecked_without_queue_access(self):
        library = self.home / "Library"
        library.mkdir(mode=0o700)
        logs = library / "Logs"
        logs.mkdir(mode=0o700)
        path = logs / "custom-audit.log"
        self.data["paths"]["audit_log"] = str(path)
        self.write_config()
        (self.home / "audit-fixture").touch()
        target = self.home / "private-evidence"
        target.write_text("retain")
        target.chmod(0o600)
        path.symlink_to(target)
        bad = self.invoke("audit")
        self.assertEqual(bad.returncode, 75, bad.stderr)
        self.assertEqual(self.calls(), [])
        self.assertEqual(target.read_text(), "retain")
        path.unlink()
        good = self.invoke("audit")
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("job=9", path.read_text())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_selected_configuration_guards_canonical_log_path_too(self):
        logs = self.home / "Library/Logs"
        logs.parent.mkdir(mode=0o700)
        logs.mkdir(mode=0o700)
        path = logs / "resource-queue-audit.log"
        witness = self.home / "unchanged"
        witness.write_text("unchanged")
        witness.chmod(0o600)
        path.hardlink_to(witness)
        self.data["paths"]["audit_log"] = str(path)
        self.write_config()
        self.assertEqual(self.invoke("audit").returncode, 75)
        self.assertEqual(self.calls(), [])
        self.assertEqual(witness.read_text(), "unchanged")

    def test_stale_parked_settings_preserve_record_and_dispatch_once_after_restore(self):
        original = rc.load_config(self.home)
        token = "9" * 32
        record_path = self.state / "resource-parked/9.json"
        native = self.home / "fake-native-state"
        task = {"status": {"Stashed": {"enqueue_at": None}}, "path": str(self.work),
                "group": "unit", "created_at": "fixture", "command": shlex.join([
                    str(original.paths.bin_dir / "resource-submit"), "v2-run", "--class", "unit",
                    "--token", token, "--disk-mib", "768", "--min-free-gib", "12",
                    "--parked", "v2", "--config-digest", original.identity_digest, "--", "/usr/bin/true"])}
        state = {"groups": {g: {"parallel_tasks": n} for g,n in ad.CAP.items()},
                 "tasks": {"9": task}}
        rec = {"id": "9", "version": 2, "phase": "parked", "authorized": True,
               "fingerprint": dispatch.fingerprint(task), "token": token, "created": 1}
        with patch.multiple(rt, H=self.home, S=self.state, START=self.state/"resource-start.lock",
                            B=original.paths.bin_dir, CONFIG=original, state=lambda: state), \
                patch.multiple(park, ROOT=record_path.parent, JOURNAL=self.state/"reconcile.json",
                               REGISTRATION=self.state/"register.json", FREEZE=self.state/"freeze",
                               P=str(native)), \
                patch.object(ad, "POLICY", original.policy), patch.object(ad, "snapshot", return_value=(30,1,(1,1))), \
                patch.object(ad, "active_jobs", return_value=[]), patch.object(park.subprocess, "run") as queue:
            park.save("9", rec)
            before = record_path.read_bytes()
            self.data["policy"]["free_floor_gib"]["unit"] = 13
            self.write_config()
            newer = rc.load_config(self.home)
            with patch.object(rt, "CONFIG", newer), patch.object(ad, "POLICY", newer.policy):
                self.assertIsNone(park.tick())
                self.assertEqual(record_path.read_bytes(), before)
                queue.assert_not_called()
            self.data["policy"]["free_floor_gib"]["unit"] = 12
            self.write_config()
            self.assertEqual(park.tick(), "9")
            self.assertIsNone(park.tick())
            self.assertEqual(queue.call_count, 1)
            self.assertEqual(queue.call_args.args[0], [str(native), "enqueue", "9"])
            self.assertEqual(json.loads(record_path.read_text())["phase"], "dispatched")

    def test_config_drift_during_dispatch_intent_restores_unattempted_record(self):
        original = rc.load_config(self.home)
        old_config = self.settings.read_bytes()
        token = "a" * 32
        task = {"status": {"Stashed": {"enqueue_at": None}}, "path": str(self.work),
                "group": "unit", "created_at": "fixture", "command": shlex.join([
                    str(original.paths.bin_dir / "resource-submit"), "v2-run", "--class", "unit",
                    "--token", token, "--disk-mib", "768", "--min-free-gib", "12",
                    "--parked", "v2", "--config-digest", original.identity_digest, "--", "/usr/bin/true"])}
        state = {"groups": {g: {"parallel_tasks": n} for g,n in ad.CAP.items()},
                 "tasks": {"9": task}}
        rec = {"id": "9", "version": 2, "phase": "parked", "authorized": True,
               "fingerprint": dispatch.fingerprint(task), "token": token, "created": 1}
        records = {"9": rec}
        calls = []
        replace_once = True
        def persist(i, row):
            nonlocal replace_once
            records[i] = row
            if row["phase"] == "dispatching" and replace_once:
                replace_once = False
                self.data["policy"]["free_floor_gib"]["unit"] += 1
                self.write_config()
        with patch.multiple(rt, H=self.home, B=original.paths.bin_dir, CONFIG=original), \
                patch.object(ad, "POLICY", original.policy):
            with self.assertRaisesRegex(rt.Deferred, "configuration changed"):
                dispatch.dispatch_once(state, records, [], (30,1,(1,1)), persist, calls.append,
                                       fence=rt.ensure_current_config)
            self.assertEqual(records["9"], rec)
            self.assertEqual(calls, [])
            self.settings.write_bytes(old_config)
            self.assertEqual(dispatch.dispatch_once(state, records, [], (30,1,(1,1)), persist, calls.append,
                                                    fence=rt.ensure_current_config), "9")
            self.assertEqual(calls, ["9"])

    def test_config_drift_during_registration_intent_clears_unattempted_record(self):
        original = rc.load_config(self.home)
        old_config = self.settings.read_bytes()
        intent = self.state / "registration.json"
        state = {"groups": {g: {"parallel_tasks": n} for g,n in ad.CAP.items()}, "tasks": {}}
        sync_state = park.sync_state
        replace_once = True
        def sync_then_replace():
            nonlocal replace_once
            sync_state()
            if replace_once:
                replace_once = False
                self.data["policy"]["free_floor_gib"]["unit"] += 1
                self.write_config()
        def stash(argv, **_):
            state["tasks"]["9"] = {"status": {"Stashed": {"enqueue_at": None}}, "path": str(self.work),
                                     "created_at": "fixture", "group": "unit",
                                     "command": shlex.join(argv[argv.index("--")+1:])}
            return "9"
        with patch.multiple(rt, H=self.home, S=self.state, CONFIG=original, B=original.paths.bin_dir,
                            state=lambda: state), \
                patch.multiple(park, REGISTRATION=intent, ROOT=self.state/"resource-parked",
                               P=str(self.client), sync_state=sync_then_replace), \
                patch.object(ad, "POLICY", original.policy), \
                patch.object(park.subprocess, "check_output", side_effect=stash) as queue:
            with self.assertRaisesRegex(rt.Deferred, "configuration changed"):
                park.register_locked("unit","fixture",768,12,["/usr/bin/true"],self.work,state,{})
            self.assertFalse(intent.exists())
            queue.assert_not_called()
            self.settings.write_bytes(old_config)
            self.assertEqual(park.register_locked("unit","fixture",768,12,["/usr/bin/true"],
                                                  self.work,state,{}), "9")
            self.assertFalse(intent.exists())
            self.assertEqual(queue.call_count, 1)

    def test_configuration_drift_within_final_admission_does_not_spawn_or_leave_lease(self):
        original = rc.load_config(self.home)
        slot = "v2-fixture"
        gate = Mock()
        def drift(*_):
            self.data["policy"]["free_floor_gib"]["unit"] += 1
            self.write_config()
        with patch.multiple(rt, H=self.home, S=self.state, CONFIG=original, final_admission=drift,
                            proc_table=lambda: {os.getpid(): (1, 1, "fixture", "R")}), \
                patch.object(rt.subprocess, "Popen") as launch:
            with self.assertRaisesRegex(rt.Deferred, "configuration changed"):
                rt.supervise(["/usr/bin/true"], slot, 0, gate)
            launch.assert_not_called()
            self.assertFalse(rt.lease_path(slot).exists())
            self.assertFalse(rt.health_live(slot))

    def test_early_legacy_guard_floor_contract(self):
        guard = runpy.run_path(str(self.command.with_name("resource-guard")), run_name="fixture")
        fn = guard["main"]
        host = Mock()
        host.disk_free_bytes.return_value = int(10.5 * 2**30)
        host.pressure.return_value = 1
        host.load_averages.return_value = (1,1,1)
        self.data["policy"]["thresholds"] = {"local_free_gib": 12}
        self.write_config()
        with patch.dict(fn.__globals__, {"HOST":host}), \
                patch.object(sys, "argv", ["resource-guard", "--min-free-gib", "5", "check"]), \
                contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            with patch.object(rt, "CONFIG", rc.default_config(self.home)):
                self.assertEqual(fn(), 0)  # historically legal syntax; old actual floor is 10 GiB
                host.disk_free_bytes.return_value = 9 * 2**30
                self.assertEqual(fn(), 75)  # explicit 5 never bypassed the historical floor
            host.disk_free_bytes.return_value = 11 * 2**30
            with patch.object(rt, "CONFIG", rc.load_config(self.home)):
                self.assertEqual(fn(), 75)

    def test_policy_capacity_restricts_native_topology_without_reconfiguring_it(self):
        policy = rc.load_config(self.home).policy
        groups = {g: {"parallel_tasks": n} for g, n in ad.CAP.items()}
        self.assertTrue(ad.group_ok({"groups": groups}))
        with patch.object(ad, "POLICY", policy):
            with self.assertRaisesRegex(ad.RetryAdmission, "class capacity"):
                ad.evaluate("review", 128, 5, "/fixture-new", [("review", 128, "/fixture-prior")],
                            (45, 1, (1, 1)))

    def test_final_generation_recheck_and_default_wire_identity(self):
        old = rc.default_config(self.home)
        tag = rc.load_config(self.home)
        with patch.object(rt, "H", self.home), patch.object(rt, "CONFIG", old):
            self.assertEqual(rt.config_worker_args(), [])
            self.assertTrue(rt.config_options_current(["v2-run"]))
            self.assertFalse(rt.config_options_current(["--config-digest", tag.identity_digest]))
            with self.assertRaisesRegex(rt.Deferred, "configuration changed"):
                rt.ensure_current_config()
        with patch.object(rt, "H", self.home), patch.object(rt, "CONFIG", tag):
            rt.ensure_current_config()
            self.assertTrue(rt.config_options_current(rt.config_worker_args()))
            self.settings.unlink()
            with self.assertRaisesRegex(rt.Deferred, "configuration changed"):
                rt.ensure_current_config()


if __name__ == "__main__":
    unittest.main()
