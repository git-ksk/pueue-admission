"""Configuration contract tests with an owned private HOME."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import resource_config as rc


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.storage = tempfile.TemporaryDirectory()
        self.addCleanup(self.storage.cleanup)
        self.home = Path(self.storage.name)
        self.path = self.home / ".config/pueue-admission/config.json"

    def write(self, obj, *, as_bytes=False, mode=0o600):
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path.write_bytes(obj if as_bytes else json.dumps(obj).encode())
        self.path.chmod(mode)

    def reset(self):
        self.path.unlink(missing_ok=True)

    def invalid(self, payload, *, as_bytes=False):
        self.reset()
        self.write(payload, as_bytes=as_bytes)
        with self.assertRaisesRegex(rc.ConfigError, "^resource configuration is invalid or unavailable$"):
            rc.load_config(self.home)

    def test_absent_conventional_settings_retain_previous_values_and_do_not_write(self):
        c = rc.load_config(self.home)
        self.assertTrue(c.is_default)
        self.assertEqual(c, rc.default_config(self.home))
        self.assertEqual(c.paths.bin_dir, self.home / ".local/bin")
        self.assertEqual(c.paths.state_dir, self.home / ".local/state")
        self.assertEqual(str(c.paths.pueue), "/opt/homebrew/bin/pueue")
        self.assertEqual(c.paths.audit_log, self.home / "Library/Logs/resource-queue-audit.log")
        self.assertEqual(str(c.paths.disk_volume), "/System/Volumes/Data")
        self.assertEqual(tuple(c.policy.class_caps.values()), (4, 4, 2, 1, 1, 1, 1))
        self.assertEqual(tuple(c.policy.disk_mib.values()), (128, 512, 3072, 3072, 2048, 3072, 1024))
        self.assertEqual(tuple(c.policy.free_floor_gib.values()), (5, 10, 15, 15, 10, 15, 10))
        self.assertEqual(tuple(c.policy.minimum_floor_gib.values()), (5, 10, 10, 10, 10, 10, 10))
        self.assertFalse(self.path.parent.parent.exists())
        self.path.parent.mkdir(mode=0o700, parents=True)
        self.assertEqual(rc.load_config(self.home), c)

    def test_explicit_missing_is_not_optional(self):
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home, path=self.home / "missing")
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home / "missing")
        self.write({"version": 1}, mode=0o400)
        self.assertFalse(rc.load_config(self.home, path=self.path).is_default)

    def test_version_only_selection_bound_even_with_default_policy(self):
        d = rc.load_config(self.home)
        self.write({"version": 1})
        c = rc.load_config(self.home)
        self.assertFalse(c.is_default)
        self.assertEqual(c.paths, d.paths)
        self.assertEqual(c.policy, d.policy)
        self.assertNotEqual(c.identity_digest, d.identity_digest)
        self.path.unlink()
        self.assertEqual(rc.load_config(self.home).identity_digest, d.identity_digest)

    def test_partial_tightening_and_canonical_digest(self):
        a = {
            "version": 1,
            "paths": {"pueue": "/usr/local/bin/pueue", "disk_volume": "/",
                      "bin_dir": "/pkg/tools", "audit_log": str(self.home / "Library/Logs/queue test.log")},
            "policy": {
                "class_caps": {"unit": 2, "build": 1},
                "disk_mib": {"build": 4096},
                "free_floor_gib": {"deploy": 17},
                "thresholds": {"local_load_max": 13, "shared_reserve_gib": 20},
                "review_profile": {"enabled": False, "model": "review-v2", "reasoning_effort": "high"},
            },
        }
        self.write(a)
        c = rc.load_config(self.home)
        self.assertEqual(c.paths.pueue, Path("/usr/local/bin/pueue"))
        self.assertEqual(c.paths.audit_log, self.home / "Library/Logs/queue test.log")
        self.assertEqual(c.paths.bin_dir, Path("/pkg/tools"))
        self.assertEqual(c.paths.disk_volume, Path("/"))
        self.assertEqual(c.paths.state_dir, self.home / ".local/state")
        self.assertEqual(c.policy.class_caps["unit"], 2)
        self.assertEqual(c.policy.class_caps["review"], 4)
        self.assertEqual(c.policy.class_caps["heavy"], 1)
        self.assertEqual(c.policy.minimum_disk_mib["build"], 4096)
        self.assertEqual(c.policy.minimum_disk_mib["review"], 0)
        self.assertEqual(c.policy.minimum_floor_gib["deploy"], 17)
        self.assertEqual(c.policy.minimum_floor_gib["build"], 10)
        self.assertEqual(c.policy.thresholds.local_load_max, 13)
        self.assertEqual(c.policy.thresholds.shared_reserve_gib, 20)
        self.assertEqual(c.policy.review_profile, rc.ReviewProfile(enabled=False, model="review-v2", reasoning_effort="high"))
        a["policy"]["thresholds"]["local_load_max"] = 13.
        self.write(json.dumps(a, sort_keys=True, indent=4).encode(), as_bytes=True)
        self.assertEqual(rc.load_config(self.home).identity_digest, c.identity_digest)
        a["policy"]["class_caps"]["unit"] = 1
        self.write(a)
        self.assertNotEqual(rc.load_config(self.home).identity_digest, c.identity_digest)
        with self.assertRaises(TypeError):
            c.policy.class_caps["unit"] = 4

    def test_rejects_unknown_duplicate_and_invalid_outer_json(self):
        for a in (
            None, [], {}, {"version": 2}, {"version": True}, {"version": 1.0},
            {"version": 1, "private": "details"},
            {"version": 1, "paths": []},
            {"version": 1, "policy": {"unknown": 1}},
        ):
            with self.subTest(payload=a):
                self.invalid(a)
        for unsafe in (
            b'{"version":1,"version":1}',
            b'{"version":1,"policy":{"class_caps":{"build":1,"build":2}}}',
            b'{"version":1,"policy":{"thresholds":{"local_load_max":NaN}}}',
            b'{"version":1,"policy":{"thresholds":{"local_load_max":Infinity}}}',
            b'{"version":1,"policy":{"thresholds":{"local_load_max":1e999}}}',
            bytes((255,)),
            (b" " * rc.MAX_BYTES) + b"{}",
        ):
            self.invalid(unsafe, as_bytes=True)

    def test_state_authority_cannot_be_relocated_and_paths_are_absolute(self):
        self.invalid({"version": 1, "paths": {"state_dir": str(self.home / ".somewhere")}})
        for unsafe in ("relative", "/usr/local/../bin/pueue", "/opt//bin/pueue",
                       "/opt/bin/./pueue", "/opt/bin/\npueue", "/"):
            with self.subTest(path=unsafe):
                self.invalid({"version": 1, "paths": {"pueue": unsafe}})

    def test_selected_tools_logs_and_authority_stay_disjoint(self):
        log_dir = self.home / "Library/Logs"
        state_dir = self.home / ".local/state"
        config_dir = self.path.parent
        for key, path in (
            ("audit_log", str(log_dir)),
            ("audit_log", str(state_dir / "resource-extra-slot.lock")),
            ("audit_log", str(config_dir / "config.json")),
            ("audit_log", "/tmp/queue.log"),
            ("pueue", str(state_dir / "program")),
            ("pueue", str(log_dir / "program")),
            ("pueue", str(config_dir / "program")),
            ("bin_dir", str(state_dir / "bin")),
            ("bin_dir", str(state_dir.parent)),
            ("bin_dir", str(config_dir / "bin")),
            ("bin_dir", str(log_dir)),
        ):
            with self.subTest(key=key, path=path):
                self.invalid({"version":1, "paths":{key:path}})

    def test_no_weakened_or_inconsistent_policy(self):
        for invalid_policy in (
            {"class_caps": {"build": 3}}, {"class_caps": {"build": True}},
            {"class_caps": {"deploy": 2}}, {"class_caps": {"unit": 0}},
            {"class_caps": {"unknown": 1}}, {"disk_mib": {"unit": 511}},
            {"disk_mib": {"unit": 600.0}}, {"free_floor_gib": {"simulator": 14}},
            {"thresholds": {"critical_free_gib": 4.99}},
            {"thresholds": {"critical_free_gib": 15}},
            {"thresholds": {"local_load_max": 8}},
            {"thresholds": {"review_reserve_gib": 11}},
            {"thresholds": {"second_build_reserve_gib": 19}},
            {"thresholds": {"swap_min_samples": 32}},
            {"thresholds": {"swap_min_samples": 5}},
            {"thresholds": {"swap_max_age_seconds": 61}},
            {"thresholds": {"swap_rise_limit_mib": 513}},
            {"thresholds": {"swap_min_span_seconds": 200, "swap_max_gap_seconds": 2}},
            {"review_profile": {"enabled": 1}},
            {"review_profile": {"model": "--sandbox=unsafe"}},
            {"review_profile": {"model": "plain words"}},
            {"review_profile": {"reasoning_effort": {}}},
            {"review_profile": {"name": "different"}},
        ):
            with self.subTest(policy=invalid_policy):
                self.invalid({"version": 1, "policy": invalid_policy})

    def test_unsafe_metadata_fifo_symlink_hardlink_and_writable_parent_hold(self):
        self.write({"version": 1}, mode=0o640)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)
        self.path.chmod(0o600)
        with patch.object(rc.os, "getuid", return_value=os.getuid() + 1):
            with self.assertRaises(rc.ConfigError):
                rc.load_config(self.home)
        target = self.path.with_name("other.json")
        self.path.rename(target)
        self.path.symlink_to(target)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)
        self.reset()
        os.link(target, self.path)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)
        self.reset()
        os.mkfifo(self.path, mode=0o600)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)
        self.reset()
        self.write({"version": 1})
        self.path.parent.chmod(0o777)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)
        self.path.parent.chmod(0o700)
        parent = self.path.parent
        elsewhere = parent.with_name("elsewhere")
        parent.rename(elsewhere)
        parent.symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(rc.ConfigError):
            rc.load_config(self.home)

    def test_file_identity_rechecked_after_read(self):
        self.write({"version": 1})
        alternate = self.path.with_name("replacement.json")
        alternate.write_bytes(self.path.read_bytes())
        alternate.chmod(0o600)
        real_read = os.read

        def read_and_replace(fd, size):
            result = real_read(fd, size)
            if alternate.exists():
                os.replace(alternate, self.path)
            return result

        with patch.object(rc.os, "read", side_effect=read_and_replace):
            with self.assertRaises(rc.ConfigError):
                rc.load_config(self.home)
        self.assertFalse(rc.load_config(self.home).is_default)
