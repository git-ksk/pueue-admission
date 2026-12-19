import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_markers as markers
import resource_park as park
import resource_runtime as rt


class PolicyMarkers(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.state = self.home / '.local' / 'state'
        self.state.mkdir(mode=0o700, parents=True)
        self.marker = self.state / 'policy'

    def regular(self, path, mode=0o600):
        path.write_bytes(b'operator note\n')
        path.chmod(mode)
        return path

    def test_only_clean_absence_is_false_and_regular_owner_modes_are_accepted(self):
        self.assertFalse(markers.present(self.marker))
        self.regular(self.marker)
        for mode in (0o600, 0o400):
            with self.subTest(mode=oct(mode)):
                self.marker.chmod(mode)
                self.assertTrue(markers.present(self.marker))
        # Conventional owner-managed state directory may be traversable.
        self.state.chmod(0o755)
        self.assertTrue(markers.present(self.marker))

    def test_rejects_non_private_marker_and_does_not_repair_it(self):
        self.regular(self.marker, 0o644)
        for mode in (0o644, 0o620, 0o700, 0o200):
            with self.subTest(mode=oct(mode)):
                self.marker.chmod(mode)
                with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                    markers.ensure_frozen(self.marker, 'new freeze\n')
                self.assertEqual(stat.S_IMODE(self.marker.lstat().st_mode), mode)
                self.marker.chmod(0o600)
                self.assertEqual(self.marker.read_bytes(), b'operator note\n')

    def test_rejects_non_regular_entries_and_safe_observation_never_opens_target(self):
        target = self.regular(self.state / 'other')
        fixtures = {'directory': lambda: self.marker.mkdir(),
                    'symbolic link': lambda: self.marker.symlink_to(target),
                    'fifo': lambda: os.mkfifo(self.marker, 0o600)}
        open_fd = os.open
        for name, make in fixtures.items():
            with self.subTest(name=name):
                make()
                calls = []

                def observed_open(path, flags, *args, **kwargs):
                    calls.append(path)
                    return open_fd(path, flags, *args, **kwargs)

                with patch.object(markers.os, 'open', side_effect=observed_open):
                    with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                        markers.present(self.marker)
                self.assertEqual(calls, [self.state])
                if name == 'directory':
                    self.marker.rmdir()
                else:
                    self.marker.unlink()
        self.assertEqual(target.read_bytes(), b'operator note\n')

    def test_rejects_multiple_links(self):
        self.regular(self.marker)
        other = self.state / 'second name'
        os.link(self.marker, other)
        with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
            markers.present(self.marker)
        self.assertEqual(self.marker.lstat().st_ino, other.lstat().st_ino)

    def test_rejects_unexpected_owner_without_requiring_privilege(self):
        self.regular(self.marker)
        actual = os.stat

        def wrong_owner(path, *args, **kwargs):
            original = actual(path, *args, **kwargs)
            if path != self.marker.name:
                return original
            return SimpleNamespace(st_mode=original.st_mode, st_uid=os.getuid() + 1, st_nlink=1)

        with patch.object(markers.os, 'stat', side_effect=wrong_owner):
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                markers.present(self.marker)

    def test_changed_entry_after_open_is_not_clean_absence_or_authority(self):
        self.regular(self.marker)
        actual = os.stat
        named_observations = 0

        def changed(path, *args, **kwargs):
            nonlocal named_observations
            original = actual(path, *args, **kwargs)
            if path != self.marker.name:
                return original
            named_observations += 1
            if named_observations == 1:
                return original
            return SimpleNamespace(st_dev=original.st_dev, st_ino=original.st_ino + 1,
                                   st_uid=original.st_uid, st_mode=original.st_mode,
                                   st_nlink=original.st_nlink, st_size=original.st_size,
                                   st_mtime_ns=original.st_mtime_ns, st_ctime_ns=original.st_ctime_ns)

        with patch.object(markers.os, 'stat', side_effect=changed):
            with self.assertRaisesRegex(rt.Deferred, 'policy marker changed'):
                markers.present(self.marker)
        self.assertEqual(named_observations, 2)

    def test_io_error_and_bad_state_directory_are_not_absence(self):
        with patch.object(markers.os, 'open', side_effect=OSError(errno.EIO, 'fixture error')):
            with self.assertRaisesRegex(rt.Deferred, 'policy marker unavailable'):
                markers.present(self.marker)
        self.state.chmod(0o777)
        with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker directory'):
            markers.present(self.marker)
        self.state.chmod(0o700)
        alternate = self.state.parent / 'alternate'
        alternate.symlink_to(self.state, target_is_directory=True)
        with self.assertRaisesRegex(rt.Deferred, 'policy marker unavailable'):
            markers.present(alternate / self.marker.name)

    def test_corrupt_approval_cannot_enable_overlap(self):
        active = [('simulator', 1024, '/other')]
        evaluate = lambda: ad.evaluate('review', 128, 5, '/candidate', active,
                                       (45, 1, (1, 1)), profile=ad.REVIEW_PROFILE)
        with patch.object(ad, 'OVERLAP_MARKER', self.marker), \
             patch.object(rt, 'compatible', return_value=True), \
             patch.object(ad, 'stable_swap', return_value=True):
            with self.assertRaises(ad.RetryAdmission):
                evaluate()
            self.regular(self.marker, 0o644)
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                evaluate()
            self.marker.chmod(0o600)
            evaluate()

    def test_blocked_keyed_marker_does_not_start_or_change_ordinary_route(self):
        freeze = self.state / 'freeze'
        with patch.object(park, 'AUTO_INTAKE', self.marker), \
             patch.object(park, 'FREEZE', freeze), \
             patch.object(park, 'read', return_value={}), \
             patch.object(park, 'journal_exists', return_value=False), \
             patch.object(park.rt, 'exists_strict', return_value=False), \
             patch.object(park, 'register_locked', return_value='42') as register:
            intake = lambda request: park.auto_intake(
                'review', 'fixture', 128, 5, ['/usr/bin/true'], Path('/fixture'), {'tasks': {}}, request_id=request)
            self.regular(self.marker, 0o644)
            self.assertIsNone(intake(None))
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                intake('stable-id')
            self.marker.chmod(0o600)
            self.regular(freeze, 0o644)
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                intake('stable-id')
            freeze.chmod(0o600)
            self.assertFalse(park.intake_enabled())
            register.assert_not_called()
            freeze.unlink()
            self.assertEqual(intake('stable-id'), '42')
            register.assert_called_once()

    def test_invalid_freeze_cannot_resume_dispatch_or_change_build_route(self):
        build_freeze = self.state / 'resource-build-route-frozen'
        with patch.object(rt, 'S', self.state):
            self.assertEqual(ad.submit_group('build', {'tasks': {}}), 'build')
            self.regular(build_freeze, 0o644)
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                ad.submit_group('build', {'tasks': {}})
            build_freeze.chmod(0o600)
            self.assertEqual(ad.submit_group('build', {'tasks': {}}), 'heavy')
        self.regular(self.marker, 0o644)
        with patch.object(park, 'FREEZE', self.marker), \
             patch.object(rt, 'lock'), patch.object(park, 'tick_budget'), \
             patch.object(rt, 'state') as native, patch.object(park.dispatch, 'dispatch_once') as dispatch:
            with self.assertRaisesRegex(rt.Deferred, 'unsafe policy marker'):
                park.tick()
            native.assert_not_called()
            dispatch.assert_not_called()

    def test_freeze_retries_sync_without_rewriting_after_file_or_directory_error(self):
        actual_fsync = os.fsync
        for location in ('file', 'directory'):
            with self.subTest(location=location):
                def fail(fd):
                    kind = 'directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file'
                    if kind == location:
                        raise OSError(errno.EIO, 'fixture sync error')
                    actual_fsync(fd)

                with patch.object(markers.os, 'fsync', side_effect=fail) as sync:
                    with self.assertRaisesRegex(rt.Deferred, 'policy marker unavailable'):
                        markers.ensure_frozen(self.marker, 'first freeze\n')
                    first_attempts = sync.call_count
                    before = self.marker.stat()
                    with self.assertRaisesRegex(rt.Deferred, 'policy marker unavailable'):
                        markers.ensure_frozen(self.marker, 'must not overwrite\n')
                    self.assertGreater(sync.call_count, first_attempts)
                with patch.object(markers.os, 'fsync', wraps=actual_fsync) as sync:
                    markers.ensure_frozen(self.marker, 'must not overwrite\n')
                    self.assertEqual(sync.call_count, 2)
                after = self.marker.stat()
                self.assertEqual((before.st_ino, before.st_mtime_ns), (after.st_ino, after.st_mtime_ns))
                self.assertEqual(self.marker.read_bytes(), b'first freeze\n')
                self.marker.chmod(0o400)
                markers.ensure_frozen(self.marker, 'read-only mode still valid\n')
                self.marker.unlink()

    def test_freeze_cli_creates_private_file_and_does_not_overwrite_corruption(self):
        root = Path(__file__).resolve().parent
        for script, command, name in (
            ('resource-submit', 'freeze-build', 'resource-build-route-frozen'),
            ('resource_park.py', 'freeze', 'resource-park-dispatch-frozen'),
        ):
            with self.subTest(command=command):
                path = self.state / name
                invoke = lambda: subprocess.run(
                    [sys.executable, '-B', str(root / script), command], cwd=root,
                    env={**os.environ, 'HOME': str(self.home)}, capture_output=True,
                    text=True, timeout=10)
                self.regular(path, 0o644)
                rejected = invoke()
                self.assertEqual(rejected.returncode, 75, rejected.stdout + rejected.stderr)
                self.assertIn('unsafe policy marker', rejected.stdout + rejected.stderr)
                self.assertNotIn('existing jobs untouched', rejected.stdout)
                self.assertEqual(path.read_bytes(), b'operator note\n')
                self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o644)
                path.unlink()
                created = invoke()
                self.assertEqual(created.returncode, 0, created.stderr or created.stdout)
                self.assertTrue(markers.present(path))
                self.assertEqual(stat.S_IMODE(path.lstat().st_mode), 0o600)
                before = path.read_bytes()
                self.assertEqual(invoke().returncode, 0)
                self.assertEqual(path.read_bytes(), before)
