import contextlib
import importlib.machinery
import importlib.util
import io
import pathlib
import sqlite3
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import resource_admission as ad
import resource_platform as platform
import resource_recovery as recovery
import resource_runtime as rt

_ROOT = pathlib.Path(__file__).resolve().parent
_BIRTH = "Tue Dec 15 12:00:00 2026"


def script(name):
    loader = importlib.machinery.SourceFileLoader(name, str(_ROOT / name))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class PlatformTests(unittest.TestCase):
    def test_native_arguments_values_and_timeout_defaults(self):
        outputs = [
            "2 \n", "{ sec = 1760000000, usec = 42 }", "total = 8.00G used = 1.50G free = 6.50G",
            "17179869184\n", "16384\n65536\n",
            f" 41 1 41 R {_BIRTH}   \n", f" 41 1 41 48 19.4 R {_BIRTH}   \n",
        ]
        runner = Mock(side_effect=outputs)
        disk = Mock(side_effect=[SimpleNamespace(free=40 * 2**30), SimpleNamespace(free=32 * 2**30)])
        host = platform.MacOSPlatform(
            pathlib.Path("/Volumes/work"), check_output=runner, disk_usage=disk,
            getloadavg=lambda: (1.2, 0.8, 0.5), getpid=lambda: 41,
        )
        self.assertEqual(host.pressure(), 2)
        self.assertEqual(host.boot_time(), 1760000000)
        self.assertEqual(host.swap_mib(timeout=3), 1536)
        self.assertEqual(host.memory_bytes(), 16 * 2**30)
        self.assertEqual(host.free_memory_mib(), 1024)
        self.assertEqual(host.process_rows(), {41: (1, 41, _BIRTH, "R")})
        self.assertEqual(host.process_rows(detailed=True), {41: (1, 41, 48, 19.4, "R", _BIRTH)})
        self.assertEqual(host.disk_free_bytes(), 32 * 2**30)
        self.assertEqual(host.load_averages(), (1.2, 0.8, 0.5))
        self.assertEqual([call.args[0] for call in disk.call_args_list], [platform.DEFAULT_DATA_VOLUME, pathlib.Path("/Volumes/work")])
        self.assertEqual([call.kwargs for call in runner.call_args_list],
                         [{"text": True, "timeout": t} for t in (5, 3, 3, 5, 8, 5, 5)])
        self.assertEqual([call.args[0] for call in runner.call_args_list], [
            ("/usr/sbin/sysctl", "-n", "kern.memorystatus_vm_pressure_level"),
            ("/usr/sbin/sysctl", "-n", "kern.boottime"),
            ("/usr/sbin/sysctl", "-n", "vm.swapusage"),
            ("/usr/sbin/sysctl", "-n", "hw.memsize"),
            ("/usr/sbin/sysctl", "-n", "hw.pagesize", "vm.page_free_count"),
            ("/bin/ps", "-axo", "pid=,ppid=,pgid=,state=,lstart="),
            ("/bin/ps", "-axo", "pid=,ppid=,pgid=,rss=,%cpu=,state=,lstart="),
        ])

    def test_process_probe_excludes_only_reaped_direct_child(self):
        host=platform.MacOSPlatform()
        proc=Mock(pid=42,returncode=0)
        proc.communicate.return_value=(f"41 1 41 R {_BIRTH}\n42 41 41 R {_BIRTH}\n43 41 41 R {_BIRTH}\n",None)
        manager=Mock()
        manager.__enter__=Mock(return_value=proc)
        manager.__exit__=Mock(return_value=False)
        with patch.object(platform.os,"getpid",return_value=41),patch.object(platform.subprocess,"Popen",return_value=manager):
            self.assertEqual(set(host.process_rows_without_probe()),{41,43})
            proc.communicate.assert_called_once_with(timeout=5)
            proc.communicate.return_value=(f"41 1 41 R {_BIRTH}\n42 99 41 R {_BIRTH}\n",None)
            with self.assertRaises(platform.ProbeError):host.process_rows_without_probe()
            proc.returncode=1
            with self.assertRaises(platform.ProbeError):host.process_rows_without_probe()

    def test_extra_disk_never_masks_protected_headroom_or_observation_failure(self):
        host = platform.MacOSPlatform("/Volumes/work", disk_usage=Mock(side_effect=[
            SimpleNamespace(free=9), SimpleNamespace(free=80),
        ]))
        self.assertEqual(host.disk_free_bytes(), 9)
        for failed in (0, 1):
            readings = [SimpleNamespace(free=80), SimpleNamespace(free=80)]
            readings[failed] = OSError("volume unavailable")
            host = platform.MacOSPlatform("/Volumes/work", disk_usage=Mock(side_effect=readings))
            with self.subTest(failed=failed), self.assertRaises(OSError):
                host.disk_free_bytes()
        usage = Mock(return_value=SimpleNamespace(free=13))
        self.assertEqual(platform.MacOSPlatform(pathlib.Path(platform.DEFAULT_DATA_VOLUME),
                                               disk_usage=usage).disk_free_bytes(), 13)
        usage.assert_called_once_with(platform.DEFAULT_DATA_VOLUME)

    def test_decode_swap_and_boot_fail_on_missing_ambiguous_or_bad_units(self):
        self.assertEqual(platform.parse_swap_mib("used = 512K"), .5)
        self.assertEqual(platform.parse_swap_mib("total = 0.00M  used = 0.00M  free = 0.00M (encrypted)"), 0)
        for text in ("", "used = -1M", "used = 1MB", "used = 1.1.3M",
                     "used = 1M used = unchanged", "used = 1M used = 3M"):
            with self.subTest(text=text), self.assertRaises(platform.ProbeError):
                platform.parse_swap_mib(text)
        for text in ("{ usec = 12456 }", "{ sec = 0 }", "{ sec = 1x }",
                     "{ sec = 1, sec = 2 }"):
            with self.subTest(text=text), self.assertRaises(platform.ProbeError):
                platform.parse_boot_time(text)

    def test_invalid_host_sample_is_not_coerced_to_available(self):
        for pressure in ("unknown", "0", "3", "1\n4", None):
            with self.subTest(pressure=pressure), self.assertRaises(platform.ProbeError):
                platform.MacOSPlatform(check_output=lambda *a, **kw: pressure).pressure()
        for load in ((), (0, 0), (1, float("nan"), 0), (1, float("inf"), 0),
                     (1, -1, 0), (True, 0, 0)):
            with self.subTest(load=load), self.assertRaises(platform.ProbeError):
                platform.MacOSPlatform(getloadavg=lambda: load).load_averages()
        for free in (-1, None, 1.0, True):
            with self.subTest(free=free), self.assertRaises(platform.ProbeError):
                platform.MacOSPlatform(disk_usage=lambda _: SimpleNamespace(free=free)).disk_free_bytes()
        host=platform.MacOSPlatform(check_output=Mock(side_effect=subprocess.TimeoutExpired("sysctl", 5)))
        with self.assertRaises(subprocess.TimeoutExpired):
            host.pressure()

    def test_process_sample_rejects_truncated_duplicate_and_foreign_observation(self):
        row = f"41 1 41 R {_BIRTH}\n"
        for text in ("", row + row, row + "junk", f"42 1 42 R {_BIRTH}\n"):
            with self.subTest(text=text), self.assertRaises(platform.ProbeError):
                platform.parse_process_rows(text, own_pid=41)
        for invalid in ("NaN", "inf", "-0.1"):
            with self.subTest(cpu=invalid), self.assertRaises(platform.ProbeError):
                platform.parse_process_rows(f"41 1 41 32 {invalid} R {_BIRTH}", detailed=True)

    def test_lstart_keeps_native_locale_spelling_and_space_padding(self):
        for birth in (
            "Fri Jan  9 07:04:05 2026",  # Darwin and default Linux C shape
            "金 1/ 9 07:04:05 2026",
            "五 1月/ 9 07:04:05 2026",
            "ven.  9 janv. 07:04:05 2026",
            "пятница,  9 января 2026 г. 07:04:05",
            "пт  9 сту 07.04.05 2026",
            "2026년 1월 9일 금요일 07시 04분 05초",
            "19 دسامبر 26، ساعت 23:45:31 (JST)",
        ):
            with self.subTest(birth=birth):
                observation = platform.parse_process_rows(f" 41 1 41 R {birth}   \n", own_pid=41)
                self.assertEqual(observation, {41: (1, 41, birth, "R")})
                observation = platform.parse_process_rows(
                    f" 41 1 41 32 0.0 R {birth}   \n", detailed=True, own_pid=41,
                )
                self.assertEqual(observation, {41: (1, 41, 32, 0., "R", birth)})

    def test_lstart_rejects_truncated_or_malformed_evidence_in_both_layouts(self):
        for birth in (
            "?", "Tue", "Tue Dec 15", "Tue Dec 15 12:00:00", "Tue Dec 15 12:00 2026",
            "Tue Dec 32 12:00:00 2026", "Tue Dec 15 25:00:00 2026",
            "Tue Dec 15 12:60:00 2026", "Tue Dec 15 12:00:61 2026",
            "Tue Dec 15 12:00:00 2026 trailing", "火 12/15 12:00:00",
            "2026년 12월 15일 화요일 12시 00분",
        ):
            for detailed, prefix in ((False, ""), (True, "32 0.0 ")):
                with self.subTest(birth=birth, detailed=detailed), self.assertRaisesRegex(
                    platform.ProbeError, "invalid process birth observation",
                ):
                    platform.parse_process_rows(
                        f"41 1 41 {prefix}R {_BIRTH}\n42 1 42 {prefix}R {birth}\n",
                        detailed=detailed, own_pid=41,
                    )

    def test_admission_uses_adapter_without_changing_policy_units_and_defers_invalid_probe(self):
        with patch.object(ad, "HOST") as host:
            host.pressure.return_value=1
            host.disk_free_bytes.return_value=22*2**30
            host.load_averages.return_value=(2.5,1.25,.5)
            self.assertEqual(ad.snapshot(), (22,1,(2.5,1.25)))
            host.load_averages.side_effect=platform.ProbeError("invalid load average observation")
            with self.assertRaises(rt.Deferred):
                ad.snapshot()

    def test_swap_probes_share_threshold_policy_and_malformed_evidence_defers(self):
        with tempfile.TemporaryDirectory() as temp:
            state=pathlib.Path(temp)
            db_root=state/"resource-telemetry"
            db_root.mkdir(mode=0o700)
            db=db_root/"metrics.sqlite3"
            with sqlite3.connect(db) as conn:
                conn.execute("CREATE TABLE host(ts REAL, pressure INTEGER, swap_mib REAL)")
                conn.executemany("INSERT INTO host VALUES (?,?,?)",[(x,1,128) for x in (720,760,800,840,880,920,960,1000)])
            db.chmod(0o600)
            with patch.object(rt,"S",state),patch.object(ad.time,"time",return_value=1002),patch.object(ad,"HOST") as host:
                host.boot_time.return_value=611
                host.swap_mib.return_value=256
                host.pressure.return_value=2
                self.assertTrue(ad.stable_swap())
                self.assertFalse(ad.stable_swap(require_green=True))
                host.pressure.return_value=1
                self.assertTrue(ad.stable_swap(require_green=True))
                host.swap_mib.side_effect=platform.ProbeError("unknown swap format")
                self.assertFalse(ad.stable_swap())

    def test_runtime_and_recovery_preserve_failure_types(self):
        broken = platform.MacOSPlatform(check_output=lambda *a, **kw: "truncated")
        with patch.object(rt,"HOST",broken),patch.object(recovery,"HOST",broken):
            with self.assertRaises(rt.Deferred):
                rt.proc_table()
            with self.assertRaises(ValueError):
                recovery.snapshot()

    def test_legacy_guard_never_executes_when_probe_fails(self):
        guard=script("resource-guard")
        with patch.object(guard.sys,"argv",["resource-guard","check"]),patch.object(guard,"HOST") as host:
            host.disk_free_bytes.return_value=40*2**30
            host.pressure.return_value=1
            host.load_averages.return_value=(1.,1.,1.)
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(guard.main(),0)
            self.assertIn("free=40.00GiB memory_pressure=1",output.getvalue())
            host.pressure.side_effect=platform.ProbeError("unknown memory pressure")
            with patch.object(guard.sys,"argv",["resource-guard","run","--","fixture"]), \
                    patch.object(guard.os,"execvp") as launch,contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(guard.main(),75)
                launch.assert_not_called()
