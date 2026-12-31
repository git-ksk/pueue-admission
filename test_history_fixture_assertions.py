"""Unit checks for extended native fixture verdicts; never starts a daemon."""
import base64
import contextlib
import hashlib
import io
import marshal
import json
import os
import subprocess
import sys
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

fixture=runpy.run_path(str(Path(__file__).resolve().parent/'tools'/'native-pueue-history-performance.py'))


class FixtureVerdictTests(unittest.TestCase):
    def test_numeric_submit_contract(self):
        ack=fixture["numeric_ack"]
        for ident in (b"0",b"123"):
            self.assertEqual(ack(ident+b"\n",b""),ident.decode())
        for out in (b"",b"01\n",b"1\n2\n",b"-1\n",b'{"state":"PENDING"}\n',b"1 \n"):
            with self.subTest(out=out),self.assertRaises(RuntimeError):
                ack(out,b"")
        with self.assertRaises(RuntimeError):
            ack(b"1\n",b"HOLD")

    def test_probe_uses_same_boot_clock_and_bounds(self):
        latency=fixture["probe_latency"]
        self.assertEqual(latency(b"3750000000",1,3,4),{
            "submit_to_probe_seconds":2.75,"submit_to_tick_seconds":2,
            "tick_to_probe_seconds":0.75})
        for stamp in (b"",b"NaN",b"2000000000",b"4000000001",b"3\n4"):
            with self.subTest(stamp=stamp),self.assertRaises(RuntimeError):
                latency(stamp,1,3,4)

    def test_baseline_never_reuses_or_profiles_history(self):
        args=fixture["history_args"]
        required=[v for key in ("pueue","pueued","artifact","sha256","revision")
                  for v in ("--"+key,"fixture")]+["--baseline-keyed"]
        self.assertTrue(args(required).baseline_keyed)
        for extra in (["--reuse","fixture","--dataset-sha256","digest"],
                      ["--create","3"],["--profile-stages"],["--repeat-headroom","3"]):
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                args(required+extra)

    def privacy_fixture(self,folder):
        # Real inherited Fixture.scan, private disposable files, no native
        # client, daemon or real HOME. The policy is the exact fixture source.
        f=fixture["HistoryFixture"](Path(folder).resolve(),"unused","unused")
        f.state.mkdir(parents=True,mode=0o700)
        (f.manager/"Library/Logs").mkdir(parents=True,mode=0o700)
        policy=f.state/"resource-maintenance-v1";policy.mkdir(mode=0o700)
        raw=b"synthetic-maintenance-output-canary"
        f.canaries=(*f.canaries,raw)
        source=fixture["maintenance_fixture"]["DUMMY"]
        path=policy/"policy.py";path.write_bytes(source);path.chmod(0o600)
        return f,path,source,raw

    def test_dummy_policy_preserves_output_without_self_hit(self):
        with tempfile.TemporaryDirectory() as folder:
            f,path,source,raw=self.privacy_fixture(folder)
            encoded=base64.b64encode(raw)
            self.assertEqual((len(raw),hashlib.sha256(raw).hexdigest()),
                             (35,"6ead1a0f86a39f40ab9c96d5499d84c223f6e7cef5752aba4a0e967eb9160a63"))
            self.assertNotIn(raw,source);self.assertNotIn(encoded,source)
            code=compile(source,"<owner-maintenance-policy>","exec")
            # Keep the complete canary out of compiler constants too.
            self.assertNotIn(raw,marshal.dumps(code));self.assertNotIn(encoded,marshal.dumps(code))
            f.scan()
            # Reproduce the exact old source self-hit; no scan exclusion.
            old=source.replace(b"raw=b''.join((b'synthetic-maintenance-',b'output-canary'))",
                               b"raw=b'synthetic-maintenance-output-canary'")
            self.assertNotEqual(old,source);path.write_bytes(old)
            with self.assertRaises(RuntimeError):f.scan()
            path.write_bytes(source)
            ns={};exec(code,ns)
            out=io.StringIO()
            with patch.object(Path,"home",return_value=f.manager),contextlib.redirect_stdout(out),patch("os.write",return_value=len(encoded)) as err:
                self.assertEqual(ns["clean"]("1",lambda:{"tasks":{"1":{}}}),0)
            err.assert_called_once_with(2,encoded)
            self.assertEqual(out.getvalue().encode(),raw+b"\n")
            self.assertEqual((len(encoded),hashlib.sha256(encoded).hexdigest()),
                             (48,"15185508bdf36eda20a15095f6a570ca521e8dfabd5c0f015b2ee068453dbd8d"))
            self.assertEqual(hashlib.sha256(out.getvalue().encode()).hexdigest(),
                             "ae5e4ea1e33c723981e21702c96c5300d1bc1a67a1e118f38b39871104170b14")
            self.assertEqual((f.state/"dummy-maintenance-runs").read_bytes(),b"run\n")
            self.assertFalse(any(f.root.rglob("*.pyc")))
            f.scan()

    def test_full_privacy_scan_still_rejects_actual_raw_and_base64_leaks(self):
        with tempfile.TemporaryDirectory() as folder:
            f,_,_,raw=self.privacy_fixture(folder)
            f.scan()
            # Unrelated protected state/log files still fail for each true
            # output representation and the existing credential canary.
            for path,data in ((f.state/"extra-state",raw),
                              (f.manager/"Library/Logs"/"extra-log",base64.b64encode(raw)),
                              (f.state/"extra-credential",f.secret)):
                with self.subTest(name=path.name):
                    path.write_bytes(data)
                    with self.assertRaises(RuntimeError):f.scan()
                    path.unlink()
            f.scan()

    def test_wait_requires_exact_reason_and_budget(self):
        check=fixture['require_resource_postpone']
        check(b'',b'DISPATCH WAIT resource-postpone\n',7.99)
        for out,err,elapsed in (
            (b'',b'DISPATCH HOLD tick-budget stage=protected-initial-read\n',1),
            (b'',b'DISPATCH HOLD io\n',1),
            (b'',b'DISPATCH HOLD authority\n',1),
            (b'',b'DISPATCH WAIT lock-busy\n',1),
            (b'',b'DISPATCH WAIT idle\n',1),
            (b'',b'DISPATCH WAIT resource-postpone partial-reconciliation\n',1),
            (b'DISPATCH 1\n',b'DISPATCH WAIT resource-postpone\n',1),
            (b'',b'DISPATCH WAIT resource-postpone\n',8),
            (b'',b'DISPATCH WAIT resource-postpone\n',float('nan')),
        ):
            with self.subTest(err=err,elapsed=elapsed),self.assertRaises(RuntimeError):check(out,err,elapsed)

    def test_guard_requires_fixed_disk_reason_and_observed_free(self):
        check=fixture['require_disk_floor_denial']
        output=b'free=18.25GiB memory_pressure=1 load=2.00/2.00/2.00\n'
        check(output,b'WARN: resource headroom reduced\nBLOCK: disk below minimum\n')
        for err in (b'BLOCK: resource preflight unavailable\n',b'BLOCK: critical memory pressure\n',
                    b'BLOCK: sustained high load\n',b'',b'BLOCK: disk below minimum, critical memory pressure\n'):
            with self.subTest(err=err),self.assertRaises(RuntimeError):check(output,err)
        with self.assertRaises(RuntimeError):check(output.replace(b'18.25',b'9999.00'),b'BLOCK: disk below minimum\n')
        with self.assertRaises(RuntimeError):check(output.replace(b'18.25',b'nan'),b'BLOCK: disk below minimum\n')
