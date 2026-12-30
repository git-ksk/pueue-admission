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

fixture=runpy.run_path(str(Path(__file__).resolve().parent/'tools'/'native-pueue-history-upgrade.py'))


class FixtureVerdictTests(unittest.TestCase):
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

    def test_aged_parent_and_both_real_entry_points_share_private_clock(self):
        import resource_compatible_upgrade as update
        with tempfile.TemporaryDirectory(prefix="pahome-") as folder:
            root=Path(folder).resolve()/"login/.local/pueue-admission-route"
            root.mkdir(parents=True)
            candidate=Path(folder).resolve()/"candidate/resource_compatible_upgrade.py"
            candidate.parent.mkdir()
            candidate.write_text("""import json, os
def probe(args, **flags):
    print(json.dumps(['probe',time.time(),args,flags,os.fstat(int(args[-1])).st_ino]))
def history_child(args):
    from resource_history_runtime import migrate_shadow
    print(json.dumps(['history',time.time(),migrate_shadow(),args,os.fstat(int(args[-1])).st_ino]))
""")
            (candidate.parent/"resource_history_runtime.py").write_text("def migrate_shadow(*, _clock): return _clock()\n")
            marker=candidate.parent/"witness";marker.touch()
            with marker.open("rb") as witness:
                old_args=["old","helper","null","","locks","output",str(witness.fileno())]
                new_args=["candidate","old",str(root),"build","before","locks",str(witness.fileno())]
                future=1890000000.5
                real=update.subprocess
                unrelated=[sys.executable,"-I","-B",str(candidate),"--probe-history-old",*old_args[:-1]]
                self.assertIs(fixture["aged_upgrade_command"](unrelated,root,future),unrelated)
                with fixture["aged_upgrade_clock"](update,root,future):
                    self.assertEqual(update.time.time(),future)
                    for mode,argv in (("--probe-history-preflight",old_args),("--history",new_args)):
                        with self.subTest(mode=mode):
                            result=update.subprocess.run([sys.executable,"-I","-B",str(candidate),mode,*argv],
                                pass_fds=(witness.fileno(),),capture_output=True,check=True,timeout=5)
                            data=json.loads(result.stdout)
                            self.assertEqual((data[1],data[-1]),(future,marker.stat().st_ino))
                            if mode=="--probe-history-preflight":
                                self.assertEqual(data[:-1],["probe",future,argv,{"history":True,"preflight":True}])
                            else:self.assertEqual(data[:-1],["history",future,future,argv])
                self.assertIs(update.subprocess,real)
                self.assertNotEqual(update.time.time(),future)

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
