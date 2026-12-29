"""Payload evidence tests in owned state only. No production Pueue client."""
import contextlib
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import resource_runtime as rt
import resource_waiting as waiting

CREATED = "2026-12-25T19:00:00+09:00"
TOKEN = "ac" * 16
TASK = "88"


class PayloadOutcome(unittest.TestCase):
    def test_recovery_checks_exit_before_archiving_in_both_samples(self):
        import resource_recovery as recovery
        attempt = self.attempt()
        self.done()
        child = os.getpid()+1
        path = rt.lease_path(self.slot)
        rt.write_lease(path, dict(task=TASK, created_at=CREATED, phase="running",
                       supervisor=os.getpid(), supervisor_birth="fixture-birth",
                       pgid=child, leader_birth="child-birth", launch_id=attempt["launch_id"]))
        final = self.state/"resource-outcomes"/(TOKEN+"-exit.json")
        valid = dict(attempt, child_pid=child, exit_code=0)
        with patch.object(rt,"state",return_value={"tasks":{TASK:self.row}}), \
             patch.object(recovery,"snapshot",return_value={1:(0,1,"init","S")}), rt.Gate():
            for bad in ({}, dict(valid,child_pid=child+1), dict(valid,generation="other"),
                        dict(valid,exit_code=False)):
                rt.write_lease(final,bad)
                self.assertEqual(recovery.inspect(TOKEN)["status"],"held")
                self.assertEqual(recovery.recover_locked(),[])
            for changed in (dict(valid,child_pid=child+1), dict(valid,exit_code=75)):
                rt.write_lease(final,valid)
                with patch.object(recovery.time,"sleep",side_effect=lambda _:rt.write_lease(final,changed)):
                    self.assertEqual(recovery.recover_locked(),[])
                self.assertTrue(path.exists())
            rt.write_lease(final,valid)
            self.assertEqual(recovery.recover_locked(),[TASK])
            self.assertEqual(self.observe(),0)

    def test_recovery_requires_original_native_attempt(self):
        import resource_recovery as recovery
        attempt = self.attempt()
        self.done(75)
        lease = {"task":TASK, "created_at":CREATED, "phase":"running",
                 "supervisor":os.getpid(), "supervisor_birth":"fixture-birth",
                 "pgid":os.getpid()+1, "leader_birth":"child-birth", "launch_id":attempt["launch_id"]}
        path = rt.lease_path(self.slot)
        rt.write_lease(path,lease)
        terminal = self.row["status"]["Done"]
        # Mock an absent supervisor, without touching a live native queue.
        with patch.object(rt,"state",return_value={"tasks":{TASK:self.row}}), \
             patch.object(recovery,"snapshot",return_value={1:(0,1,"init","S")}), rt.Gate():
            for field in ("start","enqueued_at"):
                with self.subTest(field=field), patch.dict(terminal,{field:"2026-12-25T19:00:01+09:00"}):
                    self.assertEqual(recovery.recover_locked(),[])
                    self.assertEqual(recovery.inspect(TOKEN)["status"],"held")
            for change in ({"launch_id":"b"*32},{"supervisor_birth":"other"},{"supervisor":os.getpid()+2}):
                rt.write_lease(path,{**lease,**change})
                self.assertEqual(recovery.recover_locked(),[])
            rt.write_lease(path,{k:v for k,v in lease.items() if k!="launch_id"})
            self.assertEqual(recovery.recover_locked(),[])
            rt.write_lease(path,lease)
            with patch.object(recovery.time,"sleep",side_effect=lambda _:terminal.update(start="2026-12-26T19:00:00+09:00")):
                self.assertEqual(recovery.recover_locked(),[])
            terminal["start"]=CREATED
            launch = self.state/"resource-outcomes"/(TOKEN+"-launch.json")
            launch.rename(launch.with_suffix(".saved"))
            self.assertEqual(recovery.recover_locked(),[])
            launch.with_suffix(".saved").rename(launch)
            # An interrupted supervisor may have no exit record.
            self.assertEqual(recovery.recover_locked(),[TASK])
            audit=json.loads(next(self.state.glob("*-evidence.json")).read_text())
            self.assertEqual(audit["checks"][0]["launch_id"],attempt["launch_id"])
            self.assertEqual(audit["checks"][0],audit["checks"][1])

    def test_slow_identity_probe_does_not_strand_stopping_supervisor(self):
        import time
        script = """
import resource_runtime as rt, sys, time, pathlib
rt.S=pathlib.Path(sys.argv[1])
rt.START=rt.S/'start.lock'
def stop():
    (rt.S/'ready').touch()
    deadline=time.monotonic()+12
    while not (rt.S/'checking').exists() and time.monotonic()<deadline:time.sleep(.02)
    return 'fixture stop'
with rt.lock(rt.S/'other.lock') as fd, rt.Gate() as gate:
    result=rt.supervise([sys.executable,'-B','-c','import time;time.sleep(15)'],'other',fd,gate,monitor=stop)
sys.exit(result)
"""
        with subprocess.Popen([sys.executable,"-B","-c",script,str(self.state)],
                              cwd=Path(__file__).parent, stdout=subprocess.PIPE, text=True) as other:
            deadline=time.monotonic()+8
            while not (self.state/"ready").exists() and time.monotonic()<deadline:
                time.sleep(.02)
            self.assertTrue((self.state/"ready").exists())
            def slow_probe():
                (self.state/"checking").touch()
                time.sleep(3)
            # The first worker has withdrawn health while we observed the queue.
            # Our final check must refuse spawn even though we still hold Gate.
            with self.assertRaises(rt.Deferred):
                self.supervise(0,verify_payload_identity=slow_probe)
            output=other.communicate(timeout=15)[0]
            self.assertEqual(other.returncode,75,output)
            self.assertIn("RESULT INTERRUPTED: fixture stop",output)
            self.assertFalse((self.root/"payload-marker").exists())
            self.assertFalse(rt.lease_path("other").exists())
            rt.check_emergency()

    def test_identity_timeout_never_spawns(self):
        def timeout():
            raise subprocess.TimeoutExpired("fixture",3)
        with self.assertRaises(subprocess.TimeoutExpired):
            self.supervise(0,verify_payload_identity=timeout)
        self.assertFalse((self.root/"payload-marker").exists())
        self.assertFalse(rt.lease_path(self.slot).exists())
        with self.assertRaises(rt.Deferred):
            waiting.previous(self.receipt)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.bin = self.root / "bin"
        self.bin.mkdir(mode=0o700)
        self.slot = "v2-" + TOKEN
        self.row = {"id": int(TASK), "created_at": CREATED, "group": "heavy",
                    "path": str(self.root),
                    "command": shlex.join([str(self.bin / "resource-submit"), "v2-run",
                                           "--class", "deploy", "--token", TOKEN,
                                           "--disk-mib", "3072", "--min-free-gib", "15", "--", "/usr/bin/true"]),
                    "status": {"Running": {"enqueued_at": CREATED, "start": CREATED}}}
        self.receipt = waiting.identity(TASK,self.row,"deploy",TOKEN)
        stack=contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.multiple(rt,S=self.state,START=self.state/"start.lock",B=self.bin))
        waiting.mark(self.receipt,"launch-boundary",None)

    def attempt(self):
        return waiting.begin_outcome(self.state,self.receipt,"fixture-birth",
                                     slot=self.slot,task=TASK,created=CREATED)

    def observe(self):
        rec=waiting.read_waiting_for_outcome(self.state,TOKEN)
        return waiting.observe_payload_exit(self.state,rec,task=TASK,created=CREATED,token=TOKEN,kind="deploy",native=waiting.native_attempt(self.row["status"]))

    def done(self, code=0):
        self.row["status"]={"Done":{"enqueued_at":CREATED,"start":CREATED,"end":CREATED,
                                       "result":"Success" if code==0 else {"Failed":code}}}

    def status(self):
        observation=runpy.run_path(str(Path(__file__).with_name("resource-status")))["payload_observation"]
        return observation({"tasks":{TASK:self.row}},TASK)

    def supervise(self, code, **kwargs):
        marker=self.root/"payload-marker"
        command=[sys.executable,"-B","-c",
                 "import pathlib,sys; pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n'); sys.exit(int(sys.argv[2]))",
                 str(marker),str(code)]
        with rt.lock(self.state / ("resource-"+self.slot+".lock")) as fd, rt.Gate() as gate:
            result=rt.supervise(command,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,**kwargs)
        self.assertEqual(marker.read_bytes(),b"run\n")
        waiting.mark(self.receipt,"terminal",None,result=result)
        return result

    def test_normal_and_wrapper_exit_independent(self):
        self.assertEqual(self.supervise(0),0)
        self.done()
        self.assertEqual(self.observe(),0)
        self.assertEqual(self.status(),{"task_id":TASK,"pueue_state":"Done","wrapper_result":"Success",
                         "payload_state":"EXIT_OBSERVED","payload_exit_code":0,"cleanup_fence":"NO_FENCE_OBSERVED"})
        self.assertFalse(rt.lease_path(self.slot).exists())

    def test_actual_payload_75_is_not_admission_or_replay(self):
        self.assertEqual(self.supervise(75),75)
        self.done(75)
        result=self.status()
        self.assertEqual((result["payload_exit_code"],result["wrapper_result"],result["cleanup_fence"]),
                         (75,{"Failed":75},"NO_FENCE_OBSERVED"))
        with self.assertRaises(rt.Deferred):
            waiting.previous(self.receipt)

    def _owned_helper_namespace(self):
        # Real guardian independently loads exactly the same private HOME
        # configuration; avoid mocking another process's config boundary.
        home=self.root/"owned-home";home.mkdir(mode=0o700)
        local=home/".local";local.mkdir(mode=0o700)
        self.state=local/"state";self.state.mkdir(mode=0o700)
        self.bin=local/"bin";self.bin.mkdir(mode=0o700)
        patches=contextlib.ExitStack();self.addCleanup(patches.close)
        patches.enter_context(patch.dict(os.environ,{"HOME":str(home)}))
        import resource_config as rc
        patches.enter_context(patch.multiple(rt,H=home,CONFIG=rc.load_config(home),S=self.state,
                              START=self.state/"resource-start.lock",B=self.bin))
        waiting.mark(self.receipt,"launch-boundary",None)
        marker=self.bin/"resource-owned-helper"
        marker.write_bytes(Path(__file__).with_name("resource-owned-helper").read_bytes());marker.chmod(0o700)
        return marker

    def test_owned_helper_normal_payload_success_and_failure_are_independent(self):
        import resource_owned_helper as helper
        import time
        marker=self._owned_helper_namespace()
        ready=self.root/"helper-ready"
        payload=self.root/"main-marker"
        # The helper ignores TERM only after its own fixture rendezvous.
        helper_cmd=[sys.executable,"-B","-c",
            "import pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);pathlib.Path(sys.argv[1]).write_text('ready');time.sleep(20)",str(ready)]
        main_cmd=[sys.executable,"-B","-c",
            "import pathlib,sys,time; p=pathlib.Path(sys.argv[1]);d=time.monotonic()+5;\nwhile not p.exists() and time.monotonic()<d:time.sleep(.05)\nassert p.exists();pathlib.Path(sys.argv[2]).write_bytes(b'main');sys.exit(7)",
            str(ready),str(payload)]
        cmd=[str(marker),"--helper",*helper_cmd,"--",*main_cmd]
        env={b"LC_ALL":b"C",b"PYTHONCOERCECLOCALE":b"0",b"ENVELOPE_TEST_VALUE":b"SEALED_SYNTHETIC_owned"}
        rechecks=[]
        def recheck():
            # The slow native probe never holds launch_serial.
            with rt.launch_serial(wait=.2):rechecks.append("same-attempt")
        with patch.object(rt,"SOURCE_DELIVERY",object()), rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
            result=rt.supervise(cmd,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,exec_env=env,quiet_child=True,
                                admitted_leases=set(),recheck_payload_identity=recheck)
        self.assertEqual(rechecks,["same-attempt","same-attempt"])
        self.assertEqual(result,7)
        self.assertEqual(payload.read_bytes(),b"main")
        self.done(7)
        self.assertEqual(self.observe(),7)
        root=self.state/"resource-outcomes"
        attempt=json.loads((root/(TOKEN+"-launch.json")).read_text())
        proof=helper.terminal(self.state,attempt)
        self.assertEqual((proof["exit_code"],proof["stop_reason"]),(-9,"eof"))
        self.assertFalse(rt.lease_path(self.slot).exists())
        self.assertNotIn(proof["child_pid"],rt.proc_table())

    def _cooperative_command(self,marker,mode="normal"):
        launcher=(
            "import os,subprocess,sys,time; "
            "fds=tuple(int(os.environ['RESOURCE_COOPERATIVE_'+x+'_FD']) for x in ('STOP','READY','ACK')); "
            "worker=subprocess.Popen([sys.executable,'-B','-c',sys.argv[1],*map(str,fds),sys.argv[2]],"
            "pass_fds=fds,start_new_session=True); "
            "[os.close(fd) for fd in fds]; sys.exit(worker.wait(timeout=14))"
        )
        worker=(
            "import os,select,struct,sys; "
            "stop,ready,ack=map(int,sys.argv[1:4]); "
            "pid=1 if sys.argv[4]=='fake' else os.getpid(); "
            "wire=struct.pack('>I',pid); "
            "(__import__('time').sleep(.25) if sys.argv[4]=='slow-ready' else None); "
            "os.write(ready,wire+wire if sys.argv[4]=='conflict' else wire); "
            "(__import__('time').sleep(.2) if sys.argv[4]=='delayed' else None); "
            "(os.write(ready,wire) if sys.argv[4]=='delayed' else None); "
            "(None if sys.argv[4]=='leaked' else os.close(ready)); "
            "assert select.select([stop,ack],[],[],8)[0]; "
            "a=os.read(ack,1) if ack in select.select([ack],[],[],0)[0] else b''; os.close(ack); "
            "assert a in (b'A',b''); "
            "(__import__('time').sleep(20) if sys.argv[4]=='noncooperative' and a==b'A' else None); "
            "assert select.select([stop],[],[],8)[0]; assert os.read(stop,1)==b'';os.close(stop)"
        )
        payload=self.root/"cooperative-main"
        return [str(marker),"--cooperative-helper",sys.executable,"-B","-c",launcher,worker,mode,"--",
                sys.executable,"-B","-c","import os,pathlib,sys; assert not any(k.startswith('RESOURCE_COOPERATIVE_') for k in os.environ);pathlib.Path(sys.argv[1]).touch()",str(payload)]

    def _run_cooperative(self,cmd):
        with patch.object(rt,"SOURCE_DELIVERY",object()),rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
            return rt.supervise(cmd,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,exec_env={b"LC_ALL":b"C"},quiet_child=True,
                                admitted_leases=set(),recheck_payload_identity=lambda:None)

    def test_cooperative_helper_real_worker_and_payload(self):
        import resource_owned_helper as helper
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker)),0)
        self.assertTrue((self.root/"cooperative-main").exists())
        attempt=waiting._read(self.state/"resource-outcomes"/(TOKEN+"-launch.json"))
        proof=helper.terminal(self.state,attempt,helper.COOPERATIVE_PROTOCOL)
        self.assertEqual((proof["exit_code"],proof["stop_reason"]),(0,"eof"))
        self.assertEqual(proof["worker_pid"],proof["worker_pgid"])
        self.assertFalse(any(pid in rt.proc_table() for pid in (proof["worker_pid"],proof["child_pid"],proof["guardian_pid"])))
        self.assertFalse(rt.lease_path(self.slot).exists())

    def test_cooperative_intentionally_delayed_readiness_launches_payload_once(self):
        marker=self._owned_helper_namespace()
        cmd=self._cooperative_command(marker,"slow-ready")
        cmd[-2]="import sys; open(sys.argv[1],'ab').write(b'once')"
        self.assertEqual(self._run_cooperative(cmd),0)
        self.assertEqual((self.root/"cooperative-main").read_bytes(),b"once")
        self.assertFalse(rt.lease_path(self.slot).exists())

    def test_cooperative_guardian_death_closes_sole_writer(self):
        import resource_owned_helper as helper
        import time
        marker=self._owned_helper_namespace();signals=[]
        original=helper.Guardian.close
        def die_once(guardian):
            if not signals and guardian.process is not None and guardian.process.poll() is None:
                # This test's supervisor owns the direct guardian Popen,
                # never a detached worker or sampled PID.
                guardian.process.kill();guardian.process.wait(timeout=2);signals.append(True)
            original(guardian)
        with patch.object(helper.Guardian,"close",die_once):
            self.assertEqual(self._run_cooperative(self._cooperative_command(marker)),75)
        self.assertEqual(signals,[True]);self.assertTrue((self.root/"cooperative-main").exists())
        attempt=waiting._read(self.state/"resource-outcomes"/(TOKEN+"-launch.json"))
        proof=helper.recovery_evidence(self.state,attempt,helper.COOPERATIVE_PROTOCOL)
        self.assertEqual(proof["recovery_kind"],"cooperative_eof_absence")
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            rows=rt.proc_table()
            if all(pid not in rows for pid in (proof["worker_pid"],proof["child_pid"],proof["guardian_pid"])):break
            time.sleep(.1)
        self.assertTrue(all(pid not in rows for pid in (proof["worker_pid"],proof["child_pid"],proof["guardian_pid"])))
        self.assertTrue(rt.lease_path(self.slot).exists())

    def test_cooperative_fake_readiness_never_starts_payload(self):
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker,"fake")),75)
        self.assertFalse((self.root/"cooperative-main").exists())
        self.assertTrue(rt.lease_path(self.slot).exists())
        self.assertFalse((self.state/"resource-outcomes"/(TOKEN+"-helper-armed.json")).exists())

    def test_cooperative_conflicting_readiness_never_starts_payload(self):
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker,"conflict")),75)
        self.assertFalse((self.root/"cooperative-main").exists())
        self.assertTrue(rt.lease_path(self.slot).exists())
        self.assertFalse((self.state/"resource-outcomes"/(TOKEN+"-helper-armed.json")).exists())

    def test_cooperative_delayed_conflict_holds(self):
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker,"delayed")),75)
        self.assertFalse((self.root/"cooperative-main").exists())
        self.assertFalse((self.state/"resource-outcomes"/(TOKEN+"-helper-armed.json")).exists())

    def test_cooperative_unclosed_ready_writer_holds(self):
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker,"leaked")),75)
        self.assertFalse((self.root/"cooperative-main").exists())
        self.assertFalse((self.state/"resource-outcomes"/(TOKEN+"-helper-armed.json")).exists())

    def test_cooperative_scope_change_between_ack_and_payload_holds(self):
        import resource_owned_helper as helper
        marker=self._owned_helper_namespace();original=rt.final_admission;observed=[]
        def final_admission(own,admitted=None):
            rows=original(own,admitted)
            root=self.state/"resource-outcomes"
            path=root/(TOKEN+"-helper-armed.json")
            if path.exists():
                record=waiting._read(path);observed.append(True)
                rows={**rows,10000000:(record["worker_pid"],10000000,"synthetic-new-child","S")}
            return rows
        with patch.object(rt,"final_admission",side_effect=final_admission):
            self.assertEqual(self._run_cooperative(self._cooperative_command(marker)),75)
        self.assertTrue(observed)
        self.assertFalse((self.root/"cooperative-main").exists())
        lease=waiting._read(rt.lease_path(self.slot))
        self.assertTrue(lease["cooperative_scope_uncertain"])

    def test_cooperative_first_post_spawn_snapshot_preserves_scope_violation(self):
        import resource_owned_helper as helper
        marker=self._owned_helper_namespace();original=helper.unexpected_scope;checks=[]
        def unexpected(start,rows):
            checks.append(True)
            return len(checks)==3 or original(start,rows)
        with patch.object(helper,"unexpected_scope",side_effect=unexpected):
            self.assertEqual(self._run_cooperative(self._cooperative_command(marker)),75)
        self.assertGreaterEqual(len(checks),3)
        lease=waiting._read(rt.lease_path(self.slot))
        self.assertTrue(lease["cooperative_scope_uncertain"])

    def test_cooperative_stop_scope_violation_remains_sticky_after_disappearance(self):
        marker=self._owned_helper_namespace();cmd=self._cooperative_command(marker)
        cmd[-2]="import pathlib,sys,time;pathlib.Path(sys.argv[1]).touch();time.sleep(20)"
        original_cleanup=rt.cleanup_owned;original_probe=rt.proc_table;observed=[]
        def cleanup(*args,**kwargs):
            def late():
                rows=original_probe()
                if not observed:
                    root=self.state/"resource-outcomes"
                    record=waiting._read(root/(TOKEN+"-helper-start.json"))
                    observed.append(True)
                    return {**rows,10000000:(record["worker_pid"],10000000,"synthetic-late-child","S")}
                return rows
            with patch.object(rt,"proc_table",side_effect=late):
                return original_cleanup(*args,**kwargs)
        with patch.object(rt,"cleanup_owned",side_effect=cleanup), \
             patch.object(rt,"SOURCE_DELIVERY",object()),rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
            result=rt.supervise(cmd,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,exec_env={b"LC_ALL":b"C"},quiet_child=True,
                                admitted_leases=set(),recheck_payload_identity=lambda:None,monitor=lambda:"fixture stop")
        self.assertEqual(result,75);self.assertEqual(observed,[True])
        lease=waiting._read(rt.lease_path(self.slot))
        self.assertTrue(lease["cooperative_scope_uncertain"])
        self.assertEqual(lease["phase"],"unresolved")
        self.assertNotIn(10000000,rt.proc_table())

    def test_cooperative_worker_identity_rejects_wrong_parent_group_extra_or_reuse(self):
        import resource_owned_helper as helper
        import struct
        from types import SimpleNamespace
        launcher=SimpleNamespace(pid=102,poll=lambda:None)
        rows={101:(100,101,"guardian","S"),102:(101,102,"launcher","S"),103:(102,103,"worker","S")}
        ready=struct.pack(">I",103)
        self.assertEqual(helper._worker_record(launcher,ready,rows,100,101,"launcher"),
                         {"worker_pid":103,"worker_birth":"worker","worker_pgid":103})
        for changed in ({103:(1,103,"worker","S")},{103:(102,102,"worker","S")},
                        {104:(102,104,"other","S")},{104:(103,104,"other","S")},
                        {102:(101,102,"reused","S")}):
            with self.subTest(changed=changed),self.assertRaises(ValueError):
                helper._worker_record(launcher,ready,{**rows,**changed},100,101,"launcher")

    def test_cooperative_bounded_noncooperation_holds(self):
        import resource_owned_helper as helper
        import time
        marker=self._owned_helper_namespace()
        self.assertEqual(self._run_cooperative(self._cooperative_command(marker,"noncooperative")),75)
        self.assertTrue((self.root/"cooperative-main").exists())
        attempt=waiting._read(self.state/"resource-outcomes"/(TOKEN+"-launch.json"))
        proof=helper.terminal(self.state,attempt,helper.COOPERATIVE_PROTOCOL)
        self.assertNotEqual(proof["exit_code"],0) # direct launcher result only
        self.assertTrue(rt.lease_path(self.slot).exists())
        # Finite, test-created worker still exists after normal supervision
        # withdrew health and retained the lease. Never signal it by PID.
        self.assertEqual(rt.proc_table()[proof["worker_pid"]][2],proof["worker_birth"])
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            if proof["worker_pid"] not in rt.proc_table():break
            time.sleep(.1)
        self.assertNotIn(proof["worker_pid"],rt.proc_table())

    def test_cooperative_recovery_admits_only_armed_absence_and_never_signals(self):
        import resource_owned_helper as helper
        import resource_recovery as recovery
        attempt=self.attempt();self.done(75)
        path=rt.lease_path(self.slot)
        lease=dict(task=TASK,created_at=CREATED,phase="running",supervisor=os.getpid(),
            supervisor_birth="fixture-birth",pgid=os.getpid()+1,leader_birth="main-birth",
            launch_id=attempt["launch_id"],owned_helper_protocol=helper.COOPERATIVE_PROTOCOL)
        rt.write_lease(path,lease);helper.prepare(self.state,attempt,helper.COOPERATIVE_PROTOCOL)
        _,start,done=helper._files(self.state,attempt)
        record={**helper._intent(self.state,attempt,helper.COOPERATIVE_PROTOCOL),
                "guardian_pid":os.getpid()+2,"guardian_birth":"guardian-fixture",
                "child_pid":os.getpid()+3,"child_birth":"launcher-fixture","child_pgid":os.getpid()+3,
                "worker_pid":os.getpid()+4,"worker_birth":"worker-fixture","worker_pgid":os.getpid()+4}
        waiting._publish_new(start,record)
        rows={1:(0,1,"init","S")}
        with patch.object(rt,"state",return_value={"tasks":{TASK:self.row}}),patch.object(recovery,"snapshot",return_value=rows),rt.Gate(),patch.object(rt.os,"kill",side_effect=AssertionError("never signal")):
            self.assertEqual(recovery.recover_locked(),[])
            waiting._publish_new(helper._armed_file(self.state,attempt),record)
            worker=record["worker_pid"]
            for pid,row in ((worker,(1,worker,"reused","S")),
                            (worker,(1,worker,"worker-fixture","S")),
                            (worker+1,(1,worker,"other","S"))):
                rows[pid]=row
                self.assertEqual(recovery.recover_locked(),[])
                del rows[pid]
            rt.write_lease(path,{**lease,"cooperative_scope_uncertain":True})
            self.assertEqual(recovery.recover_locked(),[])
            rt.write_lease(path,lease)
            waiting._publish_new(done,{**record,"exit_code":0,"stop_reason":"invalid"})
            self.assertEqual(recovery.recover_locked(),[])
            done.unlink() # Test-owned synthetic malformed record only.
            self.assertEqual(recovery.recover_locked(),[TASK])
            audit=json.loads(next(self.state.glob("*-evidence.json")).read_text())
            proof=audit["checks"][0]["owned_helper"]
            self.assertEqual(proof["recovery_kind"],"cooperative_eof_absence")
            self.assertNotIn("exit_code",proof)
            self.assertEqual(audit["checks"][0],audit["checks"][1])

    def test_owned_helper_pre_main_attempt_change_holds_without_replay(self):
        import resource_owned_helper as helper
        import time
        marker=self._owned_helper_namespace();ready=self.root/"sidecar-ready";payload=self.root/"never-run"
        sidecar=[sys.executable,"-B","-c","import pathlib,signal,sys,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);pathlib.Path(sys.argv[1]).touch();time.sleep(20)",str(ready)]
        main=[sys.executable,"-B","-c","import pathlib,sys;pathlib.Path(sys.argv[1]).touch()",str(payload)]
        checks=[]
        def recheck():
            with rt.launch_serial(wait=.2):checks.append(True)
            if len(checks)==2:
                end=time.monotonic()+3
                while not ready.exists() and time.monotonic()<end:time.sleep(.05)
                self.assertTrue(ready.exists())
                raise rt.Deferred("synthetic native attempt changed after helper ready")
        cmd=[str(marker),"--helper",*sidecar,"--",*main]
        env={b"LC_ALL":b"C",b"PYTHONCOERCECLOCALE":b"0"}
        with patch.object(rt,"SOURCE_DELIVERY",object()),rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
            result=rt.supervise(cmd,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,exec_env=env,quiet_child=True,
                                admitted_leases=set(),recheck_payload_identity=recheck)
        self.assertEqual((result,len(checks)),(75,2));self.assertFalse(payload.exists())
        root=self.state/"resource-outcomes";attempt=waiting._read(root/(TOKEN+"-launch.json"))
        record=helper.terminal(self.state,attempt)
        self.assertEqual((record["exit_code"],record["stop_reason"]),(-9,"eof"))
        self.assertFalse((root/(TOKEN+"-exit.json")).exists())
        self.assertTrue(rt.lease_path(self.slot).exists())
        self.assertNotIn(record["child_pid"],rt.proc_table())
        self.assertNotIn(record["guardian_pid"],rt.proc_table())

    def test_owned_helper_early_exit_never_releases_main(self):
        marker=self._owned_helper_namespace();payload=self.root/"never-run"
        cmd=[str(marker),"--helper","/usr/bin/true","--",sys.executable,"-B","-c",
             "import pathlib,sys;pathlib.Path(sys.argv[1]).touch()",str(payload)]
        # Force the second read-only check to observe the early natural exit
        # if the helper managed to publish readiness before exiting.
        import time
        count=[]
        def recheck():
            count.append(True)
            if len(count)==2:time.sleep(.3)
        with patch.object(rt,"SOURCE_DELIVERY",object()),rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
            result=rt.supervise(cmd,self.slot,fd,gate,task=TASK,created=CREATED,
                                payload_identity=self.receipt,exec_env={b"LC_ALL":b"C"},quiet_child=True,
                                admitted_leases=set(),recheck_payload_identity=recheck)
        self.assertEqual(result,75);self.assertFalse(payload.exists())
        self.assertTrue(rt.lease_path(self.slot).exists())

    def test_owned_helper_recovery_requires_exact_terminal_proof_and_absence(self):
        import resource_owned_helper as helper
        import resource_recovery as recovery
        attempt=self.attempt();self.done(75)
        path=rt.lease_path(self.slot)
        lease=dict(task=TASK,created_at=CREATED,phase="running",supervisor=os.getpid(),
            supervisor_birth="fixture-birth",pgid=os.getpid()+1,leader_birth="main-birth",
            launch_id=attempt["launch_id"],owned_helper_protocol=helper.PROTOCOL)
        rt.write_lease(path,lease)
        helper.prepare(self.state,attempt)
        intent,start,done=helper._files(self.state,attempt)
        record={**helper._intent(self.state,attempt),"guardian_pid":os.getpid()+2,
            "guardian_birth":"guardian-fixture","child_pid":os.getpid()+3,
            "child_birth":"helper-fixture","child_pgid":os.getpid()+3}
        waiting._publish_new(start,record)
        rows={1:(0,1,"init","S")}
        with patch.object(rt,"state",return_value={"tasks":{TASK:self.row}}), \
             patch.object(recovery,"snapshot",return_value=rows), rt.Gate(), \
             patch.object(rt.os,"kill",side_effect=AssertionError("recovery must never signal")):
            self.assertEqual(recovery.inspect(TOKEN)["reason"],"owned_helper_confirmation_pending")
            self.assertEqual(recovery.recover_locked(),[])
            waiting._publish_new(done,{**record,"exit_code":-9,"stop_reason":"eof"})
            extra=helper._armed_file(self.state,attempt)
            waiting._publish_new(extra,record)
            self.assertEqual(recovery.recover_locked(),[])
            extra.unlink()
            bad={**record,"exit_code":-9,"stop_reason":"eof","child_pgid":os.getpid()+4}
            saved=done.read_bytes();done.write_text(json.dumps(bad));done.chmod(0o600)
            self.assertEqual(recovery.recover_locked(),[])
            done.write_bytes(saved)
            rows[record["child_pid"]]=(1,record["child_pgid"],"reused-birth","S")
            self.assertEqual(recovery.recover_locked(),[])
            del rows[record["child_pid"]]
            self.assertEqual(recovery.recover_locked(),[TASK])
            self.assertFalse(path.exists())

    def test_success_saved_before_uncertain_final_cleanup(self):
        def failure():
            self.assertEqual(self.observe(),0)
            raise OSError("fixture cleanup transaction failed")
        self.assertEqual(self.supervise(0,final_check=failure),75)
        self.done(75)
        result=self.status()
        self.assertEqual((result["payload_exit_code"],result["wrapper_result"],result["cleanup_fence"]),
                         (0,{"Failed":75},"FENCE_OBSERVED"))
        self.assertTrue(rt.lease_path(self.slot).exists())
        self.assertFalse(rt.health_live(self.slot))
        self.assertEqual(waiting.read_waiting_for_outcome(self.state,TOKEN)["result"],75)
        with rt.Gate() as gate,patch.object(rt.subprocess,"Popen",side_effect=AssertionError("never replay")):
            with self.assertRaises(rt.Deferred):
                rt.supervise(["/usr/bin/true"],self.slot,0,gate)

    def test_payload_fsync_failure_retains_existing_fence_and_unknown(self):
        original=waiting._sync_dir
        def sync(path):
            # Inject after the exit link is visible, before its directory
            # fsync. The prior pending marker must prevent observed success.
            if (path/(TOKEN+"-exit.json")).exists():raise OSError("fixture fsync failure")
            return original(path)
        with patch.object(waiting,"_sync_dir",side_effect=sync):
            self.assertEqual(self.supervise(0),75)
        self.done(75)
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        self.assertEqual(self.status()["cleanup_fence"],"FENCE_OBSERVED")
        self.assertTrue(rt.lease_path(self.slot).exists())

    def test_missing_exit_and_native_success_are_unknown(self):
        attempt=self.attempt(); self.done()
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        waiting.record_payload_exit(self.state,attempt,123,0)
        self.assertEqual(self.observe(),0)
        waiting.record_payload_exit(self.state,attempt,123,0)
        with self.assertRaises(ValueError):
            waiting.record_payload_exit(self.state,attempt,123,75)
        self.assertEqual(self.observe(),0)

    def test_wrong_identity_corrupt_mode_and_pending_never_report_success(self):
        attempt=self.attempt()
        waiting.record_payload_exit(self.state,attempt,123,0)
        self.done()
        exitfile=self.state/"resource-outcomes"/(TOKEN+"-exit.json")
        raw=exitfile.read_bytes()
        for record in ({**attempt,"child_pid":123,"exit_code":True},
                       {**attempt,"launch_id":"de"*16,"child_pid":123,"exit_code":0},
                       {**attempt,"token":"bb"*16,"child_pid":123,"exit_code":0}):
            with self.subTest(record=record):
                exitfile.write_text(json.dumps(record))
                self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        exitfile.write_bytes(raw);exitfile.chmod(0o644)
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        exitfile.chmod(0o600)
        pending=exitfile.with_name(TOKEN+"-pending.json")
        pending.touch(mode=0o600)
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        pending.unlink()
        self.assertEqual(self.status()["payload_exit_code"],0)
        self.row["created_at"]="2026-12-25T19:01:00+09:00"
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")

    def test_file_fsync_failure_before_exit_publish(self):
        attempt=self.attempt()
        real=waiting.os.fsync
        count=0
        def sync(fd):
            nonlocal count
            count+=1
            if count==3:raise OSError("file fsync failed before exit publish")
            real(fd)
        with patch.object(waiting.os,"fsync",side_effect=sync):
            with self.assertRaises(OSError):
                waiting.record_payload_exit(self.state,attempt,123,0)
        self.done()
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        self.assertFalse((self.state/"resource-outcomes"/(TOKEN+"-exit.json")).exists())

    def test_native_restart_same_id_token_created_at_does_not_bind_old_exit(self):
        attempt=self.attempt()
        waiting.record_payload_exit(self.state,attempt,123,0)
        self.done(75)
        self.assertEqual(self.status()["payload_exit_code"],0)
        self.row["status"]["Done"]["start"]="2026-12-25T19:10:00+09:00"
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        for phase in ("Queued","Stashed","Running","Paused"):
            self.row["status"]={phase:{}}
            self.assertEqual(self.status()["payload_state"],"UNKNOWN")

    def test_large_lease_child_pid_and_strict_json(self):
        attempt=self.attempt()
        waiting.record_payload_exit(self.state,attempt,123,0)
        self.done(75)
        lease=rt.lease_path(self.slot)
        data={"task":TASK,"created_at":CREATED,"launch_id":attempt["launch_id"],
              "supervisor":attempt["owner_pid"],"supervisor_birth":attempt["supervisor_birth"],
              "phase":"unresolved","pgid":123,"fixture_padding":"x"*20000}
        rt.write_lease(lease,data)
        self.assertEqual(self.status()["payload_exit_code"],0)
        rt.write_lease(lease,{**data,"pgid":456})
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        rt.write_lease(lease,data)
        final=self.state/"resource-outcomes"/(TOKEN+"-exit.json")
        raw=final.read_text()
        for corrupt in (raw[:-1]+',"exit_code":75}',raw[:-1]+',"extra":NaN}',
                        raw[:-1]+',"extra":1e999}',"["*2000):
            final.write_text(corrupt)
            self.assertEqual(self.status()["payload_state"],"UNKNOWN")
        final.write_text(raw)
        self.assertEqual(self.status()["payload_exit_code"],0)

    def test_final_launch_recheck_prevents_payload_on_native_change(self):
        marker=self.root/"never-run"
        def verify():raise rt.Deferred("fixture native attempt changed")
        with rt.lock(self.state/("resource-"+self.slot+".lock")) as fd, rt.Gate() as gate:
            with self.assertRaises(rt.Deferred):
                rt.supervise([sys.executable,"-c","open(%r,'w').close()"%str(marker)],
                             self.slot,fd,gate,task=TASK,created=CREATED,
                             payload_identity=self.receipt,verify_payload_identity=verify)
        self.assertFalse(marker.exists())
        self.assertFalse(rt.lease_path(self.slot).exists())
        self.done(75)
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")

    def test_last_health_check_follows_native_recheck(self):
        marker=self.root/"never-run-after-health-change"
        events=[]
        def native():
            events.append("native")
        def config():
            events.append("config")
        def final(*args):
            events.append("health")
            if events.count("health")==2:
                self.assertEqual(events[-3:],["native","config","health"])
                raise rt.Deferred("fixture fence changed during native observation")
        with patch.object(rt,"ensure_current_config",side_effect=config),patch.object(rt,"final_admission",side_effect=final):
            with rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
                with self.assertRaises(rt.Deferred):
                    rt.supervise([sys.executable,"-c","open(%r,'w').close()"%str(marker)],
                                 self.slot,fd,gate,task=TASK,created=CREATED,
                                 payload_identity=self.receipt,verify_payload_identity=native)
        self.assertEqual(events.count("health"),2)
        self.assertFalse(marker.exists())
        self.assertFalse(rt.lease_path(self.slot).exists())
        self.done(75)
        self.assertEqual(self.status()["payload_state"],"UNKNOWN")

    def test_original_leader_birth_sample_precedes_reap_and_pid_reuse(self):
        from unittest.mock import Mock
        child=Mock(pid=123,returncode=0)
        reaped=False
        def poll():
            nonlocal reaped
            reaped=True
            return 0
        child.poll.side_effect=poll
        own=os.getpid()
        def sample():
            return {own:(1,own,"fixture-supervisor","R"),
                    child.pid:(1,child.pid,"reused" if reaped else "original","R")}
        with patch.object(rt,"proc_table",side_effect=sample),patch.object(rt.subprocess,"Popen",return_value=child),patch.object(rt,"cleanup_owned",return_value=False),patch.object(rt.time,"sleep",return_value=None),patch.object(rt.time,"monotonic",side_effect=iter(range(1000))):
            with rt.lock(self.state/("resource-"+self.slot+".lock")) as fd,rt.Gate() as gate:
                self.assertEqual(rt.supervise(["/usr/bin/true"],self.slot,fd,gate,task=TASK,
                                             created=CREATED,payload_identity=self.receipt),75)
        self.done(75)
        lease=json.loads(rt.lease_path(self.slot).read_text())
        self.assertEqual(lease["leader_birth"],"original")
        self.assertEqual(lease["remaining"][str(child.pid)],"original")
        self.assertEqual(self.status()["payload_exit_code"],0)
        child.send_signal.assert_not_called()

    def test_cleanup_poll_records_direct_child_once(self):
        # A real self-terminating direct child and the existing bounded cleanup
        # path: raw negative signal status is evidence, not wrapper success.
        seen=[]
        child=subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"],start_new_session=True)
        try:
            self.assertTrue(rt.cleanup_owned(child,{},set(),on_reap=seen.append))
            self.assertTrue(seen)
            self.assertTrue(all(code==child.returncode for code in seen))
            self.assertLess(child.returncode,0)
        finally:
            if child.poll() is None:child.kill();child.wait(timeout=3)

class ParallelFenceObservation(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.state=Path(temp.name);self.token="bd"*16;self.task="19"
        original_state=rt.S
        self.bin=self.state/"bin";self.bin.mkdir(mode=0o700)
        stack=contextlib.ExitStack();self.addCleanup(stack.close)
        stack.enter_context(patch.multiple(rt,S=self.state,B=self.bin,SOURCE_DELIVERY=object()))
        self.assertEqual(rt.S.resolve(),self.state.resolve())
        self.assertNotEqual(rt.S.resolve(),original_state.resolve())
        self.created=CREATED
        self.row={"id":int(self.task),"created_at":self.created,"group":"opportunistic",
                  "_protected_delivery":self.token,"_protected_route":"parallel",
                  "_protected_info":("parallel",self.token,128,15.0),
                  "status":{"Running":{"enqueued_at":CREATED,"start":CREATED}}}
        self.receipt=waiting.identity(self.task,self.row,"parallel",self.token)
        waiting.mark(self.receipt,"launch-boundary",None)
        attempt=waiting.begin_outcome(self.state,self.receipt,"synthetic-owner-birth",slot="extra",
                    task=self.task,created=CREATED,protected_parallel=True)
        waiting.record_payload_exit(self.state,attempt,os.getpid()+10,0)
        waiting.mark(self.receipt,"terminal",None,result=0)
        self.row["status"]={"Done":{"enqueued_at":CREATED,"start":CREATED,"end":CREATED,"result":"Success"}}
        self.lease=self.state/"resource-extra-lease.json"
        self.emergency=self.state/"resource-extra-emergency.json"
    def status(self,other_native=False):
        tasks={self.task:self.row}
        if other_native:
            tasks["20"]={"id":20,"created_at":CREATED,"group":"opportunistic",
                         "status":{"Running":{"enqueued_at":CREATED,"start":CREATED}},
                         "command":shlex.join([str(self.bin/"resource-parallel"),"--token","ef"*16,"--","/usr/bin/true"])}
        return runpy.run_path(str(Path(__file__).with_name("resource-status")))["payload_observation"](
            {"tasks":tasks},self.task)

    def other(self):
        return {"task":"20","created_at":CREATED,"phase":"running","supervisor":101,
                "supervisor_birth":"other-owner","pgid":102,"leader_birth":"other-child",
                "health_protocol":1,"time":1.0}

    def test_distinct_valid_extra_lease_not_attributed_to_old_child(self):
        rt.write_lease(self.lease,self.other())
        status=self.status(other_native=True)
        self.assertEqual((status["payload_state"],status["payload_exit_code"],status["cleanup_fence"]),
                         ("EXIT_OBSERVED",0,"NO_FENCE_OBSERVED"))
        unknown=self.status()
        self.assertEqual((unknown["payload_state"],unknown["cleanup_fence"]),("UNKNOWN","UNKNOWN"))

    def test_unknown_extra_identity_does_not_infer_clean_or_exit(self):
        for malformed in ({},{"task":"garbage","created_at":"garbage"},
                          {"task":"20","created_at":CREATED},
                          {**self.other(),"supervisor_birth":""},{**self.other(),"health_protocol":True},
                          {**self.other(),"time":10**400}):
            rt.write_lease(self.lease,malformed)
            status=self.status()
            self.assertEqual((status["payload_state"],status["cleanup_fence"]),("UNKNOWN","UNKNOWN"))

    def test_malformed_or_disappeared_emergency_cleanup_unknown_independent_exit(self):
        rt.write_lease(self.emergency,{})
        status=self.status()
        self.assertEqual((status["payload_state"],status["cleanup_fence"]),("EXIT_OBSERVED","UNKNOWN"))
        original=waiting._read
        def disappear(path,*a,**kw):
            if path==self.emergency:
                path.unlink()
                raise FileNotFoundError
            return original(path,*a,**kw)
        with patch.object(waiting,"_read",side_effect=disappear):
            status=self.status()
        self.assertEqual((status["payload_state"],status["cleanup_fence"]),("EXIT_OBSERVED","UNKNOWN"))
