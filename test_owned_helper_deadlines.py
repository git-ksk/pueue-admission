"""Deterministic protocol 2 startup timing. No live state/PIDs or sleeps."""
import contextlib
import stat
import struct
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import resource_owned_helper as helper


NS=1_000_000_000
PHASE=5*NS


class Clock:
    def __init__(self,now=NS):
        self.now=now

    def read(self):
        return self.now


class ScriptedPipe:
    def __init__(self,clock,events):
        self.clock=clock
        self.events=list(events)

    def select(self,readers,writers,errors,wait):
        limit=self.clock.now+round(wait*NS)
        if self.events and self.events[0][0]<=limit:
            self.clock.now=max(self.clock.now,self.events[0][0])
            return [readers[0]],[],[]
        self.clock.now=limit
        return [],[],[]

    def read(self,fd,count):
        at,data=self.events.pop(0)
        if len(data)>count:self.events.insert(0,(at,data[count:]))
        return data[:count]

    def patch(self,stack):
        stack.enter_context(patch.object(helper,"time",SimpleNamespace(monotonic_ns=self.clock.read)))
        stack.enter_context(patch.object(helper,"select",SimpleNamespace(select=self.select)))
        stack.enter_context(patch.object(helper,"os",SimpleNamespace(read=self.read,set_blocking=lambda *_:None)))


def marker(mark,deadline):
    return struct.pack(">cQ",mark,deadline)


class ProtocolTwoDeadlines(unittest.TestCase):
    def assert_phase(self,phase,call,*args):
        with self.assertRaisesRegex(helper.StartupDeadline,"^"+helper.COOPERATIVE_PHASES[phase]+"$") as raised:
            call(*args)
        self.assertEqual(raised.exception.phase,phase)

    def wait_ready(self,events,readback,preflight=6*NS,total=21*NS,clock=None):
        pipe=ScriptedPipe(clock or Clock(),events)
        with contextlib.ExitStack() as stack:
            pipe.patch(stack)
            return helper._await_cooperative(7,preflight,total,readback)

    def test_distinct_worker_and_proof_budgets(self):
        # W starts worker at 2s, then 4.9s of worker readiness and another
        # 0.4s for proof. The old overlapping outer 5s rejected this.
        events=[(2*NS,marker(b"W",7*NS)),
                (6_900_000_000,marker(b"P",11_900_000_000)),
                (7_300_000_000,b"R"),(7_300_000_000,b"")]
        self.assertEqual(self.wait_ready(events,lambda:"proof"),"proof")

    def test_parent_wait_uses_shared_preflight_upper_bound(self):
        # Parent finishes sending at 2s, guardian finishes decoding at
        # 5.9s. W at 10.8s is within both guardian's own five seconds
        # and the shared ten-second cap, but exceeds sender+5s.
        clock=Clock(2*NS)
        startup=NS;total=startup+4*PHASE
        upper=helper._preflight_upper(startup,total)
        self.assertEqual(upper,11*NS)
        w=10_800_000_000
        events=[(w,marker(b"W",w+PHASE)),(w,marker(b"P",w+PHASE)),(w,b"R"),(w,b"")]
        self.assertEqual(self.wait_ready(events,lambda:1,preflight=upper,total=total,clock=clock),1)

        for delta in (-1,0,1):
            with self.subTest(delta=delta):
                w=upper+delta
                events=[(w,marker(b"W",w+PHASE)),(w,marker(b"P",w+PHASE)),(w,b"R"),(w,b"")]
                if delta<0:
                    self.assertEqual(self.wait_ready(events,lambda:1,preflight=upper,total=total,clock=Clock(2*NS)),1)
                else:
                    with self.assertRaises(helper.StartupDeadline) as raised:
                        self.wait_ready(events,lambda:1,preflight=upper,total=total,clock=Clock(2*NS))
                    self.assertEqual(raised.exception.phase,1)

    def test_actual_parent_launch_binds_wait_to_transfer_start(self):
        clock=Clock()
        pipes=iter(((6,7),(8,9)))
        fake_os=SimpleNamespace(pipe=lambda:next(pipes),close=lambda *_:None,environ={})
        guardian=helper.Guardian(Path("/synthetic-private"),{},helper.COOPERATIVE_PROTOCOL)
        proc=SimpleNamespace(pid=102)
        def send(fd,packet,deadline,phase):
            self.assertEqual((fd,deadline,phase),(7,6*NS,0))
            clock.now=2*NS
        def await_ready(fd,preflight,total,readback):
            self.assertEqual((fd,preflight,total),(8,11*NS,21*NS))
            return {"guardian_pid":102}
        with patch.multiple(helper,time=SimpleNamespace(monotonic_ns=clock.read),os=fake_os,
                            subprocess=SimpleNamespace(Popen=lambda *_,**__:proc,DEVNULL=-3)), \
             patch.object(helper,"_packet",return_value=b"fixture"), \
             patch.object(helper,"_stage_write",side_effect=send), \
             patch.object(helper,"_await_cooperative",side_effect=await_ready):
            self.assertEqual(guardian.launch([],{},"fixture",set(),lambda:None),{"guardian_pid":102})

    def test_boundaries_on_all_parent_read_phases(self):
        for delta in (-1,0,1):
            with self.subTest(phase="preflight",delta=delta):
                w=6*NS+delta
                events=[(w,marker(b"W",w+PHASE)),(w,marker(b"P",w+PHASE)),(w,b"R"),(w,b"")]
                if delta<0:self.assertEqual(self.wait_ready(events,lambda:1),1)
                else:self.assert_phase(1,self.wait_ready,events,lambda:1)
            with self.subTest(phase="worker",delta=delta):
                p=7*NS+delta
                events=[(2*NS,marker(b"W",7*NS)),(p,marker(b"P",p+PHASE)),(p,b"R"),(p,b"")]
                if delta<0:self.assertEqual(self.wait_ready(events,lambda:1),1)
                else:self.assert_phase(2,self.wait_ready,events,lambda:1)
            with self.subTest(phase="proof",delta=delta):
                r=8*NS+delta
                events=[(2*NS,marker(b"W",7*NS)),(3*NS,marker(b"P",8*NS)),(r,b"R"),(r,b"")]
                if delta<0:self.assertEqual(self.wait_ready(events,lambda:1),1)
                else:self.assert_phase(3,self.wait_ready,events,lambda:1)

    def test_total_cap_and_readback_deadline(self):
        total=9*NS
        events=[(2*NS,marker(b"W",7*NS)),(5*NS,marker(b"P",total)),(8*NS,b"R"),(8*NS,b"")]
        for delta in (-1,0,1):
            with self.subTest(delta=delta):
                clock=Clock()
                def readback():
                    clock.now=total+delta
                    return 1
                if delta<0:self.assertEqual(self.wait_ready(events,readback,total=total,clock=clock),1)
                else:
                    with self.assertRaisesRegex(helper.StartupDeadline,"durable-proof-timeout"):
                        self.wait_ready(events,readback,total=total,clock=clock)
        with self.assertRaisesRegex(ValueError,"phase unavailable"):
            self.wait_ready([(2*NS,marker(b"W",7*NS)),(5*NS,marker(b"P",total+1))],
                            lambda:self.fail("late proof used"),total=total)

    def test_malformed_missing_duplicate_and_out_of_order_markers(self):
        w=(2*NS,marker(b"W",7*NS));p=(3*NS,marker(b"P",8*NS))
        for events in ([(2*NS,marker(b"P",7*NS))],[w,w],[w,(3*NS,b"P"),(3*NS,b"")],
                       [w,p,(4*NS,b"RR"),(4*NS,b"")],
                       [(2*NS,marker(b"W",7*NS+1))],[w,p,(4*NS,b"R")]):
            with self.subTest(events=events), self.assertRaises(ValueError):
                self.wait_ready(events,lambda:self.fail("malformed proof used"))
        self.assert_phase(2,self.wait_ready,[w],lambda:self.fail("missing proof used"))

    def test_transfer_write_must_finish_strictly_before_deadline(self):
        for delta in (-1,0,1):
            clock=Clock()
            def write(fd,data):
                clock.now=6*NS+delta
                return len(data)
            env=SimpleNamespace(write=write,set_blocking=lambda *_:None)
            selector=SimpleNamespace(select=lambda read,write,error,wait:([],write,[]))
            with self.subTest(delta=delta), patch.object(helper,"time",SimpleNamespace(monotonic_ns=clock.read)), \
                 patch.object(helper,"os",env),patch.object(helper,"select",selector):
                if delta<0:helper._stage_write(8,b"test",6*NS,0)
                else:self.assert_phase(0,helper._stage_write,8,b"test",6*NS,0)

    def test_worker_exact_report_requires_eof_before_deadline(self):
        report=struct.pack(">I",10001)
        for delta in (-1,0,1):
            pipe=ScriptedPipe(Clock(),[(2*NS,report),(6*NS+delta,b"")])
            with self.subTest(delta=delta),contextlib.ExitStack() as stack:
                pipe.patch(stack)
                if delta<0:self.assertEqual(helper._cooperative_report(7,6*NS,8),report)
                else:self.assert_phase(2,helper._cooperative_report,7,6*NS,8)
        pipe=ScriptedPipe(Clock(),[(2*NS,report),(3*NS,b"x")])
        with contextlib.ExitStack() as stack:
            pipe.patch(stack)
            with self.assertRaisesRegex(ValueError,"conflicting"):
                helper._cooperative_report(7,6*NS,8)

    def test_shutdown_observed_before_report_returns_without_waiting(self):
        clock=Clock()
        env=SimpleNamespace(set_blocking=lambda *_:None,
                            read=lambda *_:self.fail("read after parent EOF"))
        selector=SimpleNamespace(select=lambda *_:([7,8],[],[]))
        with patch.object(helper,"time",SimpleNamespace(monotonic_ns=clock.read)), \
             patch.object(helper,"os",env),patch.object(helper,"select",selector):
            with self.assertRaisesRegex(ValueError,"control closed"):
                helper._cooperative_report(7,6*NS,8)
        self.assertEqual(clock.now,NS)

    def guardian(self,*,preflight=0,worker=0,start=0,arm=0,control_at_arm=False,decode_at=2*NS):
        # Drive actual guardian_main through synchronous, owned fixture
        # collaborators. No real process, signal, filesystem or clock ticks.
        clock=Clock(decode_at);attempt=dict(owner_pid=101,supervisor_birth="parent",
                                       token="test",launch_id="intent",task=1,created_at="fixture")
        state=Path("/synthetic-private");fds=iter(((30,31),(32,33),(34,35)))
        base=dict(protocol=2,attempt=attempt,deployment={})
        lease=dict(phase="starting",launch_id="intent",task=1,created_at="fixture",
                   supervisor=101,supervisor_birth="parent",owned_helper_protocol=2,health_protocol=1)
        rows={101:(1,101,"parent","S"),102:(101,102,"guardian","S"),
              103:(102,103,"launcher","S"),104:(103,104,"worker","S")}
        launched=[];published=[];sent=[];closed=[];stopped=[];spawned=[]
        devnull=helper.subprocess.DEVNULL
        child=SimpleNamespace(pid=103,poll=lambda:0 if b"R" in sent else None)
        def finalize(*_):
            clock.now+=preflight
            return rows
        def spawn(*args,**kwargs):
            spawned.append((args,kwargs))
            launched.append(child)
            return child
        def report(fd,deadline,control):
            clock.now+=worker
            helper._remaining(deadline,2)
            return struct.pack(">I",104)
        def publish(path,record):
            published.append(path.name)
            clock.now+=start if path.name=="start" else arm if path.name=="armed" else 0
        def emit(fd,data,deadline,phase,**_):
            helper._remaining(deadline,phase)
            sent.append(data if len(data)==1 else data[:1])
        def readable(read,write,exc,wait):
            return ([6] if control_at_arm and "armed" in published else [],[],[])
        fake_wait=SimpleNamespace(_read=lambda p,*_:lease if p.name=="lease" else base,
                                  _exists=lambda _:False,_publish_new=publish,LEASE_LIMIT=4096)
        fake_rt=SimpleNamespace(S=state,CONFIG=SimpleNamespace(identity_digest="fixture"),
                                lease_path=lambda _:Path("lease"),health_live=lambda _:True,
                                ensure_current_config=lambda:None,launch_serial=lambda **_:contextlib.nullcontext(),
                                final_admission=finalize,proc_table=lambda:rows)
        fake_os=SimpleNamespace(fstat=lambda _:SimpleNamespace(st_mode=stat.S_IFIFO),
                                getpid=lambda:102,getppid=lambda:101,pipe=lambda:next(fds),
                                close=closed.append,fsencode=lambda x:x.encode())
        with patch.dict(sys.modules,resource_runtime=fake_rt,resource_waiting=fake_wait), \
             patch.multiple(helper,time=SimpleNamespace(monotonic_ns=clock.read),os=fake_os,
                            select=SimpleNamespace(select=readable),subprocess=SimpleNamespace(Popen=spawn,DEVNULL=devnull),
                            signal=SimpleNamespace(signal=lambda *_:None,SIGTERM=1,SIGINT=2,SIGHUP=3)), \
             patch.object(helper,"_read_packet",return_value=(state,attempt,[b"fixture"],{},"fixture",set(),NS)), \
             patch.object(helper,"_intent",return_value=base.copy()), \
             patch.object(helper,"_files",return_value=tuple(map(Path,("intent","start","done")))), \
             patch.object(helper,"_armed_file",return_value=Path("armed")), \
             patch.object(helper,"_cooperative_report",side_effect=report), \
             patch.object(helper,"_stage_write",side_effect=emit), \
             patch.object(helper,"_terminate",side_effect=stopped.append):
            rc=helper.guardian_main(6,7,helper.COOPERATIVE_PROTOCOL)
        for args,kwargs in spawned:
            self.assertEqual(args,([b"fixture"],))
            self.assertEqual(kwargs,{
                "env":dict(zip(helper.COOPERATIVE_FDS,(b"30",b"33",b"34"))),
                "start_new_session":True,"stdin":devnull,"stdout":devnull,
                "stderr":devnull,"pass_fds":(30,33,34),
            })
        self.assertTrue(all(item is child for item in stopped))
        self.assertEqual(len(stopped),bool(launched and rc))
        self.assertIn(6,closed);self.assertIn(7,closed)
        if launched:self.assertIn(31,closed)
        return rc,sent,published,launched

    def test_guardian_preflight_and_worker_deadlines(self):
        for delta in (-1,0,1):
            with self.subTest(phase="preflight",delta=delta):
                rc,sent,published,launched=self.guardian(preflight=PHASE+delta)
                self.assertEqual(rc,0 if delta<0 else 90)
                self.assertEqual(len(launched),int(delta<0))
                self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [])
            with self.subTest(phase="worker",delta=delta):
                rc,sent,published,launched=self.guardian(worker=PHASE+delta)
                self.assertEqual(rc,0 if delta<0 else 91)
                self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [b"W"])
                if delta>=0:self.assertEqual(published,[])

    def test_guardian_own_preflight_cannot_borrow_unused_transfer_time(self):
        # A slow-but-valid packet decode leaves a full local phase, and
        # an early decode cannot borrow the unused transfer budget.
        for decode_at in (2*NS,6*NS-1):
            for delta in (-1,0,1):
                with self.subTest(decode_at=decode_at,delta=delta):
                    rc,sent,published,launched=self.guardian(decode_at=decode_at,preflight=PHASE+delta)
                    self.assertEqual(rc,0 if delta<0 else 90)
                    self.assertEqual(len(launched),int(delta<0))
                    self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [])
                    if delta>=0:self.assertEqual(published,[])

    def test_guardian_preflight_shared_cap_even_after_scheduling_delay(self):
        # Model a pause after packet validation but before phase setup.
        # A local five seconds must still not overrun the shared cap.
        decode_at=6*NS+100_000_000
        for delta in (-1,0,1):
            with self.subTest(delta=delta):
                rc,sent,published,launched=self.guardian(
                    decode_at=decode_at,preflight=11*NS-decode_at+delta)
                self.assertEqual(rc,0 if delta<0 else 90)
                self.assertEqual(len(launched),int(delta<0))
                self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [])

    def test_after_persistence_deadline_no_ack_or_ready(self):
        for delta in (-1,0,1):
            with self.subTest(record="start",delta=delta):
                rc,sent,published,_=self.guardian(start=PHASE+delta)
                self.assertEqual(rc,0 if delta<0 else 92)
                self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [b"W",b"P"])
                self.assertEqual(published,["start","armed","done"] if delta<0 else ["start"])
            with self.subTest(record="arm",delta=delta):
                rc,sent,published,_=self.guardian(arm=PHASE+delta)
                self.assertEqual(rc,0 if delta<0 else 92)
                self.assertEqual(sent,[b"W",b"P",b"A",b"R"] if delta<0 else [b"W",b"P",b"A"])
                self.assertEqual(published,["start","armed","done"] if delta<0 else ["start","armed"])
        rc,sent,published,_=self.guardian(control_at_arm=True)
        self.assertNotEqual(rc,0)
        self.assertEqual(sent,[b"W",b"P",b"A"])
        self.assertEqual(published,["start","armed"])
