"""Composition of #75 overflow authority and #80 parked observations."""
import json
import shlex
import signal
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import resource_admission as ad
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt
import test_dispatch_preflight as preflight
import test_registration_recovery as registration
import test_intake_snapshot_scale as scale


class OverflowDiagnostics(unittest.TestCase):
    fixture_setup=registration.RecoveryTests.setUp
    setUp=preflight.DispatchPreflight.setUp
    put=registration.RecoveryTests.put
    fresh_transport=registration.RecoveryTests.fresh_transport
    seed=scale.ScaleTests.seed
    registry_bytes=preflight.DispatchPreflight.registry_bytes
    service=preflight.DispatchPreflight.service
    absent_release=preflight.DispatchPreflight.absent_release
    capacity_fixture=preflight.DispatchPreflight.capacity_fixture
    interrupt_first_dispatch=preflight.DispatchPreflight.interrupt_first_dispatch
    submit_capacity=preflight.DispatchPreflight.submit_capacity
    historical_capacity_overflow=preflight.DispatchPreflight.historical_capacity_overflow

    def test_optional_wall_clock_failure_or_absent_evidence_does_not_change_result(self):
        controller=self.state/'resource-park-controller.lock'
        def clock_failure():
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
            with self.assertRaises(rt.LockBusy):
                with rt.lock(controller):pass
            raise OSError('optional clock unavailable')
        for available in (False,True):
            with self.subTest(available=available):
                def core(_controller,deadline,report,decisions):
                    if available:
                        decisions.live={'7':'f'*64};decisions.events={'7':('GROUP_RESERVED',1.)}
                    return '7' if available else None
                clock=(SimpleNamespace(monotonic=time.monotonic,time=clock_failure) if available
                       else SimpleNamespace(monotonic=time.monotonic))
                with patch.object(park,'time',clock),patch.object(park,'_tick_locked',side_effect=core), \
                     patch.object(dispatch.ParkedDecisions,'publish') as publish:
                    self.assertEqual(park.tick(),'7' if available else None)
                    publish.assert_not_called()
                with rt.lock(controller):pass

    def test_optional_monotonic_failure_after_authority_does_not_change_result(self):
        controller=self.state/'resource-park-controller.lock';calls=[]
        def clock_failure():
            self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
            with rt.lock(controller),rt.Gate(wait=1):pass
            calls.append(True)
            raise OSError('optional clock unavailable')
        def core(_controller,deadline,report,decisions):
            decisions.live={'7':'f'*64};decisions.events={'7':('GROUP_RESERVED',1.)}
            return '7'
        with patch.object(park,'_tick_locked',side_effect=core), \
             patch.object(dispatch,'time',SimpleNamespace(monotonic=clock_failure)), \
             patch.object(rt,'write_lease') as writer:
            self.assertEqual(park.tick(),'7');writer.assert_not_called()
        self.assertEqual(calls,[True]);self.assertFalse((self.state/dispatch.PARK_DECISION_LOCK).exists())

    def test_ordinary_recovery_without_evaluation_never_refreshes_prior_observation(self):
        with patch.object(dispatch,'_decision_generation',return_value='a'*64):
            ident,token=self.capacity_fixture(3)
            self.interrupt_first_dispatch(ident,token)
            peer='1001';row=self.queue['tasks'][peer];records=park.read()
            old=dispatch.ParkedDecisions();old.bind(records);previous=time.time()-10
            with patch.object(dispatch.time,'time',return_value=previous):old.note(peer,records[peer],row,'DISK_RESERVE')
            old.publish(None,time.monotonic()+8,previous+1)
            path=self.state/dispatch.PARK_DECISION_FILE;before=path.read_bytes()
            real=rt.write_lease
            def checked_write(destination,data):
                self.assertNotEqual(destination,path,'phase-only repair must not rewrite observation')
                return real(destination,data)
            with patch.object(rt,'write_lease',side_effect=checked_write):
                self.assertEqual(self.service(),('','DISPATCH WAIT pre-release-intent-recovered'))
                # Direct optional publication is a no-op without an actual
                # per-job observation, even when a prior sidecar exists.
                empty=dispatch.ParkedDecisions();empty.bind(park.read())
                empty.publish(None,time.monotonic()+8,time.time())
            self.assertEqual(path.read_bytes(),before);self.assertEqual(self.enqueued,[])
            self.absent_release(token);self.assertEqual(park.read()[ident]['phase'],'parked')
            evidence=dispatch.read_parked_decisions()
            self.assertEqual(dispatch.parked_reason(evidence,peer,records[peer],row,time.time()),('DISK_RESERVE','DISK_RESERVE',previous))

    def test_overflow_proof_and_phase_recovery_never_publish_then_group_reservation_observed(self):
        # Synthetic transport is marked installed, but has no immutable
        # package directory; substitute only that advisory generation ID.
        # Native rows, all 33 custody witnesses, registry, scheduling, gate,
        # diagnostic file/lock and reason generation otherwise stay real.
        with patch.object(dispatch,'_decision_generation',return_value='a'*64):
            ident,token=self.historical_capacity_overflow()
            path=self.state/dispatch.PARK_DECISION_FILE
            self.assertFalse(path.exists())
            peer='1001';row=self.queue['tasks'][peer]
            row['status']={'Stashed':{'enqueue_at':'future'}}
            registry=self.registry_bytes();index=self.index.read_bytes();native=json.dumps(self.queue,sort_keys=True)
            self.assertEqual(self.service(),('','DISPATCH WAIT authority-hold'))
            self.assertFalse(path.exists());self.assertFalse((self.state/dispatch.PARK_DECISION_LOCK).exists())
            self.assertEqual((self.registry_bytes(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)),(registry,index,native))
            row['status']={'Stashed':{'enqueue_at':None}}

            # Previously valid advisory peer evidence is not changed by the
            # phase-only overflow repair (no candidate has been evaluated).
            old=dispatch.ParkedDecisions();records=park.read();old.bind(records)
            previous=time.time()-10
            with patch.object(dispatch.time,'time',return_value=previous):old.note(peer,records[peer],row,'DISK_RESERVE')
            old.publish(None,time.monotonic()+8,previous+1)
            before=path.read_bytes();registry=self.registry_bytes(ident);native=json.dumps(self.queue,sort_keys=True)
            with patch.object(park.recovery,'recover_locked',side_effect=AssertionError('overflow cannot recover unrelated leases')):
                self.assertEqual(self.service(),('','DISPATCH WAIT pre-release-intent-recovered'))
            self.assertEqual(path.read_bytes(),before)
            self.assertEqual(park.read()[ident]['phase'],'parked');self.absent_release(token)
            self.assertEqual(self.enqueued,[])
            self.assertEqual((self.registry_bytes(ident),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)),(registry,index,native))

            # Fresh proof failure on the post-recovery 33-parked drain also
            # cannot refresh/prune the sidecar or change registry state.
            row['status']={'Stashed':{'enqueue_at':'future'}};registry=self.registry_bytes()
            self.assertEqual(self.service(),('','DISPATCH HOLD authority'))
            self.assertEqual(path.read_bytes(),before);self.assertEqual(self.registry_bytes(),registry)
            row['status']={'Stashed':{'enqueue_at':None}}
            # A real separately queued, unparked unit wrapper reserves the
            # group under the existing pending_groups fast path. No admission
            # sample or new stash is fabricated for the overflow candidates.
            raw_id='9';stamp=row['created_at']
            wire=shlex.join([str(rt.B/'resource-submit'),'v2-run','--class','unit','--token','f'*32,
                             '--disk-mib','512','--min-free-gib','15',*rt.config_worker_args(),'--','/bin/true'])
            self.queue['tasks'][raw_id]={**row,'id':9,'command':wire,'original_command':wire,'label':'raw fixture',
                'status':{'Queued':{'enqueued_at':stamp}}}
            registry=self.registry_bytes();native=json.dumps(self.queue,sort_keys=True)
            real=rt.write_lease;writes=[]
            def checked_write(destination,data):
                if destination==path:
                    self.assertIsNone(self.transport._dispatch_custody)
                    self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
                    with rt.lock(self.state/'resource-park-controller.lock'),rt.Gate(wait=1):pass
                    writes.append(destination)
                return real(destination,data)
            with patch.object(rt,'write_lease',side_effect=checked_write), \
                 patch.object(park.recovery,'recover_locked',side_effect=AssertionError('overflow recovery')), \
                 patch.object(ad,'snapshot',side_effect=AssertionError('all groups already reserved')):
                self.assertEqual(self.service(),('','DISPATCH WAIT resource-postpone'))
            self.assertEqual(writes,[path]);self.assertEqual(self.enqueued,[]);self.absent_release(token)
            self.assertEqual((self.registry_bytes(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)),(registry,index,native))
            evidence=dispatch.read_parked_decisions();records=park.read()
            self.assertEqual(set(evidence['jobs']),set(records))
            self.assertEqual(len(evidence['jobs']),33)
            for i,r in records.items():
                code,reason,observed=dispatch.parked_reason(evidence,i,r,self.queue['tasks'][i],time.time())
                self.assertEqual((code,reason),('GROUP_RESERVED','GROUP_RESERVED'))
                self.assertGreater(observed,previous)
            self.assertEqual(self.calls.count('add'),1)

if __name__=='__main__':unittest.main()
