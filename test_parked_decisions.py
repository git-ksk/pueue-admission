"""Synthetic dispatch decisions and read-only status; no native daemon or credentials."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import signal
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

import resource_dispatch as d
import resource_admission as ad
import resource_runtime as rt
import resource_park as park


class ParkedDecisionsTest(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve();self.registry=self.root/'resource-parked'
        self.registry.mkdir(mode=0o700)
        for patcher in (patch.object(rt,'S',self.root),patch.object(rt,'SOURCE_DELIVERY',None)):
            patcher.start();self.addCleanup(patcher.stop)
        self.status=runpy.run_path(str(Path(__file__).with_name('resource-status')))
        self.rows={};self.records={};self.when=1766100000.
        for i,path in [('1','/busy-secret'),('2','/free-secret'),('3','/unexamined-secret')]:self.add(i,path)
        self.state={'tasks':self.rows,'groups':{g:{'parallel_tasks':n} for g,n in ad.CAP.items()}}

    def add(self,i,path):
        token=i*32;birth='2026-12-18T00:00:0'+i+'Z'
        argv=[str(rt.B/'resource-submit'),'v2-run','--class','unit','--token',token,'--disk-mib','64','--min-free-gib','10','--parked','v2','--', 'private-secret-argv']
        row={'id':int(i),'status':{'Stashed':{'enqueue_at':None}},'path':path,'group':'unit','created_at':birth,'command':shlex.join(argv)}
        self.rows[i]=row;self.records[i]={'id':i,'version':2,'phase':'parked','authorized':True,'fingerprint':d.fingerprint(row),'token':token,'created':self.when+int(i),'task_created_at':birth,'request_id':'private-request-'+i,'request_hash':'0'*64}
        self.write_registry(i)

    def write_registry(self,i):
        p=self.registry/(i+'.json');p.write_text(json.dumps(self.records[i]));p.chmod(0o600)

    def batch(self):
        result=d.ParkedDecisions();result.bind(self.records);return result

    def note(self,batch,i,reason,when):
        with patch.object(d.time,'time',return_value=when):batch.note(i,self.records[i],self.rows[i],reason)

    def publish(self,batch,when,selected=None):batch.publish(selected,time.monotonic()+8,when)

    def view(self,when):
        return {j['id']:j for j in self.status['observe'](self.state,when)['jobs']}

    def test_backfill_exact_evaluation_no_reason_for_unexamined_and_change(self):
        batch=self.batch();calls=[]
        def evaluate(kind,disk,floor,path,active,sample):
            calls.append(path)
            if path==self.rows['1']['path']:raise ad.RetryAdmission('repository/worktree or working directory conflict')
        with patch.object(d.ad,'evaluate',side_effect=evaluate),patch.object(d.time,'time',return_value=self.when+5):
            self.assertEqual(d.choose(self.state,self.records,[],(40,1,(1,1)),decisions=batch),'2')
        self.assertEqual(calls,[self.rows['1']['path'],self.rows['2']['path']])
        self.publish(batch,self.when+6,selected='2')
        with patch.object(ad,'evaluate',side_effect=AssertionError('status must not re-evaluate')):
            view=self.view(self.when+7)
        self.assertEqual((view['1']['reason_code'],view['1']['reason_observed_at']),('REPOSITORY_CONFLICT',self.when+5))
        for i in ('2','3'):self.assertEqual(view[i]['reason_code'],'ADMISSION_NOT_YET_OBSERVED')
        self.assertEqual(view['1']['blocking_job_ids'],[]);self.assertIsNone(view['1']['estimated_start'])
        encoded=(self.root/d.PARK_DECISION_FILE).read_text()
        for private in ('private-secret','/busy-secret','private-request',self.records['1']['token'],self.records['1']['fingerprint']):self.assertNotIn(private,encoded)
        self.assertEqual((self.root/d.PARK_DECISION_FILE).stat().st_mode&0o777,0o600)
        batch=self.batch()
        with patch.object(ad,'evaluate',side_effect=ad.RetryAdmission('projected disk reserve insufficient')),patch.object(d.time,'time',return_value=self.when+10):
            self.assertIsNone(d.choose(self.state,self.records,[],(1,1,(1,1)),decisions=batch))
        self.publish(batch,self.when+11)
        self.assertEqual(self.view(self.when+12)['1']['reason_code'],'DISK_RESERVE')

    def test_direct_all_groups_reserved_and_unknown_without_private_exception(self):
        observation=SimpleNamespace(state=self.state,fingerprint=d.fingerprint);batch=self.batch();reports=[]
        with patch.object(park,'pending_groups',return_value={'unit'}),patch.object(ad,'evaluate') as evaluate,patch.object(ad,'snapshot') as sample,patch.object(d.time,'time',return_value=self.when+5):
            self.assertIsNone(park._choose_protected(observation,self.records,reports.append,decisions=batch))
            evaluate.assert_not_called();sample.assert_not_called()
        self.assertEqual(reports,['resource-postpone']);self.publish(batch,self.when+6)
        self.assertEqual({r['reason_code'] for r in self.view(self.when+7).values()},{'GROUP_RESERVED'})
        batch=self.batch()
        with patch.object(ad,'evaluate',side_effect=ad.RetryAdmission('unknown private exception')),patch.object(d.time,'time',return_value=self.when+10):
            self.assertIsNone(d.choose(self.state,self.records,[],(40,1,(1,1)),decisions=batch))
        self.publish(batch,self.when+11)
        self.assertEqual(self.view(self.when+12)['1']['reason_code'],'PARKED_OBSERVATION_UNAVAILABLE')
        self.assertNotIn('unknown private exception',(self.root/d.PARK_DECISION_FILE).read_text())

    def test_age_retained_for_skipped_stopped_future_and_late_writer(self):
        batch=self.batch();self.note(batch,'1','EXCLUSIVE_WORKLOAD',self.when+1);self.publish(batch,self.when+2)
        delayed=self.batch();self.note(delayed,'1','DISK_RESERVE',self.when+3)
        newer=self.batch();self.note(newer,'2','GROUP_RESERVED',self.when+4);self.publish(newer,self.when+5)
        self.publish(delayed,self.when+3.5)
        view=self.view(self.when+90.9)
        self.assertEqual((view['1']['reason_code'],view['1']['reason_observed_at']),('EXCLUSIVE_WORKLOAD',self.when+1))
        view=self.view(self.when+91.1)
        self.assertEqual((view['1']['reason_code'],view['1']['last_observed_reason']),('STALE_PARKED_OBSERVATION','EXCLUSIVE_WORKLOAD'))
        self.assertEqual(self.view(self.when)['1']['reason_code'],'PARKED_OBSERVATION_UNAVAILABLE')
        fresh=self.batch();self.note(fresh,'1',None,self.when+92);self.publish(fresh,self.when+93)
        self.assertEqual(self.view(self.when+94)['1']['reason_code'],'ADMISSION_NOT_YET_OBSERVED')

    def test_release_reuse_generation_and_corrupt_evidence(self):
        batch=self.batch();self.note(batch,'1','DISK_RESERVE',self.when+1);self.publish(batch,self.when+2)
        saved=self.records['1'].copy();self.records['1']['phase']='dispatched';self.write_registry('1')
        self.assertEqual(self.view(self.when+3)['1']['state'],'MANUAL_OR_UNVERIFIED_STASH')
        self.records['1']=saved;self.write_registry('1')
        self.rows['1']['created_at']='2026-12-18T01:00:01Z'
        self.records['1']['task_created_at']=self.rows['1']['created_at'];self.records['1']['fingerprint']=d.fingerprint(self.rows['1']);self.write_registry('1')
        self.assertEqual(self.view(self.when+3)['1']['reason_code'],'ADMISSION_NOT_YET_OBSERVED')
        with patch.object(d,'_decision_generation',return_value='f'*64):
            self.assertEqual(self.view(self.when+3)['1']['reason_code'],'ADMISSION_NOT_YET_OBSERVED')
        batch=self.batch();self.note(batch,'1','GROUP_RESERVED',self.when+5);self.publish(batch,self.when+6)
        path=self.root/d.PARK_DECISION_FILE;good=path.read_bytes()
        for raw in (b'{"private":"unknown corruption"}',b' '* (d.PARK_DECISION_BYTES+1),good.replace(b'"schema": 1',b'"schema": 1,"schema": 1')):
            path.write_bytes(raw)
            self.assertEqual(self.view(self.when+7)['1']['reason_code'],'PARKED_OBSERVATION_UNAVAILABLE')
        path.write_bytes(good);path.chmod(0o644)
        self.assertEqual(self.view(self.when+7)['1']['reason_code'],'PARKED_OBSERVATION_UNAVAILABLE')
        path.unlink();self.assertEqual(self.view(self.when+7)['1']['reason_code'],'ADMISSION_NOT_YET_OBSERVED')

    def test_post_tick_optional_writer_failure_no_authority_lock_or_retry_and_slack(self):
        old=self.batch();self.note(old,'1','DISK_RESERVE',self.when+1);self.publish(old,self.when+2)
        path=self.root/d.PARK_DECISION_FILE;before=path.read_bytes();lock_state=[]
        lock=rt.lock
        @contextlib.contextmanager
        def track(path):
            with lock(path) as fd:
                lock_state.append(path.name)
                try:yield fd
                finally:lock_state.pop()
        def core(controller,deadline,report,decisions):
            self.assertIn('resource-park-controller.lock',lock_state)
            self.assertGreater(signal.getitimer(signal.ITIMER_REAL)[0],0)
            decisions.bind(self.records);self.note(decisions,'1','GROUP_RESERVED',self.when+3);return '2'
        def failed_write(path,data):
            self.assertEqual(lock_state,[d.PARK_DECISION_LOCK]);self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
            raise OSError('private I/O fixture')
        with patch.object(park,'_tick_locked',side_effect=core) as invoke,patch.object(rt,'lock',side_effect=track),patch.object(rt,'write_lease',side_effect=failed_write) as writer:
            self.assertEqual(park.tick(),'2');invoke.assert_called_once();writer.assert_called_once()
        self.assertEqual(path.read_bytes(),before)
        batch=self.batch();self.note(batch,'1','GROUP_RESERVED',self.when+3)
        with patch.object(rt,'write_lease') as writer:
            batch.publish(None,time.monotonic()+.1,self.when+4);writer.assert_not_called()
            with patch.object(rt,'lock',side_effect=rt.LockBusy('fixture')):
                self.publish(batch,self.when+4);writer.assert_not_called()
        with patch.object(park,'_tick_locked',side_effect=park.TickExpired('authority deadline')),patch.object(d.ParkedDecisions,'publish') as publish:
            with self.assertRaises(park.TickExpired):park.tick()
            publish.assert_not_called()

    def test_legacy_dispatch_rechecks_existing_candidate_and_enqueues_once(self):
        batch=self.batch();evaluated=[];writes=[];reports=[]
        def evaluate(kind,disk,floor,path,active,sample):
            evaluated.append(path)
            if path==self.rows['1']['path']:raise ad.RetryAdmission('exclusive or unclassified workload active')
        with patch.object(park,'reconciled_snapshot',return_value=self.state) as native,patch.object(park,'pending_groups',return_value=set()),patch.object(ad,'active_jobs',return_value=[]),patch.object(ad,'snapshot',return_value=(40,1,(1,1))),patch.object(ad,'evaluate',side_effect=evaluate),patch.object(park,'save',side_effect=lambda i,r:writes.append((i,r['phase']))),patch.object(park.subprocess,'run') as enqueue,patch.object(rt,'ensure_current_config'),patch.object(d.time,'time',return_value=self.when+5):
            self.assertEqual(park._legacy_dispatch_tick(None,self.records,reports.append,decisions=batch),'2')
        self.assertEqual(native.call_count,2)
        self.assertEqual(evaluated,[self.rows['1']['path'],self.rows['2']['path']]*2)
        self.assertEqual(writes,[('2','dispatching'),('2','dispatched')]);enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.args[0][-2:],['enqueue','2'])
        self.publish(batch,self.when+6,selected='2')
        self.assertEqual(self.view(self.when+7)['1']['reason_code'],'EXCLUSIVE_WORKLOAD')

    def test_legacy_dynamic_state_ignores_stale_canonical_registry(self):
        decoy=self.root/'unrelated-registry';decoy.mkdir(mode=0o700)
        for i in self.records:
            q=decoy/(i+'.json');q.write_text(json.dumps({**self.records[i],'phase':'dispatched'}));q.chmod(0o600)
        seen=[];actual=self.status['record']
        def read(path):seen.append(path);return actual(path)
        with patch.object(park,'ROOT',decoy):
            data=self.status['observe'](self.state,self.when+2,read=read)
        self.assertEqual({r['state'] for r in data['jobs']},{'PARKED'})
        self.assertTrue(all(self.registry/(i+'.json') in seen for i in self.records))
        self.assertFalse(any(p.is_relative_to(decoy) for p in seen))

    def test_active_registry_requires_authenticated_shadow_and_ignores_old_decoy(self):
        shadow=self.root/'shadow';shadow.mkdir(mode=0o700)
        for i in self.records:
            q=shadow/(i+'.json');q.write_text(json.dumps(self.records[i]));q.chmod(0o600)
            self.records[i]['phase']='dispatched';self.write_registry(i)
        transport=SimpleNamespace(_history_invocation=True)
        history=SimpleNamespace(transport=transport,registry=shadow,read_root=Mock(return_value=(object(),{})))
        transport.history_runtime=history
        seen=[];actual=self.status['record']
        def read(path):seen.append(path);return actual(path)
        with patch.object(rt,'SOURCE_DELIVERY',transport),patch.object(park,'ROOT',shadow):
            data=self.status['observe'](self.state,self.when+2,read=read,digest=ad.command_digest)
        history.read_root.assert_called_once_with()
        self.assertEqual({r['state'] for r in data['jobs']},{'PARKED'})
        self.assertTrue(all(shadow/(i+'.json') in seen for i in self.records))
        self.assertFalse(any(p.is_relative_to(self.registry) for p in seen))

    def test_active_registry_missing_mismatch_corruption_and_drift_never_read_records(self):
        shadow=self.root/'shadow';shadow.mkdir(mode=0o700)
        transport=SimpleNamespace(_history_invocation=True)
        history=SimpleNamespace(transport=transport,registry=shadow,read_root=Mock())
        cases=(
            (None,shadow,None),
            (history,self.registry,None),
            (history,shadow,RuntimeError('private synthetic corruption')),
            (history,shadow,lambda:setattr(transport,'history_runtime',None)),
        )
        for selected,root,effect in cases:
            with self.subTest(effect=type(effect).__name__,selected=selected is not None,matching=root==shadow):
                transport.history_runtime=selected;history.read_root.reset_mock();history.read_root.side_effect=effect
                reader=Mock(side_effect=AssertionError('record read on unavailable mode'))
                with patch.object(rt,'SOURCE_DELIVERY',transport),patch.object(park,'ROOT',root):
                    with self.assertRaises((rt.Deferred,RuntimeError)):
                        self.status['observe'](self.state,self.when+2,read=reader)
                reader.assert_not_called()
        # The public CLI converts an active mismatch into fixed observation
        # HOLD, not a fake parked success or old registry fallback.
        transport.history_runtime=history;code=self.status['main'];ns=code.__globals__;out=io.StringIO()
        with patch.object(rt,'SOURCE_DELIVERY',transport),patch.object(park,'ROOT',self.registry),patch.dict(ns,{'status_snapshot':lambda task:(self.state,None)}),patch.object(sys,'argv',['resource-status','--json']),contextlib.redirect_stdout(out):
            self.assertEqual(code(),1)
        data=json.loads(out.getvalue());self.assertEqual(data['jobs'],[])
        self.assertEqual(data['recovery']['queue_observation'],'unavailable')
        # An active-path mismatch also discards captured historical receipt
        # evidence instead of combining stale success with an unavailable queue.
        out=io.StringIO();prior={'task_id':'1','pueue_state':'Done','wrapper_result':'Success','payload_state':'EXIT_OBSERVED','payload_exit_code':0,'cleanup_fence':'NO_FENCE_OBSERVED'}
        with patch.object(rt,'SOURCE_DELIVERY',transport),patch.object(rt,'activate_protected_fixture_observer'),patch.object(park,'ROOT',self.registry),patch.dict(ns,{'protected_status_snapshot':lambda *a,**k:(self.state,ad.command_digest,{'1':prior})}),patch.object(sys,'argv',['resource-status','--json','--task','1']),contextlib.redirect_stdout(out):
            self.assertEqual(code(),1)
        data=json.loads(out.getvalue());self.assertEqual(data['jobs'],[])
        self.assertEqual(data['payload_observation']['payload_state'],'UNKNOWN')
        self.assertIsNone(data['payload_observation']['payload_exit_code'])

    def test_status_text_includes_observation_time_and_single_sidecar_read(self):
        batch=self.batch();self.note(batch,'1','DISK_RESERVE',self.when+1);self.note(batch,'2','GROUP_RESERVED',self.when+1);self.publish(batch,self.when+2)
        code=self.status['main'];globals_=code.__globals__;out=io.StringIO()
        reader=Mock(wraps=d.read_parked_decisions)
        with patch.dict(globals_,{'status_snapshot':lambda task:(self.state,None)}),patch.object(sys,'argv',['resource-status']),patch.object(d.time,'time',return_value=self.when+3),patch.object(d.ad,'evaluate',side_effect=AssertionError('read-only')),patch.dict(globals_,{'read_parked_decisions':reader}),contextlib.redirect_stdout(out):
            self.assertEqual(code(),0)
        reader.assert_called_once_with()
        self.assertIn('DISK_RESERVE observed=',out.getvalue());self.assertIn('GROUP_RESERVED observed=',out.getvalue())
        out=io.StringIO()
        with patch.dict(globals_,{'status_snapshot':lambda task:(self.state,None)}),patch.object(sys,'argv',['resource-status']),patch.object(d.time,'time',return_value=self.when+92),contextlib.redirect_stdout(out):
            self.assertEqual(code(),0)
        self.assertIn('STALE_PARKED_OBSERVATION last=DISK_RESERVE observed=',out.getvalue())
        with patch.dict(globals_,{'read_parked_decisions':lambda: (_ for _ in ()).throw(ValueError('corrupt'))}):
            self.assertEqual(self.view(self.when+3)['1']['reason_code'],'PARKED_OBSERVATION_UNAVAILABLE')

if __name__=='__main__':unittest.main()
