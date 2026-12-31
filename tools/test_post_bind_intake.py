"""Exact protected producer post-bind scaling; synthetic custody/native only."""
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import replace
from datetime import datetime
import io
import json
import os
import shlex
import time
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_delivery as delivery
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedAttempt,ManagedBinding,PrivateRecords,PayloadUnavailable
import test_intake_snapshot_scale as scale
import test_registration_recovery as registration


class PostBindIntake(unittest.TestCase):
    setUp=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport
    counted=scale.ScaleTests.counted
    interrupt=registration.RecoveryTests.interrupt

    def mixed_peers(self):
        t=self.transport;lane=t.lane()
        token='a'*32
        approval=t.approval_context('direct','unit',512,15.0,'unit','','','','')
        ctx=lane.context(b'prior-direct',self.payload,rt.CONFIG.identity_digest,t.policy_digest(),
            approval_context=approval,route='direct',kind='unit',disk=512,floor=15.,group='unit')
        name='resource-payload-token-'+token+'.json'
        manager=PrivateRecords(self.state)
        with manager._directory() as fd:manager._publish_record(fd,name,lane._encode_record(name,t.manager_proof(lane,ctx,token)))
        lane.reserve(ctx,token)
        native=ManagedBinding(self.scope.deployment,token,'17',datetime.now().astimezone().isoformat(),self.endpoint.config_digest)
        bound=ManagedAttempt(native,ctx);lane.bind_stashed(bound,self.payload)
        name=token+'.direct-returned'
        with lane.store._directory() as fd:lane.store._publish_record(fd,name,lane._encode_record(name,t.direct_receipt(bound)))
        wire=shlex.join(t.wire(token,ctx))
        row={'id':17,'command':wire,'original_command':wire,'path':str(t.endpoint.cwd),
             'label':delivery.NATIVE_LABEL,'group':'unit','created_at':native.created_at,'status':{'Done':{}}}
        self.queue['tasks']['17']=row
        self.queue['tasks']['18']={**row,'id':18,'command':'/usr/bin/true','original_command':'/usr/bin/true','label':'synthetic raw peer'}
        self.fresh_transport()

    def submit(self, *, label="synthetic label"):
        previous=os.getcwd()
        try:
            os.chdir(self.work)
            with patch.object(park,'intake_enabled',return_value=True),redirect_stdout(io.StringIO()) as out:
                rc=self.transport.submit('unit',label,['/bin/true','password=synthetic-only'],
                    512,15.,self.request,env=self.payload.env)
            return rc,out.getvalue()
        finally:os.chdir(previous)

    def test_lost_ack_after_history_growth_never_creates_a_second_task(self):
        self.seed(0,8)
        with patch.object(self.transport,'return_id',side_effect=BrokenPipeError) as reply:
            with self.assertRaises(BrokenPipeError):self.submit()
            reply.assert_called_once_with('16')
        committed=park.read()['16'];self.assertFalse(self.journal.exists())
        self.seed(8,24)
        before=park.read();self.assertEqual(before['16'],committed)
        def evidence():
            return (park.read(),self.index.read_bytes(),
                    {p.name:p.read_bytes() for p in self.history.iterdir() if p.is_file()},
                    {p.name:p.read_bytes() for p in self.state.glob('resource-payload-token-*.json')},
                    self.journal.exists())
        saved=evidence();native=json.dumps(self.queue,sort_keys=True)
        self.assertEqual(self.submit(),(0,'16\n'));self.assertEqual(evidence(),saved)
        self.fresh_transport()
        with redirect_stderr(io.StringIO()),self.assertRaisesRegex(rt.Deferred,'different arguments'):
            self.submit(label='changed label')
        self.assertEqual(evidence(),saved);self.assertEqual(json.dumps(self.queue,sort_keys=True),native)
        self.fresh_transport()
        target=self.queue['tasks']['16'];birth=target['created_at']
        try:
            target['created_at']='2001-01-01T00:00:00+00:00'
            faulted=json.dumps(self.queue,sort_keys=True)
            with redirect_stderr(io.StringIO()),self.assertRaises((PayloadUnavailable,rt.Deferred)):self.submit()
            self.assertEqual(json.dumps(self.queue,sort_keys=True),faulted)
            self.assertEqual(evidence(),saved)
        finally:target['created_at']=birth
        self.assertEqual(json.dumps(self.queue,sort_keys=True),native)
        self.assertEqual(self.calls.count('add'),1);self.assertEqual(set(self.calls),{'status','add'})
        self.assertFalse(self.journal.exists());self.assertEqual(evidence(),saved)

    def test_actual_producer_history_120_mixed_and_independent_postcommit(self):
        self.seed(0,120);self.mixed_peers()
        peers=json.dumps(self.queue,sort_keys=True)
        before=park.read()
        t=self.transport;captured=[];commits=[]
        original=t.capture_parked_intake
        confirm=t.confirm_parked_commit
        def capture(*args):
            result,counts,elapsed=self.counted(lambda:original(*args))
            self.assertEqual(counts,{'manager':2,'generation':2})
            self.assertIsNone(t._dispatch_custody)
            row,digest,contract=result
            captured.append((row,digest,contract,elapsed))
            return result
        def commit(*args):
            self.assertIsNone(t._dispatch_custody)
            self.assertIn(args[0],park.read())
            result,counts,elapsed=self.counted(lambda:confirm(*args))
            self.assertEqual(counts,{'manager':2,'generation':2})
            self.assertIsNone(t._dispatch_custody)
            commits.append(elapsed);return result
        with patch.object(t,'capture_parked_intake',side_effect=capture),patch.object(t,'confirm_parked_commit',side_effect=commit), \
             patch.object(t,'authenticated_projection',side_effect=AssertionError('unscoped post-bind fingerprint')):
            result,scans,elapsed=self.counted(self.submit)
        self.assertEqual(result,(0,'16\n'))
        self.assertLess(elapsed,15.)
        self.assertEqual(len(captured),1);self.assertEqual(len(commits),1)
        row,digest,contract,capture_seconds=captured[0]
        record=park.read()['16']
        self.assertEqual(record['fingerprint'],digest);self.assertEqual(record['request_hash'],contract)
        self.assertEqual(digest,t.fingerprint(row))
        self.assertEqual({k:v for k,v in park.read().items() if k!='16'},before)
        self.assertEqual(json.dumps({**self.queue,'tasks':{k:v for k,v in self.queue['tasks'].items() if k!='16'}},sort_keys=True),peers)
        self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertFalse(self.journal.exists());self.assertIsNone(t._dispatch_custody)
        self.assertIsNone(t._intake_observation)
        print('POST_BIND_120',json.dumps({'history':122,'total_seconds':round(elapsed,4),
            'capture_seconds':round(capture_seconds,4),'commit_seconds':round(commits[0],4),'total_scans':scans}),flush=True)

    def prepared(self,count):
        self.seed(0,count)
        # Original direct fixture path obtains exactly one bound task then
        # interrupts before registry. New path is read-only on that target.
        self.transport.ctx=self.ctx;self.transport.payload=self.payload
        token=self.interrupt('before-registry')
        t=self.transport;t.ctx=self.ctx;t.payload=self.payload
        intent=park._registration_witness(t)[0]
        owned=park.registration_identity(park.REGISTRATION.lstat())
        return t,token,intent,owned

    def test_capture_exact_record_and_no_unscoped_fingerprints(self):
        t,token,intent,owned=self.prepared(8)
        with rt.Gate(wait=1) as gate,t.intake_observation_scope(gate):
            def old():
                row=rt.state()['tasks']['16']
                digest=dispatch.fingerprint(row)
                rec={'id':'16','version':2,'phase':'parked','authorized':True,'token':token,'fingerprint':digest}
                self.assertTrue(dispatch.eligible_record(rec,row))
                contract=t.request_hash('unit','synthetic label',512,15.,['/bin/true','password=synthetic-only'],self.work)
                return row,digest,contract
            before,baseline,elapsed_old=self.counted(old)
            with patch.object(t,'authenticated_projection',side_effect=AssertionError('unscoped')):
                after,new,elapsed_new=self.counted(lambda:t.capture_parked_intake('16',token,intent,owned))
            self.assertEqual(after,before);self.assertEqual(new,{'manager':2,'generation':2})
            self.assertGreater(baseline['manager'],new['manager']);self.assertGreater(baseline['generation'],new['generation'])
            self.assertIsNone(t._dispatch_custody)
        self.assertEqual(self.calls.count('add'),1);self.assertTrue(self.journal.exists())
        self.assertNotIn('16',park.read())
        print('POST_BIND_BASELINE',json.dumps({'history':8,'old_scans':baseline,'new_scans':new,
            'old_seconds':round(elapsed_old,4),'new_seconds':round(elapsed_new,4)}),flush=True)

    def test_scoped_capture_fails_closed_for_payload_raw_peer_journal_key_metadata_and_missing_evidence(self):
        t,token,intent,owned=self.prepared(2)
        baseline=t._scoped_snapshot
        target=self.queue['tasks']['16'];old_status=target['status']
        peer=self.queue['tasks']['1000'];old_peer=peer['status']
        sealed=self.history/(token+'.sealed');original=sealed.read_bytes()
        journal=self.journal.read_bytes()
        previous_key=self.provider.current;previous_refs=dict(self.provider.refs)
        for fault in ('payload','raw-target','raw-peer','journal','key','metadata','missing'):
            with self.subTest(fault=fault):
                if fault=='payload':t.payload=replace(self.payload,label=b'changed')
                def drift(*args,**kw):
                    result=baseline(*args,**kw)
                    if fault=='raw-target':target['status']={'Stashed':{'enqueue_at':'changed'}}
                    if fault=='raw-peer':peer['status']={'Queued':{'enqueued_at':'changed'}}
                    if fault=='journal':self.journal.write_bytes(journal)
                    if fault=='key':self.provider.rotate()
                    if fault=='metadata':sealed.write_bytes(original)
                    if fault=='missing':kw['evidence']['rows'].pop('16')
                    return result
                try:
                    with rt.Gate(wait=1) as gate,t.intake_observation_scope(gate), \
                         patch.object(t,'_scoped_snapshot',side_effect=drift),self.assertRaises((PayloadUnavailable,KeyError)):
                        t.capture_parked_intake('16',token,intent,owned)
                    self.assertIsNone(t._dispatch_custody);self.assertIsNone(t._intake_observation)
                    self.assertEqual(self.journal.read_bytes(),journal)
                    self.assertEqual(self.calls.count('add'),1);self.assertNotIn('16',park.read())
                finally:
                    t.payload=self.payload;target['status']=old_status;peer['status']=old_peer
                    self.provider.current=previous_key;self.provider.refs=previous_refs.copy()
        with rt.Gate(wait=1) as gate,t.intake_observation_scope(gate):
            self.assertIsNotNone(t.capture_parked_intake('16',token,intent,owned))

    def test_singleton_native_rebind_validates_all_peers_and_denies_duplicate_or_changed_peer(self):
        t,token,intent,owned=self.prepared(8)
        calls=[]
        original=t.binding
        def binding(i,row):
            calls.append(i);return original(i,row)
        with patch.object(t,'binding',side_effect=binding):
            native,_=t.native(t.raw(),token,t.ctx,'Stashed')
        self.assertEqual(native.task_id,'16')
        self.assertEqual(Counter(calls),Counter({**{str(1000+i):1 for i in range(8)},'16':2}))
        peer=self.queue['tasks']['1000'];old=peer['original_command']
        peer['original_command']='wrong'
        with self.assertRaises(PayloadUnavailable):t.native(t.raw(),token,t.ctx,'Stashed')
        peer['original_command']=old
        self.queue['tasks']['99']={**self.queue['tasks']['16'],'id':99}
        with self.assertRaises(PayloadUnavailable):t.native(t.raw(),token,t.ctx,'Stashed')
        del self.queue['tasks']['99']

    def test_prebind_scoped_read_preserves_fresh_writer_and_denies_drift(self):
        self.seed(0,8)
        t=self.transport;original=t._native_after_add;bind_calls=[]
        from resource_payload import ManagedLane
        bind=ManagedLane.bind_stashed
        def bound(lane,*args):
            self.assertIsNone(t._dispatch_custody)
            bind_calls.append(1)
            return bind(lane,*args)
        def prebind(*args):
            self.assertIsNone(t._dispatch_custody)
            result,counts,_=self.counted(lambda:original(*args))
            self.assertEqual(counts,{'manager':1})
            self.assertIsNone(t._dispatch_custody)
            return result
        with patch.object(t,'_native_after_add',side_effect=prebind),patch.object(ManagedLane,'bind_stashed',bound):
            self.assertEqual(self.submit(),(0,'16\n'))
        self.assertEqual(bind_calls,[1]);self.assertEqual(self.calls.count('add'),1)

    def test_legitimate_native_peer_completion_during_bind_and_postbind(self):
        self.seed(0,2)
        t=self.transport;native=t.native;snapshot=t._scoped_snapshot
        first=self.queue['tasks']['1000'];second=self.queue['tasks']['1001']
        for peer in (first,second):
            peer['status']={'Running':{'enqueued_at':peer['created_at'],'start':peer['created_at']}}
        def done(peer):
            original=peer['status']['Running']
            peer['status']={'Done':{**original,'result':'Success','end':datetime.now().astimezone().isoformat()}}
        def bind(*args,**kw):
            value=native(*args,**kw)
            if 'Running' in first['status']:done(first)
            return value
        def capture(*args,**kw):
            value=snapshot(*args,**kw)
            if 'intake_target' in (kw.get('evidence') or {}) and 'Running' in second['status']:done(second)
            return value
        with patch.object(t,'native',side_effect=bind),patch.object(t,'_scoped_snapshot',side_effect=capture):
            self.assertEqual(self.submit(),(0,'16\n'))
        self.assertEqual(first['status']['Done']['result'],'Success')
        self.assertEqual(second['status']['Done']['result'],'Success')
        self.assertFalse(self.journal.exists())
        self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)

    def test_native_forward_peer_transition_requires_strict_enqueue_start_and_terminal(self):
        verify=delivery.NativeDelivery._verify_intake_queue
        stamp='2026-12-30T01:02:03+00:00'
        base={'PATH':'/usr/bin'}
        injected={**base,'PUEUE_GROUP':'unit','PUEUE_WORKER_ID':'0'}
        def raw(status,env=None):
            if env is None:env=base if 'Queued' in status else injected
            return {'groups':{},'tasks':{'1':{'id':1,'group':'unit','envs':env,'status':status},
                        '2':{'id':2,'status':{'Stashed':{'enqueue_at':None}}}}}
        queued={'Queued':{'enqueued_at':stamp}}
        running={'Running':{'enqueued_at':stamp,'start':stamp}}
        done={'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':'Success'}}
        verify(raw(queued),raw(running),'2')
        verify(raw(queued),raw(running,{**injected,'PUEUE_WORKER_ID':'3'}),'2')
        verify(raw(queued),raw(done),'2')
        verify(raw(queued),raw(done,base),'2') # actual dependency failure may not spawn
        verify(raw(running),raw(done),'2')
        for old,new in ((queued,{'Running':{'enqueued_at':stamp}}),
                        (queued,{'Running':{'enqueued_at':stamp,'start':'bad'}}),
                        ({'Queued':{'enqueued_at':'bad'}},running),
                        ({'Running':{'enqueued_at':stamp}},done),
                        (running,{'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':'unknown'}})):
            with self.subTest(old=old,new=new),self.assertRaises((PayloadUnavailable,RuntimeError,ValueError)):
                verify(raw(old),raw(new),'2')
        for env in ({**injected,'PATH':'bad'},{**injected,'PUEUE_WORKER_ID':'02'},
                    {**injected,'PUEUE_WORKER_ID':'x'},
                    {**injected,'PUEUE_GROUP':'wrong'},base):
            with self.subTest(env=env),self.assertRaises(PayloadUnavailable):
                verify(raw(queued),raw(running,env),'2')
        with self.assertRaises(PayloadUnavailable):
            verify(raw(running),raw(done,base),'2')

    def test_actual_prebind_drift_holds_original_unbound_stash_without_replay(self):
        self.seed(0,2)
        t=self.transport;native=t.native
        def drift(*args,**kw):
            result=native(*args,**kw)
            self.queue['tasks']['1000']['status']={'Queued':{'enqueued_at':'changed'}}
            return result
        with patch.object(t,'native',side_effect=drift),redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(rt.Deferred):self.submit()
        self.assertEqual(err.getvalue(),'INTAKE HOLD stage=native-bind\n')
        self.assertTrue(self.journal.exists());self.assertNotIn('16',park.read())
        token=json.loads(self.journal.read_text())['token']
        self.assertFalse((self.history/(token+'.sealed')).exists())
        self.assertFalse((self.history/(token+'.bound')).exists())
        self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertIsNone(t._dispatch_custody);self.assertIsNone(t._intake_observation)

    def test_real_producer_postbind_timeout_preserves_same_id_journal(self):
        self.seed(0,2)
        t=self.transport;capture=t.capture_parked_intake
        def deadline(*args):
            capture(*args)
            raise park.TickExpired('fixture')
        with patch.object(t,'capture_parked_intake',side_effect=deadline),redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(rt.Deferred):self.submit()
        self.assertEqual(err.getvalue(),'INTAKE HOLD stage=post-bind-snapshot\n')
        self.assertTrue(self.journal.exists());self.assertNotIn('16',park.read())
        self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertIsNone(t._dispatch_custody);self.assertIsNone(t._intake_observation)
        self.fresh_transport()
        self.assertEqual(park.reconcile_registration(self.request),'16')
        self.assertFalse(self.journal.exists());self.assertEqual(self.calls.count('add'),1)


if __name__=='__main__':unittest.main()
