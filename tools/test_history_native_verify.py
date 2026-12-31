"""Focused real B3/custody tests for single-proof Stashed native reads."""
import copy
import json
import unittest
from unittest.mock import patch

import resource_delivery as delivery
import resource_history_runtime as history
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedLane, PayloadUnavailable
import test_intake_boundary_matrix as matrix


class NativeStashedVerifyTests(unittest.TestCase):
    put=matrix.IntakeBoundaryMatrix.put
    setUp=matrix.IntakeBoundaryMatrix.setUp
    fresh_transport=matrix.IntakeBoundaryMatrix.fresh_transport
    native_call=matrix.IntakeBoundaryMatrix.native_call
    submit=matrix.IntakeBoundaryMatrix.submit
    capture=matrix.IntakeBoundaryMatrix.capture
    native_fault=matrix.IntakeBoundaryMatrix.native_fault

    def bound_target(self):
        rec=park.read()['16'];lane=self.transport.lane()
        saved=lane._read_record(rec['request_id']+'.intent')
        return rec['token'],lane.decode_context(saved['context'])

    def pending_target(self):
        with self.native_fault('add',True):
            with self.assertRaisesRegex(rt.Deferred,'registration uncertain; do not retry; reconcile journal'):
                self.submit('pending-fixture-key')
        self.assertEqual(self.failure_output,'INTAKE HOLD stage=native-add\n')
        intent=json.loads(self.journal.read_bytes())
        token=intent['token'];ctx=self.transport.ctx
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.request_alias,intent['request_id'])
        self.assertEqual(self.b3.index.runtime_root()[1]['runtime']['pending_token'],token)
        return token,ctx

    def verify_spy(self,calls):
        original=history.RuntimeHistory.verify_hot
        def verify(history_obj,lane,**kwargs):
            self.assertIs(history_obj,self.b3)
            calls.append(kwargs)
            return original(history_obj,lane,**kwargs)
        return verify

    def pin_spy(self,pins):
        original=self.transport._snapshot_metadata_pin
        def pin():
            pins.append(1)
            return original()
        return pin

    def test_bound_stashed_uses_one_verified_read(self):
        t=self.transport;token,ctx=self.bound_target();raw=t.raw()
        calls=[];pins=[]
        with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
             patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)):
            native,row=t.native(raw,token,ctx,'Stashed')
        self.assertEqual(native.token,token)
        self.assertEqual(row,self.queue['tasks']['16'])
        self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),2)

    def test_pending_stashed_uses_one_verified_read(self):
        token,ctx=self.pending_target();t=self.transport;raw=t.raw()
        calls=[];pins=[]
        with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
             patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)):
            native,row=t.native(raw,token,ctx,'Stashed')
        self.assertEqual(native.token,token);self.assertEqual(native.task_id,'17')
        self.assertEqual(row['status'],{'Stashed':{'enqueue_at':None}})
        self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),2)

    def test_bound_failures_still_use_one_verified_read(self):
        t=self.transport;token,ctx=self.bound_target();baseline=t.raw()
        bad_status=copy.deepcopy(baseline)
        bad_status['tasks']['16']['status']={'Queued':{'enqueued_at':baseline['tasks']['16']['created_at']}}
        bad_peer=copy.deepcopy(baseline)
        bad_peer['tasks']['15']={**copy.deepcopy(baseline['tasks']['16']),'id':15,
            'command':'/bin/true','original_command':'/bin/true','label':'synthetic raw peer'}
        for case,raw,selected in (('token',baseline,'f'*32),('status',bad_status,token),('peer',bad_peer,token)):
            with self.subTest(case=case):
                calls=[];pins=[]
                with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
                     patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)):
                    with self.assertRaises((history.hi.HistoryHeld,PayloadUnavailable)):
                        t.native(raw,selected,ctx,'Stashed')
                self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),1 if case=='peer' else 2)

    def test_bound_metadata_drift_after_verification_is_rejected(self):
        t=self.transport;token,ctx=self.bound_target();raw=t.raw()
        path=sorted(p for p in self.history.iterdir() if p.is_file())[0]
        original=path.read_bytes();original_fields=t._binding_fields;changed=[]
        def fields(ident,row):
            result=original_fields(ident,row)
            if not changed:
                changed.append(1);path.write_bytes(original+b'x')
            return result
        calls=[];pins=[]
        try:
            with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
                 patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)), \
                 patch.object(t,'_binding_fields',fields):
                with self.assertRaises(history.hi.HistoryHeld):
                    t.native(raw,token,ctx,'Stashed')
        finally:
            path.write_bytes(original)
        self.assertEqual(changed,[1])
        self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),2)

    def test_pending_failures_still_use_one_verified_read(self):
        token,ctx=self.pending_target();t=self.transport;baseline=t.raw()
        _,wrong_ctx=self.bound_target()
        bad_status=copy.deepcopy(baseline)
        bad_status['tasks']['17']['status']={'Queued':{'enqueued_at':bad_status['tasks']['17']['created_at']}}
        bad_peer=copy.deepcopy(baseline)
        bad_peer['tasks']['16']['original_command']='tampered'
        for case,raw,selected,selected_ctx in (
                ('token',baseline,'f'*32,ctx),('context',baseline,token,wrong_ctx),
                ('status',bad_status,token,ctx),('peer',bad_peer,token,ctx)):
            with self.subTest(case=case):
                calls=[];pins=[]
                with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
                     patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)):
                    with self.assertRaises((history.hi.HistoryHeld,PayloadUnavailable)):
                        t.native(raw,selected,selected_ctx,'Stashed')
                self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),1)

    def test_pending_metadata_drift_during_validation_is_rejected(self):
        token,ctx=self.pending_target();t=self.transport;raw=t.raw()
        path=sorted(p for p in self.history.iterdir() if p.is_file())[0]
        original=path.read_bytes();original_fields=t._binding_fields;changed=[]
        def fields(ident,row):
            result=original_fields(ident,row)
            if not changed:
                changed.append(1);path.write_bytes(original+b'x')
            return result
        calls=[];pins=[]
        try:
            with patch.object(history.RuntimeHistory,'verify_hot',self.verify_spy(calls)), \
                 patch.object(t,'_snapshot_metadata_pin',self.pin_spy(pins)), \
                 patch.object(t,'_binding_fields',fields):
                with self.assertRaises(history.hi.HistoryHeld):
                    t.native(raw,token,ctx,'Stashed')
        finally:
            path.write_bytes(original)
        self.assertEqual(changed,[1])
        self.assertEqual(calls,[{'allow_pending':True}]);self.assertEqual(len(pins),2)

    def test_direct_release_pre_and_post_reads_are_independent_single_verify_calls(self):
        original_native=delivery.NativeDelivery.native
        original_verify=history.RuntimeHistory.verify_hot
        count=[0];observed=[]
        def verify(history_obj,lane,**kwargs):
            count[0]+=1
            return original_verify(history_obj,lane,**kwargs)
        def native(transport,raw,token,ctx,phase,**kwargs):
            before=count[0]
            try:
                return original_native(transport,raw,token,ctx,phase,**kwargs)
            finally:
                observed.append((phase,count[0]-before))
        with patch.object(history.RuntimeHistory,'verify_hot',verify), \
             patch.object(delivery.NativeDelivery,'native',native):
            self.assertEqual(self.submit(None),(0,'17\n',''))
        self.assertEqual(observed,[('Stashed',1)]*3)
        self.assertEqual(self.calls.count('enqueue'),1)
        self.assertEqual(set(self.queue['tasks']['17']['status']),{'Queued'})

    def test_direct_post_release_peer_tamper_is_rejected_by_fresh_read(self):
        original_native=delivery.NativeDelivery.native
        original_verify=history.RuntimeHistory.verify_hot
        original_authorize=ManagedLane.authorize_release
        count=[0];observed=[]
        def verify(history_obj,lane,**kwargs):
            count[0]+=1
            return original_verify(history_obj,lane,**kwargs)
        def native(transport,raw,token,ctx,phase,**kwargs):
            before=count[0]
            try:
                return original_native(transport,raw,token,ctx,phase,**kwargs)
            finally:
                observed.append((phase,count[0]-before))
        def authorize(lane,bound):
            original_authorize(lane,bound)
            self.queue['tasks']['16']['original_command']='tampered'
        with patch.object(history.RuntimeHistory,'verify_hot',verify), \
             patch.object(delivery.NativeDelivery,'native',native), \
             patch.object(ManagedLane,'authorize_release',authorize):
            with self.assertRaises((history.hi.HistoryHeld,PayloadUnavailable)):
                self.submit(None)
        self.assertEqual(observed,[('Stashed',1)]*3)
        self.assertEqual(self.calls.count('enqueue'),0)

    def test_raw_fresh_rechecks_are_new_single_verify_operations(self):
        t=self.transport;token,ctx=self.bound_target();raw=t.raw()
        original_verify=history.RuntimeHistory.verify_hot;calls=[]
        def verify(history_obj,lane,**kwargs):
            calls.append(kwargs)
            return original_verify(history_obj,lane,**kwargs)
        with patch.object(history.RuntimeHistory,'verify_hot',verify):
            first,_=t.native(raw,token,ctx,'Stashed')
            second,_=t.native(raw,token,ctx,'Stashed')
            self.assertEqual(first,second);self.assertEqual(len(calls),2)
            changed=copy.deepcopy(raw)
            changed['tasks']['16']['status']={'Queued':{'enqueued_at':raw['tasks']['16']['created_at']}}
            with self.assertRaises(PayloadUnavailable):
                t.native(changed,token,ctx,'Stashed')
            self.assertEqual(len(calls),3)
            again,_=t.native(raw,token,ctx,'Stashed')
            self.assertEqual(again,first);self.assertEqual(len(calls),4)
        self.assertEqual(calls,[{'allow_pending':True}]*4)

    def test_keyed_no_replay_stays_bound_without_add_or_enqueue(self):
        self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''))
        committed=self.capture()
        self.assertIsNone(committed['root_runtime']['pending_token'])
        self.fresh_transport()
        self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''))
        self.assertEqual(self.capture(),committed)
        self.assertEqual(committed['add'],2);self.assertEqual(committed['enqueue'],0)


if __name__=='__main__':unittest.main()
