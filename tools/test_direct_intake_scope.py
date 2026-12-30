"""Synthetic exact protected direct intake scopes; never invokes a payload."""
from contextlib import redirect_stdout
from datetime import datetime
import io
import os
import json
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_delivery as delivery
import resource_park as park
from resource_payload import ManagedLane, PayloadUnavailable
import test_intake_snapshot_scale as scale


class DirectReadScope(unittest.TestCase):
    setUp=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport
    counted=scale.ScaleTests.counted

    def submit(self,kind='unit',key=None,profile='',cloud=False):
        t=self.transport;original=self.endpoint.call.side_effect
        def native(args):
            if args[0]=='add':
                self.assertIsNone(t._dispatch_custody)
                result=original(args)
                self.queue['tasks']['16']['group']=args[args.index('--group')+1]
                return result
            if args[0]=='enqueue':
                self.assertIsNone(t._dispatch_custody)
                self.calls.append('enqueue')
                self.assertEqual(args,['enqueue','16'])
                self.queue['tasks']['16']['status']={'Queued':{'enqueued_at':datetime.now().astimezone().isoformat()}}
                return b''
            return original(args)
        previous=os.getcwd()
        try:
            os.chdir(self.work)
            self.endpoint.call.side_effect=native
            with patch.object(park,'intake_enabled',return_value=True),redirect_stdout(io.StringIO()) as out:
                result=t.submit(kind,'synthetic label',['/bin/true','password=synthetic-only'],
                    ad.DEFAULT_DISK[kind],float(ad.DEFAULT_FLOOR[kind]),key,profile,cloud,env=self.payload.env)
            return result,out.getvalue()
        finally:
            self.endpoint.call.side_effect=original
            os.chdir(previous)

    def assert_scope_closed(self):
        self.assertIsNone(self.transport._dispatch_custody)
        self.assertIsNone(self.transport._intake_observation)

    def successful(self,kind,count):
        self.seed(0,count);t=self.transport
        before=json.dumps(self.queue,sort_keys=True);scans=[]
        native=t._native_after_add;bind=ManagedLane.bind_stashed;release=ManagedLane.authorize_release
        reserve=ManagedLane.reserve
        def observed(*args):
            result,calls,_=self.counted(lambda:native(*args));scans.append(calls)
            self.assertIsNone(t._dispatch_custody);return result
        def mutation(fn):
            def call(lane,*args):
                self.assertIsNone(t._dispatch_custody);return fn(lane,*args)
            return call
        with patch.object(t,'_native_after_add',side_effect=observed),patch.object(ManagedLane,'reserve',mutation(reserve)), \
             patch.object(ManagedLane,'bind_stashed',mutation(bind)),patch.object(ManagedLane,'authorize_release',mutation(release)):
            self.assertEqual(self.submit(kind),(0,'16\n'))
        self.assertEqual(scans,[{'manager':1}]);self.assert_scope_closed()
        self.assertEqual(self.calls.count('add'),1);self.assertEqual(self.calls.count('enqueue'),1)
        self.assertEqual(json.dumps({**self.queue,'tasks':{k:v for k,v in self.queue['tasks'].items() if k!='16'}},sort_keys=True),before)
        token=next(p.name.split('.')[0] for p in self.history.glob('*.direct-returned'))
        self.assertTrue((self.history/(token+'.release')).is_file())
        self.assertFalse(self.journal.exists())
        self.assertNotIn('16',park.read())

    def test_direct_unit_small(self):self.successful('unit',2)
    def test_direct_deploy_large(self):self.successful('deploy',103)

    def test_native_peer_forward_and_tamper(self):
        self.seed(0,2);t=self.transport;native=t.native
        peer=self.queue['tasks']['1000'];stamp=peer['created_at']
        peer['status']={'Running':{'enqueued_at':stamp,'start':stamp}}
        def modify(*args,**kw):
            result=native(*args,**kw)
            if 'Running' in peer['status']:
                peer['status']={'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':'Success'}}
            return result
        with patch.object(t,'native',side_effect=modify):self.assertEqual(self.submit(),(0,'16\n'))
        self.assert_scope_closed();self.assertEqual(self.calls.count('enqueue'),1)

    def test_prebind_tamper_holds_no_release(self):
        self.seed(0,2);t=self.transport;native=t.native
        def modify(*args,**kw):
            result=native(*args,**kw)
            self.queue['tasks']['1000']['original_command']='tampered';return result
        with patch.object(t,'native',side_effect=modify),self.assertRaises(PayloadUnavailable):self.submit()
        self.assert_scope_closed();self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertFalse(list(self.history.glob('*.release')));self.assertFalse(list(self.history.glob('*.direct-returned')))

    def test_postbind_fault_holds_no_release(self):
        self.seed(0,2);t=self.transport
        with patch.object(t,'pre_release',side_effect=PayloadUnavailable),self.assertRaises(PayloadUnavailable):self.submit('deploy')
        self.assert_scope_closed();self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertFalse(list(self.history.glob('*.release')));self.assertFalse(list(self.history.glob('*.direct-returned')))
        self.assertTrue(any(p.name.endswith('.bound') for p in self.history.iterdir()))
        self.fresh_transport()
        with self.assertRaises(PayloadUnavailable):self.submit('deploy')
        self.assertEqual(self.calls.count('add'),1)

    def test_durable_release_lost_response_holds_without_enqueue(self):
        self.seed(0,2);t=self.transport;write=ManagedLane.authorize_release
        def lost(lane,bound):
            self.assertIsNone(t._dispatch_custody)
            write(lane,bound);raise OSError('synthetic lost release response')
        with patch.object(ManagedLane,'authorize_release',lost),self.assertRaises(OSError):self.submit('deploy')
        self.assert_scope_closed();self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertEqual(len(list(self.history.glob('*.release'))),1)
        self.assertFalse(list(self.history.glob('*.direct-returned')))
        self.fresh_transport()
        with self.assertRaises(PayloadUnavailable):self.submit('deploy')
        self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)

    def test_postrelease_fresh_proof_detects_native_peer_tampering(self):
        self.seed(0,2);t=self.transport;write=ManagedLane.authorize_release
        def tamper(lane,bound):
            write(lane,bound)
            self.queue['tasks']['1000']['original_command']='tampered'
        with patch.object(ManagedLane,'authorize_release',tamper),self.assertRaises(PayloadUnavailable):self.submit('deploy')
        self.assert_scope_closed();self.assertEqual(self.calls.count('add'),1);self.assertNotIn('enqueue',self.calls)
        self.assertEqual(len(list(self.history.glob('*.release'))),1)
        self.assertFalse(list(self.history.glob('*.direct-returned')))

    def test_native_enqueue_lost_ack_holds_without_resend_or_receipt(self):
        self.seed(0,2);t=self.transport
        with patch.object(t,'after_enqueue',side_effect=OSError('synthetic lost enqueue ack')),self.assertRaises(OSError):self.submit('deploy')
        self.assert_scope_closed();self.assertEqual(self.calls.count('add'),1);self.assertEqual(self.calls.count('enqueue'),1)
        self.assertEqual(len(list(self.history.glob('*.release'))),1)
        self.assertFalse(list(self.history.glob('*.direct-returned')))
        self.fresh_transport()
        with self.assertRaises(PayloadUnavailable):self.submit('deploy')
        self.assertEqual(self.calls.count('add'),1);self.assertEqual(self.calls.count('enqueue'),1)

    def test_unsupported_keyed_deploy_and_special_options_still_denied(self):
        for kind,profile,cloud in [('deploy','',False),('review','special',False),('unit','',True)]:
            with self.subTest(kind=kind,profile=profile,cloud=cloud),self.assertRaises(PayloadUnavailable):
                self.submit(kind,'synthetic-key',profile,cloud)
        self.assertNotIn('add',self.calls)

    def test_scope_route_boundary_matches_existing_classes(self):
        self.assertEqual(set(ad.DURABLE),{'review','unit','build','heavy','emulator','simulator'})
        self.assertEqual(ad.GROUP,{'review':'cloud-review','unit':'unit','build':'heavy','heavy':'heavy',
                                   'emulator':'heavy','simulator':'heavy','deploy':'heavy'})
        self.assertEqual(delivery._SCOPED_INTAKE_ROUTES,{'park','direct','deploy'})
        self.assertEqual(delivery._ROUTES-delivery._SCOPED_INTAKE_ROUTES,{'parallel','readonly','cloud-run'})
