"""Current-HOT dispatch recheck: real private records, synthetic native endpoint."""
import contextlib
import copy
import hashlib
import json
import os
import shlex
import time
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import resource_compatible_upgrade as cu
import resource_delivery as delivery
import resource_file_custody as file_custody
import history_fixture_support as hr
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedAttempt,ManagedBinding,ManagedLane,PayloadUnavailable,PrivateRecords,_json
import test_output_history_migration_fence as migration_fixture

def seed(f,count):
    t=f.transport;lane=t.lane()
    for n in range(count-2):
        parked=n>=count-4
        route="park" if parked else "direct"
        ident=str(18+n);token=f"{1000+n:032x}"
        ctx=lane.context(("synthetic-scale-"+str(n)).encode(),f.payload,rt.CONFIG.identity_digest,t.policy_digest(),
            approval_context=t.approval_context(route,"unit",512,15.0,"unit","","","",""),
            route=route,kind="unit",disk=512,floor=15.0,group="unit")
        name="resource-payload-token-"+token+".json"
        with PrivateRecords(f.state)._directory() as fd:
            PrivateRecords(f.state)._publish_record(fd,name,lane._encode_record(name,t.manager_proof(lane,ctx,token)))
        lane.reserve(ctx,token)
        stamp=datetime.now().astimezone().isoformat()
        native=ManagedBinding(f.scope.deployment,token,ident,stamp,f.endpoint.config_digest)
        bound=ManagedAttempt(native,ctx);lane.bind_stashed(bound,f.payload)
        wire=shlex.join(t.wire(token,ctx))
        dependency=not parked and n>=count-6
        status={"Stashed":{"enqueue_at":None}} if parked else {"Done":{"enqueued_at":stamp,
                 "start":None if dependency else stamp,"end":stamp,"result":"DependencyFailed" if dependency else {"Failed":1} if n==0 else "Success"}}
        row={"id":int(ident),"command":wire,"original_command":wire,"path":str(t.endpoint.cwd),
              "label":delivery.NATIVE_LABEL,"group":"unit","created_at":stamp,"status":status,
              "dependencies":[18] if dependency else [],"envs":{} if parked or dependency else {"PUEUE_GROUP":"unit","PUEUE_WORKER_ID":"0"}}
        f.queue["tasks"][ident]=row
        if not parked:
            name=token+".direct-returned"
            with lane.store._directory() as fd:
                lane.store._publish_record(fd,name,lane._encode_record(name,t.direct_receipt(bound)))
        else:
            projected=shlex.join(t.virtual(token,ctx,f.payload))
            projection={**row,"command":projected,"original_command":projected,"path":os.fsdecode(f.payload.cwd),
                        "_protected_delivery":token,"_protected_route":"park","_protected_info":("unit",token,512,15.0),"_source_opaque":token}
            rec={"id":ident,"version":2,"phase":"parked","authorized":True,"token":token,"created":time.time(),
                 "task_created_at":stamp,"fingerprint":lane.fingerprint(projection),
                 "request_id":ctx.request_alias,"request_hash":lane.request_digest(ctx)}
            park.save(ident,rec)
    rt.write_lease(park.INDEX,park.registration_index(park._read_records()))
    t.ctx=t.payload=None
    return t

def prepare(f,count,*,file_provider=False):
    # Real old custody and B3 shadow writer, mock native rows/host only.
    index=f.state/'resource-registration-index.json';f.index.rename(index);park.INDEX=index
    t=seed(f,count)
    for group in f.queue['groups'].values():group['status']='Running'
    f.queue['groups']['default']={'parallel_tasks':1,'status':'Running'}
    f.endpoint.marker=f.state/'activation.json';f.put(f.endpoint.marker,{'synthetic':True})
    f.endpoint.authority_snapshot={'synthetic':'authority'}
    if file_provider:
        # Exact existing synthetic keys in actual owner-private FileCustody;
        # only the Darwin ACL syscall is unsupported on Linux and simulated.
        owner=f.provider
        root=f.endpoint.root/'custody';root.mkdir(mode=0o700)
        def key(value):return {'key_id':value.key_id,'version':value.version,'key':value.key.hex()}
        raw=_json({'schema':1,'scope':f.scope.record(),'identity':key(owner.ident),'current':key(owner.current)})
        with PrivateRecords(root)._directory() as fd:
            PrivateRecords(root)._publish_record(fd,file_custody.KEY_FILE,raw)
        t.provider=file_custody.FileCustody(f.scope,root,hashlib.sha256(raw).hexdigest())
    with rt.lock(f.state/'resource-park-controller.lock') as controller,rt.Gate(wait=30) as gate,cu.migration_output_fence(t.endpoint.root) as (output,_):
        shadow,proof=hr.migrate_shadow(t,gate,controller,'b'*40,lambda:True,host_root=f.host,_clock=lambda:f.clock,output_check=output)
        assert proof['native_count']==count and proof['hot_count']==count-1 and proof['cold_count']==0
        t.history_runtime=shadow;shadow.activate()
    return t


class HistoryDispatchScopeTests(unittest.TestCase):
    def setUp(self):
        f=self.f=migration_fixture.OutputHistoryMigrationFence('test_installed_layout_parent_exact_only_known_added_child')
        self.addCleanup(f.doCleanups);f.setUp()
        t=self.t=prepare(f,7)
        self.target_id=next(i for i,r in park.read().items() if r['phase']=='parked')
        self.token=park.read()[self.target_id]['token'];self.release=t.history/(self.token+'.release')
        self.assertFalse(self.release.exists())
        self.native_mutations=[x for x in f.calls if x in ('add','enqueue')]

    @contextlib.contextmanager
    def target(self):
        with rt.lock(self.f.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate:
            obs=self.t.capture_dispatch(gate,controller);target=obs.target(self.target_id,park.read()[self.target_id],'parked')
            yield gate,target

    def test_bulk_inventory_checks_every_binding_between_endpoint_checks(self):
        t=self.t
        events=[]
        original=t._binding_fields
        def parse(ident,row):
            events.append(ident)
            return original(ident,row)
        with patch.object(t.endpoint,'verify',side_effect=lambda:events.append('verify')), \
             patch.object(t,'_binding_fields',side_effect=parse):
            t._hot_token_inventory(self.f.queue)
        protected=[i for i,row in self.f.queue['tasks'].items() if t.candidate(row)]
        self.assertGreater(len(protected),1)
        self.assertEqual(events,['verify',*protected,'verify'])
        with patch.object(t.endpoint,'verify',side_effect=[None,PayloadUnavailable()]),self.assertRaises(PayloadUnavailable):
            t._hot_token_inventory(self.f.queue)
        self.assertFalse(self.release.exists())

    def test_each_read_owns_scope_or_borrows_exact_existing_gate(self):
        t=self.t;inventory=t.token_inventory;views=[]
        def inspect(raw,*,lane=None):
            self.assertIsNotNone(lane)
            self.assertTrue(lane._await_projection)
            with self.assertRaises(PayloadUnavailable):lane._no_snapshot_mutation()
            self.assertIsNotNone(t._dispatch_custody)
            views.append(t._dispatch_custody)
            result=inventory(raw,lane=lane)
            self.assertIsNotNone(lane._snapshot_generation)
            self.assertFalse(lane._await_projection)
            return result
        with self.target() as (gate,target),patch.object(t,'token_inventory',side_effect=inspect):
            self.assertEqual(t.recheck_dispatch_target(target),self.f.queue)
            self.assertIsNone(t._dispatch_custody);self.assertFalse(views[-1].active)
            self.assertEqual(t.recheck_dispatch_target(target),self.f.queue)
            self.assertIsNone(t._dispatch_custody);self.assertIsNot(views[0],views[1])
            with t.dispatch_read_scope(gate):
                existing=t._dispatch_custody
                self.assertEqual(t.recheck_dispatch_target(target),self.f.queue)
                self.assertIs(views[-1],existing);self.assertIs(t._dispatch_custody,existing)
                with self.assertRaises(PayloadUnavailable):t.recheck_dispatch_target(target,released=True)
            self.assertIsNone(t._dispatch_custody)
        self.assertFalse(self.release.exists())

    def test_changed_peer_after_inventory_is_held(self):
        t=self.t;inventory=t.token_inventory
        peer=next(i for i in self.f.queue['tasks'] if i!=self.target_id)
        with self.target() as (_,target):
            def drift(raw,*,lane=None):
                result=inventory(raw,lane=lane);self.f.queue['tasks'][peer]['label']='changed synthetic peer';return result
            with patch.object(t,'token_inventory',side_effect=drift),self.assertRaises(PayloadUnavailable):
                t.recheck_dispatch_target(target)
            self.assertIsNone(t._dispatch_custody)
        self.assertFalse(self.release.exists());self.assertEqual([x for x in self.f.calls if x in ('add','enqueue')],self.native_mutations)

    def test_metadata_change_during_inventory_and_new_boundary_hold(self):
        t=self.t;inventory=t.token_inventory
        peer=next(p for p in t.manager_root.iterdir() if p.name.startswith('resource-payload-token-'))
        with self.target() as (_,target):
            self.assertEqual(t.recheck_dispatch_target(target),self.f.queue)
            def drift(raw,*,lane=None):
                result=inventory(raw,lane=lane);os.utime(peer,ns=(peer.stat().st_atime_ns,peer.stat().st_mtime_ns+1000000));return result
            with patch.object(t,'token_inventory',side_effect=drift),self.assertRaises(PayloadUnavailable):
                t.recheck_dispatch_target(target)
            self.assertIsNone(t._dispatch_custody)
            with self.assertRaises(PayloadUnavailable):t.recheck_dispatch_target(target)
        self.assertFalse(self.release.exists());self.assertEqual([x for x in self.f.calls if x in ('add','enqueue')],self.native_mutations)

    def test_fresh_custody_reconfirmed_after_scoped_read(self):
        t=self.t;inventory=t.token_inventory
        with self.target() as (_,target):
            def drift(raw,*,lane=None):
                result=inventory(raw,lane=lane);self.f.provider.locked=True;return result
            with patch.object(t,'token_inventory',side_effect=drift),self.assertRaises(PayloadUnavailable):
                t.recheck_dispatch_target(target)
            self.assertIsNone(t._dispatch_custody)
        self.assertFalse(self.release.exists())

    def test_released_boundary_uses_fresh_scope_and_exact_release(self):
        t=self.t
        with self.target() as (_,target):
            with t.authorize('release',target.bound):t.lane().authorize_release(target.bound)
            self.assertTrue(self.release.is_file())
            self.assertEqual(t.recheck_dispatch_target(target,released=True),self.f.queue)
            self.assertIsNone(t._dispatch_custody)
            self.release.write_bytes(b'invalid synthetic release')
            with self.assertRaises(PayloadUnavailable):t.recheck_dispatch_target(target,released=True)
            self.assertIsNone(t._dispatch_custody)
        self.assertEqual([x for x in self.f.calls if x in ('add','enqueue')],self.native_mutations)


    def test_phase_write_and_release_once_no_lineage_view_across_writer(self):
        f,t=self.f,self.t
        enqueued=[];original=f.endpoint.call.side_effect
        before=copy.deepcopy(f.queue)
        def native(args):
            if args[0]=='enqueue':
                ident=args[1];self.assertEqual(ident,self.target_id)
                self.assertEqual(f.queue['tasks'][ident]['status'],{'Stashed':{'enqueue_at':None}})
                f.queue['tasks'][ident]['status']={'Queued':{'enqueued_at':f.queue['tasks'][ident]['created_at']}}
                f.calls.append('enqueue');enqueued.append(ident);return b''
            return original(args)
        f.endpoint.call.side_effect=native;f.endpoint.sample.return_value=(40.,1,(1.,1.))
        # Revoke the second parked row through the existing registry writer so
        # the intended oldest target is unambiguous, with no native mutation.
        for ident,r in park.read().items():
            if ident!=self.target_id and r['phase']=='parked':park.save(ident,{**r,'phase':'revoked','authorized':False})
        publish=ManagedLane.authorize_release
        def writer(lane,bound):
            self.assertIsNone(getattr(lane,'_snapshot_generation',None))
            return publish(lane,bound)
        with patch.object(rt,'proc_table',return_value={}),patch.object(park,'FREEZE',f.state/'fixture-freeze'),patch.object(ManagedLane,'authorize_release',writer):
            self.assertEqual(park.tick(),self.target_id)
            self.assertEqual(enqueued,[self.target_id]);self.assertTrue(self.release.is_file())
            self.assertEqual(park.read()[self.target_id]['phase'],'dispatched')
            self.assertIsNone(park.tick());self.assertEqual(enqueued,[self.target_id])
        self.assertIsNone(t._dispatch_custody)
        self.assertEqual({i:r for i,r in f.queue['tasks'].items() if i!=self.target_id},
                         {i:r for i,r in before['tasks'].items() if i!=self.target_id})
