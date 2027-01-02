"""Real B3 index/custody producer boundary faults, synthetic native endpoint.

No real daemon, worker, external payload or installed account is used. The
selector/mode authority is a synthetic gate-held seam; actual B3 reserve,
pending bind, index/root/anchor and typed keyed lookup run unchanged.
"""
from contextlib import contextmanager,redirect_stdout,redirect_stderr
from datetime import datetime
import copy
import io
import json
import os
from pathlib import Path
import shlex
import unittest
from unittest.mock import patch

import resource_admission as ad
import resource_delivery as delivery
import resource_history_index as hi
import resource_history_lookup as hl
import resource_history_runtime as hr
import resource_park as park
import resource_runtime as rt
from resource_payload import ManagedLane,PrivateRecords,KeyRef,PayloadUnavailable
import test_history_index as index_fixture
import test_registration_recovery as recovery_fixture


class IntakeBoundaryMatrix(unittest.TestCase):
    put=recovery_fixture.RecoveryTests.put

    def setUp(self):
        recovery_fixture.RecoveryTests.setUp(self)
        self.next_id=getattr(self,"first_native_id",16)
        self.endpoint.call.side_effect=self.native_call
        t=self.transport;lane=t.lane();key=lane._current();ref=KeyRef(key.key_id,key.version)
        self.generation={'key_ref':ref.record(),'key_proof':lane._commitment(ref,key.key)}
        ip=self.state/'b3-index';ap=self.state/'b3-anchor'
        for path in (ip,ap):path.mkdir(mode=0o700)
        self.b3=object.__new__(hr.RuntimeHistory);self.b3.transport=t
        self.b3.keys={'aggregate':b'g'*32,'tail':b't'*32}
        self.b3.index=hi.HistoryIndex(ip,ap,self.scope.record(),lane._identity_ref.record(),b'i'*32,b'a'*32)
        self.b3.read_root=self.b3.index.runtime_root
        epoch='c'*32;configuration=rt.CONFIG.identity_digest;policy=t.policy_digest();endpoint=t.endpoint.config_digest
        context=[self.scope.record(),lane._identity_ref.record(),epoch,configuration,self.generation,policy,endpoint]
        descriptor={'pair_count':0,'native_count':0,'cold':hr.retained_descriptor({},context,self.b3.keys['aggregate']),
                    'hot':hi.runtime_projection([]),'policy':policy,'endpoint_config':endpoint,'pending_token':None,
                    'raw_pending':None,'cold_registry_max_created':None,'raw':hr.raw_descriptor({},context,self.b3.keys['aggregate'])}
        manifest=index_fixture.manifest([],self.generation,None,native_count=0)
        manifest.update(deployment=self.scope.deployment,config_digest=configuration)
        self.b3.index.initialize([],manifest,self.generation,None,epoch,runtime=descriptor)
        @contextmanager
        def authority_scope(gate):
            self.assertIsNotNone(gate.fd)
            def observe():
                return hl.Authority(hl.HistoryMode.EXPECTED_ACTIVE,hl.Evidence.CURRENT,
                    (self.scope.owner,self.scope.application,self.scope.deployment),
                    (lane._identity_ref.key_id,lane._identity_ref.version),(ref.key_id,ref.version,self.generation['key_proof']),
                    '1'*64,configuration,'2'*64,True,True,self.b3.index.current())
            yield observe
        self.b3.authority_scope=authority_scope
        t.history_runtime=self.b3
        # A genuine prior protected parked record remains untouched in
        # every fault scenario. No synthetic successful child or receipt.
        self.assertEqual(self.submit('prior-fixture-key'),(0,str(getattr(self,"first_native_id",16))+'\n',''))
        self.before=self.capture()
        self.target='17'

    def fresh_transport(self):
        recovery_fixture.RecoveryTests.fresh_transport(self)
        self.b3.transport=self.transport;self.transport.history_runtime=self.b3

    def native_call(self,args,*,timeout=None):
        self.calls.append(args[0])
        if args==['status','--json']:return json.dumps(self.queue).encode()
        if args[0]=='add':
            self.assertIsNone(self.transport._dispatch_custody)
            i=str(self.next_id);self.next_id+=1
            wire=shlex.join(args[args.index('--')+1:]);group=args[args.index('--group')+1]
            self.queue['tasks'][i]={'id':int(i),'command':wire,'original_command':wire,'path':str(self.endpoint.cwd),
                'label':delivery.NATIVE_LABEL,'group':group,'created_at':datetime.now().astimezone().isoformat(),
                'status':{'Stashed':{'enqueue_at':None}},'dependencies':[]}
            return i.encode()
        if args[0]=='enqueue':
            self.assertIsNone(self.transport._dispatch_custody)
            row=self.queue['tasks'][args[1]]
            self.assertEqual(row['status'],{'Stashed':{'enqueue_at':None}})
            row['status']={'Queued':{'enqueued_at':datetime.now().astimezone().isoformat()}}
            return b''
        raise AssertionError('unexpected native call')

    def submit(self,key,*,kind='unit',command=None,cwd=None,env=None,disk=512,floor=15.0,label='synthetic label'):
        prior=os.getcwd();out=io.StringIO();err=io.StringIO()
        try:
            os.chdir(self.work if cwd is None else cwd)
            with patch.object(park,'intake_enabled',return_value=True),redirect_stdout(out),redirect_stderr(err):
                rc=self.transport.submit(kind,label,command or ['/bin/true','password=synthetic-only'],
                    disk,floor,key,env=self.payload.env if env is None else env)
            return rc,out.getvalue(),err.getvalue()
        except BaseException as exc:
            self.assertEqual(out.getvalue(),'')
            self.failure_output=err.getvalue();raise
        finally:os.chdir(prior)

    def capture(self):
        return {'queue':copy.deepcopy(self.queue),'files':{str(p):p.read_bytes() for root in (self.history,self.registry)
                    for p in root.iterdir() if p.is_file()},'registry_index':self.index.read_bytes(),
                'root':self.b3.index.current(),'root_runtime':self.b3.index.runtime_root()[1]['runtime'],
                'journal':self.journal.read_bytes() if self.journal.exists() else None,
                'manager':{p.name:p.read_bytes() for p in self.state.glob('resource-payload-token-*.json')},
                'add':self.calls.count('add'),'enqueue':self.calls.count('enqueue')}

    def unchanged(self,old):
        self.assertEqual(self.capture(),old)
        self.assertIsNone(self.transport._dispatch_custody);self.assertIsNone(getattr(self.transport,'_intake_observation',None))

    def assert_prior_unchanged(self):
        self.assertEqual(self.queue['tasks']['16'],self.before['queue']['tasks']['16'])
        for name,contents in self.before['files'].items():self.assertEqual(Path(name).read_bytes(),contents)

    def lookup(self,key):
        with rt.observation_gate() as gate:
            return self.transport.observe_request(gate,delivery.time.monotonic()+4,key)[:2]

    def test_read_only_request_lookup_after_lost_reply_and_unknown_key(self):
        self.fresh_transport()
        self.assertEqual(self.lookup("prior-fixture-key"),("MATCH","16"))
        self.assertEqual(self.lookup("missing-fixture-key"),("NOT_FOUND",None))
        self.unchanged(self.before)
        self.queue["tasks"]["16"]["created_at"]=datetime.now().astimezone().isoformat()
        with self.assertRaises((ValueError,RuntimeError,rt.Deferred)):self.lookup("prior-fixture-key")

    def test_writer_publication_excludes_activation_and_observation(self):
        import resource_protected as protected
        from concurrent.futures import ThreadPoolExecutor
        # Stop the actual index writer at each publication. A reader using
        # the old ordering observes an incomplete snapshot. The serialized
        # entry cannot open it. Bound this fixture's second gate to zero.
        replace=hi._replace
        gate=rt.Gate
        seen=set()
        def compete():
            with self.assertRaises(hi.HistoryHeld):self.b3.index.current()
            with self.assertRaises(rt.Deferred),rt.observation_gate():pass
            with patch.object(rt,"Gate",side_effect=lambda wait:gate(wait=0)),patch.object(
                    protected,"InstalledTransport",side_effect=AssertionError("entered before commit")),patch.object(
                    rt,"SOURCE_DELIVERY",None),redirect_stderr(io.StringIO()) as errors,self.assertRaises(rt.LockBusy):
                protected.activate(rt,ad,producer=True)
            self.assertEqual(errors.getvalue(),"INTAKE HOLD stage=activation-gate\n")
        def boundary(fd,name,*args):
            replace(fd,name,*args)
            kind="shard" if name.startswith("shard-") else name
            if kind in ("shard",hi.ROOT,hi.ANCHOR) and kind not in seen:
                seen.add(kind)
                pool.submit(compete).result(timeout=3)
        with ThreadPoolExecutor(max_workers=1) as pool,patch.object(hi,"_replace",side_effect=boundary):
            self.assertEqual(self.submit("contended"),(0,"17\n",""))
        self.assertEqual(seen,{"shard",hi.ROOT,hi.ANCHOR})
        self.assertEqual(self.lookup("contended"),("MATCH","17"))
        self.assertEqual(self.calls.count("add"),2)
        with rt.Gate():pass

    def test_native_reuse_during_lookup(self):
        self.fresh_transport()
        lookup=self.b3.index.lookup_alias
        def mutate(alias):
            self.queue["tasks"]["16"]["created_at"]=datetime.now().astimezone().isoformat()
            return lookup(alias)
        with patch.object(self.b3.index,"lookup_alias",side_effect=mutate),self.assertRaises(PayloadUnavailable):
            self.lookup("prior-fixture-key")

    def test_lookup_rejects_ambiguous_mapping_missing_custody_and_expiry(self):
        records=park.read()
        records["17"]=copy.deepcopy(records["16"])
        with patch.object(park,"read",return_value=records),self.assertRaises(PayloadUnavailable):
            self.lookup("prior-fixture-key")
        with patch.object(ManagedLane,"_continuity",side_effect=PayloadUnavailable),self.assertRaises(PayloadUnavailable):
            self.lookup("missing-fixture-key")
        with rt.observation_gate() as gate,self.assertRaises(PayloadUnavailable):
            self.transport.observe_request(gate,0,"prior-fixture-key")
        self.unchanged(self.before)

    def test_lookup_holds_on_journal_or_registry_mismatch_without_repair(self):
        self.journal.write_bytes(b"{}")
        held=self.capture()
        with self.assertRaises(PayloadUnavailable):self.lookup("missing-fixture-key")
        self.unchanged(held)
        self.journal.unlink()
        self.index.write_bytes(b"{}")
        held=self.capture()
        with self.assertRaises(rt.Deferred):self.lookup("prior-fixture-key")
        self.unchanged(held)

    def test_slow_add_reply_binds_once_across_restart(self):
        original=self.endpoint.call.side_effect
        def slow(args):
            result=original(args)
            if args[0]=="add":
                # The effect is visible but the original caller still owns the gate.
                with self.assertRaises(rt.Deferred),rt.observation_gate():pass
                delivery.time.sleep(0.25)
            return result
        with patch.object(self.endpoint.call,"side_effect",slow):
            self.assertEqual(self.submit("slow-response"),(0,"17\n",""))
        before=self.capture()
        self.fresh_transport()
        self.assertEqual(self.submit("slow-response"),(0,"17\n",""))
        self.unchanged(before)
        self.assertEqual((before["add"],before["enqueue"]),(2,0))

    def test_normal_keyed_bind_and_same_id_no_duplicate(self):
        self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''))
        self.assert_prior_unchanged();before=self.capture()
        self.fresh_transport();self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''));self.unchanged(before)
        self.assertEqual(before['add'],2);self.assertEqual(before['enqueue'],0)

    @contextmanager
    def publication_fault(self,stage,after):
        original=PrivateRecords._publish_record;hits=[]
        def write(store,fd,name,data):
            match=(name.startswith('resource-payload-token-') if stage=='manager' else name.endswith('.'+stage))
            if match:
                hits.append(name)
                if not after:raise OSError('synthetic publication failure')
            result=original(store,fd,name,data)
            if match:raise OSError('synthetic publication response lost')
            return result
        with patch.object(PrivateRecords,'_publish_record',write):yield hits
        self.assertEqual(len(hits),1)

    @contextmanager
    def call_fault(self,obj,name,after):
        original=getattr(obj,name);hits=[]
        def fault(*args,**kw):
            hits.append(True)
            if after:original(*args,**kw)
            raise OSError('synthetic boundary fault')
        with patch.object(obj,name,side_effect=fault):yield hits
        self.assertEqual(hits,[True])

    @contextmanager
    def native_fault(self,operation,after):
        original=self.endpoint.call.side_effect;hits=[]
        def fault(args):
            if args[0]!=operation:return original(args)
            hits.append(True)
            if after:original(args)
            else:self.calls.append(operation)
            raise OSError('synthetic native response lost' if after else 'synthetic native request failure')
        self.endpoint.call.side_effect=fault
        try:yield hits
        finally:self.endpoint.call.side_effect=original
        self.assertEqual(hits,[True])

    def keyed_fault(self,context,stage,*,native_added=False,root_pending=False,root_bound=False,artifacts=(),journal=True,recover=False):
        # The only permitted recovery is an already bound/sealed, rooted,
        # unreleased exact stash. Pending/unbound or partial custody holds.
        with context:
            with self.assertRaisesRegex((rt.Deferred,OSError),'^(registration uncertain; do not retry; reconcile journal|synthetic boundary fault)$'):
                self.submit('new-fixture-key')
        self.assertEqual(self.failure_output,'INTAKE HOLD stage='+stage+'\n')
        self.assert_prior_unchanged();self.assertEqual(self.calls.count('enqueue'),0)
        self.assertEqual(set(self.queue['tasks']),{'16','17'} if native_added else {'16'})
        self.assertEqual(self.journal.exists(),journal)
        if journal:
            intent=json.loads(self.journal.read_bytes());token=intent['token'];alias=intent['request_id']
            for ext in ('reserved','sealed','bound','release','direct-returned'):
                self.assertEqual((self.history/(token+'.'+ext)).exists(),ext in artifacts,ext)
            self.assertEqual((self.history/(alias+'.intent')).exists(),'intent' in artifacts)
            root=self.b3.index.runtime_root()[1]['runtime']
            self.assertEqual(root['pending_token'],token if root_pending else None)
            pair=self.b3.index.lookup_token(token)
            self.assertEqual(pair is not None,root_pending or root_bound)
            if pair is not None:self.assertEqual(pair['binding'] is not None,root_bound)
            if root_bound:self.assertEqual(pair['binding']['task_id'],'17')
            self.assertNotIn('17',park.read())
        held=self.capture()
        self.fresh_transport()
        if not journal:
            self.unchanged(self.before)
            self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''));return
        # Same request and another key both must HOLD until explicit proof.
        for key in ('new-fixture-key','another-fixture-key'):
            with self.assertRaisesRegex((PayloadUnavailable,hi.HistoryHeld),'^(protected delivery held|history index unavailable; hold)$'):
                self.submit(key)
            self.assertIn(self.failure_output,('INTAKE HOLD stage=initial-snapshot\n','INTAKE HOLD stage=context\n'))
            self.unchanged(held)
            self.fresh_transport()
        if recover:
            with self.assertRaisesRegex(rt.Deferred,'^protected registration recovery held$'):
                park.reconcile_registration('wrong-fixture-key')
            self.unchanged(held)
            self.assertEqual(park.reconcile_registration('new-fixture-key'),'17')
            self.assertFalse(self.journal.exists());self.assertEqual(self.calls.count('add'),2)
            accepted=self.capture();self.fresh_transport()
            self.assertEqual(self.submit('new-fixture-key'),(0,'17\n',''));self.unchanged(accepted)
        else:
            with self.assertRaisesRegex(rt.Deferred,'^protected registration recovery held$'):
                park.reconcile_registration('new-fixture-key')
            self.unchanged(held)

    def direct_fault(self,context,stage,*,native_added=False,queued=False,root_pending=False,root_bound=False,artifacts=(),resolved=False):
        with context:
            with self.assertRaisesRegex((PayloadUnavailable,hi.HistoryHeld,OSError),'^(protected delivery held|history index unavailable; hold|synthetic .*|payload unavailable)$'):
                self.submit(None)
        self.assertEqual(self.failure_output,'INTAKE HOLD stage='+stage+'\n')
        self.assert_prior_unchanged();self.assertFalse(self.journal.exists())
        self.assertEqual(set(self.queue['tasks']),{'16','17'} if native_added else {'16'})
        if native_added:
            row=self.queue['tasks']['17'];words=shlex.split(row['command']);token=words[words.index('--token')+1]
            self.assertEqual(set(row['status']),{'Queued'} if queued else {'Stashed'})
            for ext in ('reserved','sealed','bound','release','direct-returned'):
                self.assertEqual((self.history/(token+'.'+ext)).exists(),ext in artifacts,ext)
            root=self.b3.index.runtime_root()[1]['runtime'];self.assertEqual(root['pending_token'],token if root_pending else None)
            pair=self.b3.index.lookup_token(token);self.assertEqual(pair['binding'] is not None,root_bound)
        self.assertNotIn('17',park.read())
        held=self.capture();self.fresh_transport()
        if resolved:
            # Durable direct ACK record resolves this attempt. Direct has
            # no caller request ID; a new explicit submission is NOT replay
            # semantics. Only read-only exact receipt inspection is tested.
            self.transport.unfinished_direct();self.unchanged(held)
        else:
            with self.assertRaisesRegex((PayloadUnavailable,hi.HistoryHeld),'^(protected delivery held|history index unavailable; hold)$'):
                self.submit(None)
            self.assertEqual(self.failure_output,'INTAKE HOLD stage=initial-snapshot\n')
            self.unchanged(held)

    def test_keyed_journal_before_publication_safe_retry(self):
        self.keyed_fault(self.call_fault(park,'write_registration_intent',False),'registration-journal',journal=False)
    def test_keyed_journal_after_publication_holds(self):
        self.keyed_fault(self.call_fault(park,'write_registration_intent',True),'registration-journal')
    def test_keyed_root_reserve_before_publication_holds(self):
        self.keyed_fault(self.call_fault(self.b3.index,'insert_pair',False),'reservation')
    def test_keyed_root_reserve_after_publication_holds(self):
        self.keyed_fault(self.call_fault(self.b3.index,'insert_pair',True),'reservation',root_pending=True)
    def test_keyed_manager_before_publication_holds(self):
        self.keyed_fault(self.publication_fault('manager',False),'reservation',root_pending=True)
    def test_keyed_manager_after_publication_holds(self):
        self.keyed_fault(self.publication_fault('manager',True),'reservation',root_pending=True)
    def test_keyed_reservation_before_publication_holds(self):
        self.keyed_fault(self.publication_fault('reserved',False),'reservation',root_pending=True)
    def test_keyed_reservation_after_publication_holds(self):
        self.keyed_fault(self.publication_fault('reserved',True),'reservation',root_pending=True,artifacts=('reserved',))
    def test_keyed_alias_before_publication_holds(self):
        self.keyed_fault(self.publication_fault('intent',False),'reservation',root_pending=True,artifacts=('reserved',))
    def test_keyed_alias_after_publication_holds(self):
        self.keyed_fault(self.publication_fault('intent',True),'reservation',root_pending=True,artifacts=('reserved','intent'))
    def test_keyed_native_add_before_effect_holds(self):
        self.keyed_fault(self.native_fault('add',False),'native-add',root_pending=True,artifacts=('reserved','intent'))
    def test_keyed_native_add_after_effect_holds(self):
        self.keyed_fault(self.native_fault('add',True),'native-add',native_added=True,root_pending=True,artifacts=('reserved','intent'))
    def test_keyed_seal_before_publication_holds(self):
        self.keyed_fault(self.publication_fault('sealed',False),'native-bind',native_added=True,root_pending=True,artifacts=('reserved','intent'))
    def test_keyed_seal_after_publication_holds(self):
        self.keyed_fault(self.publication_fault('sealed',True),'native-bind',native_added=True,root_pending=True,artifacts=('reserved','intent','sealed'))
    def test_keyed_bound_before_publication_holds(self):
        self.keyed_fault(self.publication_fault('bound',False),'native-bind',native_added=True,root_pending=True,artifacts=('reserved','intent','sealed'))
    def test_keyed_bound_after_publication_holds_until_root_commit(self):
        self.keyed_fault(self.publication_fault('bound',True),'native-bind',native_added=True,root_pending=True,artifacts=('reserved','intent','sealed','bound'))
    def test_keyed_root_bind_before_publication_holds(self):
        self.keyed_fault(self.call_fault(self.b3.index,'bind_pair',False),'native-bind',native_added=True,root_pending=True,artifacts=('reserved','intent','sealed','bound'))
    def test_keyed_root_bind_after_publication_exact_reconcile(self):
        self.keyed_fault(self.call_fault(self.b3.index,'bind_pair',True),'native-bind',native_added=True,root_bound=True,artifacts=('reserved','intent','sealed','bound'),recover=True)

    def test_direct_stash_observations_authenticate_once_each_and_reread_across_release(self):
        t=self.transport;h=self.b3;original=t.native;observations=[]
        def native(raw,token,ctx,phase,**kwargs):
            staged=h.index.runtime_root()[1]["runtime"]["pending_token"]
            release=(t.history/(token+".release")).exists()
            with patch.object(h,"verify_hot",wraps=h.verify_hot) as hot, \
                 patch.object(h,"hot_pairs",wraps=h.hot_pairs) as pairs:
                result=original(raw,token,ctx,phase,**kwargs)
            self.assertEqual((hot.call_count,pairs.call_count),(1,1))
            observations.append((staged==token,release,kwargs.get("lane"),t._dispatch_custody))
            return result
        with patch.object(t,"native",side_effect=native), \
             patch.object(park,"tick_budget",wraps=park.tick_budget) as alarm:
            self.assertEqual(self.submit(None,kind="deploy",disk=1024),(0,'17\n',''))
        alarm.assert_called_once_with(seconds=20)
        self.assertEqual([(pending,released) for pending,released,_,_ in observations],
                         [(True,False),(False,False),(False,True)])
        self.assertEqual(len({id(lane) for _,_,lane,_ in observations}),3)
        self.assertEqual(len({id(view) for _,_,_,view in observations}),3)
        self.assertTrue(all(lane is not None and view is not None and not view.active
                            for _,_,lane,view in observations))
        self.assert_prior_unchanged()
        self.assertEqual(self.calls.count('add'),2)
        self.assertEqual(self.calls.count('enqueue'),1)

    def test_registration_cannot_restart_budget_after_slow_initial_read(self):
        with rt.Gate() as gate,self.transport.intake_observation_scope(gate,deadline=delivery.time.monotonic()+11):
            with self.assertRaisesRegex(rt.Deferred,"insufficient registration time"):
                self.transport.require_commit_budget()
        self.unchanged(self.before)

    def test_final_registry_read_can_exhaust_commit_budget(self):
        check=park._require_no_dispatch_owner
        seen=[]
        def slow(records):
            check(records)
            seen.append(True)
            if len(seen)==2:self.transport._intake_deadline=delivery.time.monotonic()+11
        with patch.object(park,"_require_no_dispatch_owner",side_effect=slow):
            with self.assertRaisesRegex(rt.Deferred,"insufficient registration time"):
                self.submit("slow-final-read")
        self.assertEqual(len(seen),2)
        self.unchanged(self.before)

    def test_missing_index_diagnostic_does_not_rebuild(self):
        before=self.capture()
        self.index.unlink()
        with rt.observation_gate() as gate:
            result=park.recovery_status(self.transport,gate)
        self.assertEqual(result["phase"],"REGISTRY_UNVERIFIED")
        self.assertFalse(self.index.exists())
        self.assertEqual(self.queue,before["queue"])
        self.assertEqual(self.calls.count("add"),before["add"])

    def test_registry_published_but_index_missing_is_diagnostic_only(self):
        write=rt.write_lease
        def interrupted(path,*args,**kwargs):
            if path==park.INDEX:raise OSError("interruption")
            return write(path,*args,**kwargs)
        with patch.object(rt,"write_lease",side_effect=interrupted),self.assertRaisesRegex(rt.Deferred,"registration uncertain"):
            self.submit("index-fault")
        before=self.capture()
        with rt.observation_gate() as gate:
            result=park.recovery_status(self.transport,gate)
        self.assertEqual(result["phase"],"REGISTRY_UNVERIFIED")
        self.assertTrue(result["registration_journal"])
        self.unchanged(before)

    def test_low_remaining_budget_never_publishes_first_intent(self):
        t=self.transport
        original=t.require_commit_budget
        def expire():
            t._intake_deadline=delivery.time.monotonic()+11
            original()
        for key,kind in (("too-late","unit"),(None,"deploy")):
            with self.subTest(kind=kind),patch.object(t,"require_commit_budget",side_effect=expire):
                with self.assertRaisesRegex(rt.Deferred,"insufficient registration time"):
                    self.submit(key,kind=kind,disk=1024)
                self.assertEqual(self.failure_output,"INTAKE HOLD stage=precommit-budget\n")
                self.unchanged(self.before)
                self.assertIsNone(t._intake_deadline)
        with patch.object(t,"require_commit_budget",side_effect=AssertionError("new intent")):
            self.assertEqual(self.submit("prior-fixture-key"),(0,"16\n",""))
        self.unchanged(self.before)

    def test_scoped_snapshot_combines_projection_and_first_lineage_scan(self):
        scans=[]
        original=ManagedLane._generation_history
        def counted(lane,*args,**kwargs):
            scans.append(kwargs.get("project",False))
            return original(lane,*args,**kwargs)
        with rt.Gate(wait=1) as gate,self.transport.dispatch_read_scope(gate), \
             patch.object(ManagedLane,"_generation_history",counted):
            for _ in range(2):
                scans.clear()
                self.assertIn("16",self.transport.snapshot()["tasks"])
                self.assertEqual(scans,[True,False])  # projection and independent exit check
        self.unchanged(self.before)

    def test_projected_binding_is_single_read_and_rejects_wrong_birth(self):
        from dataclasses import replace
        lane=self.transport.lane()
        with lane.snapshot_generation(project_first=True):
            _,_,native=lane.current_projection()[0]
            with patch.object(lane,"_read_record",side_effect=AssertionError("duplicate read")):
                bound=lane.bound_attempt(native)
                lane.check_intent(bound)
                with self.assertRaises(PayloadUnavailable):
                    lane.bound_attempt(replace(native,task_id="999"))
                with self.assertRaises(PayloadUnavailable):
                    lane.check_intent(replace(bound,context=replace(bound.context,disk_mib=999)))
        self.assertIsNone(lane._projected_attempts)
        with patch.object(lane,"_read_record",wraps=lane._read_record) as reads:
            self.assertEqual(lane.bound_attempt(native),bound)
            self.assertGreaterEqual(reads.call_count,3)

    def test_projection_scope_cannot_skip_validation_or_leak_authority(self):
        lane=self.transport.lane()
        with self.assertRaises(PayloadUnavailable),lane.snapshot_generation(project_first=True):
            with self.assertRaises(PayloadUnavailable):lane._no_snapshot_mutation()
            with self.assertRaises(PayloadUnavailable),lane.snapshot_generation():pass
        lane._no_snapshot_mutation()
        with self.assertRaises(RuntimeError),lane.snapshot_generation(project_first=True):
            lane.current_projection()
            with self.assertRaises(PayloadUnavailable):lane._no_snapshot_mutation()
            raise RuntimeError("interruption")
        with patch.object(lane,"_generation_history",wraps=lane._generation_history) as scan:
            lane._current()
            self.assertEqual(scan.call_count,1)

    def test_projection_reads_each_history_record_once_and_detects_drift(self):
        lane=self.transport.lane()
        expected=self.b3.hot_pairs(lane)
        with patch.object(lane,"_read_record",wraps=lane._read_record) as read:
            self.assertEqual(self.b3.verify_hot(lane)[2],expected)
        for suffix in (".intent",".bound",".reserved"):
            self.assertEqual(sum(c.args[0].endswith(suffix) for c in read.call_args_list),1)
        original=lane._history_pin
        def drift(names):
            pin=original(names)
            if not getattr(drift,"seen",False):
                drift.seen=True
                path=next(self.history.glob("*.bound"))
                path.write_bytes(path.read_bytes())
            return pin
        with patch.object(lane,"_history_pin",side_effect=drift),self.assertRaises(PayloadUnavailable):
            self.b3.verify_hot(lane)

    def test_stashed_observation_rejects_root_or_metadata_change_inside_read(self):
        t=self.transport;h=self.b3;raw=t.raw();row=raw["tasks"]["16"]
        lane=t.lane();target,_=t.binding("16",row)
        ctx=lane.bound_attempt(target).context;partition=h._partition
        with patch.object(h.index,"current",wraps=h.index.current) as root:
            def root_drift(*args,**kwargs):
                root.side_effect=lambda:object()
                return partition(*args,**kwargs)
            with patch.object(h,"_partition",side_effect=root_drift),self.assertRaises(hi.HistoryHeld):
                t.native(raw,target.token,ctx,"Stashed",lane=lane)
        original_pin=t._snapshot_metadata_pin
        with patch.object(t,"_snapshot_metadata_pin",side_effect=[original_pin(),("changed",)]), \
             self.assertRaises(hi.HistoryHeld):
            t.native(raw,target.token,ctx,"Stashed",lane=lane)
        self.unchanged(self.before)

    def test_direct_normal_exact_bound_release_ack(self):
        self.assertEqual(self.submit(None),(0,'17\n',''))
        self.assert_prior_unchanged();self.assertEqual(self.calls.count('add'),2);self.assertEqual(self.calls.count('enqueue'),1)
        self.assertEqual(set(self.queue['tasks']['17']['status']),{'Queued'});self.assertFalse(self.journal.exists())
        held=self.capture();self.fresh_transport();self.transport.unfinished_direct();self.unchanged(held)
    def test_direct_release_before_publication_holds(self):
        self.direct_fault(self.publication_fault('release',False),'native-bind',native_added=True,root_bound=True,artifacts=('reserved','sealed','bound'))
    def test_direct_release_after_publication_holds(self):
        self.direct_fault(self.publication_fault('release',True),'native-bind',native_added=True,root_bound=True,artifacts=('reserved','sealed','bound','release'))
    def test_direct_enqueue_before_effect_holds(self):
        self.direct_fault(self.native_fault('enqueue',False),'native-bind',native_added=True,root_bound=True,artifacts=('reserved','sealed','bound','release'))
    def test_direct_enqueue_after_effect_holds(self):
        self.direct_fault(self.native_fault('enqueue',True),'native-bind',native_added=True,queued=True,root_bound=True,artifacts=('reserved','sealed','bound','release'))
    def test_direct_ack_before_publication_holds(self):
        self.direct_fault(self.publication_fault('direct-returned',False),'native-bind',native_added=True,queued=True,root_bound=True,artifacts=('reserved','sealed','bound','release'))
    def test_direct_ack_after_publication_retains_exact_receipt(self):
        self.direct_fault(self.publication_fault('direct-returned',True),'native-bind',native_added=True,queued=True,root_bound=True,artifacts=('reserved','sealed','bound','release','direct-returned'),resolved=True)

    def test_same_key_different_contract_rejected_without_write_or_add(self):
        other=self.work/'different-cwd';other.mkdir(mode=0o700)
        baseline=self.capture()
        cases=({'command':['/bin/true','changed-synthetic']},{'cwd':other},
               {'env':{**self.payload.env,b'SYNTHETIC':'changed'.encode()}},
               {'disk':513},{'floor':16.0},{'kind':'review'})
        for changed in cases:
            with self.subTest(changed=tuple(changed)):
                self.fresh_transport()
                with self.assertRaisesRegex(hi.HistoryHeld,'^history index unavailable; hold$'):
                    self.submit('prior-fixture-key',**changed)
                self.assertEqual(self.failure_output,'INTAKE HOLD stage=context\n')
                self.unchanged(baseline)
        self.fresh_transport();self.assertEqual(self.submit('prior-fixture-key'),(0,'16\n',''));self.unchanged(baseline)
