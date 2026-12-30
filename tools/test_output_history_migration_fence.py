"""Regression: output quiescence before actual B3 cold migration.

Uses actual NativeDelivery/ManagedLane, signed output
control, waiting/exit proof, file-backed migrate_shadow and actual output
service; native status/host CLOSED selector are disposable fixture seams.
No actual worker or external payload is executed.
"""
from datetime import datetime,timedelta
from pathlib import Path
import contextlib
import copy
import errno
import os
import shlex
import unittest
from unittest.mock import patch

import resource_compatible_upgrade as upgrade
import resource_history_runtime as history_runtime
import resource_park as park
import resource_runtime as rt
import resource_waiting as waiting
from resource_output import OutputService,OutputPolicy,MAX_TTL,MAX_GRANT
from resource_payload import ManagedAttempt,PrivateRecords,PayloadUnavailable,attempt_record,_json
from resource_diagnostics import DiagnosticWriter
import test_registration_recovery as recovery_fixture
import test_direct_intake_scope as direct_fixture


class MigrationNameIndex(unittest.TestCase):
    def test_old_predicates_exact_with_multiple_tokens_and_unrelated_names(self):
        a,b="a"*32,"b"*32;alias="c"*64
        files={
            "envelope":[a+".bound",alias+".intent",b+".intent",a+"0.bound",".identity-v4"],
            "diagnostic":[a+".diagnostic-index",b+".diagnostic-index",a+"0.diagnostic-index"],
            "manager":[f"resource-payload-token-{a}.json",f"resource-payload-token-{b}.json",
                       f"resource-payload-token-{a}.json.bak","resource-payload-delivery-identity.json"],
            "waiting":[a+".json",b+".json",a+".json.bak","raw-fence.json"],
            "outcome":[a+"-name-with-dashes.json",b+"-name.json",a+"0-name.json","raw-outcome.json"]}
        class Snapshot:
            def __init__(self,names):self.names=names;self.passes=0
            def __iter__(self):
                self.passes+=1
                return iter(self.names)
        sources={kind:Snapshot(names) for kind,names in files.items()}
        indices={kind:history_runtime._migration_name_index(sources[kind],separator)
                 for kind,separator in (("envelope","."),("diagnostic","."),("outcome","-"))}
        exact={kind:frozenset(sources[kind]) for kind in ("envelope","manager","waiting")}
        for token,intent in ((a,alias),(b,b),("d"*32,"e"*64)):
            with self.subTest(token=token):
                selected=history_runtime._migration_archive_names(indices,exact,token,intent)
                expected={
                    "envelope":{n for n in files["envelope"] if n.startswith(token+".") or n==intent+".intent"},
                    "diagnostic":{n for n in files["diagnostic"] if n.startswith(token+".")},
                    "manager":{n for n in files["manager"] if n==f"resource-payload-token-{token}.json"},
                    "waiting":{n for n in files["waiting"] if n==token+".json"},
                    "outcome":{n for n in files["outcome"] if n.startswith(token+"-")}}
                self.assertEqual({k:set(v) for k,v in selected.items()},expected)
                self.assertTrue(all(len(selected[k])==len(v) for k,v in expected.items()))
        self.assertEqual({k:source.passes for k,source in sources.items()},
                         {"envelope":2,"diagnostic":1,"manager":1,"waiting":1,"outcome":1})
        with self.assertRaises(TypeError):indices["envelope"][a]=()


class OutputHistoryMigrationFence(unittest.TestCase):
    put=recovery_fixture.RecoveryTests.put
    submit=direct_fixture.DirectReadScope.submit

    def setUp(self):
        recovery_fixture.RecoveryTests.setUp(self)
        root=self.work.parent
        self.home=root/'manager-home';self.home.mkdir(mode=0o700);(self.home/'.local').mkdir(mode=0o700)
        self.host=root/'login'/'.local'/'pueue-admission-route';self.host.mkdir(mode=0o700,parents=True)
        # Actual installed layout: state is the manager witness root and
        # the protected endpoint (including its new shadow) is its child.
        self.endpoint.root=self.state/'resource-protected-v1';self.endpoint.root.mkdir(mode=0o700)
        self.history.rename(self.endpoint.root/'envelopes');self.history=self.endpoint.root/'envelopes';self.transport.history=self.history
        self.diagnostics.rename(self.endpoint.root/'diagnostics');self.diagnostics=self.endpoint.root/'diagnostics';self.transport.diagnostic_root=self.diagnostics
        self.assertEqual(self.transport.manager_root,self.state)
        homepatch=patch.object(rt,'H',self.home);homepatch.start();self.addCleanup(homepatch.stop)
        self.control=self.endpoint.root/'output-control';self.exports=self.endpoint.root/'output-exports'
        absent=self._testMethodName=='test_optional_absent_no_output_mutation'
        if not absent:
            self.control.mkdir(mode=0o700);self.exports.mkdir(mode=0o700)
        self.assertEqual(self.submit('unit'),(0,'16\n'))
        t=self.transport;row=self.queue['tasks']['16'];row['dependencies']=[];row['envs']={'PUEUE_GROUP':'unit','PUEUE_WORKER_ID':'0'}
        native,_=t.binding('16',row);lane=t.lane();self.bound=lane.bound_attempt(native)
        now=datetime.now().astimezone();enqueued=row['status']['Queued']['enqueued_at'];start=now.isoformat()
        self.attempt=(enqueued,start);self.clock=int(now.timestamp())
        row['status']={'Running':{'enqueued_at':enqueued,'start':start}}
        with PrivateRecords(self.history)._directory() as fd:
            PrivateRecords(self.history)._publish_record(fd,native.token+'.attempt-observed',_json(attempt_record(native,self.attempt)))
        lane.enter(self.bound,self.attempt)
        with t.authorize('claim',self.bound,self.attempt):lane.consume(self.bound,self.payload,self.attempt)
        receipt=waiting.identity('16',row,'unit',native.token);waiting.mark(receipt,'launch-boundary',None)
        launch=waiting.begin_outcome(self.state,receipt,'fixture-birth',slot='v2-'+native.token,task='16',created=native.created_at)
        waiting.record_payload_exit(self.state,launch,12345,0)
        records={'stdout':{'prefix':bytearray(b'private-synthetic\x00\xff'),'total':19,'complete':True},
                 'stderr':{'prefix':bytearray(b'other-synthetic'),'total':15,'complete':True}}
        for rec in records.values():rec['total']=len(rec['prefix'])
        self.expected=bytes(records['stdout']['prefix'])
        if not absent:
            service=self.service()
            writer=DiagnosticWriter(self.diagnostics,t.lane,self.bound,self.attempt,service.control)
            self.assertEqual(writer.publish(records),'complete')
        self.end=(now+timedelta(seconds=2)).isoformat()
        waiting.mark(receipt,'terminal',None,result=0)
        row['status']={'Done':{'enqueued_at':enqueued,'start':start,'end':self.end,'result':'Success'}}
        # Unprotected, terminal tail ensures protected attempt is not kept HOT
        # merely because it is the final native numeric row.
        self.queue['tasks']['17']={**copy.deepcopy(row),'id':17,'command':'/bin/true','original_command':'/bin/true',
                                  'label':'synthetic raw tail'}
        self.clock+=3
        self.grant='d'*32;self.name='approved.bin'
        if not absent:self.assertEqual(service.terminal('16',self.attempt)[3],0)

    def service(self):return OutputService(self.transport,OutputPolicy(),self.control,self.exports,lambda:self.clock)

    def grant_read(self):
        service=self.service();ctl=service.control
        with ctl.locked() as fd:
            lane=self.transport.lane();now=ctl.now(lane,fd)
            req=service.request('16',self.attempt,'read','stdout',self.name)
            ctl.publish(lane,fd,self.grant+'.grant',{'request':req,'issued':now,'expires':now+60,'grant':self.grant})
        return service

    def failed_export(self,after=False):
        service=self.grant_read();link=os.link
        def fail(src,dst,*args,**kwargs):
            if str(dst)==self.name:
                if after:link(src,dst,*args,**kwargs)
                raise OSError('synthetic output link failure')
            return link(src,dst,*args,**kwargs)
        with patch.object(os,'link',side_effect=fail),self.assertRaisesRegex(OSError,'^synthetic output link failure$'):
            service.execute('16',self.attempt,'read','stdout',self.name,self.grant)
        for suffix in ('.used','.export-intent','.export-file'):
            self.assertTrue((self.control/(self.grant+suffix)).is_file())
        self.temp=self.exports/('.export-'+self.grant+'.pending');self.assertEqual(self.temp.read_bytes(),self.expected)
        self.assertEqual((self.exports/self.name).exists(),after)
        self.clock+=15*86400
        return service

    def snapshot_output(self):
        return {str(p):p.read_bytes() for base in (self.control,self.exports,self.history,self.diagnostics)
                if base.exists() for p in base.iterdir() if p.is_file()}

    def migrate(self):
        before=self.snapshot_output();t=self.transport
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate:
            shadow,proof=history_runtime.migrate_shadow(t,gate,controller,'b'*40,lambda:True,
                                                        host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual(proof['cold_count'],1);self.assertEqual(proof['native_count'],2)
        token=self.bound.token;record=shadow.index.lookup_token(token)
        self.assertEqual(record['state'],'ARCHIVED');self.assertEqual(record['terminal']['payload_state'],'EXIT_OBSERVED')
        self.assertEqual(record['terminal']['cleanup_fence'],'NO_FENCE_OBSERVED')
        self.assertFalse((shadow.envelopes/(token+'.bound')).exists())
        self.assertFalse((shadow.diagnostics/(token+'.diagnostic-stdout')).exists())
        for name,value in before.items():self.assertEqual(Path(name).read_bytes(),value)
        t.history_runtime=shadow;shadow.activate()
        return shadow,proof,before

    def migration_hold(self):
        import resource_compatible_upgrade as upgrade
        before=self.snapshot_output();native=copy.deepcopy(self.queue)
        state_before={p.name:p.read_bytes() for p in self.state.iterdir() if p.is_file()}
        endpoint_before=set(p.name for p in self.endpoint.root.iterdir())
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate:
            with self.assertRaises((PayloadUnavailable,ValueError,OSError,history_runtime.hi.HistoryHeld)):
                history_runtime.migrate_shadow(self.transport,gate,controller,'b'*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual(self.snapshot_output(),before);self.assertEqual(self.queue,native)
        self.assertEqual(set(p.name for p in self.endpoint.root.iterdir()),endpoint_before)
        self.assertFalse((self.endpoint.root/history_runtime.SHADOW).exists())
        self.assertFalse((self.state/history_runtime.ANCHOR_ROOT).exists())
        self.assertFalse((self.state/history_runtime.MARKER).exists())
        self.assertFalse((self.home/'.local'/history_runtime.REQUIRED).exists())
        for name,data in state_before.items():self.assertEqual((self.state/name).read_bytes(),data)
        return before

    def test_expired_consumed_grant_old_exact_reconciliation_succeeds(self):
        service=self.failed_export();self.assertEqual(service.reconcile('16',self.attempt,'stdout',self.name,self.grant),'ABORTED')
        self.assertFalse(self.temp.exists());self.assertFalse((self.exports/self.name).exists())
        self.assertTrue((self.control/(self.grant+'.export-reconciled')).exists())

    def test_pending_consumed_grant_blocks_migration_then_exact_reconcile_allows(self):
        service=self.failed_export();self.migration_hold()
        self.assertEqual(self.temp.read_bytes(),self.expected)
        self.assertEqual(service.reconcile('16',self.attempt,'stdout',self.name,self.grant),'ABORTED')
        self.assertFalse(self.temp.exists());self.assertFalse((self.exports/self.name).exists())
        self.migrate()

    def test_expired_after_link_old_exact_reconciliation_preserves_final(self):
        service=self.failed_export(after=True);final=self.exports/self.name
        self.assertEqual(final.stat().st_nlink,2)
        self.assertEqual(service.reconcile('16',self.attempt,'stdout',self.name,self.grant),'PRESERVED')
        self.assertFalse(self.temp.exists());self.assertEqual(final.read_bytes(),self.expected);self.assertEqual(final.stat().st_nlink,1)

    def test_linked_temp_and_final_block_migration_then_preserved(self):
        service=self.failed_export(after=True);final=self.exports/self.name
        inode=final.stat().st_ino;self.assertEqual(final.stat().st_nlink,2)
        self.migration_hold()
        self.assertEqual(final.stat().st_ino,inode);self.assertEqual(final.stat().st_nlink,2)
        self.assertEqual(service.reconcile('16',self.attempt,'stdout',self.name,self.grant),'PRESERVED')
        self.assertEqual(final.read_bytes(),self.expected);self.assertEqual(final.stat().st_nlink,1)
        self.migrate()

    def test_partial_prune_intent_blocks_migration(self):
        self.clock+=MAX_TTL+10
        service=self.service();ctl=service.control;token=self.bound.token
        with ctl.locked() as fd:
            lane=self.transport.lane();now=ctl.now(lane,fd)
            request=service.request('16',self.attempt,'prune','','')
            ctl.publish(lane,fd,self.grant+'.grant',{'request':request,'issued':now,'expires':now+60,'grant':self.grant})
        unlink=os.unlink
        def fail(path,*args,**kwargs):
            if str(path)==token+'.diagnostic-stderr':raise OSError('synthetic second prune unlink failure')
            return unlink(path,*args,**kwargs)
        with patch.object(os,'unlink',side_effect=fail),self.assertRaisesRegex(OSError,'^synthetic second prune unlink failure$'):
            service.execute('16',self.attempt,'prune','','',self.grant)
        self.assertFalse((self.diagnostics/(token+'.diagnostic-stdout')).exists())
        self.assertTrue((self.diagnostics/(token+'.diagnostic-stderr')).exists())
        self.assertTrue((self.control/(token+'.prune-intent')).exists())
        self.assertFalse((self.control/(token+'.pruned')).exists())
        self.clock+=8*86400;self.migration_hold()
        self.assertTrue((self.control/(token+'.prune-intent')).exists());self.assertFalse((self.control/(token+'.pruned')).exists())

    def test_held_output_ex_lock_blocks_migration(self):
        self.clock+=15*86400;service=self.service()
        with service.control.locked():self.migration_hold()
        self.migrate()

    def test_corrupt_control_before_shadow_publication_blocks(self):
        service=self.failed_export();self.assertEqual(service.reconcile('16',self.attempt,'stdout',self.name,self.grant),'ABORTED')
        grant=self.control/(self.grant+'.grant');data=grant.read_bytes();grant.write_bytes(data[:-1]+bytes([data[-1]^1]))
        self.migration_hold()

    def test_optional_absent_no_output_mutation(self):
        self.clock+=15*86400
        self.assertFalse(self.control.exists());self.assertFalse(self.exports.exists())
        self.migrate()
        self.assertFalse(self.control.exists());self.assertFalse(self.exports.exists())

    def test_separate_manager_witness_layout_still_exact(self):
        # Older isolated fixtures have a distinct witness directory; there
        # the original observer's metadata tuple must remain entirely exact.
        import resource_delivery as delivery
        manager=self.work.parent/'manager-witness';manager.mkdir(mode=0o700)
        for path in self.state.iterdir():
            if path.name==delivery._MANAGER_IDENTITY or path.name.startswith('resource-payload-token-'):
                path.rename(manager/path.name)
        self.transport.manager_root=manager
        before=tuple((p.name,p.read_bytes(),history_runtime.hi._pin(p.lstat())) for p in sorted(manager.iterdir()))
        self.clock+=15*86400
        self.migrate()
        self.assertEqual(tuple((p.name,p.read_bytes(),history_runtime.hi._pin(p.lstat())) for p in sorted(manager.iterdir())),before)

    def test_installed_layout_parent_exact_only_known_added_child(self):
        # Include the actual borrowed controller lock in the initial parent
        # inventory; the only state additions should be the anchor and mode
        # marker, and only the shadow in the nested endpoint parent.
        with rt.lock(self.state/'resource-park-controller.lock'),rt.Gate(wait=1):pass
        before_state={p.name:p.lstat().st_ino for p in self.state.iterdir()}
        before_endpoint={p.name:p.lstat().st_ino for p in self.endpoint.root.iterdir()}
        self.clock+=15*86400
        self.migrate()
        after_state={p.name:p.lstat().st_ino for p in self.state.iterdir()}
        after_endpoint={p.name:p.lstat().st_ino for p in self.endpoint.root.iterdir()}
        self.assertEqual(set(after_state)-set(before_state),{history_runtime.ANCHOR_ROOT,history_runtime.MARKER})
        self.assertEqual(set(after_endpoint)-set(before_endpoint),{history_runtime.SHADOW})
        self.assertTrue(all(after_state[k]==v for k,v in before_state.items()))
        self.assertTrue(all(after_endpoint[k]==v for k,v in before_endpoint.items()))

    def test_migration_hot_capacity_holds_before_any_new_namespace(self):
        # Reduced-cap ordering seam only: one real recent authenticated
        # HOT pair exceeds cap0 just as HOT257 exceeds the real cap256.
        # Actual cap boundary remains covered by the runtime index tests.
        before=self.snapshot_output();native=copy.deepcopy(self.queue)
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate:
            state_names=set(os.listdir(self.state));endpoint_names=set(os.listdir(self.endpoint.root))
            with patch.object(history_runtime.hi,'HOT_LIMIT',0), \
                 patch.object(history_runtime,'_old_terminal',wraps=history_runtime._old_terminal) as classify, \
                 self.assertRaises(history_runtime.hi.HistoryHeld):
                history_runtime.migrate_shadow(self.transport,gate,controller,'b'*40,lambda:True,
                    host_root=self.host,_clock=lambda:self.clock)
            classify.assert_called_once()
            self.assertEqual(set(os.listdir(self.state)),state_names)
            self.assertEqual(set(os.listdir(self.endpoint.root)),endpoint_names)
        self.assertFalse((self.state/history_runtime.ANCHOR_ROOT).exists())
        self.assertFalse((self.state/history_runtime.MARKER).exists())
        self.assertFalse((self.home/'.local'/history_runtime.REQUIRED).exists())
        self.assertEqual(self.snapshot_output(),before);self.assertEqual(self.queue,native)

    def test_read_only_preflight_capacity_and_fresh_build_match(self):
        t=self.transport;old_output=self.snapshot_output();native=copy.deepcopy(self.queue)
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate, \
             upgrade.migration_output_fence(self.endpoint.root) as (output,_):
            state_names=set(os.listdir(self.state));endpoint_names=set(os.listdir(self.endpoint.root))
            def plan():
                return history_runtime.migration_preflight(t,gate,controller,'b'*40,lambda:True,
                    cutoff=self.clock,output_snapshot=lambda:upgrade.verify_output_quiescent(t,output))
            with patch.object(history_runtime.hi,'HOT_LIMIT',0),self.assertRaises(history_runtime.hi.HistoryHeld):
                plan()
            witness=plan()
            self.assertEqual(witness,plan())
            class PreviousTransport:
                def __getattr__(self,name):
                    if name=="manager_root":raise AttributeError(name)
                    return getattr(t,name)
            self.assertEqual(witness,history_runtime.migration_preflight(
                PreviousTransport(),gate,controller,'b'*40,lambda:True,
                cutoff=self.clock,output_snapshot=lambda:upgrade.verify_output_quiescent(t,output)))
            self.assertEqual((witness["hot"],witness["archive"]),(1,0))
            for prior,now in (({**witness,"sha256":"a"*64},self.clock),(witness,self.clock-1)):
                with self.assertRaises(history_runtime.hi.HistoryHeld):
                    history_runtime.migrate_shadow(t,gate,controller,'b'*40,lambda:True,
                        host_root=self.host,_clock=lambda:now,output_check=output,preflight=prior)
            self.assertEqual(set(os.listdir(self.state)),state_names)
            self.assertEqual(set(os.listdir(self.endpoint.root)),endpoint_names)
            self.assertEqual(self.snapshot_output(),old_output);self.assertEqual(self.queue,native)
            _,proof=history_runtime.migrate_shadow(t,gate,controller,'b'*40,lambda:True,
                host_root=self.host,_clock=lambda:self.clock+15*86400,output_check=output,preflight=witness)
        # A newly eligible record is still classified at the fixed cutoff.
        self.assertEqual((proof["hot_count"],proof["cold_count"]),(1,0))

    def test_preflight_archive_byte_floor_and_shard_count_before_write(self):
        t=self.transport;self.clock+=15*86400
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate, \
             upgrade.migration_output_fence(self.endpoint.root) as (output,_):
            state_names=set(os.listdir(self.state));endpoint_names=set(os.listdir(self.endpoint.root))
            def plan():
                return history_runtime.migration_preflight(t,gate,controller,'b'*40,lambda:True,
                    cutoff=self.clock,output_snapshot=lambda:upgrade.verify_output_quiescent(t,output))
            for limit in ("SHARD_ENTRIES","SHARD_LIMIT"):
                with patch.object(history_runtime.hi,limit,0),self.assertRaises(history_runtime.hi.HistoryHeld):
                    plan()
            with patch.object(history_runtime,"ARCHIVE_LIMIT",1),self.assertRaises(history_runtime.hi.HistoryHeld):
                plan()
            with patch.object(history_runtime.os,"statvfs",return_value=type("Full",(),{"f_bavail":0,"f_frsize":4096})()), \
                 self.assertRaises(history_runtime.hi.HistoryHeld):
                plan()
            self.assertEqual(set(os.listdir(self.state)),state_names)
            self.assertEqual(set(os.listdir(self.endpoint.root)),endpoint_names)
            witness=plan()
            self.assertEqual((witness["hot"],witness["archive"]),(0,1))
            h,proof=history_runtime.migrate_shadow(t,gate,controller,'b'*40,lambda:True,
                host_root=self.host,_clock=lambda:self.clock,output_check=output,preflight=witness)
        self.assertEqual(proof["cold_count"],1)
        self.assertEqual(sum(p.stat().st_size for p in h.archive.iterdir()),witness["archive_bytes"])
        self.assertEqual(sum(p.stat().st_size for p in h.index.index_root.glob("shard-*.json")),witness["shard_bytes"])

    def test_migration_hot_capacity_exact_boundary_once_and_old_unchanged(self):
        before=self.snapshot_output();native=copy.deepcopy(self.queue)
        with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate, \
             patch.object(history_runtime.hi,'HOT_LIMIT',1), \
             patch.object(history_runtime,'_old_terminal',wraps=history_runtime._old_terminal) as classify:
            h,proof=history_runtime.migrate_shadow(self.transport,gate,controller,'b'*40,lambda:True,
                host_root=self.host,_clock=lambda:self.clock)
        classify.assert_called_once()
        self.assertEqual((proof['hot_count'],proof['cold_count'],proof['native_count']),(1,0,2))
        self.assertEqual(h.index.audit(),1);self.assertTrue((self.state/history_runtime.MARKER).is_file())
        self.assertEqual(self.snapshot_output(),before);self.assertEqual(self.queue,native)

    def test_migration_cold_pair_not_counted_toward_hot_capacity(self):
        self.clock+=15*86400
        with patch.object(history_runtime.hi,'HOT_LIMIT',0), \
             patch.object(history_runtime,'_old_terminal',wraps=history_runtime._old_terminal) as classify:
            self.migrate()
        classify.assert_called_once()

    def test_migration_pending_lease_emergency_and_native_nonterminal_hold(self):
        # Real private state markers and actual old custody in a synthetic
        # endpoint. No fake native execution, no deleting a real fence.
        for path in (park.REGISTRATION,park.JOURNAL,self.state/('resource-v2-'+self.bound.token+'-lease.json')):
            with self.subTest(marker=path.name):
                self.put(path,{'fixture':'unresolved'})
                try:self.migration_hold()
                finally:path.unlink()
        emergency=self.state/('resource-v2-'+self.bound.token+'-emergency.json')
        self.put(emergency,{'fixture':'unresolved'});old=self.snapshot_output();native=copy.deepcopy(self.queue)
        try:
            with rt.lock(self.state/'resource-park-controller.lock') as c,rt.Gate(wait=1) as g, \
                 self.assertRaisesRegex(rt.Deferred,'emergency supervision fence'):
                history_runtime.migrate_shadow(self.transport,g,c,'b'*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
            self.assertFalse((self.endpoint.root/history_runtime.SHADOW).exists())
            self.assertFalse((self.state/history_runtime.ANCHOR_ROOT).exists())
            self.assertEqual(self.snapshot_output(),old);self.assertEqual(self.queue,native)
        finally:emergency.unlink()
        row=self.queue['tasks']['16'];done=copy.deepcopy(row['status'])
        for status in ({'Running':{'enqueued_at':self.attempt[0],'start':self.attempt[1]}},
                       {'Queued':{'enqueued_at':self.attempt[0]}},
                       {'Stashed':{'enqueue_at':self.end}}):
            with self.subTest(phase=next(iter(status))):
                row['status']=status
                try:self.migration_hold()
                finally:row['status']=copy.deepcopy(done)

    def partial_shadow_write(self,after):
        before=self.snapshot_output();native=copy.deepcopy(self.queue)
        real=history_runtime._write
        def failure(*args,**kwargs):
            if after:real(*args,**kwargs)
            raise OSError(errno.EIO if after else errno.ENOSPC,'synthetic interrupted publication')
        with rt.lock(self.state/'resource-park-controller.lock') as c,rt.Gate(wait=1) as g, \
             patch.object(history_runtime,'_write',side_effect=failure) as wrote, self.assertRaises(OSError) as caught:
            history_runtime.migrate_shadow(self.transport,g,c,'b'*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual(caught.exception.errno,errno.EIO if after else errno.ENOSPC);wrote.assert_called_once()
        shadow=self.endpoint.root/history_runtime.SHADOW;anchor=self.state/history_runtime.ANCHOR_ROOT
        self.assertTrue(shadow.is_dir());self.assertTrue(anchor.is_dir())
        self.assertFalse((self.state/history_runtime.MARKER).exists());self.assertFalse((self.home/'.local'/history_runtime.REQUIRED).exists())
        self.assertEqual(self.snapshot_output(),before);self.assertEqual(self.queue,native)
        partial={p.relative_to(shadow):p.read_bytes() for p in shadow.rglob('*') if p.is_file()}
        self.assertEqual(bool(partial),after)
        # Fresh call cannot silently reinitialize/reopen a partial namespace.
        with rt.lock(self.state/'resource-park-controller.lock') as c,rt.Gate(wait=1) as g, \
             patch.object(history_runtime,'_write',side_effect=AssertionError('partial migration replayed')), \
             self.assertRaises(history_runtime.hi.HistoryHeld):
            history_runtime.migrate_shadow(self.transport,g,c,'b'*40,lambda:True,host_root=self.host,_clock=lambda:self.clock)
        self.assertEqual({p.relative_to(shadow):p.read_bytes() for p in shadow.rglob('*') if p.is_file()},partial)

    def test_migration_enospc_before_first_shadow_file_no_resume(self):self.partial_shadow_write(False)
    def test_migration_eio_after_first_shadow_file_preserves_partial_no_resume(self):self.partial_shadow_write(True)

    def test_ready_new_anchor_and_old_ciphertext_drift_no_activation_parity(self):
        # Existing actual cold migration plus a complete synthetic old proof.
        # No fake installed package/daemon acceptance; all custody files,
        # output fences and original byte digests are real.
        import resource_compatible_upgrade as u
        import resource_delivery as delivery
        t=self.transport;self.clock+=15*86400
        t.endpoint.marker=self.state/'fixture-activation.json';self.put(t.endpoint.marker,{'synthetic':True})
        t.endpoint.authority_snapshot={'synthetic':'authority'}
        for entry in self.queue['groups'].values():entry['status']='Running'
        self.queue['groups']['default']={'parallel_tasks':1,'status':'Running'}
        exact_index=self.state/'resource-registration-index.json';self.index.rename(exact_index);park.INDEX=exact_index
        def directory_digest(path,modes=(0o600,)):
            values=[]
            for p in sorted(path.iterdir()):
                mode=p.stat().st_mode&0o777;self.assertIn(mode,modes)
                values.append((p.name,u.sha(u.private_file(p,32*1024*1024,mode))))
            return u.sha(u.canonical(values))
        with rt.lock(self.state/'resource-park-controller.lock') as c,rt.Gate(wait=1) as g, \
             u.migration_output_fence(t.endpoint.root) as (output,_):
            raw=t.raw();obs=t.capture_dispatch(g,c)
            self.assertEqual(delivery._dispatch_digest(raw),obs.evidence['raw'])
            rows=[(i,r['created_at'],r['status'],obs.fingerprint(r)) for i,r in sorted(obs.state['tasks'].items())]
            e=t.endpoint
            authority=[rt.CONFIG.identity_digest,u.sha(e.private(e.marker,4096)),e.queue,e.config_digest,e.authority_snapshot]
            histories={k:directory_digest(p) for k,p in (('envelopes',t.history),('diagnostics',t.diagnostic_root))}
            for k in ('resource-outcomes','resource-waiting'):
                p=self.state/k;histories[k]=directory_digest(p,(0o400,0o600)) if p.exists() else u.sha(b'absent')
            _,histories['maintenance_policy']=u.history_maintenance(t,raw)
            histories['manager_witnesses']=u.sha(u.canonical([(p.name,u.sha(u.private_file(p,4096))) for p in sorted(self.state.iterdir())
                if p.name==delivery._MANAGER_IDENTITY or p.name.startswith('resource-payload-token-')]))
            histories['output_quiescence']=u.verify_output_quiescent(t,output)
            records=park.read()
            before={'native':u.sha(u.canonical(rows)),'native_count':len(rows),'manager':u.sha(u.canonical(authority)),
                    'groups':u.group_digest(t.ad,raw),'histories':histories,'registry':u.sha(u.canonical(records)),
                    'record_count':len(records),'pending':False,'target_registered':False}
            h,proof=history_runtime.migrate_shadow(t,g,c,'b'*40,lambda:True,host_root=self.host,_clock=lambda:self.clock,output_check=output)
            h.activate();t.history_runtime=h
            self.assertEqual(history_runtime.verify_migrated(t,g,c,before,lambda:True,output_check=output),proof)
            for path in (h.anchor/history_runtime.hi.ANCHOR,h.archive/(self.bound.token+'.archive'),self.history/(self.bound.token+'.sealed')):
                data=path.read_bytes();changed=data[:-1]+bytes([data[-1]^1]);path.write_bytes(changed)
                try:
                    with self.assertRaises((ValueError,OSError,PayloadUnavailable,history_runtime.hi.HistoryHeld)):
                        history_runtime.verify_migrated(t,g,c,before,lambda:True,output_check=output)
                    self.assertEqual(path.read_bytes(),changed)
                finally:path.write_bytes(data)
                self.assertEqual(history_runtime.verify_migrated(t,g,c,before,lambda:True,output_check=output),proof)

    def test_migration_namespace_rejects_extra_entry_old_witness_and_replaced_shadow(self):
        # Directly exercise the same held-parent verifier used by migrate_shadow.
        # Every subcase has its own real temp directories, no native mutation.
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        for drift in ('extra','old-file','shadow-replaced','endpoint-replaced','marker-race','none'):
            with self.subTest(drift=drift),TemporaryDirectory() as name:
                base=Path(name).resolve();state=base/'state';state.mkdir(mode=0o700)
                endpoint=state/'resource-protected-v1';endpoint.mkdir(mode=0o700)
                witness=state/'old-witness';witness.write_bytes(b'old');witness.chmod(0o600)
                history=SimpleNamespace(anchor=state/history_runtime.ANCHOR_ROOT,root=endpoint/history_runtime.SHADOW,
                                        marker=state/history_runtime.MARKER)
                with contextlib.ExitStack() as stack:
                    guard=history_runtime._MigrationParents(stack,history)
                    guard.mkdir(history.root);guard.mkdir(history.anchor)
                    # Publication into an exact new directory is permitted;
                    # its final identity is independently pinned at seal.
                    (history.root/'new').mkdir(mode=0o700)
                    if drift=='extra':(state/'unexpected').mkdir(mode=0o700)
                    if drift=='old-file':
                        witness.unlink();witness.write_bytes(b'new');witness.chmod(0o600)
                    if drift=='shadow-replaced':
                        history.root.rename(endpoint/'replaced');history.root.mkdir(mode=0o700)
                    if drift=='endpoint-replaced':
                        endpoint.rename(state/'endpoint-other');endpoint.mkdir(mode=0o700)
                    if drift in ('extra','old-file','shadow-replaced','endpoint-replaced'):
                        with self.assertRaises((OSError,ValueError,PayloadUnavailable,history_runtime.hi.HistoryHeld)):
                            guard.seal()
                        self.assertFalse(history.marker.exists())
                        continue
                    guard.seal()
                    if drift=='marker-race':
                        (history.anchor/'changed').mkdir(mode=0o700)
                        with self.assertRaises((OSError,ValueError,PayloadUnavailable,history_runtime.hi.HistoryHeld)):
                            guard.publish_marker(b'new')
                        self.assertFalse(history.marker.exists())
                    else:
                        guard.publish_marker(b'new');guard.check()
                        self.assertEqual(history.marker.read_bytes(),b'new')
                        self.assertEqual(witness.read_bytes(),b'old')

    def test_output_snapshot_drift_rejected_under_held_lock(self):
        import resource_compatible_upgrade as upgrade
        self.clock+=15*86400
        with self.assertRaises(ValueError):
            with upgrade.migration_output_fence(self.endpoint.root) as (check,_):
                check();clock=self.control/'clock.json';clock.write_bytes(clock.read_bytes());check()
        self.assertFalse((self.endpoint.root/history_runtime.SHADOW).exists())

    def test_unused_grant_expiry_requires_signed_watermark(self):
        service=self.grant_read();self.clock+=15*86400
        self.migration_hold() # wall clock alone never resolves a grant
        with service.control.locked() as fd:service.control.now(self.transport.lane(),fd)
        self.migrate() # normal old service advanced its authenticated clock

    def test_completed_prune_allows_migration_without_implicit_delete(self):
        self.clock+=MAX_TTL+10;service=self.service();ctl=service.control;token=self.bound.token
        with ctl.locked() as fd:
            lane=self.transport.lane();now=ctl.now(lane,fd);req=service.request('16',self.attempt,'prune','','')
            ctl.publish(lane,fd,self.grant+'.grant',{'request':req,'issued':now,'expires':now+60,'grant':self.grant})
        self.assertEqual(service.execute('16',self.attempt,'prune','','',self.grant),'PRUNED')
        self.assertTrue((self.control/(token+'.pruned')).exists())
        self.clock+=8*86400;self.migrate()

    def test_ready_verifier_rejects_changed_previous_output_digest(self):
        import resource_compatible_upgrade as upgrade
        self.clock+=15*86400
        with upgrade.migration_output_fence(self.endpoint.root) as (check,_):old=check()
        self.migrate()
        # Model a legitimate later control rewrite while the host is CLOSED
        # and the earlier fence has been released. Fresh final lock is not
        # sufficient: the authenticated prior output digest must also match.
        clock=self.control/'clock.json';clock.write_bytes(clock.read_bytes())
        with upgrade.migration_output_fence(self.endpoint.root) as (check,_):
            self.assertNotEqual(check(),old)
            with rt.lock(self.state/'resource-park-controller.lock') as controller,rt.Gate(wait=1) as gate:
                with self.assertRaisesRegex(history_runtime.hi.HistoryHeld,'^history index unavailable; hold$'):
                    history_runtime.verify_migrated(self.transport,gate,controller,{'histories':{'output_quiescence':old}},lambda:True,output_check=check)

    def test_partial_diagnostic_capture_without_index_blocks_before_shadow(self):
        # Owned synthetic fixture only: model capture publication stopping
        # before the index, without any export or prune authorization.
        (self.diagnostics/(self.bound.token+'.diagnostic-index')).unlink()
        self.clock+=15*86400;self.migration_hold()
