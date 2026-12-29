"""#84 committed-only retirement, real synthetic custody; no live daemon."""
import contextlib
import io
import json
from pathlib import Path
import os
import runpy
import sys
import time
import unittest
from unittest.mock import patch

import resource_park as park
import resource_runtime as rt
from resource_payload import PayloadUnavailable
import test_dispatch_preflight as preflight
import test_intake_snapshot_scale as scale
import test_registration_recovery as registration


class CommittedRegistration(unittest.TestCase):
    fixture_setup=registration.RecoveryTests.setUp
    setUp=preflight.DispatchPreflight.setUp
    put=registration.RecoveryTests.put
    fresh_transport=registration.RecoveryTests.fresh_transport
    seed=scale.ScaleTests.seed
    counted=scale.ScaleTests.counted
    registry_bytes=preflight.DispatchPreflight.registry_bytes
    service=preflight.DispatchPreflight.service
    absent_release=preflight.DispatchPreflight.absent_release
    submit_capacity=preflight.DispatchPreflight.submit_capacity
    interrupt=registration.RecoveryTests.interrupt
    recover=registration.RecoveryTests.recover

    def committed(self,count):
        self.seed(0,count)
        normal=self.transport.confirm_parked_commit;scans=[]
        def lost(i,record,row):
            result,counts,elapsed=self.counted(lambda:normal(i,record,row))
            self.assertIsNone(result);self.assertIsNone(self.transport._dispatch_custody)
            scans.append((counts,elapsed))
            raise PayloadUnavailable('fixture interruption after confirmation')
        previous=Path.cwd()
        try:
            os.chdir(self.work)
            with patch.object(park,'intake_enabled',return_value=True),patch.object(self.transport,'confirm_parked_commit',side_effect=lost),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(rt.Deferred):self.transport.submit('unit','synthetic label',['/bin/true','password=synthetic-only'],512,15.0,self.request,env=self.payload.env)
            self.assertEqual((out.getvalue(),err.getvalue()),('','INTAKE HOLD stage=commit-confirmation\n'))
        finally:os.chdir(previous)
        self.assertEqual(len(scans),1);self.assertEqual(scans[0][0],{'manager':2,'generation':2})
        self.assertEqual(self.calls.count('add'),1);self.assertTrue(self.journal.exists())
        record=park.read()['16'];self.assertEqual(record['phase'],'parked')
        self.absent_release(record['token']);self.assertEqual(self.enqueued,[])
        print('COMMITTED_CONFIRMATION',json.dumps({'history':count,'scans':scans[0][0],'seconds':round(scans[0][1],4)}),flush=True)
        self.fresh_transport();return record

    def untouched(self):return self.registry_bytes(),self.index.read_bytes(),json.dumps(self.queue,sort_keys=True)

    def case_scale(self,count):
        record=self.committed(count);before=self.untouched();offset=len(self.calls)
        with patch.object(self.transport,'capture_dispatch',wraps=self.transport.capture_dispatch) as capture,patch.object(park.recovery,'recover_locked',side_effect=AssertionError('registration recovery never archives unrelated leases')):
            (out,err),scans,elapsed=self.counted(self.service)
        self.assertEqual((out,err),('','DISPATCH WAIT committed-registration-recovered'))
        self.assertEqual(scans,{'manager':2,'generation':2});capture.assert_called_once()
        self.assertEqual(self.calls[offset:],['status','status']);self.assertFalse(self.journal.exists())
        self.assertEqual(self.untouched(),before);self.assertEqual(self.enqueued,[]);self.absent_release(record['token'])
        self.assertLess(elapsed,8.)
        print('COMMITTED_RETIREMENT',json.dumps({'history':count,'scans':scans,'seconds':round(elapsed,4)}),flush=True)
        self.assertEqual(self.service(),('DISPATCH 16',''));self.assertEqual(self.enqueued,['16'])
        self.assertEqual(self.registry_bytes('16'),{k:v for k,v in before[0].items() if k!='16.json'})
        self.assertEqual(self.index.read_bytes(),before[1]);self.assertEqual(park.read()['16']['phase'],'dispatched')
        self.assertTrue((self.history/(record['token']+'.release')).is_file())
        self.assertEqual(self.submit_capacity(self.request),'16')
        self.assertEqual(self.calls.count('add'),1);self.assertEqual(self.service()[0],'');self.assertEqual(self.enqueued,['16'])

    def test_committed_2(self):self.case_scale(2)
    def test_committed_62(self):self.case_scale(62)
    def test_committed_100(self):self.case_scale(100)

    def incomplete(self,mode):
        self.interrupt(mode);before=self.untouched();journal=self.journal.read_bytes()
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'))
        self.assertEqual(self.untouched(),before);self.assertEqual(self.journal.read_bytes(),journal)
        self.assertEqual(self.enqueued,[]);self.assertEqual(self.calls.count('add'),1)
        self.recover()

    def test_incomplete_before_registry_remains_owner_recovery(self):self.incomplete('before-registry')
    def test_incomplete_before_index_remains_owner_recovery(self):self.incomplete('before-index')

    def test_after_index_sync_interruption_only_retires_complete_journal(self):
        self.interrupt('after-index');before=self.untouched()
        self.assertEqual(self.service(),('','DISPATCH WAIT committed-registration-recovered'))
        self.assertFalse(self.journal.exists());self.assertEqual(self.untouched(),before);self.assertEqual(self.enqueued,[])

    def test_fsync_uncertainty_restores_exact_journal_no_foreign_overwrite(self):
        record=self.committed(2);before=self.untouched();raw=self.journal.read_bytes()
        with patch.object(rt,'sync_directory',side_effect=OSError('pre-retire fsync fixture')):
            self.assertEqual(self.service(),('','DISPATCH HOLD io'))
        self.assertEqual(self.journal.read_bytes(),raw);self.assertEqual(self.untouched(),before)
        normal=park.sync_state;fail=[]
        def sync():
            if not self.journal.exists() and not fail:
                fail.append(True);raise OSError('post-retire fsync fixture')
            return normal()
        with patch.object(park,'sync_state',side_effect=sync):self.assertEqual(self.service(),('','DISPATCH HOLD io'))
        self.assertEqual(fail,[True]);self.assertEqual(self.journal.read_bytes(),raw);self.assertEqual(self.untouched(),before)
        def occupied():
            if not self.journal.exists():
                self.journal.write_bytes(b'foreign fixture');self.journal.chmod(0o600)
                raise OSError('post-retire occupied fixture')
            return normal()
        with patch.object(park,'sync_state',side_effect=occupied):self.assertEqual(self.service(),('','DISPATCH HOLD io'))
        self.assertEqual(self.journal.read_bytes(),b'foreign fixture');self.assertEqual(self.untouched(),before)
        self.assertEqual(self.enqueued,[]);self.absent_release(record['token'])

    def test_corrupt_mismatched_and_duplicate_committed_claims_never_retire(self):
        record=self.committed(2);raw=self.journal.read_bytes();before=self.untouched()
        original=json.loads(raw)
        for field,value in (('payload_hash','f'*64),('request_id','f'*64),('created',time.time()+60),('class','heavy')):
            with self.subTest(field=field):
                self.put(self.journal,{**original,field:value})
                self.assertEqual(self.service(),('','DISPATCH HOLD authority'))
                self.assertEqual(self.untouched(),before)
        self.journal.write_bytes(raw);self.journal.chmod(0o644)
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'));self.journal.chmod(0o600)
        self.journal.unlink();self.journal.symlink_to(self.index)
        self.assertEqual(self.service(),('','DISPATCH HOLD io'));self.assertTrue(self.journal.is_symlink())
        self.journal.unlink();self.journal.write_bytes(raw);self.journal.chmod(0o600)
        # A structurally valid index can still contain a duplicate claimed
        # alias. It is not evidence of a unique committed registration.
        peer='1001';saved=park.read()[peer];old_index=self.index.read_bytes()
        park.save(peer,{**saved,'request_id':record['request_id']})
        rt.write_lease(self.index,park.registration_index(park._read_records()));changed=self.untouched()
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'));self.assertEqual(self.untouched(),changed)
        park.save(peer,saved);self.index.write_bytes(old_index)
        self.assertEqual(self.untouched(),before);self.assertEqual(self.journal.read_bytes(),raw)
        self.assertEqual(self.enqueued,[]);self.absent_release(record['token'])

    def test_retirement_deadline_after_unlink_preserves_fence(self):
        record=self.committed(2);raw=self.journal.read_bytes();before=self.untouched();normal=park.sync_state;fail=[]
        def expire():
            if not self.journal.exists() and not fail:
                fail.append(True);raise park.TickExpired('fixture after unlink')
            return normal()
        with patch.object(park,'sync_state',side_effect=expire):
            self.assertEqual(self.service(),('','DISPATCH HOLD tick-budget stage=protected-registration-retire'))
        self.assertEqual(self.journal.read_bytes(),raw);self.assertEqual(self.untouched(),before)
        self.assertEqual(self.enqueued,[]);self.absent_release(record['token'])

    def test_pending_diagnostic_exact_authenticated_id_only_no_extra_scans(self):
        record=self.committed(2);status=runpy.run_path(str(Path(__file__).resolve().parents[1]/'resource-status'))
        real=self.endpoint.call.side_effect
        self.endpoint.call.side_effect=lambda args,*,timeout=None:real(args)
        def observe():
            with patch.object(sys,'argv',['resource-status','--json']),contextlib.redirect_stdout(io.StringIO()) as out,contextlib.redirect_stderr(io.StringIO()) as err:
                rc=status['main']()
            self.assertEqual((rc,err.getvalue()),(0,''))
            for private in (record['request_id'],record['request_hash'],record['token'],self.request,str(self.work),'synthetic-only'):
                self.assertNotIn(private,out.getvalue())
            return json.loads(out.getvalue())['pending_registration']
        result,scans,_=self.counted(observe)
        self.assertEqual(scans,{'manager':2,'generation':2})
        self.assertEqual((result['state'],result['native_id']),('PENDING_COMMITTED_OBSERVED','16'))
        self.assertIs(type(result['age_seconds']),int);self.assertGreaterEqual(result['age_seconds'],0)
        raw=self.journal.read_bytes();value=json.loads(raw);value['payload_hash']='f'*64;self.put(self.journal,value)
        result,scans,_=self.counted(observe)
        self.assertEqual((result['state'],result['native_id']),('PENDING_UNVERIFIED',None))
        self.assertEqual(scans,{'manager':2,'generation':2})
        self.journal.write_bytes(b'private invalid fixture')
        result=observe();self.assertEqual(result,{'state':'PENDING_UNVERIFIED','age_seconds':None,'native_id':None})
        self.journal.write_bytes(raw)
        # Without an authenticated snapshot the status can report only age.
        summary=park.pending_registration_summary()
        self.assertEqual((summary['state'],summary['native_id']),('PENDING_UNVERIFIED',None))
        self.assertEqual(self.enqueued,[])

    def test_uninstalled_source_fixture_cannot_retire_without_index_authority(self):
        record=self.committed(2);before=self.untouched();raw=self.journal.read_bytes()
        with patch.object(rt,'INSTALLED',False):
            self.assertEqual(self.service(),('','DISPATCH HOLD authority'))
        self.assertEqual(self.untouched(),before);self.assertEqual(self.journal.read_bytes(),raw)
        self.absent_release(record['token']);self.assertEqual(self.enqueued,[])

    def test_stale_release_foreign_lease_and_drift_hold(self):
        record=self.committed(2);before=self.untouched();raw=self.journal.read_bytes()
        token=record['token'];release=self.history/(token+'.release');self.put(release,{'fixture':'not evidence'})
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'));release.unlink()
        lease=self.state/'resource-extra-lease.json';self.put(lease,{'fixture':'not evidence'})
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'));lease.unlink()
        with rt.Gate(wait=1):self.assertEqual(self.service(),('','DISPATCH WAIT lock-busy'))
        row=self.queue['tasks']['16'];row['status']={'Stashed':{'enqueue_at':'future'}}
        self.assertEqual(self.service(),('','DISPATCH HOLD authority'));row['status']={'Stashed':{'enqueue_at':None}}
        target=self.transport.recheck_dispatch_target
        def changed(*args,**kwargs):
            proof=target(*args,**kwargs)
            self.journal.unlink();self.journal.write_bytes(raw);self.journal.chmod(0o600)
            return proof
        with patch.object(self.transport,'recheck_dispatch_target',side_effect=changed):
            self.assertEqual(self.service(),('','DISPATCH HOLD authority'))
        self.assertEqual(self.journal.read_bytes(),raw);self.assertEqual(self.untouched(),before);self.assertEqual(self.enqueued,[])
        self.absent_release(token)

if __name__=='__main__':unittest.main()
