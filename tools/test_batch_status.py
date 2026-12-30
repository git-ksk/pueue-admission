"""One protected status capture for explicit batches: synthetic real custody only."""
from contextlib import redirect_stderr,redirect_stdout
from datetime import datetime,timedelta
import io
import json
from pathlib import Path
import runpy
import shlex
import signal
import sys
import time
import unittest
from unittest.mock import Mock,patch

import resource_admission as ad
import resource_park as park
import resource_runtime as rt
import resource_waiting as waiting
import test_intake_snapshot_scale as scale


class BatchStatus(unittest.TestCase):
    setUp_fixture=scale.ScaleTests.setUp
    put=scale.ScaleTests.put
    seed=scale.ScaleTests.seed
    fresh_transport=scale.ScaleTests.fresh_transport
    counted=scale.ScaleTests.counted

    def setUp(self):
        self.setUp_fixture()
        self.status=runpy.run_path(str(Path(__file__).resolve().parents[1]/'resource-status'))
        self.ns=self.status['main'].__globals__
        self.ids=['1004','1000','1003','9','1006','1001','1002','1005','1008','1009']
        with rt.Gate(wait=1):pass
        real=self.endpoint.call.side_effect;self.timeouts=[]
        def endpoint(args,*,timeout=None):
            if timeout is not None:
                self.assertEqual(args,['status','--json']);self.assertGreater(timeout,0)
                self.assertLessEqual(timeout,4);self.timeouts.append(timeout)
            return real(args)
        self.endpoint.call.side_effect=endpoint

    def invoke(self,args):
        out,err=io.StringIO(),io.StringIO()
        with patch.object(sys,'argv',['resource-status',*args]),redirect_stdout(out),redirect_stderr(err):
            code=self.status['main']()
        for forbidden in ('synthetic-only',str(self.work),'private fixture'):
            self.assertNotIn(forbidden,out.getvalue()+err.getvalue())
        return code,json.loads(out.getvalue()) if out.getvalue() else None,err.getvalue()

    def assert_writer_free(self):
        self.assertIsNone(self.transport._dispatch_custody)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL),(0.,0.))
        with rt.Gate(wait=1):pass

    def outcome(self,i,payload_exit=0,wrapper='Success',*,partial=False):
        row=self.queue['tasks'][i];stamp=row['created_at'];token='%032x'%(int(i)-999)
        row['status']={'Running':{'enqueued_at':stamp,'start':stamp}}
        receipt=waiting.identity(i,row,'unit',token)
        waiting.mark(receipt,'launch-boundary',None)
        attempt=waiting.begin_outcome(self.state,receipt,'fixture-birth',slot='v2-'+token,task=i,created=stamp)
        if not partial:
            waiting.record_payload_exit(self.state,attempt,12345,payload_exit)
            waiting.mark(receipt,'terminal',None,result=0 if wrapper=='Success' else wrapper['Failed'])
        row['status']={'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':wrapper}}

    def mixed_fixture(self):
        self.seed(0,10)
        self.outcome('1000')
        self.outcome('1001',7,{'Failed':75})
        self.outcome('1003',partial=True)
        self.outcome('1004',0,{'Failed':75})
        self.put(rt.emergency_path('v2-'+'%032x'%(1004-999)),{'partial':'private fixture'})
        self.outcome('1005')
        # Native in-place restart keeps birth/token but invalidates old
        # enqueue/start evidence. It must not inherit that earlier exit 0.
        row=self.queue['tasks']['1005'];stamp=(datetime.fromisoformat(row['created_at'])+timedelta(seconds=1)).isoformat()
        row['status']['Done'].update(enqueued_at=stamp,start=stamp,end=stamp)
        row=self.queue['tasks']['1002'];stamp=row['created_at']
        row['status']={'Running':{'enqueued_at':stamp,'start':stamp}}
        # A reused numeric ID now belongs to a raw Native v2 task with a
        # distinct birth + token. Its old authenticated receipt cannot carry over.
        row=self.queue['tasks']['1006'];stamp=(datetime.fromisoformat(row['created_at'])+timedelta(seconds=1)).isoformat()
        wire=shlex.join([str(rt.B/'resource-submit'),'v2-run','--class','unit','--token','f'*32,
                         '--disk-mib','512','--min-free-gib','15',*rt.config_worker_args(),'--','/bin/true'])
        row.update(command=wire,original_command=wire,created_at=stamp,label='raw private fixture',
                   status={'Done':{'enqueued_at':stamp,'start':stamp,'end':stamp,'result':'Success'}})
        row=self.queue['tasks']['1008'];row['status']={'Queued':{'enqueued_at':row['created_at']}}
        self.queue['tasks']['1009']['status']={'Stashed':{'enqueue_at':None}}

    def test_mixed_receipts_one_index_and_constant_scans_1_5_10_at_40_100_rows(self):
        self.mixed_fixture();self.seed(10,40)
        expected={}
        # Compare the actual existing single-ID CLI on every authenticated
        # requested row on an identical 40-row fixed queue. New raw/missing
        # behavior deliberately differs and is checked explicitly below.
        for ident in self.ids:
            if ident in ('9','1006'):continue
            rc,body,err=self.invoke(['--json','--task',ident]);self.assertEqual((rc,err),(0,''))
            expected[ident]=body['payload_observation']
        self.assertEqual(expected['1000']['payload_exit_code'],0)
        self.assertEqual(expected['1001']['payload_exit_code'],7)
        self.assertEqual(expected['1001']['wrapper_result'],{'Failed':75})
        self.assertEqual(expected['1004']['cleanup_fence'],'FENCE_OBSERVED')
        self.assertEqual(expected['1005']['payload_state'],'UNKNOWN')
        self.assertEqual(expected['1003']['payload_state'],'UNKNOWN')
        self.assertEqual(expected['1002']['pueue_state'],'Running')
        self.assertEqual(expected['1008']['pueue_state'],'Queued')
        self.assertEqual(expected['1009']['pueue_state'],'Stashed')
        for ident in ('9','1006'):expected[ident]=self.status['payload_observation'](None,ident)
        old_reader=waiting.read_waiting_for_outcome
        def read_after_gate(*args,**kwargs):
            self.assert_writer_free()
            return old_reader(*args,**kwargs)
        for count in (40,100):
            if count==100:self.seed(40,100)
            self.assertEqual(len(self.queue['tasks']),count)
            native_before=json.dumps(self.queue,sort_keys=True);registry_before=park.read()
            for size in (1,5,10):
                with self.subTest(rows=count,batch=size):
                    ids=self.ids[:size];offset=len(self.calls);timeouts=len(self.timeouts)
                    classify=Mock(wraps=self.status['task_info'])
                    with patch.dict(self.ns,{'task_info':classify}),patch.object(waiting,'read_waiting_for_outcome',side_effect=read_after_gate),patch.object(self.transport,'authenticated_projection',side_effect=AssertionError('unscoped witness')):
                        (rc,body,err),scans,elapsed=self.counted(lambda:self.invoke(['--json','--tasks',*ids]))
                    self.assertEqual((rc,err),(0,''))
                    self.assertEqual(set(body),{'schema_version','observed_at','consistency','payload_observations'})
                    self.assertEqual(body['consistency'],'non_atomic_read_only_snapshot')
                    self.assertEqual([r['task_id'] for r in body['payload_observations']],ids)
                    self.assertEqual(body['payload_observations'],[expected[i] for i in ids])
                    self.assertEqual(scans,{'manager':2,'generation':2})
                    self.assertEqual(classify.call_count,count)
                    self.assertEqual(self.calls[offset:],['status']);self.assertEqual(len(self.timeouts),timeouts+1)
                    self.assertEqual(datetime.fromisoformat(body['observed_at']).utcoffset(),timedelta(0))
                    self.assert_writer_free()
                    self.assertEqual((json.dumps(self.queue,sort_keys=True),park.read()),(native_before,registry_before))
                    print('PROTECTED_BATCH_STATUS',json.dumps({'rows':count,'batch':size,'scans':scans,'seconds':round(elapsed,4)}),flush=True)

    def test_batch_missing_or_contended_lock_and_no_raw_fallback(self):
        self.seed(0,2);offset=len(self.calls)
        with rt.Gate(wait=1),patch.object(self.transport,'snapshot',side_effect=AssertionError('raw fallback')):
            self.assertEqual(self.invoke(['--json','--tasks','1000','1001']),(1,None,'HOLD: protected batch observation unavailable\n'))
        self.assertEqual(len(self.calls),offset);self.assert_writer_free()
        rt.START.unlink()
        self.assertEqual(self.invoke(['--json','--tasks','1000']),(1,None,'HOLD: protected batch observation unavailable\n'))
        self.assertFalse(rt.START.exists());self.assertEqual(len(self.calls),offset)
        with patch.object(rt,'SOURCE_DELIVERY',None),patch.object(rt,'activate_protected_fixture_observer'),patch.object(rt,'state',side_effect=AssertionError('raw fallback')):
            self.assertEqual(self.invoke(['--json','--tasks','1000']),(1,None,'HOLD: protected batch observation unavailable\n'))

    def test_common_verification_and_timeout_fail_whole_batch(self):
        self.seed(0,2)
        original=self.queue['tasks']['1001']['created_at']
        self.queue['tasks']['1001']['created_at']='2026-12-18T00:00:00+00:00'
        self.assertEqual(self.invoke(['--json','--tasks','1000','1001']),(1,None,'HOLD: protected batch observation unavailable\n'))
        self.queue['tasks']['1001']['created_at']=original;self.assert_writer_free()
        def stalled(args,*,timeout=None):
            self.assertGreater(timeout,0.);self.assertLessEqual(timeout,.06)
            time.sleep(1);raise AssertionError('deadline did not interrupt')
        original_call=self.endpoint.call.side_effect;self.endpoint.call.side_effect=stalled
        try:
            with patch.dict(self.ns,{'STATUS_OBSERVATION_SECONDS':.06}):
                self.assertEqual(self.invoke(['--json','--tasks','1000','1001']),(1,None,'HOLD: protected batch observation unavailable\n'))
        finally:self.endpoint.call.side_effect=original_call
        self.assert_writer_free()
        self.assertEqual(self.invoke(['--json','--tasks','1000','1001'])[0],0)

    def test_invalid_batch_arguments_no_native_read(self):
        before=len(self.calls)
        for args in (['--tasks','1'],['--json','--tasks','01'],['--json','--tasks','1','1'],
                     ['--json','--tasks','1','--tasks','2'],['--json','--task','1','--tasks','2'],
                     ['--json','--tasks','１'],['--json','--tasks',*map(str,range(11))]):
            with self.subTest(args=args),patch.object(sys,'argv',['resource-status',*args]),redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as stopped:
                self.status['main']()
            self.assertEqual(stopped.exception.code,2)
        self.assertEqual(len(self.calls),before)

if __name__=='__main__':unittest.main()
