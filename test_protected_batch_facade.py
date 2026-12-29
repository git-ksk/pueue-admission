"""Strict host-facade batch receipts; no real native client or credentials."""
import json
import subprocess
import unittest
from unittest.mock import patch
import test_migration_route as fixture


class BatchFacade(unittest.TestCase):
    setUp=fixture.MigrationRoute.setUp
    put=fixture.MigrationRoute.put
    call=fixture.MigrationRoute.call

    def receipt(self,ident,state='Done',result='Success',code=0,fence='NO_FENCE_OBSERVED'):
        return {'task_id':ident,'pueue_state':state,'wrapper_result':result,
                'payload_state':'EXIT_OBSERVED' if code is not None else 'UNKNOWN',
                'payload_exit_code':code,'cleanup_fence':fence}

    def child(self,rows):
        return {'schema_version':1,'observed_at':'2026-12-29T04:05:06.123456+00:00',
                'consistency':'non_atomic_read_only_snapshot','payload_observations':rows}

    def result(self,body,rc=0):
        raw=body if type(body) is bytes else json.dumps(body).encode()
        return subprocess.CompletedProcess([],rc,raw,b'private child output')

    def test_fixed_order_one_capture_exact_normalized_receipts(self):
        ids=['7','12','8','9'];rows=[self.receipt('7'),self.receipt('12','Done',{'Failed':75},0,'FENCE_OBSERVED'),
                                   self.receipt('8','Running',None,None,'UNKNOWN'),self.receipt('9',None,None,None,'UNKNOWN')]
        with patch.object(fixture.route.subprocess,'run',return_value=self.result(self.child(rows))) as invoke:
            rc,out,err=self.call('observe','protected','status-batch',*ids)
        self.assertEqual((rc,err),(0,''));invoke.assert_called_once()
        self.assertEqual(invoke.call_args.args[0][-len(ids)-2:],['--json','--tasks',*ids]);self.assertLessEqual(invoke.call_args.kwargs['timeout'],10)
        result=json.loads(out);self.assertEqual(set(result),{'schema_version','observed_at','consistency','receipts'})
        self.assertEqual([r['task_id'] for r in result['receipts']],ids)
        for item,row in zip(result['receipts'][:3],rows):
            single=fixture.route.protected_receipt(self.result({'payload_observation':row}),row['task_id'])
            self.assertEqual(item,single)
        self.assertEqual(result['receipts'][3],{'epoch':'protected','task_id':'9','native_state':None,'wrapper_result':None,
                     'wrapper_code':None,'payload_state':'UNKNOWN','payload_exit_code':None,'cleanup_fence':'UNKNOWN'})
        self.assertNotIn('private',out)
        with self.assertRaises(ValueError):fixture.route.protected_receipt(self.result({'payload_observation':rows[3]}),'9')

    def test_maximum_batch_and_late_capture_bound(self):
        ids=['99999999999999999999','0',*map(str,range(1,9))]
        child=self.result(self.child([self.receipt(i) for i in ids]))
        with patch.object(fixture.route.subprocess,'run',return_value=child) as invoke:
            rc,out,err=self.call('observe','protected','status-batch',*ids)
            self.assertEqual((rc,err),(0,''));invoke.assert_called_once()
        self.assertEqual([r['task_id'] for r in json.loads(out)['receipts']],ids)
        with patch.object(fixture.route.time,'monotonic',side_effect=[0,24,25]),patch.object(fixture.route.subprocess,'run',return_value=child) as invoke:
            self.assertEqual(self.call('observe','protected','status-batch',*ids),(75,'','HOLD: observation OBSERVER_TIMEOUT\n'))
            invoke.assert_called_once();self.assertEqual(invoke.call_args.kwargs['timeout'],1)

    def test_invalid_input_never_invokes_observer(self):
        for args in (['protected','status-batch'],['legacy','status-batch','7'],['protected','status-batch','7','7'],
                     ['protected','status-batch','07'],['protected','status-batch','７'],['protected','status-batch','7;command'],
                     ['protected','status-batch',*map(str,range(11))]):
            with self.subTest(args=args),patch.object(fixture.route.subprocess,'run') as invoke:
                self.assertEqual(self.call('observe',*args),(75,'','HOLD: observation ROUTE_UNAVAILABLE\n'));invoke.assert_not_called()

    def test_invalid_common_or_per_task_response_rejects_whole_batch(self):
        rows=[self.receipt('7'),self.receipt('8',None,None,None,'UNKNOWN')];base=self.child(rows)
        bad=[{**base,'schema_version':True},{**base,'observed_at':'not a timestamp'},
             {**base,'observed_at':'2026-12-29T04:05:06+09:00'},{**base,'consistency':'atomic'},
             {**base,'jobs':[]},{**base,'payload_observations':[rows[0]]},{**base,'payload_observations':rows[::-1]},
             {**base,'payload_observations':[rows[0],rows[0]]},
             {**base,'payload_observations':[rows[0],{**rows[1],'wrapper_result':'Success'}]},
             {**base,'payload_observations':[rows[0],{**rows[1],'cleanup_fence':'NO_FENCE_OBSERVED'}]},
             {**base,'payload_observations':[rows[0],{**rows[1],'payload_state':'EXIT_OBSERVED','payload_exit_code':0}]},
             {**base,'payload_observations':[{**rows[0],'payload_exit_code':False},rows[1]]},
             {**base,'payload_observations':[{**rows[0],'private':'redacted'},rows[1]]},
             b'{"schema_version":1,'+json.dumps(base).encode()[1:],b' '*16385,b'private invalid child']
        for body in bad:
            with self.subTest(body=repr(body)[:60]),patch.object(fixture.route.subprocess,'run',return_value=self.result(body)) as invoke:
                self.assertEqual(self.call('observe','protected','status-batch','7','8'),(75,'','HOLD: observation INVALID_RECEIPT\n'))
                invoke.assert_called_once()

    def test_capture_failure_and_post_capture_selector_drift_no_partial_output(self):
        for response,reason in ((self.result(b'private',1),'OBSERVER_UNAVAILABLE'),
                                (OSError('private I/O'),'OBSERVER_UNAVAILABLE'),
                                (subprocess.TimeoutExpired([],10),'OBSERVER_TIMEOUT')):
            kwargs={'side_effect':response} if isinstance(response,Exception) else {'return_value':response}
            with patch.object(fixture.route.subprocess,'run',**kwargs) as invoke:
                self.assertEqual(self.call('observe','protected','status-batch','7'),(75,'','HOLD: observation '+reason+'\n'))
                invoke.assert_called_once()
        def drift(*args,**kwargs):
            self.selector.unlink();return self.result(self.child([self.receipt('7')]))
        with patch.object(fixture.route.subprocess,'run',side_effect=drift) as invoke:
            self.assertEqual(self.call('observe','protected','status-batch','7'),(75,'','HOLD: observation ROUTE_UNAVAILABLE\n'))
            invoke.assert_called_once()

if __name__=='__main__':unittest.main()
