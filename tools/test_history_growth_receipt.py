"""A1 counterpart using actual active B3 synthetic writer, no live native."""
import copy
import unittest
from unittest.mock import patch

import resource_history_index as hi
import resource_park as park
import resource_runtime as rt
from resource_payload import PayloadUnavailable
import test_intake_boundary_matrix as boundary


class HistoryGrowthReceipt(unittest.TestCase):
    setUp=boundary.IntakeBoundaryMatrix.setUp
    put=boundary.IntakeBoundaryMatrix.put
    native_call=boundary.IntakeBoundaryMatrix.native_call
    fresh_transport=boundary.IntakeBoundaryMatrix.fresh_transport
    submit=boundary.IntakeBoundaryMatrix.submit
    capture=boundary.IntakeBoundaryMatrix.capture

    def evidence(self):
        return (self.capture(),
                {str(p):p.read_bytes() for root in (self.b3.index.index_root,self.b3.index.anchor_root)
                 for p in root.iterdir() if p.is_file()})

    def test_lost_reply_after_active_b3_history_growth_recalls_once(self):
        # Prior fixture contributed one exact real B3 parked pair. Grow
        # through genuine protected submissions to 8, commit the target
        # before dropping its output, then grow to 24 unrelated HOT peers.
        for i in range(1,8):
            rc,_,err=self.submit('growth-before-'+str(i));self.assertEqual((rc,err),(0,''))
        self.assertEqual(len(self.queue['tasks']),8)
        before_peers=copy.deepcopy(self.queue['tasks'])
        target=str(self.next_id)
        with patch.object(self.transport,'return_id',side_effect=BrokenPipeError) as reply:
            with self.assertRaises(BrokenPipeError):self.submit('growth-lost-reply')
            reply.assert_called_once_with(target)
        self.assertEqual(self.calls.count('add'),9)
        self.assertFalse(self.journal.exists());committed=park.read()[target]
        for i in range(16):
            rc,_,err=self.submit('growth-after-'+str(i));self.assertEqual((rc,err),(0,''))
        self.assertEqual(len(self.queue['tasks']),25)
        self.assertEqual(self.b3.index.audit(),25)
        self.assertEqual(self.b3.index.runtime_root()[1]['runtime']['hot']['count'],25)
        self.assertEqual(park.read()[target],committed)
        self.assertEqual({ident:self.queue['tasks'][ident] for ident in before_peers},before_peers)
        saved=self.evidence()
        self.fresh_transport();self.assertEqual(self.submit('growth-lost-reply'),(0,target+'\n',''))
        self.assertEqual(self.evidence(),saved)
        self.fresh_transport()
        with self.assertRaises((PayloadUnavailable,rt.Deferred,hi.HistoryHeld)):
            self.submit('growth-lost-reply',label='changed label')
        self.assertEqual(self.evidence(),saved)
        self.fresh_transport()
        row=self.queue['tasks'][target];birth=row['created_at']
        try:
            row['created_at']='2001-01-01T00:00:00+00:00'
            faulted=self.evidence()
            with self.assertRaises((PayloadUnavailable,rt.Deferred,hi.HistoryHeld)):
                self.submit('growth-lost-reply')
            self.assertEqual(self.evidence(),faulted)
        finally:row['created_at']=birth
        self.assertEqual(self.evidence(),saved)
        self.assertEqual(self.calls.count('add'),25);self.assertNotIn('enqueue',self.calls)
        self.assertFalse(self.journal.exists())
        self.assertIsNone(self.transport._dispatch_custody);self.assertIsNone(self.transport._intake_observation)


if __name__=="__main__":unittest.main()
