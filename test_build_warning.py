import unittest, datetime, os, shlex
from unittest.mock import patch
import resource_admission as a
import resource_runtime as r
class BuildWarning(unittest.TestCase):
    def run_admit(self,kind,active=(),pressure=1,free=46,stable=True,path='/new',disk=None):
        with patch.object(r,'compatible',side_effect=lambda x,y:x!=y),patch.object(a,'stable_swap',return_value=stable):
            return a.evaluate(kind,a.DEFAULT_DISK[kind] if disk is None else disk,15 if kind=='build' else 5 if kind=='review' else 10,path,list(active),(free,pressure,(4,4)))
    def denied(self,*args,**kwargs):
        with self.assertRaises(a.RetryAdmission):self.run_admit(*args,**kwargs)
    def test_second_build(self):self.run_admit('build',[('build',3072,'/other')])
    def test_third_build(self):self.denied('build',[('build',3072,'/a'),('build',3072,'/b')])
    def test_build_pair_blocks_same_repo(self):self.denied('build',[('build',3072,'/new')])
    def test_build_pair_requires_green(self):self.denied('build',[('build',3072,'/a')],pressure=2)
    def test_build_pair_requires_swap_trend(self):self.denied('build',[('build',3072,'/a')],stable=False)
    def test_build_pair_requires_disk(self):self.denied('build',[('build',3072,'/a')],free=25)
    def test_build_pair_with_unit_blocked(self):self.denied('build',[('build',3072,'/a'),('unit',512,'/b')])
    def test_unit_cannot_enter_pair(self):self.denied('unit',[('build',3072,'/a'),('build',3072,'/b')])
    def test_review_with_pair(self):self.run_admit('review',[('build',3072,'/a'),('build',3072,'/b')],pressure=2)
    def test_yellow_single_unit_or_build(self):
        for k in ('unit','build'):self.run_admit(k,pressure=2)
    def test_yellow_blocks_second_local(self):
        for k in ('unit','build'):
            for j in ('unit','build'):self.denied(k,[(j,512,'/other')],pressure=2)
    def test_yellow_stale_or_growth(self):
        for k in ('unit','build'):self.denied(k,pressure=2,stable=False)
    def test_yellow_hard_classes_stay_blocked(self):
        for k in a.EXCLUSIVE:self.denied(k,pressure=2)
    def test_exclusive_matrix(self):
        for k in a.EXCLUSIVE:
            self.denied('build',[(k,3072,'/a')]);self.denied(k,[('build',3072,'/a')])
    def test_red_all(self):
        for k in a.GROUP:self.denied(k,pressure=4)
    def test_route_legacy_and_new(self):
        argv=[str(r.B/'resource-submit'),'v2-run','--class','build','--token','a'*32,'--disk-mib','3072','--min-free-gib','15','--','true']
        for g in ('heavy','build'):self.assertEqual(a.task_info({'group':g,'command':shlex.join(argv)})[0],'build')
        self.assertIsNone(a.task_info({'group':'unit','command':shlex.join(argv)}))
    def test_route_drain_fence(self):
        def state(ts):return {'tasks':{'1':{'status':{'Running':{'start':datetime.datetime.fromtimestamp(ts,datetime.timezone.utc).isoformat()}}}}}
        with patch.object(a,'CUTOVER_AT',100):
            self.assertEqual(a.submit_group('build',state(99)),'heavy');self.assertEqual(a.submit_group('build',state(101)),'build');self.assertEqual(a.submit_group('unit',state(99)),'unit');self.assertEqual(a.submit_group('build',{'tasks':{}}),'build')
            self.assertEqual(a.submit_group('build',{'tasks':{'2':{'status':{'Paused':{}}}}}),'heavy')
            with patch.object(a.time,'time',return_value=99):self.assertEqual(a.submit_group('build',{'tasks':{}}),'heavy')
    def test_own_group_mismatch(self):
        argv=[str(r.B/'resource-submit'),'v2-run','--class','build','--token','a'*32,'--disk-mib','3072','--min-free-gib','15','--','true']
        s={'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()},'tasks':{'1':{'group':'heavy','command':shlex.join(argv),'status':{'Running':{}}}}}
        with patch.dict(os.environ,{'PUEUE_GROUP':'build'}):
            with self.assertRaises(r.Deferred):a.own(s,'build','a'*32)
        with patch.dict(os.environ,{'PUEUE_GROUP':'heavy'}):self.assertEqual(a.own(s,'build','a'*32)[0],'1')
    def test_swap_window(self):
        rows=[(t,2,400) for t in range(0,241,30)]
        self.assertTrue(a.swap_window_ok(rows,410,250));self.assertFalse(a.swap_window_ok(rows,912,250));self.assertFalse(a.swap_window_ok(rows,410,400));self.assertFalse(a.swap_window_ok(rows[-3:],410,250));self.assertFalse(a.swap_window_ok([(t,4 if t==30 else p,v) for t,p,v in rows],410,250));self.assertFalse(a.swap_window_ok(rows[:2]+rows[5:],410,250));self.assertFalse(a.swap_window_ok(rows,float('nan'),250))
if __name__=='__main__':unittest.main()
