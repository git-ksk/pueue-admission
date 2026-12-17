import unittest, pathlib, tempfile, json, os
from unittest.mock import patch
import resource_admission as a
import resource_runtime as r
class Admission(unittest.TestCase):
    def run_case(self,kind,free=17,pressure=1,active=(),disk=None,floor=None,load=(3,3)):
        with patch.object(r,'compatible',side_effect=lambda x,y:x!=y):
            a.evaluate(kind,a.DEFAULT_DISK[kind] if disk is None else disk,
              (5 if kind=='review' else 15 if kind=='build' else 10) if floor is None else floor,
              '/new',active,(free,pressure,load))
    def test_build_and_review(self):self.run_case('review',active=[('build',3072,'/other')])
    def test_build_after_review(self):self.run_case('build',active=[('review',128,'/other')])
    def test_review_3(self):self.run_case('review',active=[('review',128,'/a'),('review',128,'/b')])
    def test_review_4(self):
        with patch.object(a,'stable_swap',return_value=False):
            with self.assertRaises(r.Deferred):self.run_case('review',active=[('review',128,'/a')]*3)
    def test_unit_2(self):self.run_case('unit',active=[('unit',512,'/a')])
    def test_unit_3(self):
        with patch.object(a,'stable_swap',return_value=False):
            with self.assertRaises(r.Deferred):self.run_case('unit',active=[('unit',512,'/a')]*2)
    def test_same_directory(self):
        with self.assertRaises(r.Deferred):self.run_case('review',active=[('build',3072,'/new')])
    def test_exclusive(self):
        for k in a.EXCLUSIVE:
            with self.assertRaises(r.Deferred):self.run_case('review',active=[(k,128,'/a')])
            with self.assertRaises(r.Deferred):self.run_case(k,active=[('review',128,'/a')])
    def test_disk_forecast(self):
        with self.assertRaises(r.Deferred):self.run_case('build',free=15,disk=6144)
    def test_low_disk(self):
        self.run_case('review',free=8)
        with self.assertRaises(r.Deferred):self.run_case('unit',free=8)
        with self.assertRaises(r.Deferred):self.run_case('review',free=5)
    def test_yellow(self):
        self.run_case('review',pressure=2)
        with patch.object(a,'stable_swap',return_value=False):
            with self.assertRaises(r.Deferred):self.run_case('unit',pressure=2)
        with patch.object(a,'stable_swap',return_value=True):self.run_case('unit',pressure=2)
    def test_red(self):
        with self.assertRaises(r.Deferred):self.run_case('review',pressure=4)
    def test_sustained_load(self):
        with self.assertRaises(r.Deferred):self.run_case('unit',load=(21,22))
    def test_build_limit(self):
        with self.assertRaises(r.Deferred):self.run_case('build',active=[('build',3072,'/a')])
        with patch.object(a,'stable_swap',return_value=True):self.run_case('build',free=40,active=[('build',3072,'/a')])
    def test_class_and_group(self):
        w=[str(r.B/'resource-submit'),'v2-run','--class','review','--token','a'*32,'--disk-mib','128','--min-free-gib','5','--','true']
        import shlex
        t={'command':shlex.join(w),'group':'cloud-review'}
        self.assertEqual(a.task_info(t),('review','a'*32,128,5))
        t['group']='heavy';self.assertIsNone(a.task_info(t))
    def test_old_task_blocks(self):
        with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
            s={'tasks':{'1':{'status':{'Running':{}},'group':'heavy','command':'bash old.sh'}}}
            with self.assertRaises(r.Deferred):a.active_jobs(s,'2')
    def test_orphan_blocks(self):
        with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
            r.lease_path('v2-'+'a'*32).write_text('{}')
            with self.assertRaises(r.Deferred):a.active_jobs({'tasks':{}},'2')
            with self.assertRaises(r.Deferred):r.check_lease('heavy')
    def test_group_mismatch(self):
        self.assertFalse(a.group_ok({'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items() if g!='unit'}}))
    def test_compatible_pending_without_lease(self):
        import shlex
        w=[str(r.B/'resource-submit'),'v2-run','--class','review','--token','a'*32,'--disk-mib','128','--min-free-gib','5','--','true']
        t={'command':shlex.join(w),'group':'cloud-review','status':{'Running':{}},'path':'/a'}
        with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'proc_table',return_value={}):
            self.assertEqual(a.active_jobs({'tasks':{'1':t}},'2'),[])
    def test_v1_managed_queued_blocks(self):
        import shlex
        for group,route in [('heavy','heavy-run'),('default','review-run')]:
            t={'status':{'Queued':{}},'group':group,'command':shlex.join([str(r.B/'resource-submit'),route,'--token','a'*32,'--','true'])}
            with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)):
                with self.assertRaisesRegex(r.Deferred,'legacy queued'):a.active_jobs({'tasks':{'1':t}},'2')
    def test_v2_queued_does_not_block(self):
        import shlex
        t={'status':{'Queued':{}},'group':'heavy','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class','build','--token','a'*32,'--disk-mib','1','--min-free-gib','15','--','true'])}
        with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'proc_table',return_value={}):
            self.assertEqual(a.active_jobs({'tasks':{'1':t}},'2'),[])
    def test_stashed_legacy_does_not_block(self):
        t={'status':{'Stashed':{}},'group':'heavy','command':'old'}
        with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'proc_table',return_value={}):
            self.assertEqual(a.active_jobs({'tasks':{'1':t}},'2'),[])
    def test_transition_serialized_with_admission(self):
        import threading,shlex
        tok='a'*32; birth='birth'
        t={'status':{'Running':{}},'group':'cloud-review','path':'/other','created_at':'old','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class','review','--token',tok,'--disk-mib','1','--min-free-gib','5','--','true'])}
        running={'task':'1','created_at':'old','supervisor':123,'supervisor_birth':birth,'phase':'running'}
        for phase in ('stopping','unresolved'):
            with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(r,'START',pathlib.Path(d)/'start.lock'),patch.object(r,'proc_table',return_value={123:(1,123,birth,'S')}):
                p=r.lease_path('v2-'+tok);r.write_lease(p,running)
                entered=threading.Event();done=threading.Event();errors=[]
                def transition():
                    entered.set()
                    try:r.transition_lease(p,{**running,'phase':phase})
                    except BaseException as e:errors.append(e)
                    finally:done.set()
                with r.Gate():
                    thread=threading.Thread(target=transition);thread.start()
                    self.assertTrue(entered.wait(1));self.assertFalse(done.wait(.15))
                    self.assertEqual(a.active_jobs({'tasks':{'1':t}},'2'),[('review',1,'/other')])
                    self.assertEqual(json.loads(p.read_text())['phase'],'running')
                thread.join(2);self.assertFalse(thread.is_alive());self.assertEqual(errors,[])
                with r.Gate():
                    with self.assertRaisesRegex(r.Deferred,'unresolved v2 lease'):a.active_jobs({'tasks':{'1':t}},'2')
    def test_transition_reuses_held_gate(self):
        with tempfile.TemporaryDirectory() as d,patch.object(r,'START',pathlib.Path(d)/'start.lock'):
            p=pathlib.Path(d)/'lease.json'
            with r.Gate() as gate:r.transition_lease(p,{'phase':'unresolved'},gate)
            self.assertEqual(json.loads(p.read_text())['phase'],'unresolved')
if __name__=='__main__':unittest.main()
