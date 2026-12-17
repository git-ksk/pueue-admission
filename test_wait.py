import contextlib, importlib.machinery, importlib.util, unittest, pathlib
from unittest.mock import patch
import resource_runtime as rt, resource_admission as ad
loader=importlib.machinery.SourceFileLoader('submit_candidate',str(pathlib.Path(__file__).with_name('resource-submit')))
spec=importlib.util.spec_from_loader(loader.name,loader); s=importlib.util.module_from_spec(spec);loader.exec_module(s)
class Wait(unittest.TestCase):
    def run_case(self,kind,events,exit_code):
        token='a'*32; cwd=str(pathlib.Path.cwd());task={'path':cwd,'created_at':'x'}; now=[0]; gates=[]
        @contextlib.contextmanager
        def gate(*args,**kwargs):
            gates.append('open');yield object();gates.append('closed')
        def sleep(n):
            self.assertEqual(gates[-1],'closed');now[0]+=n
        with patch.object(s.sys,'argv',['resource-submit','v2-run','--class',kind,'--token',token,'--disk-mib','64','--min-free-gib','10','--','true']),patch.object(rt,'lock',return_value=contextlib.nullcontext(1)),patch.object(rt,'Gate',side_effect=gate),patch.object(rt,'state',return_value={}),patch.object(ad,'own',return_value=('1',task)),patch.object(ad,'task_info',return_value=(kind,token,64,10)),patch.object(s.recovery,'recover_locked'),patch.object(s.waiting,'previous',return_value=False),patch('resource_park.registered',return_value=False),patch.object(s.waiting,'mark'),patch.object(ad,'active_jobs',return_value=[]),patch.object(ad,'snapshot',return_value=(20,1,(1,1))),patch.object(ad,'evaluate',side_effect=events),patch.object(s.time,'monotonic',side_effect=lambda:now[0]),patch.object(s.time,'sleep',side_effect=sleep),patch.object(rt,'supervise',return_value=exit_code) as sup:
            result=s.main();return result,now[0],sup.call_count
    def test_wait_past_old_deadline(self):
        self.assertEqual(self.run_case('unit',[ad.RetryAdmission('busy')]*5+[None],0),(0,150,1))
    def test_child_exit75_never_retried(self):
        self.assertEqual(self.run_case('unit',[None],75),(75,0,1))
    def test_deploy_no_wait(self):
        self.assertEqual(self.run_case('deploy',[ad.RetryAdmission('busy')],0),(75,0,0))
    def test_unknown_fails_closed(self):
        with self.assertRaises(rt.Deferred):self.run_case('unit',[rt.Deferred('unknown')],0)
if __name__=='__main__':unittest.main()
