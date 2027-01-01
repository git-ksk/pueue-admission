import unittest,shlex
from unittest.mock import patch
import resource_dispatch as d,resource_admission as a,resource_runtime as r
class Dispatch(unittest.TestCase):
 def fixture(self):
  tasks={};records={}
  for i,path in [('1','/busy'),('2','/free')]:
   token=i*32;argv=[str(r.B/'resource-submit'),'v2-run','--class','unit','--token',token,'--disk-mib','64','--min-free-gib','10','--parked','v2','--','true'];t={'status':{'Stashed':{'enqueue_at':None}},'path':path,'group':'unit','created_at':i,'command':shlex.join(argv)};tasks[i]=t;records[i]={'version':2,'phase':'parked','authorized':True,'fingerprint':d.fingerprint(t),'token':token,'created':int(i)}
  return {'groups':{g:{'parallel_tasks':n} for g,n in a.CAP.items()},'tasks':tasks},records
 def test_backfill(self):
  s,rec=self.fixture()
  with patch.object(r,'compatible',side_effect=lambda x,y:x!=y):self.assertEqual(d.choose(s,rec,[('unit',64,'/busy')],(40,1,(1,1))),'2')
 def test_bypass_limit_and_resumption(self):
  from unittest.mock import Mock
  import resource_history_projection as hp
  for count in (7,8,9):
   for archived in (True,False):
    s,rec=self.fixture()
    cold=hp.newest8((float(i),i) for i in range(3,3+count)) if archived else ()
    if not archived:
     for i in range(3,3+count):
      row={'status':{'Done':{}},'group':'unit','created_at':str(i),'command':'done','path':'/fixture'}
      s['tasks'][str(i)]=row
      rec[str(i)]={'created':i,'phase':'dispatched','fingerprint':d.fingerprint(row)}
    dec=Mock()
    with patch.object(r,'compatible',side_effect=lambda x,y:x!=y):
     result=d.choose(s,rec,[('unit',64,'/busy')],(40,1,(1,1)),cold_latest=cold,decisions=dec)
     self.assertEqual(result,'2' if count<8 else None)
     if count>=8:dec.note.assert_called_with('2',rec['2'],s['tasks']['2'],'BYPASS_LIMIT')
     self.assertEqual(d.choose(s,rec,[],(40,1,(1,1)),cold_latest=cold),'1')
     del rec['1'];del s['tasks']['1']
     self.assertEqual(d.choose(s,rec,[],(40,1,(1,1)),cold_latest=cold),'2')

 def test_uncertain_dispatch_no_replay(self):
  s,rec=self.fixture();calls=[]
  def persist(i,x):rec[i]=x
  def fail(i):calls.append(i);raise TimeoutError()
  with self.assertRaises(TimeoutError):d.dispatch_once(s,rec,[],(40,1,(1,1)),persist,fail)
  self.assertEqual(rec['1']['phase'],'dispatching');self.assertIsNone(d.choose(s,rec,[],(40,1,(1,1))));self.assertEqual(calls,['1'])
 def test_manual_stash_not_selected(self):
  s,rec=self.fixture();self.assertIsNone(d.choose(s,{},[],(40,1,(1,1))));rec['1']['authorized']=False;rec['2']['fingerprint']='changed';self.assertIsNone(d.choose(s,rec,[],(40,1,(1,1))))
 def test_full_group(self):
  s,rec=self.fixture()
  for i in range(3,7):s['tasks'][str(i)]={'group':'unit','status':{'Running':{}}}
  self.assertIsNone(d.choose(s,rec,[],(40,1,(1,1))))
 def test_delayed_stash_not_selected(self):
  s,rec=self.fixture();s['tasks']['1']['status']['Stashed']['enqueue_at']='future';self.assertEqual(d.choose(s,rec,[],(40,1,(1,1))),'2')

 def test_refresh_mismatch_hold(self):
  s,rec=self.fixture(); calls=[]
  def persist(i,x):rec[i]=x
  fresh={**s,'tasks':{**s['tasks'],'1':{**s['tasks']['1'],'command':'changed'}}}
  self.assertIsNone(d.dispatch_once(s,rec,[],(40,1,(1,1)),persist,calls.append,refresh=lambda:fresh));self.assertEqual(rec['1']['phase'],'held');self.assertFalse(calls)
 def test_exact_raw_command(self):
  s,rec=self.fixture();t=s['tasks']['1'];self.assertTrue(d.eligible_record(rec['1'],t));t['command']+=' ';self.assertFalse(d.eligible_record(rec['1'],t))
