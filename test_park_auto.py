import unittest,tempfile,pathlib
from unittest.mock import patch
import resource_park as p,resource_runtime as r
class Auto(unittest.TestCase):
 def test_empty_registry_no_snapshot(self):
  with patch.object(p,'read',return_value={}),patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'reconciled_snapshot',side_effect=lambda records: (lambda state:(p.reconcile(state,records),state)[1])(r.state())),patch.object(r,'Gate') as g,patch.object(r,'state') as s,patch.object(r,'exists_strict',return_value=False):
   self.assertIsNone(p.tick());s.assert_not_called()
 def test_legacy_tick_does_not_import_optional_crypto(self):
  import builtins
  original=builtins.__import__
  def deny_optional(name,*args,**kwargs):
   if name=="resource_delivery" or name.startswith("cryptography"):raise AssertionError("optional protected import on legacy route")
   return original(name,*args,**kwargs)
  with patch.object(r,'SOURCE_DELIVERY',None),patch.object(builtins,'__import__',side_effect=deny_optional),patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p.markers,'present',return_value=False),patch.object(r,'exists_strict',return_value=False),patch.object(r,'Gate'),patch.object(r,'ensure_current_config'),patch.object(p,'read',return_value={'1':{'phase':'parked'}}),patch.object(p.recovery,'recover_locked'),patch.object(p,'_legacy_dispatch_tick',return_value='1') as legacy:
   self.assertEqual(p.tick(),'1');legacy.assert_called_once()
 def test_frozen_no_snapshot(self):
  with patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'reconciled_snapshot',side_effect=lambda records: (lambda state:(p.reconcile(state,records),state)[1])(r.state())),patch.object(r,'Gate'),patch.object(p.markers,'present',return_value=True),patch.object(r,'state') as s:
   self.assertIsNone(p.tick());s.assert_not_called()
 def test_started_token_held(self):
  tok='a'*32;rec={'phase':'parked','token':tok};s={'tasks':{'1':{'status':{'Stashed':{'enqueue_at':None}}}}}
  with patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'reconciled_snapshot',side_effect=lambda records: (lambda state:(p.reconcile(state,records),state)[1])(r.state())),patch.object(r,'Gate'),patch.object(p,'read',return_value={'1':rec}),patch.object(r,'state',return_value=s),patch.object(r,'exists_strict',side_effect=lambda x:str(x).endswith(tok+'.json')),patch.object(p,'save') as save,patch.object(p.dispatch,'eligible_record',return_value=True),patch.object(p.ad,'active_jobs',return_value=[]),patch.object(p.ad,'snapshot',return_value=(40,1,(1,1))),patch.object(p.dispatch,'dispatch_once',return_value=None):
   self.assertIsNone(p.tick());self.assertEqual(rec['phase'],'held');save.assert_called_once()
 def test_existing_queue_has_priority(self):
  with patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'reconciled_snapshot',side_effect=lambda records: (lambda state:(p.reconcile(state,records),state)[1])(r.state())),patch.object(r,'Gate'),patch.object(p,'read',return_value={'1':{'phase':'parked','token':'a'*32}}),patch.object(r,'state',return_value={'tasks':{'1':{'status':{'Stashed':{}},'group':'unit'},'2':{'status':{'Queued':{}},'group':'unit'}}}),patch.object(r,'exists_strict',return_value=False),patch.object(p.dispatch,'eligible_record',return_value=True),patch.object(p.dispatch,'dispatch_once') as d:
   self.assertIsNone(p.tick());d.assert_not_called()
 def test_worker_dispatch_identity(self):
  import shlex
  tok='a'*32; cmd=['true']; t={'group':'unit','path':'/x','created_at':'id','command':shlex.join([str(r.B/'resource-submit'),'v2-run','--class','unit','--token',tok,'--disk-mib','512','--min-free-gib','10','--parked','v2','--',*cmd]),'status':{'Running':{}}};rec={'version':2,'phase':'dispatched','authorized':True,'token':tok,'fingerprint':p.dispatch.fingerprint(t)}
  with patch.object(p,'read',return_value={'1':rec}):
   self.assertTrue(p.worker_authorized('1',t,cmd,'unit',tok))
   with self.assertRaises(r.Deferred):p.worker_authorized('1',t,['false'],'unit',tok)
   rec['phase']='parked'
   with self.assertRaises(r.Deferred):p.worker_authorized('1',t,cmd,'unit',tok)
 def test_observed_manual_queue_permanently_held(self):
  rec={'phase':'parked','token':'a'*32};state={'tasks':{'1':{'status':{'Queued':{}}}}}
  with patch.object(r,'lock'),patch.object(p,'tick_budget'),patch.object(p,'journal_exists',return_value=False),patch.object(p,'reconciled_snapshot',side_effect=lambda records: (lambda state:(p.reconcile(state,records),state)[1])(r.state())),patch.object(r,'Gate'),patch.object(p,'read',return_value={'1':rec}),patch.object(r,'state',return_value=state),patch.object(r,'exists_strict',return_value=False),patch.object(p.dispatch,'eligible_record',return_value=False),patch.object(p,'save') as save:
   self.assertIsNone(p.tick());self.assertEqual(rec['phase'],'held');save.assert_called_once()
 def test_refresh_reconcile_other_queued(self):
  rec={'phase':'parked','token':'a'*32};state={'tasks':{'1':{'status':{'Queued':{}}}}}
  with patch.object(p.dispatch,'eligible_record',return_value=False),patch.object(p,'save') as save:
   p.reconcile(state,{'1':rec});self.assertEqual(rec['phase'],'held');save.assert_called_once()
 def test_tick_exception_not_oserror(self):
  self.assertFalse(issubclass(p.TickExpired,OSError));self.assertFalse(issubclass(p.TickExpired,r.Deferred))
 def test_registered_replaced_token(self):
  with tempfile.TemporaryDirectory() as d,patch.object(p,'ROOT',pathlib.Path(d)),patch.object(p,'read',return_value={'1':{'token':'old','task_created_at':'first'}}):
   self.assertTrue(p.registered('1','new','first'));self.assertFalse(p.registered('1','new','second'))
 def test_interrupted_reconciliation_preserves_fence(self):
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(p,'JOURNAL',pathlib.Path(d)/'journal.json'):
   records={'1':{'phase':'parked'},'2':{'phase':'parked'}}
   def broken(s,rs):rs['1']['phase']='held';raise p.TickExpired('fault injection')
   with patch.object(r,'state',return_value={'tasks':{}}),patch.object(p,'reconcile',side_effect=broken):
    with self.assertRaises(p.TickExpired):p.reconciled_snapshot(records)
    self.assertTrue(p.journal_exists())
    with self.assertRaises(r.Deferred):p.reconciled_snapshot(records)
 def test_successful_reconcile_clears_journal(self):
  with tempfile.TemporaryDirectory() as d,patch.object(r,'S',pathlib.Path(d)),patch.object(p,'JOURNAL',pathlib.Path(d)/'journal.json'),patch.object(r,'state',return_value={'tasks':{}}),patch.object(p,'reconcile'):
   self.assertEqual(p.reconciled_snapshot({}),{'tasks':{}});self.assertFalse(p.journal_exists())
