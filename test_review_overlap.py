import unittest,shlex
from unittest.mock import patch
import resource_runtime as r,resource_admission as a
class Overlap(unittest.TestCase):
 def test_approved_argv(self):
  cmd=[str(r.B/'codex'),'exec','--skip-git-repo-check','-m','example-readonly-model','-c','model_reasoning_effort="medium"','-s','read-only','--json','--','Review the current repository.'];self.assertTrue(a.readonly_command(cmd));self.assertFalse(a.readonly_command(cmd+['extra']));self.assertFalse(a.readonly_command(cmd[:-1]+['-']));self.assertFalse(a.readonly_command(['/bin/zsh','review.sh']))
  w=[str(r.B/'resource-submit'),'v2-run','--class','review','--token','a'*32,'--disk-mib','128','--min-free-gib','5','--review-profile',a.REVIEW_PROFILE,'--',*cmd];self.assertEqual(a.review_profile({'group':'cloud-review','command':shlex.join(w)}),a.REVIEW_PROFILE)
 def case(self,k,active,profile=None,free=40,pressure=1,load=(3,3),enabled=True,compatible=True,stable=True):
  with patch.object(a.markers,'present',return_value=enabled),patch.object(r,'compatible',return_value=compatible),patch.object(a,'stable_swap',return_value=stable):a.evaluate(k,128,5 if k=='review' else 15,'/new',active,(free,pressure,load),profile=profile)
 def test_both_orders(self):
  for kind in a.OVERLAP_CLASSES:
   self.case('review',[(kind,2048,'/other')],a.REVIEW_PROFILE);self.case(kind,[('review',128,'/other',a.REVIEW_PROFILE)])
 def test_no_profile_no_overlap(self):
  with self.assertRaises(a.RetryAdmission):self.case('review',[('simulator',2048,'/other')])
  with self.assertRaises(a.RetryAdmission):self.case('simulator',[('review',128,'/other')])
 def test_fail_closed(self):
  for kw in ({'enabled':False},{'free':21},{'pressure':2},{'load':(11,12)},{'compatible':False},{'stable':False}):
   with self.subTest(kw=kw),self.assertRaises(a.RetryAdmission):self.case('review',[('emulator',2048,'/other')],a.REVIEW_PROFILE,**kw)
 def test_deploy_and_heavy_remain_exclusive(self):
  for kind in ('deploy','heavy'):
   with self.assertRaises(a.RetryAdmission):self.case('review',[(kind,2048,'/other')],a.REVIEW_PROFILE)
 def test_second_review_blocked(self):
  with self.assertRaises(a.RetryAdmission):self.case('review',[('emulator',2048,'/other'),('review',128,'/another',a.REVIEW_PROFILE)],a.REVIEW_PROFILE)
