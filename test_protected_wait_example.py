"""Exercise the actual operator-guide success example, not a duplicate checker."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import pwd
import re
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_migration_route as fixture


class ProtectedWaitExample(unittest.TestCase):
    setUp=fixture.MigrationRoute.setUp
    put=fixture.MigrationRoute.put
    call=fixture.MigrationRoute.call

    def program(self):
        guide=(Path(__file__).resolve().parent/"docs"/"operator.md").read_text()
        block=guide.split("<!-- protected-wait-success-example -->\n",1)[1].split(
            "\n<!-- end-protected-wait-success-example -->",1)[0]
        match=re.fullmatch(
            r"```sh\n/opt/homebrew/bin/python3 - \"\$\{PROTECTED_TASK_ID-\}\" <<'PY'\n(.*?)\nPY\n```",
            block,flags=re.DOTALL)
        self.assertIsNotNone(match)
        return compile(match[1],"operator-guide-protected-wait","exec")

    def evaluate(self,response,*,task_id="7",passed=False,invoked=True,
                 uid=None,euid=None,login_record=None):
        out,err=io.StringIO(),io.StringIO()
        kwargs={"side_effect":response} if isinstance(response,Exception) else {"return_value":response}
        actual_uid=os.getuid()
        user_id=actual_uid if uid is None else uid
        effective_id=actual_uid if euid is None else euid
        record=SimpleNamespace(pw_dir=str(self.login)) if login_record is None else login_record
        lookup={"side_effect":record} if isinstance(record,Exception) else {"return_value":record}
        # The manager HOME deliberately differs from the login home, even
        # for successful observations. No executable may be selected from it.
        with patch.object(sys,"argv",["-",task_id]),patch.dict(os.environ,{"HOME":str(self.manager)}), \
             patch.object(os,"getuid",return_value=user_id),patch.object(os,"geteuid",return_value=effective_id), \
             patch.object(pwd,"getpwuid",**lookup), \
             patch.object(subprocess,"run",**kwargs) as observe,redirect_stdout(out),redirect_stderr(err):
            with self.assertRaises(SystemExit) as stopped:
                exec(self.program(),{"__name__":"__main__"})
        self.assertEqual(stopped.exception.code,0 if passed else 1)
        self.assertEqual(out.getvalue(),"PASS: protected success observed\n" if passed else "")
        self.assertEqual(err.getvalue(),"" if passed else "HOLD: protected success not verified; do not resubmit\n")
        if invoked:
            observe.assert_called_once_with(
                [str(self.login/".local"/"bin"/"resource-migration-route"),"observe","protected","wait",task_id],
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30,check=False)
        else:observe.assert_not_called()

    def facade_receipt(self,wrapper,code,fence):
        # Feed synthetic native Done observations through the actual existing
        # facade; the guide consumes its exact emitted protected receipt.
        payload={"task_id":"7","pueue_state":"Done","wrapper_result":wrapper,
                 "payload_state":"UNKNOWN" if code is None else "EXIT_OBSERVED",
                 "payload_exit_code":code,"cleanup_fence":fence}
        native=subprocess.CompletedProcess([],0,json.dumps({"payload_observation":payload}).encode(),b"private fixture")
        with patch.object(fixture.route.subprocess,"run",return_value=native) as child:
            rc,out,err=self.call("observe","protected","wait","7")
            child.assert_called_once()
        self.assertEqual((rc,err),(0,"")) # wait is observation, even on a failed task
        return subprocess.CompletedProcess([],rc,out.encode(),b"private fixture")

    def test_four_actual_facade_done_outcomes_and_additional_payload_failure(self):
        for wrapper,code,fence,passed in (
            ("Success",0,"NO_FENCE_OBSERVED",True),
            ({"Failed":1},1,"NO_FENCE_OBSERVED",False),
            ({"Failed":75},0,"FENCE_OBSERVED",False),
            (None,None,"UNKNOWN",False),
            ("Success",75,"NO_FENCE_OBSERVED",False)):
            with self.subTest(wrapper=wrapper,code=code,fence=fence):
                self.evaluate(self.facade_receipt(wrapper,code,fence),passed=passed)

    def test_invalid_or_incomplete_receipts_fail_closed(self):
        successful=self.facade_receipt("Success",0,"NO_FENCE_OBSERVED").stdout
        expected=json.loads(successful)
        for delta in ({"epoch":"legacy"},{"task_id":"8"},{"task_id":7},{"native_state":"Running"},
                      {"wrapper_result":"Failure"},{"wrapper_code":0},{"wrapper_code":False},
                      {"payload_state":"UNKNOWN"},{"payload_exit_code":False},{"payload_exit_code":0.0},
                      {"payload_exit_code":75},{"cleanup_fence":"UNKNOWN"},{"cleanup_fence":"FENCE_OBSERVED"},
                      {"extra":"unexpected"}):
            with self.subTest(delta=delta):
                self.evaluate(subprocess.CompletedProcess([],0,json.dumps({**expected,**delta}).encode(),b"private"))
        missing=dict(expected);missing.pop("cleanup_fence")
        duplicate=b'{"epoch":"legacy",'+successful.lstrip()[1:]
        bad=(b"",b"not-json-private",b"\xff",b"null",b"[]",successful+b" extra",
             duplicate,json.dumps(missing).encode(),
             json.dumps({**expected,"payload_exit_code":float("nan")}).encode(),
             json.dumps({**expected,"payload_exit_code":float("inf")}).encode(),
             b" "*4096+successful)
        for raw in bad:
            with self.subTest(bad=raw[:40]):
                self.evaluate(subprocess.CompletedProcess([],0,raw,b"hidden raw failure"))

    def test_nonzero_wait_and_timeout_never_resubmit(self):
        successful=self.facade_receipt("Success",0,"NO_FENCE_OBSERVED").stdout
        self.evaluate(subprocess.CompletedProcess([],75,successful,b"private"))
        self.evaluate(subprocess.TimeoutExpired(["private"],30,output=successful,stderr=b"private"))
        self.evaluate(OSError("private observer invocation failure"))
        # The actual facade timeout contract is preserved too.
        with patch.object(fixture.route.subprocess,"run",side_effect=subprocess.TimeoutExpired([],10)) as child:
            code,out,err=self.call("observe","protected","wait","7")
            child.assert_called_once()
        self.assertEqual((code,out,err),(75,"","HOLD: observation OBSERVER_TIMEOUT\n"))
        self.evaluate(subprocess.CompletedProcess([],code,out.encode(),err.encode()))

    def test_login_home_lookup_or_identity_failure_never_invokes_observer(self):
        for kwargs in ({"uid":0,"euid":0},{"euid":os.getuid()+1},
                       {"login_record":KeyError("private lookup failure")},
                       {"login_record":OSError("private lookup failure")},
                       {"login_record":SimpleNamespace(pw_dir="relative")},
                       {"login_record":SimpleNamespace(pw_dir="/")},
                       {"login_record":SimpleNamespace(pw_dir=str(self.login/"missing"))}):
            with self.subTest(kwargs=kwargs):self.evaluate(None,invoked=False,**kwargs)
        alias=self.root/"login-alias";alias.symlink_to(self.login)
        self.evaluate(None,invoked=False,login_record=SimpleNamespace(pw_dir=str(alias)))
        self.login.chmod(0o777)
        try:self.evaluate(None,invoked=False)
        finally:self.login.chmod(0o700)

    def test_malformed_expected_id_never_invokes_observer(self):
        for ident in ("","07","7;command","７","123456789012345678901"):
            with self.subTest(ident=ident):self.evaluate(None,task_id=ident,invoked=False)


if __name__=="__main__":unittest.main()
