"""Synthetic host routing entrypoint fixtures, no real daemon/client/credentials."""
from contextlib import redirect_stdout,redirect_stderr
from dataclasses import replace
import fcntl
import io
import json
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import unittest
from unittest.mock import patch

import resource_migration_route as route
import resource_legacy_routing as legacy
import resource_config as config
from test_legacy_routing import native,registration,projection,KEY


class MigrationRoute(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve()
        self.login=self.root/"login";self.login.mkdir(mode=0o700)
        local=self.login/".local";local.mkdir(mode=0o700)
        self.state=local/"state";self.state.mkdir(mode=0o700)
        self.old=self.state/"resource-parked";self.old.mkdir(mode=0o700)
        self.records={"7":registration()}
        self.put(self.old/"7.json",self.records["7"])
        self.put(self.state/"resource-registration-index.json",
                 {"7":[self.records["7"].get(k) for k in ("token","fingerprint","request_id","request_hash","created")]})
        self.put(self.state/"resource-park-dispatch-frozen",b"frozen\n")
        self.routes=local/route.ROOT_NAME;self.routes.mkdir(mode=0o700)
        self.lock=self.routes/"handoff.lock";self.put(self.lock,b"")
        self.view=legacy.build_view(legacy.read_registry(self.state),projection({"7":native()}))
        self.put(self.routes/"legacy-native.json",[legacy._native_fields(r) for r in self.view.native])

        self.manager=self.root/"manager";self.manager.mkdir(mode=0o700)
        self.mlocal=self.manager/".local";self.mlocal.mkdir(mode=0o700)
        self.packages=self.mlocal/"admission-versions";self.packages.mkdir(mode=0o700)
        self.generation=self.packages/("1"*32);self.generation.mkdir(mode=0o700)
        (self.mlocal/"bin").symlink_to(self.generation)
        state=self.mlocal/"state";state.mkdir(mode=0o700)
        activation=state/"resource-protected-delivery-v1.json";self.put(activation,b"synthetic marker\n")
        self.activation=activation
        config_=config.default_config(self.manager)
        self.cfg=replace(config_,is_default=False,identity_digest="3"*64,
                         paths=replace(config_.paths,pueue=self.manager/"private-client"))
        self.selection={"schema":1,"state":"PROTECTED_ACTIVE","lock":[self.lock.stat().st_dev,self.lock.stat().st_ino],
                        "manager_home":str(self.manager),"generation":self.generation.name,"revision":"4"*40,
                        "artifact_sha256":"5"*64,"manager_config":self.cfg.identity_digest,
                        "activation_digest":route.digest(activation.read_bytes()),
                        "legacy_digest":self.view.digest,"quarantine_digest":None,"legacy_fenced":True}
        self.selector=self.routes/"selector.json";self.put(self.selector,self.selection)
        self.log=self.manager/"fixture-record.json"
        self.work=self.root/"work";self.work.mkdir(mode=0o700)
        previous=Path.cwd();os.chdir(self.work);self.addCleanup(os.chdir,previous)
        # Actual child exec through route.main; only package/config authority
        # is synthetic. Never create a test-only bypass in the public CLI.
        body='''#!/usr/bin/env python3
import json,os,pathlib,sys
root=pathlib.Path(os.environ["HOME"])
path=root/"fixture-record.json"
# A shared handoff fd remains held by this direct manager child.
shared=False
for i in range(3,64):
 try:
  s=os.fstat(i)
  if (s.st_dev,s.st_ino)==LOCK_ID:shared=True
 except OSError:pass
data={"program":pathlib.Path(sys.argv[0]).name,"argv":sys.argv[1:],"home":str(root),"cwd":os.getcwd(),
      "path":os.environ.get("PATH"),"unapproved_env":"ROUTE_SECRET" in os.environ,"shared":shared}
path.write_text(json.dumps(data))
if sys.argv[1:3]==["--json","--task"]:
 print(json.dumps({"payload_observation":{"task_id":sys.argv[3],"pueue_state":"Done","wrapper_result":{"Failed":75},
    "payload_state":"EXIT_OBSERVED","payload_exit_code":0,"cleanup_fence":"NO_FENCE_OBSERVED"},
    "private_other_field":"synthetic-secret-should-not-appear"}))
elif sys.argv[1:2]==["deploy"]:
 sys.exit(75)
'''
        body=body.replace("LOCK_ID",repr(tuple(self.selection["lock"])))
        for name in ("resource-submit","resource-status","resource-guard","resource_park.py","resource-telemetry","disk-maintenance"):
            p=self.generation/name;p.write_text(body);p.chmod(0o700)
        self.production_python_validator=route.fixed_python
        # The already-running hosted test interpreter is a fixture input,
        # not an owner-installed manager interpreter. Vendor toolcache
        # permissions are not an admission contract. Exercise the real
        # launcher with a fixed explicit test interpreter; independently
        # test the unchanged production validator below. The native
        # installed acceptance uses the default Homebrew pin unmodified.
        test_interpreter=Path(sys.executable).resolve(strict=True)
        for patcher in (patch.object(route.package,"verify_generation",return_value={"artifact_sha256":"5"*64,"revision":"4"*40}),
                        patch.object(route.config,"load_config",return_value=self.cfg),
                        patch.object(route,"fixed_python",return_value=test_interpreter)):
            patcher.start();self.addCleanup(patcher.stop)

    def put(self,path,data):
        path.write_bytes(data if type(data) is bytes else json.dumps(data).encode());path.chmod(0o600)

    def call(self,*args):
        with redirect_stdout(io.StringIO()) as out,redirect_stderr(io.StringIO()) as err:
            code=route.main(list(args),account=lambda:self.login)
        return code,out.getvalue(),err.getvalue()

    def read(self):
        return json.loads(self.log.read_bytes())

    def test_recovery_status_excludes_raw_diagnostics(self):
        sample=dict(schema=1,phase="REGISTRY_UNVERIFIED",dispatching=None,registration_journal=True,
                    oldest_registration_age_seconds=None,pending=None,scope="SHARED",next_check="INSPECT_REGISTRY_AND_INDEX")
        for update in ({},{"phase":"private-data"},{"extra":"private-data"},{"pending":True}):
            child=subprocess.CompletedProcess([],0,json.dumps({**sample,**update}).encode(),b"")
            with patch.object(route,"run",return_value=child):
                code,out,err=self.call("observe","protected","recovery-status")
                self.assertEqual(code,75 if update else 0)
                self.assertNotIn("private-data",out+err)
                if not update:self.assertEqual(json.loads(out),sample)

    def test_protected_request_observation_filters_child_response(self):
        key="key-never-echoed"
        receipt=dict(task_id="16",pueue_state="Stashed",wrapper_result=None,payload_state="UNKNOWN",
                     payload_exit_code=None,cleanup_fence="NO_FENCE_OBSERVED")
        for value,expected in (({"lookup":"MATCH","payload_observation":receipt},0),
                               ({"lookup":"NOT_FOUND"},0),({"lookup":"ARCHIVED"},0),
                               ({"lookup":"PENDING"},75),({"lookup":"CANCELLED"},75),
                               ({"lookup":"MATCH","receipt":receipt},75),
                               ({"lookup":"MATCH","payload_observation":dict(receipt,task_id="bad")},75),
                               ({"lookup":"NOT_FOUND","raw":key},75)):
            child=subprocess.CompletedProcess([],0,json.dumps(value).encode(),b"")
            with patch.object(route,"run",return_value=child) as call:
                code,out,err=self.call("observe","protected","request",key)
                self.assertEqual(code,expected)
                self.assertNotIn(key,out+err)
                self.assertEqual(call.call_args.args[2:4],("resource-status",["--json","--request-id",key]))
                if expected:
                    self.assertEqual(out,"")
                elif value["lookup"]=="MATCH":
                    observed=json.loads(out)
                    self.assertEqual(set(observed),{"lookup","receipt"})
                    self.assertEqual(observed["lookup"],"MATCH")
                    self.assertEqual(observed["receipt"]["task_id"],"16")
                    self.assertEqual(observed["receipt"]["native_state"],"Stashed")
                else:self.assertEqual(json.loads(out),value)

    def test_versioned_durable_observation_is_explicit_and_strict(self):
        key="never-echo-request"
        for value,expected in (({"schema":1,"lookup":"PENDING"},0),
                               ({"schema":1,"lookup":"CANCELLED"},0),
                               ({"schema":True,"lookup":"PENDING"},75),
                               ({"schema":1,"lookup":"PENDING","task_id":"1"},75),
                               ({"schema":1,"lookup":"CANCELLED","detail":key},75),
                               ({"lookup":"NOT_FOUND"},75)):
            child=subprocess.CompletedProcess([],0,json.dumps(value).encode(),b"")
            with patch.object(route,"run",return_value=child) as call:
                code,out,err=self.call("observe","protected","durable-request",key)
                self.assertEqual(code,expected)
                self.assertNotIn(key,out+err)
                self.assertEqual(call.call_args.args[2:4],("resource-status",["--json","--durable-request",key]))
                if expected:self.assertFalse(out)
                else:self.assertEqual(json.loads(out),value)

    def test_clean_selection_binds_exact_generation_and_empty_genesis(self):
        import resource_history_runtime as hr
        marker=self.activation.parent/hr.MARKER
        self.put(marker,b"genesis")
        history={"epoch":"1"*32,"manifest":"2"*64,"marker_sha256":route.digest(marker.read_bytes())}
        self.put(self.activation,{"schema":3,"mode":"fresh-private","state":"PROTECTED_ACTIVE","history":history})
        sha=route.digest(self.activation.read_bytes())
        self.put(self.mlocal/hr.REQUIRED,{"data":{**history,"kind":"fresh-private","activation_sha256":sha},"tag":"3"*64})
        selected={**self.selection,"schema":3,"history":history,"activation_digest":sha}
        self.put(self.selector,selected)
        self.assertEqual(self.call("guard","check")[0],75)
        pin=self.mlocal/route.FRESH_SELECTION
        self.put(pin,{"root":str(self.routes),"selector_sha256":route.digest(self.selector.read_bytes())})
        with patch.object(route,"login_home",return_value=self.login),patch.object(hr,"__file__",str(self.generation/"resource_history_runtime.py")):
            self.assertEqual(self.call("guard","check")[0],0)
            self.assertEqual(hr.fresh_host_exclusion(self.manager),self.routes)
            for bad in ({**selected,"state":"CLOSED"},{**selected,"revision":"e"*40},self.selection):
                self.put(self.selector,bad)
                self.assertEqual(self.call("guard","check")[0],75)
                with self.assertRaises((ValueError,RuntimeError)):hr.fresh_host_exclusion(self.manager)
            self.put(self.selector,selected)
            self.put(marker,b"drift")
            self.assertEqual(self.call("guard","check")[0],75)

    def test_actual_submission_preserves_parameters_and_no_replay(self):
        prefix=["submit","unit","--label","fixture label","--request-id","new-key","--disk-mib","512"]
        cmd=["--","/bin/echo","a b","--payload-home","--","nonascii-雪"]
        with patch.dict(os.environ,{"ROUTE_SECRET":"not-allowed"}):
            self.assertEqual(self.call(*prefix,*cmd)[0],0)
        child=self.read()
        self.assertEqual(child["argv"],prefix[1:]+["--payload-home",str(self.login)]+cmd)
        self.assertEqual(child["home"],str(self.manager));self.assertEqual(child["cwd"],str(self.work))
        self.assertFalse(child["unapproved_env"]);self.assertTrue(child["shared"])
        self.assertEqual(child["path"],os.environ.get("PATH"))
        self.log.unlink()
        self.assertEqual(self.call("submit","unit","--label","fixture","--request-id",KEY,*cmd)[0],75)
        self.assertFalse(self.log.exists())
        for args in (["submit","unit","--label","x",*cmd],
                     [*prefix,"--request-id","second",*cmd],
                     [*prefix,"--payload-home",str(self.login),*cmd],
                     [*prefix,"--review-profile","r",*cmd],
                     ["submit","parallel","--label","x",*cmd],
                     ["submit","deploy","--request-id","x","--label","x",*cmd]):
            self.assertEqual(self.call(*args)[0],75);self.assertFalse(self.log.exists())
        # A non-keyed deploy returns its child 75 once; nothing auto-retries.
        self.assertEqual(self.call("submit","deploy","--label","fixture",*cmd)[0],75)
        self.assertEqual(self.read()["argv"],["deploy","--label","fixture","--payload-home",str(self.login)]+cmd)

    def test_closed_missing_drift_and_unsafe_lock_hold(self):
        hold=lambda:self.call("guard","check")[0]
        cases=[{**self.selection,"state":"CLOSED"},{**self.selection,"legacy_fenced":False},
               {**self.selection,"legacy_digest":"0"*64},{**self.selection,"generation":"2"*32},
               {**self.selection,"activation_digest":"0"*64}]
        for data in cases:
            self.put(self.selector,data);self.assertEqual(hold(),75)
        self.selector.unlink();self.assertEqual(hold(),75)
        self.put(self.selector,self.selection)
        self.lock.chmod(0o644);self.assertEqual(hold(),75);self.lock.chmod(0o600)
        with open(self.lock,"r+") as f:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            self.assertEqual(hold(),75)
        # Stable old snapshot changes on a byte-identical index replacement.
        index=self.state/"resource-registration-index.json";revision=index.read_bytes()
        other=self.state/"replacement";self.put(other,revision);os.replace(other,index)
        self.assertEqual(hold(),75);self.assertFalse(self.log.exists())

    def test_same_selector_routes_audit_tick_status_telemetry_separately(self):
        for args,program,forward in (
            (["submit","audit"],"resource-submit",["audit"]),
            (["tick"],"resource_park.py",["service-tick"]),
            (["park-status"],"resource_park.py",["status"]),
            (["reconcile-registration","new-key"],"resource_park.py",["reconcile-registration","new-key"]),
            (["guard","--min-free-gib","15","check"],"resource-guard",["--min-free-gib","15","check"]),
            (["status","--json"],"resource-status",["--json"]),
            (["telemetry","collect"],"resource-telemetry",["collect"]),
            (["telemetry","report"],"resource-telemetry",["report"]),
            (["maintenance","poll"],"disk-maintenance",["poll"]),
            (["maintenance","plan"],"disk-maintenance",["plan"])):
            self.assertEqual(self.call(*args)[0],0)
            result=self.read();self.assertEqual((result["program"],result["argv"],result["home"],result["shared"]),
                                                  (program,forward,str(self.manager),True))
        self.log.unlink()
        for args in (["reconcile-registration",KEY],["reconcile-registration","new-key","extra"],["guard","run","/bin/true"],["status","--task","7"],["telemetry","collect","--root","x"],
                     ["tick","--protected"],["maintenance","clean","0"*32],["maintenance","tick","--","true"],["submit","freeze-build"],["submit","audit","--protected"]):
            self.assertEqual(self.call(*args)[0],75);self.assertFalse(self.log.exists())

    def test_production_python_validator_rejects_unsafe_or_different_executable(self):
        # No vendor cache permission assumptions: exact owner-controlled
        # filesystem evidence, actual unchanged validator and target check.
        candidate=self.root/"manager-python"
        other=self.root/"other-python"
        for path in (candidate,other):
            path.write_bytes(b"synthetic executable identity")
            path.chmod(0o700)
        validate=self.production_python_validator
        with patch.object(route.sys,"executable",str(candidate)):
            self.assertEqual(validate(candidate),candidate)
            for mode in (0o720,0o702,0o600):
                candidate.chmod(mode)
                with self.assertRaises(route.Held):validate(candidate)
            candidate.chmod(0o700)
        with patch.object(route.sys,"executable",str(other)):
            with self.assertRaises(route.Held):validate(candidate)

    def test_caller_path_cannot_select_manager_interpreter(self):
        venv=self.root/"untrusted-venv";venv.mkdir(mode=0o700)
        fake=venv/"python3";fake.write_text("#!/bin/sh\nexit 61\n");fake.chmod(0o700)
        caller_path=str(venv)+":"+os.environ.get("PATH","")
        with patch.dict(os.environ,{"PATH":caller_path}):
            self.assertEqual(self.call("guard","check")[0],0)
            self.assertEqual(self.read()["path"],caller_path)
            self.assertEqual(self.call("submit","unit","--label","test","--request-id","new-key","--","/bin/true")[0],0)
            self.assertEqual(self.read()["path"],caller_path)
        self.assertEqual(self.read()["program"],"resource-submit")

    def test_manager_config_or_activation_drift_before_spawn_holds(self):
        original=route.command_for
        for change in ("config","activation"):
            self.put(self.activation,b"synthetic marker\n")
            def plan(*args):
                selected=original(*args)
                if change=="config":
                    route.config.load_config.return_value=replace(self.cfg,identity_digest="0"*64)
                else:
                    self.put(self.activation,b"changed marker\n")
                return selected
            route.config.load_config.return_value=self.cfg
            with patch.object(route,"command_for",side_effect=plan):
                self.assertEqual(self.call("guard","check")[0],75)
            self.assertFalse(self.log.exists())

    def test_protected_observer_fixed_failure_reasons_and_same_id_readback(self):
        cases=(
            (subprocess.TimeoutExpired(["private-command"],10,output=b"private body",stderr=b"private stderr"),"OBSERVER_TIMEOUT"),
            (OSError("private transport error"),"OBSERVER_UNAVAILABLE"),
            (subprocess.CompletedProcess(["private-command"],1,b"private body",b"private stderr"),"OBSERVER_UNAVAILABLE"),
            (subprocess.CompletedProcess(["private-command"],0,b"not-json-private",b"private stderr"),"INVALID_RECEIPT"),
            (subprocess.CompletedProcess(["private-command"],0,b'{"payload_observation":{"task_id":"999"}}',b"private stderr"),"INVALID_RECEIPT"),
            (subprocess.CompletedProcess(["private-command"],0,b'{"payload_observation":{"task_id":"7","pueue_state":"Done","payload_state":"UNKNOWN","cleanup_fence":"UNKNOWN"}}',b"private stderr"),"INVALID_RECEIPT"),
        )
        for response,reason in cases:
            with self.subTest(reason=reason):
                kwargs=({"side_effect":response} if isinstance(response,Exception) else {"return_value":response})
                with patch.object(route.subprocess,"run",**kwargs) as invoke:
                    code,out,err=self.call("observe","protected","status","7")
                    self.assertEqual((code,out,err),(75,"","HOLD: observation "+reason+"\n"))
                    self.assertEqual(invoke.call_count,1)
                    self.assertLessEqual(invoke.call_args.kwargs["timeout"],10)
                # No alternative route/replay; original task later resolves.
                code,out,err=self.call("observe","protected","status","7")
                self.assertEqual(code,0);self.assertEqual(json.loads(out)["task_id"],"7")
                self.assertEqual(err,"")
        self.selector.unlink()
        code,out,err=self.call("observe","protected","status","7")
        self.assertEqual((code,out,err),(75,"","HOLD: observation ROUTE_UNAVAILABLE\n"))

    def test_receipt_native_phase_and_exit_evidence_must_agree(self):
        def result(state,wrapper,code):
            data={"task_id":"7","pueue_state":state,"wrapper_result":wrapper,
                  "payload_state":"UNKNOWN" if code is None else "EXIT_OBSERVED",
                  "payload_exit_code":code,"cleanup_fence":"UNKNOWN"}
            return subprocess.CompletedProcess([],0,json.dumps({"payload_observation":data}).encode(),b"private")
        for state,wrapper,code in (("Queued","Success",0),("Stashed",None,0),
                                   ("Running","Success",None),("Paused",{"Failed":75},7)):
            with self.subTest(state=state),patch.object(route.subprocess,"run",return_value=result(state,wrapper,code)):
                self.assertEqual(self.call("observe","protected","status","7"),
                                 (75,"","HOLD: observation INVALID_RECEIPT\n"))
        for state,wrapper,code in (("Running",None,0),("Paused",None,7),
                                  ("Done",None,None),("Done",{"Failed":75},0),
                                  ("Queued",None,None),("Stashed",None,None)):
            with self.subTest(state=state),patch.object(route.subprocess,"run",return_value=result(state,wrapper,code)):
                rc,out,err=self.call("observe","protected","status","7")
                self.assertEqual((rc,err),(0,""))
                self.assertEqual((json.loads(out)["native_state"],json.loads(out)["payload_exit_code"]),(state,code))

    def test_wait_budget_caps_observation_and_returns_fixed_timeout(self):
        child=subprocess.CompletedProcess([],0,json.dumps({"payload_observation":{
            "task_id":"7","pueue_state":"Running","wrapper_result":None,
            "payload_state":"UNKNOWN","payload_exit_code":None,"cleanup_fence":"UNKNOWN"}}).encode(),b"")
        # Deadline 25 seconds: a late first observation can consume at most
        # the remaining second, and a timed-out wait never repeats itself.
        with patch.object(route.time,"monotonic",side_effect=[0,24,25]), \
             patch.object(route.subprocess,"run",return_value=child) as invoke:
            code,out,err=self.call("observe","protected","wait","7")
        self.assertEqual((code,out,err),(75,"","HOLD: observation OBSERVER_TIMEOUT\n"))
        self.assertEqual(invoke.call_count,1)
        self.assertEqual(invoke.call_args.kwargs["timeout"],1)

    def test_numeric_collision_requires_explicit_epoch_and_fixed_summary(self):
        code,out,_=self.call("observe","legacy","status","7");self.assertEqual(code,0)
        old=json.loads(out);self.assertEqual((old["epoch"],old["native_state"],old["wrapper_code"],old["payload_state"]),
                                             ("legacy","Done",75,"UNKNOWN"))
        self.assertFalse(self.log.exists())
        for verb in ("status","log","wait"):
            code,out,_=self.call("observe","protected",verb,"7");self.assertEqual(code,0)
            current=json.loads(out)
            self.assertEqual((current["epoch"],current["task_id"],current["native_state"],current["wrapper_code"],
                              current["payload_exit_code"],current["cleanup_fence"]),
                             ("protected","7","Done",75,0,"NO_FENCE_OBSERVED"))
            self.assertNotIn("synthetic-secret",out)
        for args in (["observe","7"],["observe","legacy","wait","7"],["observe","protected","remove","7"],
                     ["observe","protected","status","7;command"]):
            self.assertEqual(self.call(*args)[0],75)
