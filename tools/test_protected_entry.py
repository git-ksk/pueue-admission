"""Installed-entry behavior exercised through the actual parser with mocks.

No installed filesystem, native queue, Keychain API, credentials or network.
"""
import contextlib
import io
import copy
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_admission as ad
import resource_cloud_run as cloud_run
import resource_delivery as delivery
from resource_payload import Payload,PayloadUnavailable,reject
import resource_protected as protected
import resource_park as park
import resource_runtime as rt


class EntryTests(unittest.TestCase):
    def test_activation_is_serialized_and_never_retried(self):
        with tempfile.TemporaryDirectory() as folder,patch.object(rt,"INSTALLED",True), \
             patch.object(rt,"SOURCE_DELIVERY",None),patch.object(rt,"START",Path(folder)/"gate"), \
             patch.object(protected,"selected",return_value=True), \
             patch.object(protected,"InstalledTransport") as factory:
            def publisher_excluded(*args):
                with self.assertRaises(rt.LockBusy),rt.Gate():pass
                raise reject()
            factory.side_effect=publisher_excluded
            with contextlib.redirect_stderr(io.StringIO()) as err,self.assertRaises(PayloadUnavailable):
                protected.activate(rt,ad,producer=True)
            self.assertEqual(err.getvalue(),"INTAKE HOLD stage=activation-authority\n")
            with rt.Gate():pass
            with patch.object(rt,"Gate",side_effect=rt.LockBusy("private")), \
                 contextlib.redirect_stderr(io.StringIO()) as err,self.assertRaises(rt.LockBusy):
                protected.activate(rt,ad,producer=True)
            self.assertEqual(err.getvalue(),"INTAKE HOLD stage=activation-gate\n")
            factory.assert_called_once()

    def test_producer_shares_deadline_across_both_gates(self):
        t=Mock(rt=rt)
        with patch.object(rt,"INSTALLED",True),patch.object(rt,"SOURCE_DELIVERY",None),patch.object(
                protected,"selected",return_value=True),patch.object(protected,"InstalledTransport",return_value=t),patch.object(
                rt,"Gate") as gate,patch.object(protected.time,"monotonic",side_effect=[10,36,38,40,41]):
            protected.activate(rt,ad,producer=True)
            with self.assertRaises(rt.LockBusy):delivery.NativeDelivery.producer_gate(t)
            gate.assert_called_with(wait=2)
            gate.return_value.close.assert_called_once()
            with self.assertRaises(rt.LockBusy):delivery.NativeDelivery.producer_gate(t)
            self.assertEqual(gate.call_count,2)

    def setUp(self):
        self.main=runpy.run_path(str(Path(__file__).resolve().parents[1]/"resource-submit"))["main"]
        self.label="SYNTHETIC password=fixture-only"
        self.command=["/usr/bin/true","--api-key=fixture-only","Bearer synthetic-fake"]
        self.env={b"HOME":b"/synthetic",b"PATH":b"/usr/bin",b"LANG":b"token=fixture-only"}
        self.transport=Mock()
        self.transport.payload_environment.return_value=self.env
        self.transport.submit.return_value=0

    def invoke(self,args,*,factory):
        output=io.StringIO()
        with patch.object(rt,"INSTALLED",True),patch.object(rt,"SOURCE_DELIVERY",None), \
             patch.object(protected,"activate",factory),patch.object(sys,"argv",["resource-submit",*args]), \
             contextlib.redirect_stdout(output),contextlib.redirect_stderr(output):
            try:result=self.main()
            except SystemExit as exc:result=exc.code
        self.assertNotIn(self.label,output.getvalue())
        self.assertNotIn("fixture-only",output.getvalue())
        return result,output.getvalue()

    def test_normal_installed_entry_always_uses_protected_transport(self):
        for kind in ad.GROUP:
            with self.subTest(kind=kind):
                self.transport.reset_mock()
                options=["--request-id","sk-synthetic-fixture-only"] if kind in ad.DURABLE else []
                result,output=self.invoke([kind,"--label",self.label,*options,"--",*self.command],
                                          factory=Mock(return_value=self.transport))
                self.assertEqual((result,output),(0,""))
                args,kwargs=self.transport.submit.call_args
                self.assertEqual(args[:3],(kind,self.label,self.command))
                self.assertEqual(args[5],options[-1] if options else None)
                self.assertIs(kwargs["env"],self.env)

    def test_protected_readonly_cloud_reference_and_parallel_routes(self):
        for kind,options in (("review",["--review-profile",ad.REVIEW_PROFILE]),
                             ("deploy",["--cloud-run-secret-refs"])):
            self.transport.reset_mock()
            self.assertEqual(self.invoke([kind,"--label",self.label,*options,"--",*self.command],
                                        factory=Mock(return_value=self.transport))[0],0)
            args,kwargs=self.transport.submit.call_args
            self.assertEqual(args[6],ad.REVIEW_PROFILE if kind=="review" else "")
            self.assertEqual(args[7],kind=="deploy")
        self.transport.snapshot.return_value={"tasks":{"7":{"created_at":"synthetic-primary"}}}
        reason="SYNTHETIC authorization=fixture-only"
        self.assertEqual(self.invoke(["parallel","--label",self.label,"--alongside","7",
                          "--memory-mib","64","--disk-mib","128","--reason",reason,"--",*self.command],
                          factory=Mock(return_value=self.transport))[0],0)
        args,kwargs=self.transport.submit.call_args
        self.assertEqual(args[:3],("parallel",self.label,self.command))
        self.assertEqual(kwargs["parallel_options"][0],os.fsencode(reason))

    def test_explicit_payload_home_is_only_ordinary_protected_producer(self):
        normal="/synthetic/login-home"
        factory=Mock(return_value=self.transport)
        result,_=self.invoke(["unit","--label",self.label,"--payload-home",normal,
                              "--request-id","home-test","--",*self.command],factory=factory)
        self.assertEqual(result,0)
        self.transport.payload_environment.assert_called_once_with(False,payload_home=normal)
        self.assertIs(self.transport.submit.call_args.kwargs["env"],self.env)
        self.assertIs(self.transport.submit.call_args.kwargs["allow_legacy_lookup"],False)
        self.transport.reset_mock()
        result,_=self.invoke(["deploy","--label",self.label,"--payload-home",normal,
                              "--",*self.command],factory=factory)
        self.assertEqual(result,0)
        self.transport.payload_environment.assert_called_once_with(False,payload_home=normal)
        self.assertEqual(self.transport.submit.call_args.args[:3],("deploy",self.label,self.command))
        self.assertIsNone(self.transport.submit.call_args.args[5])
        self.assertIs(self.transport.submit.call_args.kwargs["env"],self.env)
        self.assertIs(self.transport.submit.call_args.kwargs["allow_legacy_lookup"],False)
        for kind,extra in (("audit",[]),("deploy",["--request-id","deny-deploy"]),
                           ("deploy",["--cloud-run-secret-refs"]),("review",["--review-profile",ad.REVIEW_PROFILE]),
                           ("parallel",[]),("v2-run",[]),("unit",["--payload-home",normal]),
                           ("unit",["--fixture-protected"]),("unit",["--fixture-opaque"])):
            with self.subTest(kind=kind,extra=extra):
                bad_factory=Mock(side_effect=AssertionError("unsupported option reached activation"))
                result,_=self.invoke([kind,"--label",self.label,"--payload-home",normal,*extra,
                                      "--",*self.command],factory=bad_factory)
                self.assertEqual(result,75);bad_factory.assert_not_called()
        bad=Mock(side_effect=AssertionError("inline option reached activation"))
        self.assertEqual(self.invoke(["unit","--label",self.label,"--payload-home="+normal,"--",*self.command],factory=bad)[0],75)
        bad.assert_not_called()

    def test_missing_provider_has_fixed_hold_no_raw_path(self):
        for cmd in (["/usr/bin/true"],self.command):
            factory=Mock(side_effect=reject())
            with patch.object(rt,"state",side_effect=AssertionError("raw queue queried")):
                result,output=self.invoke(["unit","--label",self.label,"--",*cmd],factory=factory)
            self.assertEqual((result,output),(75,"BLOCK: protected delivery held\n"))
            factory.assert_called_once()
        result,output=self.invoke(["unit","--min-free-gib","fixture-only","--label",self.label,"--",*self.command],
                                  factory=Mock(side_effect=AssertionError("invalid option reached transport")))
        self.assertEqual((result,output),(75,"BLOCK: invalid protected arguments\n"))

    def test_worker_uses_exact_opaque_spec(self):
        factory=Mock(return_value=self.transport)
        self.transport.worker.return_value=0
        result,_=self.invoke(["protected-run","--token","ab"*16,"--protected-route","direct","--class","unit",
                "--disk-mib","512","--min-free-gib","10","--protected-worker"],factory=factory)
        self.assertEqual(result,0)
        spec=("ab"*16,"direct","unit",512,10.)
        factory.assert_called_once_with(rt,ad,worker_spec=spec)
        self.assertEqual(self.transport.worker.call_args.args[0],spec)

class ProtectedPayloadTests(unittest.TestCase):
    def test_effective_environment_values_byte_exact_and_allowlist(self):
        host=Mock(H=Path("/synthetic"))
        endpoint=object.__new__(protected.InstalledEndpoint);endpoint.rt=host
        original={b"HOME":b"/synthetic",b"PATH":b"/usr/bin",b"LANG":b"token=\xff",
                  b"EXTRA_SECRET":b"not-allowed"}
        with patch.object(os,"environb",original):
            result=endpoint.environment()
        self.assertEqual(result,{k:v for k,v in original.items() if k!=b"EXTRA_SECRET"})
        payload=Payload((b"true",b"password=fixture-only"),b"/synthetic/work",result,b"secret=fixture-only")
        endpoint.preflight_payload(payload,"direct","",False)
        with self.assertRaises(PayloadUnavailable):
            endpoint.preflight_payload(Payload(payload.argv,payload.cwd,original,payload.label),"direct","",False)

    def test_explicit_payload_home_preserves_allowlist_and_validates_again(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();manager=root/"manager";manager.mkdir(mode=0o700)
            normal=root/"login";normal.mkdir(mode=0o700);normal.chmod(0o755)
            other=root/"unregistered";other.mkdir(mode=0o700)
            alias=root/"alias";alias.symlink_to(normal,target_is_directory=True)
            endpoint=object.__new__(protected.InstalledEndpoint);endpoint.rt=Mock(H=manager)
            env={b"HOME":os.fsencode(manager),b"PATH":b"/usr/bin",b"TMPDIR":b"/temporary",
                 b"LANG":b"synthetic-\xff",b"USER":b"synthetic",b"UNLISTED_SECRET":b"fixture-only"}
            account=SimpleNamespace(pw_dir=str(normal))
            with patch.object(protected.pwd,"getpwuid",return_value=account),patch.object(os,"environb",env):
                expected={k:v for k,v in env.items() if k!=b"UNLISTED_SECRET"}
                self.assertEqual(endpoint.environment(),expected)
                effective=endpoint.environment(payload_home=str(normal))
                self.assertEqual(effective,{**expected,b"HOME":os.fsencode(normal)})
                payload=Payload((b"true",),os.fsencode(root),effective,b"label")
                endpoint.preflight_payload(payload,"park","",False)
                self.assertTrue(endpoint.payload_allowed(payload,SimpleNamespace(route="direct")))
                for bad in (str(other),str(alias),str(normal)+"/",str(root/"missing"),"relative","/"):
                    with self.subTest(bad=bad),self.assertRaises((OSError,PayloadUnavailable)):
                        endpoint.environment(payload_home=bad)
                endpoint.preflight_payload(payload,"deploy","",False)
                self.assertTrue(endpoint.payload_allowed(payload,SimpleNamespace(route="deploy")))
                for route in ("parallel","readonly","cloud-run"):
                    self.assertFalse(endpoint.payload_allowed(payload,SimpleNamespace(route=route)))
                self.assertFalse(endpoint.payload_allowed(Payload(payload.argv,os.fsencode(normal),effective,payload.label),SimpleNamespace(route="park")))
                with patch.object(protected.pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(other))):
                    self.assertFalse(endpoint.payload_allowed(payload,SimpleNamespace(route="park")))
                normal.chmod(0o775)
                self.assertFalse(endpoint.payload_allowed(payload,SimpleNamespace(route="park")))
                self.assertFalse(endpoint.payload_allowed(payload,SimpleNamespace(route="deploy")))
                with self.assertRaises(PayloadUnavailable):endpoint.environment(payload_home=str(normal))
                # Old mode continues to work, even after the external home
                # changes permissions or is unavailable.
                self.assertEqual(endpoint.environment(),expected)
                self.assertTrue(endpoint.payload_allowed(Payload(payload.argv,payload.cwd,expected,payload.label),SimpleNamespace(route="park")))

    def test_secret_shaped_id_not_filtered_in_actual_protected_submit(self):
        # The actual NativeDelivery producer reaches its typed preflight
        # with exact bytes; stop before any disk/native registration.
        transport=object.__new__(delivery.NativeDelivery)
        transport.rt=Mock(H=Path("/not-current"))
        transport.ad=ad
        transport.endpoint=Mock()
        transport.endpoint.preflight_payload.side_effect=reject()
        with self.assertRaises(PayloadUnavailable):
            transport.submit("unit","token=fixture-only",["true","--password=fixture-only"],512,10.,
                             "sk-synthetic-fixture-only",env={b"PATH":b"/usr/bin"})
        payload,route,profile,cloud=transport.endpoint.preflight_payload.call_args.args
        self.assertEqual(payload.argv,(b"true",b"--password=fixture-only"))
        self.assertEqual(payload.label,b"token=fixture-only")
        self.assertEqual((route,profile,cloud),("park","",False))

    def test_reference_route_only_typed_command_not_substring(self):
        transport=object.__new__(delivery.NativeDelivery)
        cmd=(b"gcloud",b"run",b"deploy",b"service",b"--project",b"project",
             b"--region",b"region",b"--image",b"sk-synthetic-fixture-only")
        payload=Payload(cmd,b"/synthetic",{},b"synthetic")
        with patch.object(cloud_run,"read_bindings",return_value=("f"*64,"--set-secrets=fake")) as read:
            self.assertEqual(transport.reference_digest(payload),"f"*64)
        read.assert_called_once()
        with self.assertRaises(ValueError):
            transport.reference_digest(Payload(cmd+(b"--access-token=synthetic",),b"/synthetic",{},b"synthetic"))

    def test_installed_raw_manual_park_denied_before_text_filter(self):
        with patch.object(rt,"INSTALLED",True):
            for label in ("plain","password=fixture-only"):
                with self.assertRaisesRegex(rt.Deferred,"protected submission with request-id required"):
                    park.register("unit",label,512,10,["true"])

    def test_key_shaped_reference_name_only_protected_mode_accepts(self):
        import hashlib,json
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)/"refs";root.mkdir(mode=0o700)
            cwd=Path(folder)/"work";cwd.mkdir(mode=0o700)
            manifest=root/"project.region.service.json"
            raw=json.dumps({"env":[{"name":"WORKER_TOKEN","secret":"sk-abcdefghijkl","version":"1"}]}).encode()
            manifest.write_bytes(raw);manifest.chmod(0o600)
            with patch.object(cloud_run,"ROOT",root):
                with self.assertRaises(ValueError):cloud_run.read_bindings(manifest.name,cwd)
                self.assertEqual(cloud_run.read_bindings(manifest.name,cwd,protected=True),
                    (hashlib.sha256(raw).hexdigest(),"--update-secrets=WORKER_TOKEN=sk-abcdefghijkl:1"))
                manifest.write_bytes(raw.replace(b'"1"',b'"invalid"'))
                with self.assertRaises(ValueError):cloud_run.read_bindings(manifest.name,cwd,protected=True)

    def test_verified_native_metadata_preserved_only_for_ordinary_worker(self):
        from types import SimpleNamespace
        endpoint=object.__new__(protected.InstalledEndpoint)
        transport=object.__new__(protected.InstalledTransport)
        transport.endpoint=endpoint
        transport.prepared=Payload((b"true",),b"/synthetic",{
            b"HOME":b"/synthetic",b"PATH":b"/usr/bin",b"LANG":b"token=\xff"},b"label")
        ctx=SimpleNamespace(route="direct",native_group="unit")
        row={"envs":{"PUEUE_GROUP":"unit","PUEUE_WORKER_ID":"3","OTHER":"neutral"}}
        parent={b"PUEUE_GROUP":b"unit",b"PUEUE_WORKER_ID":b"3",b"EXTRA_SECRET":b"not-allowed"}
        with patch.object(os,"environb",parent):
            transport.ctx=ctx
            transport.bind_worker_environment(ctx,row)
            self.assertEqual(transport.execution_environment(),{
                **transport.prepared.env,b"PUEUE_GROUP":b"unit",b"PUEUE_WORKER_ID":b"3"})
            transport.verify_worker_environment(row)
            with self.assertRaises(PayloadUnavailable):
                transport.verify_worker_environment({"envs":{**row["envs"],"PUEUE_WORKER_ID":"4"}})
            cloud=SimpleNamespace(route="cloud-run",native_group="heavy")
            transport.ctx=cloud
            transport.bind_worker_environment(cloud,{})
            self.assertEqual(transport.execution_environment(),transport.prepared.env)

    def test_installed_output_only_existing_bounded_policy_not_legacy_fallback(self):
        endpoint=object.__new__(protected.InstalledEndpoint)
        endpoint.verify=Mock()
        with tempfile.TemporaryDirectory() as folder:
            endpoint.root=Path(folder).resolve()
            with self.assertRaises((OSError,PayloadUnavailable)):endpoint.output_settings()
            control=endpoint.root/"output-control";control.mkdir(mode=0o700)
            exports=endpoint.root/"output-exports";exports.mkdir(mode=0o700)
            policy,c,e,_=endpoint.output_settings()
            self.assertEqual((policy.ttl,policy.budget,c,e),(7*86400,32*1024*1024,control,exports))
            control.rename(endpoint.root/"old-control")
            control.mkdir(mode=0o700)
            with self.assertRaises(PayloadUnavailable):endpoint.output_settings()

    def test_deny_only_freeze_and_revoke_do_not_need_unlocked_custody(self):
        import resource_migration_route as route
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();manager=root/"manager";login=root/"login";state=root/"state"
            for p in (manager,manager/".local",login,login/".local",state):p.mkdir(mode=0o700)
            records={"7":{"phase":"parked","authorized":True}}
            def save_record(ident,record):records[ident]=copy.deepcopy(record)
            with patch.object(rt,"INSTALLED",True),patch.object(rt,"H",manager),patch.object(rt,"S",state), \
                 patch.object(route,"login_home",return_value=login),patch.object(rt,"activate_protected_fixture_observer",
                    side_effect=rt.Deferred("locked")) as activate, \
                 patch.object(rt,"Gate",return_value=contextlib.nullcontext()) as gate, \
                 patch.object(park.markers,"ensure_frozen") as freeze, \
                 patch.object(park,"read",side_effect=lambda:copy.deepcopy(records)), \
                 patch.object(park,"save",side_effect=save_record) as save, \
                 contextlib.redirect_stdout(io.StringIO()):
                for args in (["freeze"],["revoke","7"]):
                    with patch.object(sys,"argv",["resource-park",*args]):park.main()
                activate.assert_not_called()
                self.assertEqual(gate.call_count,2)
                freeze.assert_called_once()
                save.assert_called_once_with("7",{"phase":"revoked","authorized":False})
                self.assertEqual(records["7"],{"phase":"revoked","authorized":False})
                # A no-op/stale save cannot produce a false revocation.
                records["7"]={"phase":"parked","authorized":True}
                save.side_effect=lambda *args:None
                output=io.StringIO()
                with patch.object(sys,"argv",["resource-park","revoke","7"]),contextlib.redirect_stdout(output):
                    with self.assertRaisesRegex(rt.Deferred,"registration revocation unavailable"):park.main()
                self.assertFalse(output.getvalue())
                activate.assert_not_called()
                self.assertEqual(records["7"],{"phase":"parked","authorized":True})

    def test_active_revoke_selects_authenticated_shadow_or_holds_and_freeze_stays_keyless(self):
        from types import SimpleNamespace
        import resource_history_runtime as history
        # Real file-backed registry/index and real Gate. Expected-mode and
        # custody activation seams model the installed verified observer;
        # the native history migration fixture also exercises real activation
        # and revoke against the migrated old and fresh parked IDs.
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve();old=root/"original";shadow=root/"shadow"
            old.mkdir(mode=0o700);shadow.mkdir(mode=0o700)
            oi=root/"original-index.json";si=root/"shadow-index.json"
            rec={"id":"7","token":"a"*32,"fingerprint":"b"*64,"request_id":"c"*64,"request_hash":"d"*64,
                 "created":1.25,"phase":"parked","authorized":True}
            for directory,index in ((old,oi),(shadow,si)):
                rt.write_lease(directory/"7.json",rec)
                rt.write_lease(index,park.registration_index({"7":rec}))
            old_bytes=(old/"7.json").read_bytes();old_index=oi.read_bytes();shadow_index=si.read_bytes()
            h=object.__new__(history.RuntimeHistory)
            t=SimpleNamespace(history_runtime=h);h.transport=t
            h.envelopes=root/"hot-envelopes";h.diagnostics=root/"hot-diagnostics";h.manager=root/"hot-manager"
            h.registry=shadow;h.registration_index=si
            # No mutable authority before verified read_root succeeds.
            with patch.object(rt,"INSTALLED",True),patch.object(rt,"S",root),patch.object(rt,"START",root/"start.lock"), \
                 patch.object(park,"ROOT",old),patch.object(park,"INDEX",oi),patch.object(park,"FREEZE",root/"freeze"), \
                 patch.object(park,"AUTO_INTAKE",root/"auto"),patch.object(rt,"SOURCE_DELIVERY",t), \
                 patch.object(history,"preselect",return_value=True),patch.object(h,"read_root",return_value=object()) as auth, \
                 patch.object(rt,"activate_protected_fixture_observer",side_effect=h.activate) as activate:
                out=io.StringIO()
                with patch.object(sys,"argv",["resource-park","revoke","7"]),contextlib.redirect_stdout(out):park.main()
                self.assertIn("revoked",out.getvalue());auth.assert_called_once();activate.assert_called_once()
                self.assertEqual(park.read()["7"],{**rec,"phase":"revoked","authorized":False})
                self.assertEqual(((old/"7.json").read_bytes(),oi.read_bytes(),si.read_bytes()),(old_bytes,old_index,shadow_index))
                # Unavailable active custody cannot change either authority,
                # even when old default has a valid matching record.
                park.ROOT=old;park.INDEX=oi
                frozen_shadow=(shadow/"7.json").read_bytes()
                auth.side_effect=PayloadUnavailable("locked");out=io.StringIO()
                with patch.object(sys,"argv",["resource-park","revoke","7"]),contextlib.redirect_stdout(out):
                    with self.assertRaisesRegex(rt.Deferred,"history revocation unavailable"):park.main()
                self.assertFalse(out.getvalue())
                self.assertEqual(((old/"7.json").read_bytes(),oi.read_bytes(),(shadow/"7.json").read_bytes(),si.read_bytes()),
                                 (old_bytes,old_index,frozen_shadow,shadow_index))
                # The common deny-only freeze is independent of custody and
                # authoritative registry access; it stops intake and tick.
                activate.reset_mock();auth.reset_mock()
                park.markers.ensure_frozen(park.AUTO_INTAKE,"enabled\n")
                self.assertTrue(park.intake_enabled())
                with patch.object(sys,"argv",["resource-park","freeze"]),contextlib.redirect_stdout(io.StringIO()):park.main()
                reasons=[]
                with patch.object(park,"read",side_effect=AssertionError("frozen read")):
                    self.assertFalse(park.intake_enabled());self.assertIsNone(park.tick(reasons.append))
                self.assertEqual(reasons,["frozen"]);activate.assert_not_called();auth.assert_not_called()

    def test_recovery_inspection_activates_verified_observer_before_state(self):
        import resource_recovery as recovery
        sequence=[]
        with patch.object(recovery,"_journal_exists",return_value=False), \
             patch.object(recovery,"_read_lease",return_value=(None,b"synthetic")), \
             patch.object(rt,"activate_protected_fixture_observer",side_effect=lambda:sequence.append("observer")), \
             patch.object(rt,"state",side_effect=lambda:sequence.append("state") or {}), \
             patch.object(recovery,"snapshot",return_value={}), \
             patch.object(recovery,"_assessment",return_value={"status":"candidate","reason":"synthetic",
                                                               "evidence":{"task":"7"}}):
            self.assertEqual(recovery.inspect("a"*32),{"status":"observed","reason":"synthetic","task":"7"})
        self.assertEqual(sequence,["observer","state"])

    def test_exclusive_v2_primary_is_not_widened_to_legacy_parallel(self):
        with patch.object(rt,"valid",return_value=True),patch.object(rt,"route",return_value="v2"), \
             patch.object(rt,"lease_path",side_effect=AssertionError("must not open primary lease")):
            row={"group":"heavy","status":{"Running":{}},"created_at":"birth","_protected_delivery":"a"*32}
            with self.assertRaisesRegex(rt.Deferred,"parallel not admitted"):
                rt.primary({"tasks":{"7":row}},"7","birth","/synthetic")
