"""Installed-entry behavior exercised through the actual parser with mocks.

No installed filesystem, native queue, Keychain API, credentials or network.
"""
import contextlib
import io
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
