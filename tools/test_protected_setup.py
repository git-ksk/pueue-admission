"""Denial-only source setup tests. Actual normal installed path is native-tested."""
from pathlib import Path
import contextlib
from dataclasses import replace
from types import SimpleNamespace
import json
import os
import runpy
import tempfile
import unittest
from unittest.mock import Mock,patch

import resource_runtime as rt
from resource_payload import PayloadUnavailable

class SetupTests(unittest.TestCase):
    def setUp(self):
        self.setup=runpy.run_path(str(Path(__file__).resolve().parents[1]/"resource-protected-setup"))
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.home=Path(self.temp.name).resolve()/"new";self.home.mkdir(mode=0o700)
        self.state=self.home/".local/state";self.state.mkdir(parents=True,mode=0o700)
        self.root=self.state/"resource-protected-v1"
    def activate_fixture(self,fail=False):
        import resource_park as park,resource_migration_route as route,resource_package as package
        import resource_delivery as delivery,resource_file_custody as custody,resource_history_index as hi
        from resource_protected import InstalledEndpoint
        local=self.home/".local";local.chmod(0o700)
        gen=local/"generation";gen.mkdir(mode=0o700);binpath=local/"bin";binpath.symlink_to(gen)
        login=self.home.parent/"login";login.mkdir(mode=0o700)
        registry=self.state/"resource-parked";registry.mkdir(mode=0o700)
        index=self.state/"resource-registration-index.json";index.write_bytes(b"{}");index.chmod(0o600)
        globals_=self.setup["activate"].__globals__
        groups={k:{"parallel_tasks":v,"status":"Running"} for k,v in self.setup["CAPS"].items()}
        native=json.dumps({"groups":groups,"tasks":{}}).encode()
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(globals_,{"namespace":lambda:(self.home,self.root),"native_owner":lambda *_:(1,2,3,4,5)}))
            for module,name,value in ((rt,"H",self.home),(rt,"S",self.state),(rt,"START",self.state/"resource-start.lock"),
                (rt,"INSTALLED",True),(rt,"B",binpath),(rt,"CONFIG",replace(rt.CONFIG,is_default=False)),
                (park,"ROOT",registry),(park,"INDEX",index),(park,"REGISTRATION",self.state/"resource-park-registration.json"),
                (park,"JOURNAL",self.state/"resource-park-reconcile.json")):
                stack.enter_context(patch.object(module,name,value))
            stack.enter_context(patch.object(rt,"ensure_current_config"))
            stack.enter_context(patch.object(route,"login_home",return_value=login))
            stack.enter_context(patch.object(package,"verify_generation",return_value={"version":package.VERSION,"revision":"1"*40,"artifact_sha256":"2"*64}))
            # Cloud fixture replaces only native endpoint/PID and Darwin ACL
            # probes, not marker, key, history, registry or lock writers.
            stack.enter_context(patch.object(custody,"_no_acl"))
            self.setup["prepare"]()
            for name in ("p.sock","p.pid"):(self.root/name).touch(mode=0o600)
            prepared=json.loads((self.root/"prepared.json").read_bytes())
            stack.enter_context(patch.object(delivery.ConfiguredEndpoint,"verify",return_value=(prepared["deployment"],prepared["queue_config"])))
            stack.enter_context(patch.object(delivery.ConfiguredEndpoint,"call",return_value=native))
            stack.enter_context(patch("subprocess.run",return_value=SimpleNamespace(returncode=0,stdout=native)))
            marker=self.state/"resource-protected-delivery-v1.json";closed=self.state/"resource-history-fresh-required-v1.json"
            if fail:
                stack.enter_context(patch.object(hi.HistoryIndex,"initialize",side_effect=OSError("synthetic fault")))
                with self.assertRaises(OSError):self.setup["activate"](Path("/unused/pueue"),123,True)
                self.assertFalse(marker.exists())
                self.assertTrue(closed.exists())
                self.assertTrue((self.root/"custody/keys-v1.json").exists())
                self.assertFalse((self.state/"resource-auto-intake-enabled").exists())
                with self.assertRaises(PayloadUnavailable):self.setup["activate"](Path("/unused/pueue"),123,True)
                with self.assertRaises(OSError):InstalledEndpoint(rt,park.ad)
            else:
                self.setup["activate"](Path("/unused/pueue"),123,True)
                self.assertTrue(marker.exists() and closed.exists())
                data=json.loads(marker.read_bytes());self.assertEqual(data["schema"],3)
                self.assertEqual(data["state"],"PROTECTED_ACTIVE")
                self.assertTrue((self.state/"resource-auto-intake-enabled").exists())
                self.assertEqual(json.loads(index.read_bytes()),{})
                with self.assertRaises(PayloadUnavailable):self.setup["activate"](Path("/unused/pueue"),123,True)

    def test_fresh_setup_publishes_active_after_real_history(self):
        self.activate_fixture()

    def test_fresh_setup_index_failure_preserves_closed_and_denies_retry(self):
        self.activate_fixture(fail=True)

    def test_source_not_allowed_to_provision(self):
        with self.assertRaises(PayloadUnavailable):self.setup["namespace"]()
    def test_existing_provider_refused_before_gate_or_any_write(self):
        marker=self.state/"resource-protected-delivery-v1.json";marker.write_text('{"schema":1}')
        with patch.dict(self.setup["prepare"].__globals__,{"namespace":lambda:(self.home,self.root)}), \
             patch.object(rt,"S",self.state),patch.object(rt,"Gate",side_effect=AssertionError("gate acquired")):
            for action in (self.setup["prepare"],lambda:self.setup["activate"](Path("/unused/pueue"),123,False)):
                with self.assertRaises(PayloadUnavailable):action()
        self.assertEqual(marker.read_text(),'{"schema":1}')
        self.assertFalse(self.root.exists())
        self.assertFalse((self.home/"private-client").exists())
    def test_prepare_endpoint_only_creates_no_key(self):
        (self.state/"resource-parked").mkdir(mode=0o700)
        index=self.state/"resource-registration-index.json";index.write_text("{}");index.chmod(0o600)
        with patch.dict(self.setup["prepare"].__globals__,{"namespace":lambda:(self.home,self.root)}), \
             patch.object(rt,"S",self.state),patch.object(rt,"Gate",return_value=contextlib.nullcontext()), \
             patch.object(rt,"ensure_current_config"),patch.object(rt,"check_emergency"),patch.object(rt,"lease_names",return_value=set()):
            self.setup["prepare"]()
            prepared=json.loads((self.root/"prepared.json").read_bytes())
            self.assertEqual(prepared["provider"],"file")
            self.assertEqual((self.home/"private-client").read_bytes(),b"#!/bin/sh\nexit 75\n")
            self.assertEqual((self.root/"queue.yml").read_bytes(),self.setup["queue_bytes"](self.root))
            self.assertEqual(list((self.root/"custody").iterdir()),[])
            with self.assertRaises(PayloadUnavailable):self.setup["prepare"]()
        self.assertFalse((self.state/"resource-protected-delivery-v1.json").exists())
