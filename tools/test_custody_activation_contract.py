"""Synthetic authority records. These tests never query any signing service."""
import copy
import hashlib
import plistlib
import subprocess
import sys
from pathlib import Path
import unittest

import resource_custody_contract as contract


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def attrs(path,ino,owner=501,mode=0o700,with_hash=False):
    return dict(path=path,device=2,inode=ino,uid=owner,mode=mode,
                sha256=digest(path) if with_hash else None)


def fixture():
    team="FIXTURE001"
    bundle="invalid.pueueadmission.custody.unprovisioned"
    identity=dict(uid=501,launch_context="user-session",team=team,bundle=bundle,
                  host_identifier=bundle+".host",app_id=team+"."+bundle,
                  access_group=team+"."+bundle+".custody",requirement_sha256=digest("pinned fixture requirement"),
                  profile_sha256=digest("pinned fixture profile"),host_cdhash="1"*40,helper_cdhash="2"*40)
    ep=dict(client=attrs("/fixture/bin/pueue",11,0,0o755,True),
            executable=attrs("/fixture/bin/pueued",12,0,0o755,True),
            socket=attrs("/fixture/native/p.sock",13),state=attrs("/fixture/state",14),
            config=attrs("/fixture/native/queue.yml",15,501,0o600,True),queue="1"*32,
            daemon=dict(pid=101,birth_us=1766511111222333,boot_instance="2"*32,incarnation="3"*32))
    history={k:digest("fixture "+k) for k in contract._STORAGE}
    manifest=dict(schema=1,purpose="activation-fixture",owner=501,deployment="4"*32,
                  from_build=dict(revision="1"*40,artifact_sha256=digest("existing fixture package"),generation="5"*32),
                  to_build=dict(revision="2"*40,artifact_sha256=digest("candidate fixture package"),generation="6"*32),
                  identity=identity,endpoint=ep,history=history,default="raw-default",epoch_floor=2)
    role=dict(identity=copy.deepcopy(identity),signed=True,ad_hoc=False,profile_authorizes_app=True,
              profile_authorizes_group=True,debug_allowed=False,hardened_runtime=True,
              groups=[identity["access_group"]],host_class="dedicated-native",
              pid=104,parent_pid=104,audit_pid=104,audit_uid=501,pid_incarnation=6,audit_pid_incarnation=6)
    floor=dict(deployment=manifest["deployment"],generation=manifest["from_build"]["generation"],
               epoch=2,independent=True)
    common=dict(endpoint=ep,history=history,default="raw-default",active_unknown=0,protected_attempts=0)
    before=dict(common,build=manifest["from_build"])
    after=dict(common,build=manifest["to_build"])
    return tuple(map(copy.deepcopy,(manifest,role,floor,before,after)))


def verify(m,r,f,b,a,*,raw=None,pin=None):
    raw=contract._canonical(m) if raw is None else raw
    pin=hashlib.sha256(raw).hexdigest() if pin is None else pin
    return contract.verify_transition_fixture(raw,pin,role=r,external_floor=f,before=b,after=a)


class ContractTests(unittest.TestCase):
    def test_exact_contract_is_fixture_only_and_never_activates(self):
        m,r,f,b,a=fixture()
        self.assertEqual(verify(m,r,f,b,a),"fixture-contract-match-only")
        m["purpose"]="rollback-fixture"
        m["from_build"],m["to_build"]=m["to_build"],m["from_build"]
        f["generation"]=m["from_build"]["generation"]
        self.assertEqual(verify(m,r,f,a,b),"fixture-contract-match-only")
        self.assertEqual(contract.installed_activation_status(),75)

    def test_profile_authority_not_claimed_by_app_template(self):
        template=Path(__file__).resolve().parents[1]/"native/custody-wrapper.Info.plist.in"
        plist=plistlib.loads(template.read_bytes())
        self.assertEqual(plist["CFBundleIdentifier"],"invalid.pueueadmission.custody.unprovisioned")
        self.assertEqual(plist["CFBundleExecutable"],"pueue-custody-wrapper")
        self.assertEqual(set(plist),{"CFBundleExecutable","CFBundleIdentifier","CFBundlePackageType","CFBundleVersion"})

    def test_native_fixture_rejects_invalid_paths_without_echoing_them(self):
        script=Path(__file__).resolve().parent/"native-pueue-custody-contract.py"
        bad="/nonexistent/pueue-fixture-sentinel-not-for-output"
        for argv in (("--pueue",bad,"--pueued",bad,"--birth-probe",bad),
                     ("--unknown-argument="+bad,)):
            with self.subTest(arguments=len(argv)):
                proc=subprocess.run([sys.executable,"-B",str(script),*argv],
                                    capture_output=True,timeout=10,check=False)
                self.assertEqual(proc.returncode,1)
                self.assertEqual(proc.stdout,b"")
                self.assertEqual(proc.stderr,b"Native custody fixture unavailable or failed.\n")

    def test_actor_and_signing_mismatches_hold(self):
        for key,value in {
                "signed":False,"ad_hoc":True,"profile_authorizes_app":False,
                "profile_authorizes_group":False,"debug_allowed":True,"hardened_runtime":False,
                "groups":["FIXTURE001.*"],"host_class":"python","audit_uid":502,
                "audit_pid":105,"parent_pid":105,"pid_incarnation":0,"audit_pid_incarnation":7,"pid":True,
        }.items():
            with self.subTest(field=key):
                m,r,f,b,a=fixture();r[key]=value
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)
        for key,value in {
                "uid":502,"launch_context":"system-daemon","bundle":"invalid.pueueadmission.other",
                "host_identifier":"invalid.pueueadmission.generic.python","host_cdhash":"3"*40,
                "helper_cdhash":"4"*40,"app_id":"FIXTURE001.other","access_group":"FIXTURE001.*",
                "requirement_sha256":"5"*64,"profile_sha256":"6"*64,
        }.items():
            with self.subTest(field=key):
                m,r,f,b,a=fixture();r["identity"][key]=value
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)

    def test_endpoint_and_history_drift_hold(self):
        paths={("client","path"):"/fixture/other/pueue",("client","sha256"):"1"*64,
               ("executable","inode"):999,("socket","device"):3,("socket","inode"):999,
               ("socket","uid"):502,("socket","mode"):0o777,("state","inode"):999,
               ("config","sha256"):"2"*64,("daemon","pid"):111,("daemon","birth_us"):5,
               ("daemon","boot_instance"):"7"*32,("daemon","incarnation"):"8"*32}
        for (family,key),value in paths.items():
            with self.subTest(family=family,field=key):
                m,r,f,b,a=fixture();a["endpoint"][family][key]=value
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)
        for key in contract._STORAGE:
            with self.subTest(history=key):
                m,r,f,b,a=fixture();a["history"][key]=digest("other synthetic artifact")
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)

    def test_independent_epoch_floor_and_transition_traffic_hold(self):
        for key,value in (("independent",False),("epoch",True),("epoch",1),("epoch",3),("epoch",129),
                          ("generation","8"*32),("deployment","8"*32)):
            with self.subTest(floor=key,value=value):
                m,r,f,b,a=fixture();f[key]=value
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)
        for key,value in (("default","protected-default"),("active_unknown",1),("protected_attempts",1)):
            with self.subTest(transition=key):
                m,r,f,b,a=fixture();a[key]=value
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)

    def test_malformed_rollbacks_and_ambiguous_manifest_hold(self):
        m,r,f,b,a=fixture();m["purpose"]="rollback-fixture"
        for raw in (b'{"schema":1,"schema":1}',b'{"schema": true}',b'["schema"]',
                    b'{"schema":Infinity}',b'{"schema": 1}',b'{}'+b' '*16384,b'\xff',b''):
            with self.subTest(raw_len=len(raw)):
                with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a,raw=raw)
        with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a,pin="a"*64)
        m["to_build"]["generation"]=m["from_build"]["generation"]
        with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)
        m,r,f,b,a=fixture()
        m["endpoint"]["state"]["path"]="/fixture/../state"
        with self.assertRaises(contract.ContractHold): verify(m,r,f,b,a)


if __name__=="__main__":
    unittest.main()
