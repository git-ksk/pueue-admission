#!/usr/bin/env python3
"""Finite installed host-route acceptance using only an isolated synthetic account.

The test-side subprocess adapter supplies an account lookup and native fixture
worker prefix, like the established payload-HOME acceptance. The installed
facade, selector/lock/legacy integrity, package and manager CLI remain real.
No actual login HOME or shared Pueue endpoint is opened.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

HERE=Path(__file__).resolve()
REPO=HERE.parents[1]
HOME_FIXTURE=HERE.with_name("native-pueue-payload-home.py")
home=runpy.run_path(str(HOME_FIXTURE))
Fixture=home["Fixture"]
need=home["need"]
wait_for=home["wait_for"]
digest_env=home["digest_env"]
PY=sys.executable


def fixture_root(value):
    root=Path(value)
    need(root.resolve()==root and root.parent==Path("/tmp").resolve() and root.name.startswith("pahome-")
         and stat.S_IMODE(root.lstat().st_mode)==0o700 and root.lstat().st_uid==os.geteuid()
         and (root/"fixture").read_bytes()==b"payload-home-fixture\n")
    return root


def manager_entry(value,program,*args):
    root=fixture_root(value); manager=root/"h";normal=root/"synthetic-login-home-canary"
    generation=(manager/".local/bin").resolve()
    need(Path.home()==manager and program in ("resource-submit","resource-status","resource-guard","resource_park.py","resource-telemetry","disk-maintenance"))
    sys.path.insert(0,str(generation))
    import resource_protected as protected
    import resource_delivery as delivery
    import resource_runtime as rt
    need(rt.INSTALLED and rt.H==manager)
    original=delivery.ConfiguredEndpoint.__init__
    def fixture_prefix(self,rt_,ad,queue,prefix,worker_flags=()):
        need(isinstance(self,protected.InstalledEndpoint))
        return original(self,rt_,ad,queue,(PY,"-I","-B",str(HERE),"--fixture-manager",str(root),"resource-submit"),worker_flags)
    sys.argv=[str(generation/program),*args]
    with patch.object(protected.pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(normal))), \
         patch.object(delivery.ConfiguredEndpoint,"__init__",fixture_prefix):
        runpy.run_path(sys.argv[0],run_name="__main__")


def route_entry(value,*args):
    root=fixture_root(value);manager=root/"h";normal=root/"synthetic-login-home-canary"
    generation=(manager/".local/bin").resolve()
    need(Path.home()==normal and generation.is_dir())
    sys.path.insert(0,str(generation))
    import resource_migration_route as route
    need(Path(route.__file__).resolve().parent==generation)
    original=subprocess.run
    expected_python=str(route.fixed_python())
    def manager_launch(argv,*a,**kw):
        # The production launcher must select the exact installed program
        # and private HOME. Interpose only to emulate the OS account seam
        # for the actual installed manager and eventual native workers.
        need(type(argv) is list and len(argv)>=2 and argv[0]==expected_python
             and Path(argv[1]).parent==generation and kw["env"][b"HOME"]==os.fsencode(manager))
        program=Path(argv[1]).name
        return original([PY,"-I","-B",str(HERE),"--fixture-manager",str(root),program,*argv[2:]],*a,**kw)
    sys.argv=[str(generation/"resource-migration-route"),*args]
    with patch.object(route.pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(normal))), \
         patch.object(route.subprocess,"run",side_effect=manager_launch):
        runpy.run_path(sys.argv[0],run_name="__main__")


def put(path,value):
    path.write_bytes(value if type(value) is bytes else json.dumps(value).encode());path.chmod(0o600)


class RouteFixture(Fixture):
    def routed(self,*args,cwd=None,expected=0):
        return self.run([PY,"-I","-B",str(HERE),"--fixture-route",str(self.root),*args],cwd=cwd,expected=expected,
                        env={**self.runtime,"HOME":str(self.normal),"UNLISTED_CANARY":"unlisted-home-canary"})

    def submission(self,mode,key):
        env={os.fsencode(k):os.fsencode(v) for k,v in self.runtime.items()}
        env[b"HOME"]=os.fsencode(self.normal)
        args=["deploy" if mode.startswith("deploy-") else "unit","--label","fixture","--min-free-gib","15","--disk-mib","128"]
        if key is not None:args.extend(("--request-id",key))
        args.extend(("--",PY,"-I","-B",str(HOME_FIXTURE),"--fixture-payload",mode,digest_env(env),
                     hashlib.sha256(self.secret).hexdigest()))
        return args

    def scenario(self,artifact,sha,revision):
        # This fixture tests the actual published legacy handoff contract,
        # not the new independent v0.1.6 fresh-private history mode. Never
        # manufacture schema1 host authority for a new schema3 activation.
        need(revision=="b4f31e766b2e3d7ee99da8ce7de1bb25cd0a4730"
             and sha=="01257f8c9ef4c9d480e24d2f0e60f084edbd76ad8757caa72029a72a8a36d09e")
        self.stage="legacy-package-installed"
        (self.root/"fixture").write_bytes(b"payload-home-fixture\n")
        for path in (self.normal,self.root/"producer-tmp",self.root/"work-normal",self.root/"work-deploy-success"):
            path.mkdir(mode=0o700)
        self.normal.chmod(0o755);(self.normal/".config").mkdir(mode=0o700)
        (self.normal/".config/dummy-credential").write_bytes(self.secret)
        self.run([PY,"-B",str(REPO/"install.py"),"install","--target",str(self.manager),"--artifact",artifact,
                  "--artifact-sha256",sha,"--revision",revision,"--confirm-offline"],env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        self.generation=(self.manager/".local/bin").resolve()
        setup=str(self.manager/".local/bin/resource-protected-setup")
        self.run([setup,"prepare","--confirm-private"]);self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.run([setup,"activate","--confirm-private","--client",self.client,"--daemon-pid",str(self.child.pid),"--enable-dispatch"])
        need(json.loads((self.state/"resource-protected-delivery-v1.json").read_bytes())["schema"]==2
             and not (self.state/"resource-history-fresh-required-v1.json").exists())
        stable={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in
                (self.state/"resource-protected-delivery-v1.json",self.q/"queue.yml",
                 self.manager/".config/pueue-admission/config.json",self.q/"custody/keys-v1.json")}
        # Build only synthetic historical evidence. Never query the real old
        # daemon. New private queue starts with numeric task ID zero.
        sys.path.insert(0,str(REPO))
        import resource_legacy_routing as legacy
        import resource_config as config
        from test_legacy_routing import native,registration,projection
        oldstate=self.normal/".local/state";oldstate.mkdir(parents=True,mode=0o700)
        oldstate.parent.chmod(0o700)
        parked=oldstate/"resource-parked";parked.mkdir(mode=0o700)
        oldkey="synthetic-legacy-request"
        oldargs=self.submission("normal",oldkey);end=oldargs.index("--")
        row=native("0");record=registration("0",row=row,request=oldkey)
        record["request_hash"]=legacy.legacy_request_hash("unit","fixture",128,15,oldargs[end+1:],str(self.root/"work-normal"))
        put(parked/"0.json",record)
        put(oldstate/"resource-registration-index.json",
            {"0":[record.get(k) for k in ("token","fingerprint","request_id","request_hash","created")]})
        put(oldstate/"resource-park-dispatch-frozen",b"frozen\n")
        view=legacy.build_view(legacy.read_registry(oldstate),projection({"0":row}));need(view.drained)
        route_root=self.normal/".local/pueue-admission-route";route_root.mkdir(mode=0o700)
        lock=route_root/"handoff.lock";put(lock,b"")
        snapshot=route_root/"legacy-native.json";put(snapshot,[legacy._native_fields(r) for r in view.native])
        self.absent(snapshot.read_bytes())
        activation=self.state/"resource-protected-delivery-v1.json"
        selector={"schema":1,"state":"PROTECTED_ACTIVE","lock":[lock.stat().st_dev,lock.stat().st_ino],
                  "manager_home":str(self.manager),"generation":self.generation.name,"revision":revision,
                  "artifact_sha256":sha,"manager_config":config.load_config(self.manager).identity_digest,
                  "activation_digest":hashlib.sha256(activation.read_bytes()).hexdigest(),"legacy_digest":view.digest,
                  "quarantine_digest":None,"legacy_fenced":True}
        selector_path=route_root/"selector.json";put(selector_path,selector)
        self.stage="legacy-denial"
        self.routed("submit",*oldargs,cwd=self.root/"work-normal",expected=75)
        need(self.rows()=={} and legacy.read_registry(oldstate).digest==view.registry.digest)
        self.stage="keyed-route"
        args=self.submission("normal","synthetic-new-request")
        output=self.routed("submit",*args,cwd=self.root/"work-normal")
        ident=output.strip().decode("ascii");need(ident=="0")
        first=self.rows();need(set(first)=={ident} and "Stashed" in first[ident]["status"])
        need(self.routed("submit",*args,cwd=self.root/"work-normal")==output and self.rows()==first)
        self.routed("tick")
        self.terminal(ident,"normal")
        self.stage="explicit-observation"
        old=json.loads(self.routed("observe","legacy","status",ident))
        current=json.loads(self.routed("observe","protected","wait",ident))
        need(old["epoch"]=="legacy" and old["wrapper_code"]==75 and old["payload_state"]=="UNKNOWN"
             and current["epoch"]=="protected" and current["native_state"]=="Done" and current["payload_exit_code"]==0
             and current["cleanup_fence"]=="NO_FENCE_OBSERVED")
        self.stage="ordinary-deploy"
        deployed=self.routed("submit",*self.submission("deploy-success",None),cwd=self.root/"work-deploy-success").strip().decode("ascii")
        need(deployed!=ident and deployed.isdecimal());self.terminal(deployed,"deploy-success")
        receipt=json.loads(self.routed("observe","protected","log",deployed))
        need(receipt["native_state"]=="Done" and receipt["payload_exit_code"]==0)
        self.stage="maintenance-route"
        before=self.rows()
        self.routed("maintenance","poll",expected=75)
        need(self.rows()==before)
        # A separately pinned, synthetic plan policy exercises the selected
        # maintenance route without any capacity recovery or deletion.
        policy_root=self.state/"resource-maintenance-v1";policy_root.mkdir(mode=0o700)
        policy=b"MAINTENANCE_API=1\ndef plan(view): view(); return 0\ndef poll(force,view,submit): return 0\ndef clean(ident,view): raise RuntimeError()\ndef reconciled(ident,view): return False\n"
        put(policy_root/"policy.py",policy)
        marker=json.loads(activation.read_bytes())
        put(policy_root/"policy.json",{"schema":1,"deployment":marker["deployment"],"queue_config":marker["queue_config"],
                                      "manager_config":marker["manager_config"],"policy_sha256":hashlib.sha256(policy).hexdigest()})
        need(self.routed("maintenance","plan").strip()==b"FIXED MAINTENANCE NO ADD" and self.rows()==before)
        self.stage="closed-fence"
        before=self.rows();put(selector_path,{"schema":1,"state":"CLOSED"})
        self.routed("submit",*self.submission("normal","new-while-closed"),cwd=self.root/"work-normal",expected=75)
        need(self.rows()==before and legacy.read_registry(oldstate).digest==view.registry.digest
             and all(hashlib.sha256(p.read_bytes()).hexdigest()==v for p,v in stable.items()))
        self.stage="cleanup";self.stop();self.scan()
        return {"installed_synthetic_account_fixture":True,"legacy_key_denied_no_add":True,"one_key_same_id":True,
                "explicit_numeric_collision":True,"unit_child_exit":0,"ordinary_deploy_child_exit":0,
                "maintenance_selected_plan_no_add":True,"selector_closed_hold":True,"original_legacy_unchanged":True,"manager_identity_unchanged":True,
                "at_rest_canary_absent":True,"daemon_reaped":True}


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ("pueue","pueued","old-artifact","old-sha256","old-revision"):parser.add_argument("--"+key,required=True)
    args=parser.parse_args()
    client=str(Path(args.pueue).resolve(strict=True));daemon=str(Path(args.pueued).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
        f=RouteFixture(Path(name).resolve(),client,daemon)
        try:
            proof=f.scenario(args.old_artifact,args.old_sha256,args.old_revision)
            print(json.dumps(proof,sort_keys=True),flush=True)
        except BaseException as exc:
            import traceback
            print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,
                              "frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]},sort_keys=True),flush=True)
            raise SystemExit(75) from None
        finally:
            if f.child is not None:
                if f.child.poll() is None:
                    f.child.terminate()
                    try:f.child.wait(timeout=5)
                    except subprocess.TimeoutExpired:f.child.kill();f.child.wait(timeout=5)
                f.child=None


if __name__=="__main__":
    if sys.argv[1:2]==["--fixture-manager"]:manager_entry(*sys.argv[2:])
    elif sys.argv[1:2]==["--fixture-route"]:route_entry(*sys.argv[2:])
    else:main()
