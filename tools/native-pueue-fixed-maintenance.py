#!/usr/bin/env python3
"""Disposable installed/native fixed maintenance. No real cache deletion."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import subprocess
import tempfile
from unittest.mock import patch

HERE=Path(__file__).resolve(); REPO=HERE.parents[1]
BASE=runpy.run_path(str(HERE.with_name("native-pueue-payload-home.py")))
Fixture,need,wait_for=BASE["Fixture"],BASE["need"],BASE["wait_for"]
PY=sys.executable

DUMMY=b"""MAINTENANCE_API=1
from pathlib import Path
import os,base64
def poll(force, view, submit):
    view()
    ident=submit()
    if ident is not None: print(ident)
    return 0
def plan(view):
    view()
    return 0
def clean(ident, view):
    assert ident in view()['tasks']
    # Evidence only; no filesystem cleanup or external process.
    with (Path.home()/'.local/state/dummy-maintenance-runs').open('ab') as out:
        out.write(b'run\\n')
    # The full output canary must not be present in the trusted policy source
    # or a compiler-folded byte constant. The unchanged privacy scan includes
    # this policy file itself as well as actual native state and logs.
    raw=b''.join((b'synthetic-maintenance-',b'output-canary'))
    print(raw.decode())
    os.write(2,base64.b64encode(raw))
    return 0
def reconciled(ident, view):
    view()
    return not (Path.home()/'.local/state/dummy-uncertain').exists()
"""


def producer(root, mode):
    root=Path(root);manager=root/"h"
    need(root.parent==Path("/tmp").resolve() and root.name.startswith("pahome-")
         and (root/"maintenance-fixture").read_bytes()==b"isolated\n" and Path.home()==manager)
    sys.path.insert(0,str((manager/".local/bin").resolve()))
    import resource_runtime as rt
    import resource_maintenance as maintenance
    from resource_delivery import ConfiguredEndpoint
    need(rt.INSTALLED and rt.H==manager)
    original=ConfiguredEndpoint.call
    def call(self,args,**kwargs):
        result=original(self,args,**kwargs)
        if args[0]=="add" and mode=="lost-response": raise OSError("synthetic response loss")
        return result
    # Synthetic disk capacity only in the disposable producer. The fixed
    # packaged worker is executed normally by the actual private daemon.
    with patch.object(rt.HOST,"disk_free_bytes",return_value=9*2**30), \
         patch.object(ConfiguredEndpoint,"call",call):
        if mode=="pending":
            import resource_intake
            import resource_migration_route as route
            read=resource_intake.read
            seen=[]
            def inspect(t):
                claim=read(t)
                seen.append(claim is not None)
                return claim
            with patch.object(route,"login_home",return_value=root/"synthetic-login-home-canary"),patch.object(
                    resource_intake,"read",inspect),patch.object(
                    maintenance.FixedMaintenance,"reserve",side_effect=AssertionError("spent reservation")) as reserve:
                result=maintenance.main(["tick"])
            need(result==75 and seen==[True] and not reserve.called)
            return result
        return maintenance.main(["tick"])


def configure_dummy(self):
    policy_root=self.state/"resource-maintenance-v1";policy_root.mkdir(mode=0o700)
    pin=json.loads((self.state/"resource-protected-delivery-v1.json").read_text())
    policy=policy_root/"policy.py";policy.write_bytes(DUMMY);policy.chmod(0o600)
    meta=policy_root/"policy.json"
    meta.write_text(json.dumps({"schema":1,"deployment":pin["deployment"],"queue_config":pin["queue_config"],
                                "manager_config":pin["manager_config"],"policy_sha256":hashlib.sha256(DUMMY).hexdigest()}));meta.chmod(0o600)
    return policy_root,policy


class MaintenanceFixture(Fixture):
    def command(self,mode,expected=0):
        return self.run([PY,"-I","-B",str(HERE),"--producer",str(self.root),mode],expected=expected)

    def direct(self,*args,expected=0):
        return self.run([str(self.manager/".local/bin/disk-maintenance"),*args],expected=expected)

    def scenario(self,artifact,sha,revision,ambiguous=False):
        (self.root/"maintenance-fixture").write_bytes(b"isolated\n")
        (self.root/"producer-tmp").mkdir(mode=0o700)
        self.run([PY,"-B",str(REPO/"install.py"),"install","--target",str(self.manager),"--artifact",artifact,
                  "--artifact-sha256",sha,"--revision",revision,"--confirm-offline"],env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        setup=str(self.manager/".local/bin/resource-protected-setup")
        self.run([setup,"prepare","--confirm-private"]);self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.run([setup,"activate","--confirm-private","--client",self.client,"--daemon-pid",str(self.child.pid),"--enable-dispatch"])
        self.stage="unconfigured"
        before=self.rows()
        self.direct("tick",expected=75);need(self.rows()==before)
        self.stage="configure-dummy"
        policy_root,policy=configure_dummy(self)
        self.stage="denials"
        self.direct("clean","0"*32,expected=75)
        self.direct("tick","--","/usr/bin/true",expected=75)
        policy.write_bytes(DUMMY+b"\n");self.command("normal",expected=75);policy.write_bytes(DUMMY)
        lease=self.state/"resource-synthetic-maintenance-test-lease.json";lease.write_bytes(b"{}")
        try:self.command("normal",expected=75)
        finally:lease.unlink()
        need(self.rows()==before)
        if ambiguous:
            # Initialize genuine protected admission history before fencing;
            # first-use history rejection alone cannot prove the worker gate.
            self.stage="seed-protected-history"
            seed=self.run([str(self.manager/".local/bin/resource-submit"),"deploy","--label","fixture-prior",
                           "--min-free-gib","15","--disk-mib","128","--","/usr/bin/touch",str(self.root/"seed-child")]).strip().decode()
            need(seed.isdigit())
            prior=wait_for(lambda:(lambda r:r if "Done" in r.get("status",{}) else None)(self.rows().get(seed,{})))
            need(prior["status"]["Done"]["result"]=="Success" and (self.root/"seed-child").exists())
        self.stage="low-capacity-worker"
        self.canaries=(*self.canaries,b"synthetic-maintenance-output-canary")
        if ambiguous:(self.state/"dummy-uncertain").write_bytes(b"unresolved\n")
        ident=self.command("normal").strip().decode();need(ident.isdigit())
        row=wait_for(lambda:(lambda r:r if "Done" in r.get("status",{}) else None)(self.rows().get(ident,{})))
        need(row["status"]["Done"]["result"]==({"Failed":75} if ambiguous else "Success") and row["group"]=="heavy")
        runs=self.state/"dummy-maintenance-runs";need(runs.read_bytes()==b"run\n")
        self.cli("log",ident)
        fences=list(self.state.glob("resource-fixed-maintenance-*-emergency.json"))
        receipt=policy_root/"current"
        if ambiguous:
            need(len(fences)==1 and not (receipt/"result").exists())
            before=self.rows()
            self.command("normal",expected=75);need(self.rows()==before)
            # Existing protected history may allow reservation, but no
            # actual child may launch while the durable emergency remains.
            r=subprocess.run([str(self.manager/".local/bin/resource-submit"),"deploy","--label","fixture-ordinary",
                              "--min-free-gib","15","--disk-mib","128","--","/usr/bin/touch",str(self.root/"unexpected-child")],
                             cwd=self.root,env=self.runtime,stdin=subprocess.DEVNULL,capture_output=True,timeout=35)
            self.absent(r.stdout+r.stderr)
            if r.returncode==75:
                need(self.rows()==before)
            else:
                need(r.returncode==0)
                denied=r.stdout.strip().decode();need(denied.isdigit() and denied not in before)
                terminal=wait_for(lambda:(lambda row:row if "Done" in row.get("status",{}) else None)(self.rows().get(denied,{})))
                need(terminal["status"]["Done"]["result"]=={"Failed":75})
            after=self.rows()
            need(all(after[i]==value for i,value in before.items()) and not (self.root/"unexpected-child").exists())
            need(len(list(self.state.glob("resource-fixed-maintenance-*-emergency.json")))==1)
            self.stop()
            return {"ambiguous_cleanup_fenced":True,"ordinary_submission_held":True,"daemon_reaped":True}
        need(not fences)
        result=(receipt/"result").read_bytes()
        self.stage="response-loss"
        self.command("lost-response",expected=75)
        rows=self.rows();need(len(rows)==2 and rows[ident]==row)
        unknown=[(i,r) for i,r in rows.items() if i!=ident][0]
        need("Stashed" in unknown[1]["status"] and sorted(x.name for x in receipt.iterdir())==["reserved"])
        self.command("normal",expected=75);need(self.rows()==rows)
        archives=list(policy_root.glob("completed-*"));need(len(archives)==1 and (archives[0]/"result").read_bytes()==result)
        self.stage="restart"
        self.stop();self.start();need(self.rows()==rows)
        self.command("normal",expected=75)
        authority=self.q/"worker-authority.json";value=json.loads(authority.read_bytes());value["pid"]=self.child.pid
        temp=authority.with_name("worker-authority.next");temp.write_text(json.dumps(value));os.replace(temp,authority)
        fd=os.open(self.q,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
        self.command("normal",expected=75);need(self.rows()==rows)
        self.stage="replay"
        self.cli("restart","--in-place","--stashed",ident);self.cli("enqueue",ident)
        row=wait_for(lambda:(lambda r:r if "Done" in r.get("status",{}) else None)(self.rows().get(ident,{})))
        need(row["status"]["Done"]["result"]=={"Failed":75} and runs.read_bytes()==b"run\n")
        need((archives[0]/"result").read_bytes()==result)
        self.stage="stop";self.stop()
        return {"installed_fixed_lane":True,"synthetic_low_disk":True,"worker_no_deletion":True,
                "unconfigured_tampered_arbitrary_and_lease_hold":True,"response_loss_no_retry":True,
                "daemon_restart_hold":True,"native_replay_denied":True,"daemon_reaped":True}


def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("pueue","pueued","artifact","sha256","revision"):p.add_argument("--"+k,required=True)
    a=p.parse_args()
    for ambiguous in (False,True):
        with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
            f=MaintenanceFixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
            try:print(json.dumps(f.scenario(a.artifact,a.sha256,a.revision,ambiguous),sort_keys=True),flush=True)
            except BaseException as exc:
                import traceback
                print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,"frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]},sort_keys=True),flush=True)
                raise SystemExit(1) from None
            finally:
                if f.child is not None:
                    if f.child.poll() is None:f.child.terminate()
                    f.child.wait(timeout=8)


if __name__=="__main__":
    if len(sys.argv)==4 and sys.argv[1]=="--producer":sys.exit(producer(*sys.argv[2:]))
    else:main()
