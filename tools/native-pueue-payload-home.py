#!/usr/bin/env python3
"""One isolated installed-package HOME-boundary acceptance; no real credentials.

The test-only worker prefix runs the installed CLI through a synthetic account
lookup. No fixture bypass or arbitrary HOME lookup is shipped in the package.
"""
import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve(); REPO=HERE.parents[1]
PY=sys.executable
ALLOWED=set(b"HOME USER LOGNAME PATH SHELL TMPDIR LANG LC_ALL LC_CTYPE TERM".split())


def need(ok):
    if not ok:raise RuntimeError("isolated payload HOME acceptance held")


def wait_for(fn,seconds=20):
    end=time.monotonic()+seconds
    while time.monotonic()<end:
        result=fn()
        if result:return result
        time.sleep(.15)
    raise RuntimeError("isolated observation timeout")


def digest_env(env):
    selected=sorted((k,v) for k,v in env.items() if k in ALLOWED)
    return hashlib.sha256(b"\0".join(k+b"="+v for k,v in selected)).hexdigest()


def entry(root,*args):
    # Fixed test-owned tree, installed generation, synthetic account mapping.
    from types import SimpleNamespace
    from unittest.mock import patch
    root=Path(root); manager=root/"h"; normal=root/"synthetic-login-home-canary"
    need(root.resolve()==root and root.parent==Path("/tmp").resolve() and root.name.startswith("pahome-")
         and stat.S_IMODE(root.lstat().st_mode)==0o700 and root.lstat().st_uid==os.geteuid()
         and (root/"fixture").read_bytes()==b"payload-home-fixture\n" and Path.home()==manager)
    generation=(manager/".local/bin").resolve();sys.path.insert(0,str(generation))
    import resource_protected as protected
    import resource_delivery as delivery
    import resource_runtime as rt
    need(rt.INSTALLED and rt.H==manager)
    if args[:1]==("activate",):
        # Setup takes an exclusive handoff lock when the login account has
        # a selector. Keep it on the same synthetic account as our workers.
        sys.argv=[str(generation/"resource-protected-setup"),*args]
        with patch.object(protected.pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(normal))):
            runpy.run_path(sys.argv[0],run_name="__main__")
        return
    original=delivery.ConfiguredEndpoint.__init__
    def fixture_prefix(self,rt,ad,queue,prefix,worker_flags=()):
        need(isinstance(self,protected.InstalledEndpoint))
        return original(self,rt,ad,queue,(PY,"-I","-B",str(HERE),"--fixture-entry",str(root)),worker_flags)
    if args[:1]==("history",):
        import resource_history_maintenance as maintenance
        original_tick=maintenance.tick
        def traced_tick(t):
            try:return original_tick(t)
            except Exception as exc:
                import traceback
                # Only source locations, never native output or exception data.
                frames=[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]
                print("fixture-frames "+json.dumps(frames),file=sys.stderr)
                raise
        maintenance.tick=traced_tick
        sys.argv=[str(generation/"resource-history-maintenance"),*args[1:]]
    elif args[:1]==("lookup",):
        sys.argv=[str(generation/"resource-status"),"--json","--request-id",args[1]]
    elif args[:1]==("receipt",):
        sys.argv=[str(generation/"resource-status"),"--json","--task",args[1]]
    elif args[:1]==("revoke",):
        sys.argv=[str(generation/"resource_park.py"),*args]
    else:sys.argv=[str(manager/".local/bin/resource-submit"),*args]
    with patch.object(protected.pwd,"getpwuid",return_value=SimpleNamespace(pw_dir=str(normal))), \
         patch.object(delivery.ConfiguredEndpoint,"__init__",fixture_prefix):
        runpy.run_path(sys.argv[0],run_name="__main__")


def payload(mode,expected,dummy_digest):
    root=Path.cwd().parent; manager=root/"h"; normal=root/"synthetic-login-home-canary"
    need(root.name.startswith("pahome-") and root.parent==Path("/tmp").resolve()
         and (root/"fixture").read_bytes()==b"payload-home-fixture\n")
    is_deploy=mode.startswith("deploy-")
    normal_home=mode=="normal" or is_deploy
    need(digest_env(os.environb)==expected and b"UNLISTED_CANARY" not in os.environb
         and os.environb.get(b"PUEUE_GROUP")==(b"heavy" if is_deploy else b"unit")
         and os.environb.get(b"PUEUE_WORKER_ID",b"").isdigit())
    need(Path.home()==(normal if normal_home else manager))
    if normal_home:
        need(hashlib.sha256((Path.home()/".config/dummy-credential").read_bytes()).hexdigest()==dummy_digest)
    else:need(mode in ("private","unit-hold") and dummy_digest=="-")
    with (Path.cwd()/"executions").open("ab") as out:out.write(b"run\n")
    if mode=="unit-hold":
        wait_for(lambda:(Path.cwd()/"release").exists(),75)
    return 0


class Fixture:
    def __init__(self,root,client,daemon):
        self.root=root;self.manager=root/"h";self.normal=root/"synthetic-login-home-canary"
        self.q=self.manager/".local/state/resource-protected-v1";self.state=self.q.parent
        self.client=client;self.daemon=daemon;self.child=None;self.stage="setup";self.starts=0
        self.runtime={"HOME":str(self.manager),"PATH":"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C",
                      "SHELL":"/bin/sh","TMPDIR":str(root/"producer-tmp"),"LANG":"C","TERM":"term-payload-home-canary"}
        self.native={"HOME":str(self.manager),"PATH":"/opt/homebrew/bin:/usr/bin:/bin","LC_ALL":"C","SHELL":"/bin/sh",
                     "TMPDIR":str(self.q/"tmp"),**{f"XDG_{n.upper()}_HOME":str(self.q/f) for n,f in (("config","conf"),("data","data"),("state","state"),("cache","cache"))},"XDG_RUNTIME_DIR":str(self.q/"run")}
        self.secret=b"synthetic-owned-dummy-credential-canary"
        self.canaries=(os.fsencode(self.normal),self.secret,b"term-payload-home-canary",b"unlisted-home-canary")

    def run(self,argv,*,cwd=None,env=None,expected=0,check_canaries=True):
        r=subprocess.run(argv,cwd=self.root if cwd is None else cwd,env=self.runtime if env is None else env,
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=35)
        if r.returncode!=expected and r.stderr.startswith(b"fixture-frames "):
            import re
            frames=json.loads(r.stderr.splitlines()[0].split(b" ",1)[1])
            need(all(re.fullmatch(r"resource_[a-z_]+\.py|native-pueue-payload-home\.py",name)
                     and type(n) is int for name,n in frames))
            print(json.dumps({"fixture_frames":frames}),flush=True)
        need(r.returncode==expected)
        if check_canaries:self.absent(r.stdout+r.stderr)
        return r.stdout

    def absent(self,data):
        need(all(c not in data and base64.b64encode(c) not in data for c in self.canaries))

    def endpoint(self):
        need(self.child is not None and self.child.poll() is None)
        socket=(self.q/"p.sock").lstat();pid=(self.q/"p.pid").lstat()
        need(stat.S_ISSOCK(socket.st_mode) and socket.st_uid==os.geteuid() and stat.S_IMODE(socket.st_mode)==0o700
             and stat.S_ISREG(pid.st_mode) and pid.st_uid==os.geteuid() and pid.st_nlink==1
             and (self.q/"p.pid").read_bytes().strip()==str(self.child.pid).encode())

    def start(self):
        need(self.child is None and not (self.q/"p.sock").exists() and not (self.q/"p.pid").exists())
        for program,label in ((self.client,b"pueue"),(self.daemon,b"pueued")):
            need(self.run([program,"--version"],env={"PATH":"/usr/bin:/bin","LC_ALL":"C"}).strip()==label+b" 4.0.5")
        self.starts+=1
        with (self.root/f"daemon-{self.starts}.log").open("xb") as log:
            self.child=subprocess.Popen([self.daemon,"--config",str(self.q/"queue.yml")],cwd=self.q,env=self.native,
                                        stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT)
        wait_for(lambda:(self.q/"p.sock").exists() and (self.q/"p.pid").exists(),10);self.endpoint();self.rows()

    def cli(self,*args):
        self.endpoint();return self.run([self.client,"--config",str(self.q/"queue.yml"),"--color","never",*args],cwd=self.q,env=self.native)

    def rows(self):return json.loads(self.cli("status","--json"))["tasks"]

    def stop(self):
        need(all(set(r["status"]) in ({"Done"},{"Stashed"}) for r in self.rows().values()))
        self.cli("shutdown");need(self.child.wait(timeout=8)==0);self.child=None
        need(not (self.q/"p.sock").exists() and not (self.q/"p.pid").exists())

    def installed(self,*args,cwd=None,expected=0):
        return self.run([PY,"-I","-B",str(HERE),"--fixture-entry",str(self.root),*args],cwd=cwd,
                        env={**self.runtime,"UNLISTED_CANARY":"unlisted-home-canary"},expected=expected)

    def submit(self,mode,*,explicit=True,keyed=True,expected=0,home=None,extra=(),floor="15"):
        cwd=self.root/("work-"+mode)
        is_deploy=mode.startswith("deploy-")
        normal_home=mode=="normal" or is_deploy
        env={os.fsencode(k):os.fsencode(v) for k,v in self.runtime.items()}
        if normal_home:env[b"HOME"]=os.fsencode(self.normal)
        args=["deploy" if is_deploy else "unit","--label","payload-home-fixture","--min-free-gib",floor,"--disk-mib","128"]
        if explicit:args.extend(("--payload-home",str(self.normal if home is None else home)))
        if keyed:args.extend(("--request-id","payload-home-fixture-stable"))
        args.extend(extra)
        args.extend(("--",PY,"-I","-B",str(HERE),"--fixture-payload",mode,digest_env(env),
                     hashlib.sha256(self.secret).hexdigest() if normal_home else "-"))
        out=self.installed(*args,cwd=cwd,expected=expected)
        if expected:return None
        ident=out.strip().decode("ascii");need(ident.isdigit());return ident

    def terminal(self,ident,mode):
        row=wait_for(lambda:(lambda r:r if "Done" in r.get("status",{}) else None)(self.rows().get(ident,{})))
        need(row["status"]["Done"]["result"]=="Success" and row["path"]==str(self.q)
             and row["envs"]["HOME"]==str(self.manager) and "--payload-home" not in row["command"]
             and (self.root/("work-"+mode)/"executions").read_bytes()==b"run\n")
        import shlex
        argv=shlex.split(row["command"]);token=argv[argv.index("--token")+1]
        proof=json.loads((self.state/"resource-outcomes"/(token+"-exit.json")).read_text())
        need(proof["task"]==ident and proof["exit_code"]==0 and not (self.state/("resource-v2-"+token+"-lease.json")).exists())
        return row

    def denied(self,ident,mode,executions=None):
        row=wait_for(lambda:(lambda r:r if "Done" in r.get("status",{}) else None)(self.rows().get(ident,{})))
        need(row["status"]["Done"]["result"]=={"Failed":75} and row["path"]==str(self.q))
        need(row["envs"]["HOME"]==str(self.manager) and "--payload-home" not in row["command"])
        path=self.root/("work-"+mode)/"executions"
        if executions is None:need(not path.exists())
        else:need(path.read_bytes()==executions)
        import shlex
        argv=shlex.split(row["command"]);token=argv[argv.index("--token")+1]
        need(not (self.state/("resource-v2-"+token+"-lease.json")).exists())

    def replay(self,ident,mode,executions=None):
        self.cli("restart","--in-place","--stashed",ident)
        need("Stashed" in self.rows()[ident]["status"])
        self.cli("enqueue",ident);self.denied(ident,mode,executions)

    def scan(self):
        for root in (self.state,self.manager/"Library/Logs"):
            for path in root.rglob("*"):
                if path.is_symlink() or not path.is_file() or path==self.q/"custody/keys-v1.json":continue
                raw=path.read_bytes();need(len(raw)<=32*1024*1024);self.absent(raw)
                if raw.startswith(b"\x1f\x8b"):self.absent(gzip.decompress(raw))
        for path in self.root.glob("daemon-*.log"):self.absent(path.read_bytes())

    def scenario(self,artifact,sha,revision):
        (self.root/"fixture").write_bytes(b"payload-home-fixture\n")
        for path in (self.normal,self.root/"producer-tmp",*(self.root/("work-"+mode) for mode in
                    ("normal","private","unit-hold","deploy-success","deploy-drift","deploy-exclusive","deploy-guard"))):
            path.mkdir(mode=0o700)
        self.normal.chmod(0o755);(self.normal/".config").mkdir(mode=0o700)
        (self.normal/".config/dummy-credential").write_bytes(self.secret)
        self.run([PY,"-B",str(REPO/"install.py"),"initialize","--target",str(self.manager),"--confirm-instance",str(self.manager),"--artifact",artifact,
                  "--artifact-sha256",sha,"--revision",revision,"--confirm-offline"],env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        setup=str(self.manager/".local/bin/resource-protected-setup")
        def doctor(expected):
            result=self.run([PY,"-B",str(REPO/"install.py"),"doctor","--target",str(self.manager)],
                            env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
            lines=result.splitlines()
            need(b"File custody: "+expected.encode("ascii") in lines)
            need(b"Version 0.1.8 revision "+revision.encode("ascii")+b" artifact SHA256 "+sha.encode("ascii") in lines)
        self.stage="doctor-before-prepare"
        doctor("NOT_PREPARED")
        self.run([setup,"prepare","--confirm-private"])
        self.stage="doctor-prepared-inactive"
        doctor("PREPARED_INACTIVE")
        self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.stage="fresh-activation"
        self.run([PY,"-I","-B",str(HERE),"--fixture-entry",str(self.root),
                  "activate","--confirm-private","--client",self.client,"--daemon-pid",str(self.child.pid),"--enable-dispatch"])
        self.stage="fresh-history-native-genesis"
        generation=(self.manager/".local/bin").resolve()
        code="""import os,sys
from pathlib import Path
g=Path(sys.argv[1]);sys.path.insert(0,str(g))
import resource_package as pkg
if pkg.verify_generation(g)["version"]=="0.1.8":
    import resource_runtime as rt,resource_history_index as hi,resource_migration_route as route
    normal=rt.H.parent/"synthetic-login-home-canary"
    assert rt.H==Path.home() and rt.H.parent.name.startswith("pahome-") and normal.is_dir()
    route.login_home=lambda:normal
    rt.activate_protected_fixture_observer();t=rt.SOURCE_DELIVERY;h=t.history_runtime
    assert t.endpoint.activation["schema"]==3 and h is not None
    w,r=h.read_root();assert w.seq==0 and h.index.audit()==0 and t.raw()["tasks"]=={}
    with h.index._dirs() as (fd,afd):
        snapshot=h.index._load(fd,afd)
        raw,_=hi._read(fd,hi.MANIFEST,hi.MANIFEST_LIMIT)
        manifest=h.index._decode(hi.MANIFEST,w.epoch,raw)
        assert hi._sha(raw)==r["manifest_sha256"] and manifest["schema"]==2 and manifest["kind"]=="fresh"
        assert manifest["source_version"]=="0.1.8" and manifest["pairs"]==0 and manifest["native_tail"] is None
    assert (rt.S/"resource-history-fresh-required-v1.json").is_file()
    # Bind the already verified empty manager to a disposable host selector.
    # The rest of this lifecycle uses the pinned route, including restart,
    # retirement and revoke. No previous queue is consulted.
    root=normal/".local"/route.ROOT_NAME
    root.mkdir(mode=0o700,parents=True)
    pkg.write_file(root/"handoff.lock",b"",0o600)
    with route.select_lock(normal) as (_,lock,stable,fd):
        import fcntl
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        meta=pkg.verify_generation(g)
        selected={"schema":3,"state":"PROTECTED_ACTIVE","lock":[lock.st_dev,lock.st_ino],
                  "manager_home":str(rt.H),"generation":g.name,"revision":meta["revision"],
                  "artifact_sha256":meta["artifact_sha256"],"manager_config":rt.CONFIG.identity_digest,
                  "activation_digest":route.digest(t.endpoint.activation_raw),"history":t.endpoint.activation["history"],
                  "legacy_digest":"1"*64,"quarantine_digest":None,"legacy_fenced":True}
        raw=pkg.canonical(selected)
        pkg.write_file(rt.H/".local"/route.FRESH_SELECTION,
                       pkg.canonical({"root":str(root),"selector_sha256":route.digest(raw)}),0o600)
        pkg.write_file(root/"selector.json",raw,0o600)
        assert route.read_active(root,lock,normal)==(raw,selected,rt.H,g)
    print("FRESH_HISTORY_GENESIS_OK")
else:print("LEGACY_FIXTURE")
"""
        proof=self.run([PY,"-I","-B","-c",code,str(generation)],cwd=generation)
        need(proof.strip() in (b"FRESH_HISTORY_GENESIS_OK",b"LEGACY_FIXTURE"))
        fresh_history=proof.strip()==b"FRESH_HISTORY_GENESIS_OK"
        if fresh_history:
            self.stage="doctor-fresh-active"
            doctor("FILE_PRESENT_RUNTIME_VERIFICATION_REQUIRED")
        authority=self.q/"worker-authority.json";old=authority.read_bytes()
        stable={p:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.state/"resource-protected-delivery-v1.json",self.q/"queue.yml",self.manager/".config/pueue-admission/config.json",self.q/"custody/keys-v1.json")}
        def lookup(key="payload-home-fixture-stable"):
            raw=self.installed("lookup",key,cwd=self.root/"work-private")
            need(key.encode() not in raw)
            return json.loads(raw)
        self.stage="keyed-intake"
        ident=self.submit("normal");initial=self.rows();need(set(initial)=={ident} and "Stashed" in initial[ident]["status"])
        need(self.submit("normal")==ident and self.rows()==initial)
        if fresh_history:
            result=lookup()
            need(result["lookup"]=="MATCH" and result["payload_observation"]["task_id"]==ident
                 and result["payload_observation"]["pueue_state"]=="Stashed")
            need(lookup("unknown-fixture-key")=={"lookup":"NOT_FOUND"} and self.rows()==initial)
        self.submit("normal",explicit=False,expected=75);need(self.rows()==initial)
        self.normal.chmod(0o775);self.submit("normal",expected=75);self.normal.chmod(0o755);need(self.rows()==initial)
        self.stage="restart"
        self.stop();self.start();need(self.rows()==initial);self.submit("normal",expected=75)
        need(authority.read_bytes()==old);record=json.loads(old);record["pid"]=self.child.pid
        tmp=authority.with_name("worker-authority.next");tmp.write_text(json.dumps(record));os.replace(tmp,authority)
        fd=os.open(self.q,os.O_RDONLY|os.O_DIRECTORY);os.fsync(fd);os.close(fd)
        need(self.submit("normal")==ident and self.rows()==initial)
        self.stage="dispatch"
        need(self.installed("audit","--protected").strip()==ident.encode());complete=self.terminal(ident,"normal")
        need(self.submit("normal")==ident and len(self.rows())==1 and self.rows()[ident]==complete)
        if fresh_history:
            result=lookup()
            need(result["lookup"]=="MATCH" and result["payload_observation"]["task_id"]==ident
                 and result["payload_observation"]["payload_exit_code"]==0)
            self.stage="fresh-revoke"
            parked=self.installed("unit","--request-id","fresh-revoke","--label","fresh-revoke",
                                  "--","/usr/bin/true",cwd=self.root/"work-normal").strip().decode("ascii")
            need(parked.isdigit())
            before=self.rows()
            need("Stashed" in before[parked]["status"])
            self.installed("revoke",parked)
            saved=json.loads((self.q/"history-v6/hot-registry"/(parked+".json")).read_bytes())
            need(saved["phase"]=="revoked" and saved["authorized"] is False and self.rows()==before)
            need(not (self.state/"resource-parked"/(parked+".json")).exists())
            self.stage="fresh-archive"
            self.installed("history","enable","--confirm-retirement")
            need(self.installed("history","tick").strip()==b"HISTORY ARCHIVED")
            need(self.rows()==before)
            self.stage="fresh-remove"
            need(self.installed("history","tick").strip()==b"HISTORY REMOVED")
            need(self.rows()=={parked:before[parked]})
            status=json.loads(self.installed("history","status"))
            need(status["removed"]==1 and status["hot"]==1 and status["native"]==1)
            need(lookup()=={"lookup":"ARCHIVED"})
            self.submit("normal",expected=75)
            need(self.rows()=={parked:before[parked]} and (self.root/"work-normal/executions").read_bytes()==b"run\n")
            self.installed("history","disable","--confirm-retirement")
            need(self.installed("history","tick").strip()==b"HISTORY DISABLED")
        self.stage="private-default"
        direct=self.submit("private",explicit=False,keyed=False);self.terminal(direct,"private")
        self.stage="deploy-submission-denials"
        before=self.rows()
        self.submit("deploy-success",expected=75)  # deploy remains non-keyed
        self.submit("deploy-success",keyed=False,home=self.root,expected=75)
        self.submit("deploy-success",keyed=False,extra=("--cloud-run-secret-refs",),expected=75)
        self.normal.chmod(0o775);self.submit("deploy-success",keyed=False,expected=75);self.normal.chmod(0o755)
        need(self.rows()==before)
        self.stage="deploy-guard"
        guard=self.submit("deploy-guard",keyed=False,floor="9999")
        self.denied(guard,"deploy-guard")
        self.stage="deploy-exclusivity"
        hold=self.submit("unit-hold",explicit=False,keyed=False)
        hold_dir=self.root/"work-unit-hold"
        try:
            wait_for(lambda:(hold_dir/"executions").exists())
            blocked=self.submit("deploy-exclusive",keyed=False)
            self.denied(blocked,"deploy-exclusive")
        finally:(hold_dir/"release").write_bytes(b"release\n")
        self.terminal(hold,"unit-hold")
        self.stage="deploy-worker-home-drift"
        self.cli("pause","--group","heavy","--wait")
        drift=self.submit("deploy-drift",keyed=False)
        need("Queued" in self.rows()[drift]["status"])
        try:
            self.normal.chmod(0o775)
            self.cli("start","--group","heavy")
            self.denied(drift,"deploy-drift")
        finally:self.normal.chmod(0o755)
        self.replay(drift,"deploy-drift")
        self.stage="deploy-success"
        deploy=self.submit("deploy-success",keyed=False)
        terminal=self.terminal(deploy,"deploy-success")
        import shlex
        argv=shlex.split(terminal["command"]);token=argv[argv.index("--token")+1]
        outcome=self.state/"resource-outcomes"/(token+"-exit.json")
        proof=outcome.read_bytes()
        self.replay(deploy,"deploy-success",b"run\n")
        need(outcome.read_bytes()==proof)
        need(all(hashlib.sha256(p.read_bytes()).hexdigest()==v for p,v in stable.items()))
        if fresh_history:
            self.stage="doctor-after-lifecycle"
            doctor("FILE_PRESENT_RUNTIME_VERIFICATION_REQUIRED")
        self.stage="scan";self.stop();self.scan()
        return {"installed_synthetic_account_fixture":True,"fresh_authenticated_genesis":fresh_history,"fresh_doctor_metadata_verified":fresh_history,"manager_identity_unchanged":True,"normal_home_child_exit":0,
                "private_default_child_exit":0,"same_id_once_after_restart":True,"changed_home_hold":True,
                "unsafe_mode_hold":True,"ordinary_deploy_child_exit":0,"deploy_invalid_submission_no_add":True,
                "deploy_guard_hold":True,"deploy_exclusivity_hold":True,"deploy_worker_home_drift_hold":True,
                "deploy_native_restart_no_replay":True,"at_rest_canary_absent":True,"daemon_reaped":True}


def main():
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    for k in ("pueue","pueued","artifact","sha256","revision"):parser.add_argument("--"+k,required=True)
    args=parser.parse_args();client=str(Path(args.pueue).resolve(strict=True));daemon=str(Path(args.pueued).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
        f=Fixture(Path(name).resolve(),client,daemon)
        try:print(json.dumps(f.scenario(args.artifact,args.sha256,args.revision),sort_keys=True),flush=True)
        except BaseException as exc:
            import traceback
            print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,"frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]},sort_keys=True),flush=True)
            raise SystemExit(1) from None
        finally:
            if f.child is not None:
                # This is the owned disposable Popen daemon only. Never stop
                # a daemon selected by a PID file or the default endpoint.
                if f.child.poll() is None:f.child.terminate()
                f.child.wait(timeout=8)


if __name__=="__main__":
    if len(sys.argv)>2 and sys.argv[1]=="--fixture-entry":entry(*sys.argv[2:])
    elif len(sys.argv)==5 and sys.argv[1]=="--fixture-payload":sys.exit(payload(*sys.argv[2:]))
    else:main()
