#!/usr/bin/env python3
"""Actual isolated old/new protected packages, one real Pueue daemon.

Actor load status and synthetic login account are explicit fixture seams;
never controls a real launchd job or the owner's actual login HOME.
"""
import argparse, hashlib, json, os, plistlib, runpy, stat, subprocess, sys, tempfile, time
from pathlib import Path
from unittest.mock import patch

HERE=Path(__file__).resolve()
REPO=HERE.parents[1]
home=runpy.run_path(str(HERE.with_name("native-pueue-payload-home.py")))
Fixture=home["Fixture"];need=home["need"]
PY=sys.executable


def scale_seed(root,generation,dependency,partial=False):
    # Test-only history construction in an owned installed fixture. Real
    # Pueue creates/terminates each row and the actual old lane authenticates
    # each context, reservation, manager witness, native bind and release.
    # No fake native JSON, successful receipt, live HOME or payload launch.
    need(root.parent==Path("/tmp").resolve() and root.name.startswith("pahome-")
         and stat.S_IMODE(root.lstat().st_mode)==0o700 and root.stat().st_uid==os.getuid()
         and Path.home()==root/"h" and (root/"h/.local/bin").resolve()==generation)
    sys.path.insert(0,str(generation))
    import resource_runtime as rt
    import resource_park as park
    import resource_dispatch as dispatch
    from resource_protected import InstalledTransport
    from resource_payload import Payload,ManagedAttempt
    rt.activate_protected_fixture_observer();t=rt.SOURCE_DELIVERY
    need(type(t) is InstalledTransport and rt.H==root/"h" and t.endpoint.root.is_relative_to(root))
    work=root/"work-scale-only"
    if not partial:work.mkdir(mode=0o700)
    need(work.is_dir() and not (work/"forbidden").exists())
    before=t.raw()["tasks"];start=time.monotonic()
    need(dependency in before and before[dependency]["status"]["Done"]["result"]=={"Failed":1})
    specs=[("park","partial",False)] if partial else [
        ("park","scale-terminal-"+str(n),True) for n in range(93)
    ]+[("direct","scale-direct-"+str(n),True) for n in range(5)]
    for role,key,terminal in specs:
        with rt.Gate(wait=30):
            rt.ensure_current_config();rt.check_emergency()
            need(not rt.lease_names() and not park.journal_exists() and not os.path.lexists(park.REGISTRATION))
            records=park.read();kind="unit";disk=128;floor=10.0;group="unit"
            payload=Payload((b"/bin/sh",b"-c",b"printf 'run\\n' >> executions" if partial else b"printf forbidden > forbidden"),
                            os.fsencode(root/"work-partial" if partial else work),
                            t.payload_environment(),b"compatible-fixture" if partial else b"compatible-observer-scale-fixture")
            lane=t.lane();token=t.new_token()
            t.preflight_token(token);t.endpoint.preflight_payload(payload,role,"",False)
            ctx=lane.context(key.encode() if role=="park" else token.encode(),payload,
                 rt.CONFIG.identity_digest,t.policy_digest(),approval_context=t.approval_context(role,kind,disk,floor,group,"","","",""),
                 route=role,kind=kind,disk=disk,floor=floor,group=group)
            t.ctx,t.payload=ctx,payload;t.validate_payload(payload,ctx)
            if role=="park":
                need(sum(r["phase"]=="parked" for r in records.values())<park.MAX_PARKED)
                park._check_index_capacity(records,ctx.request_alias)
                intent={"phase":"registering","token":token,"class":kind,"group":group,
                        "created":time.time(),"payload_hash":lane.request_digest(ctx),"request_id":ctx.request_alias}
                park.write_registration_intent(intent);park.sync_state()
            t.before_register(token,ctx)
            # Only the isolated dependency seed modifies the native add
            # options; actual protected wire and native identity remain exact.
            args=["add","--stashed","--group",group,"--label","protected-resource-task-v4","--print-task-id","--escape"]
            if terminal:args.extend(("--after",dependency))
            ident=t.endpoint.call([*args,"--",*t.wire(token,ctx)]).strip().decode("ascii")
            raw=t.raw();row=raw["tasks"][ident]
            need(ident not in records and row["status"]=={"Stashed":{"enqueue_at":None}})
            native,words=t.binding(ident,row);need(native.token==token and words==t.wire(token,ctx))
            lane=t.lane();t.validate_context(ctx,row,lane);bound=ManagedAttempt(native,ctx)
            lane.bind_stashed(bound,payload)
            need(lane.bound_attempt(native)==bound and lane.inspect(bound)==payload)
            if partial:
                # Exact old before-record journal retained, no index/queue
                # mutation beyond this one already-bound native stash.
                need(ident not in park.read() and park.REGISTRATION.exists())
                break
            if role=="park":
                import shlex
                virtual=shlex.join(t.virtual(token,ctx,payload))
                projected={**row,"command":virtual,"original_command":virtual,"path":os.fsdecode(payload.cwd),
                           "_protected_delivery":token,"_protected_route":"park",
                           "_protected_info":(kind,token,disk,floor),"_source_opaque":token}
                record={"id":ident,"version":2,"phase":"parked","authorized":True,
                        "fingerprint":lane.fingerprint(projected),"token":token,"created":time.time(),
                        "task_created_at":native.created_at,"request_id":ctx.request_alias,"request_hash":lane.request_digest(ctx)}
                need(dispatch.eligible_record(record,projected,digest=lane.fingerprint))
                park.save(ident,record);rt.write_lease(park.INDEX,park.registration_index({**records,ident:record}));park.sync_state()
                need(park.read().get(ident)==record)
                park.REGISTRATION.unlink();park.sync_state()
            if terminal:
                # Real authenticated release, real enqueue and dependency
                # failure. This is scale seeding, not dispatcher admission
                # acceptance; the actual payload fixtures below remain intact.
                if role=="park":park.save(ident,{**record,"phase":"dispatching"})
                t.release(native,ctx)
                if role=="park":park.save(ident,{**record,"phase":"dispatched"})
                end=time.monotonic()+10
                while "Done" not in t.raw()["tasks"][ident]["status"] and time.monotonic()<end:time.sleep(.05)
                actual=t.raw()["tasks"][ident]
                need(actual["status"]["Done"]["result"]=="DependencyFailed" and actual["created_at"]==native.created_at
                     and not (work/"forbidden").exists() and (t.history/(token+".release")).is_file()
                     and not any(os.path.lexists(t.history/(token+suffix)) for suffix in
                                 (".invoked",".attempt-observed",".entered",".claimed"))
                     and not rt.lease_names())
                for name in ("resource-waiting","resource-outcomes"):
                    directory=rt.S/name
                    if os.path.lexists(directory):
                        need(not any(p.name.startswith((token+".",token+"-")) for p in directory.iterdir()))
            else:
                need(t.raw()["tasks"][ident]==row);t.assert_unreleased_registration(token)
            t.ctx=t.payload=None
    after=t.raw()["tasks"]
    need(len(after)==len(before)+len(specs) and all(after[i]==r for i,r in before.items())
         and not (work/"forbidden").exists())
    print(json.dumps({"seeded":len(specs),"seconds":round(time.monotonic()-start,3),
                      "dependency_failed":sum(terminal for _,_,terminal in specs),"partial":partial}),flush=True)



class UpgradeFixture(Fixture):
    def direct(self,key,mode,*,fault=False,expected=0,profile=False):
        work=self.root/("work-"+mode)
        # Tiny synthetic marker append; use the real default 10 GiB
        # policy floor, preserving the independent 128 MiB reservation.
        args=["unit","--label","compatible-fixture","--request-id",key,"--disk-mib","128","--min-free-gib","10",
              "--","/bin/sh","-c","printf 'run\\n' >> executions"]
        command=[str(self.manager/".local/bin/resource-submit"),*args]
        if fault:
            # Actual immutable modules/native endpoint. Inject only the
            # selected fixture fault at the existing durable boundary.
            prefix=("import sys,runpy; from pathlib import Path; g=Path(sys.argv.pop(1)); sys.path.insert(0,str(g)); ")
            if fault=="after-commit":
                interruption=("import resource_delivery as d; original=d.NativeDelivery.confirm_parked_commit; "
                              "d.NativeDelivery.confirm_parked_commit=lambda self,*a,**kw: "
                              "(original(self,*a,**kw), (_ for _ in ()).throw(OSError('fixture interrupted after commit')))[0]; ")
            elif fault in ("post-bind","pre-bind"):
                method="capture_parked_intake" if fault=="post-bind" else "_native_after_add"
                interruption=("import resource_delivery as d,resource_park as park; original=d.NativeDelivery."+method+"; "
                              "d.NativeDelivery."+method+"=lambda self,*a,**kw: "
                              "(original(self,*a,**kw), (_ for _ in ()).throw(park.TickExpired('fixture intake boundary')))[0]; ")
            else:
                # Existing interrupted-before-registry acceptance unchanged.
                interruption=("import resource_park as park; "
                              "park.save=lambda *_: (_ for _ in ()).throw(OSError('fixture interrupted')); ")
            code=prefix+interruption+"sys.argv[0]=str(g/'resource-submit'); runpy.run_path(sys.argv[0],run_name='__main__')"
            command=[PY,"-I","-B","-c",code,str((self.manager/".local/bin").resolve()),*args]
        if profile:
            # Observation-only fixture instrumentation on the actual
            # installed producer. Fixed counters and stage times only.
            need(not fault and expected==0)
            code="""import sys,runpy,time,json,atexit
from pathlib import Path
g=Path(sys.argv.pop(1));sys.path.insert(0,str(g))
import resource_delivery as d
from resource_payload import ManagedLane
start=time.monotonic();last=start;stage='startup';counts={};times={}
normal=d.NativeDelivery.intake_stage
def stage_hook(self,name):
 global last,stage
 now=time.monotonic();times[stage]=round(now-last,4);stage=name;last=now
 return normal(self,name)
def counter(owner,name,key):
 original=getattr(owner,name)
 def invoke(self,*args,**kwargs):
  per=counts.setdefault(stage,{})
  per[key]=per.get(key,0)+1
  return original(self,*args,**kwargs)
 setattr(owner,name,invoke)
d.NativeDelivery.intake_stage=stage_hook
counter(d.NativeDelivery,'manager_proofs','manager')
counter(ManagedLane,'_generation_history','generation')
counter(d.ConfiguredEndpoint,'verify','endpoint')
def output():
 times[stage]=round(time.monotonic()-last,4)
 print(json.dumps({'intake_profile':{'counts':counts,'seconds':times}},sort_keys=True),file=sys.stderr,flush=True)
atexit.register(output)
sys.argv[0]=str(g/'resource-submit');runpy.run_path(sys.argv[0],run_name='__main__')
"""
            command=[PY,"-I","-B","-c",code,str((self.manager/".local/bin").resolve()),*args]
            r=subprocess.run(command,cwd=work,env=self.runtime,stdin=subprocess.DEVNULL,
                             capture_output=True,timeout=35)
            self.absent(r.stdout+r.stderr)
            lines=r.stderr.splitlines()
            need(len(lines)==1 or r.returncode==75 and len(lines)==2 and lines[0].startswith(b"INTAKE HOLD stage="))
            profile_data=json.loads(lines[-1])["intake_profile"]
            print("COMPATIBLE_LARGE_INTAKE_PROFILE "+json.dumps(profile_data,sort_keys=True),flush=True)
            need(r.returncode==0)
            self.last_intake_profile=profile_data
            result=r.stdout
        else:result=self.run(command,cwd=work,expected=expected)
        return None if expected else result.strip().decode("ascii")

    def tick(self):
        return self.run([PY,"-B",str(self.manager/".local/bin/resource_park.py"),"service-tick"])

    def routed(self,*args):
        # Fresh process imports the exact installed generation, with only
        # synthetic account lookup for status/tick/receipt. A new direct
        # keyed intake below keeps the historically exact native worker
        # prefix; separate installed host-route acceptance covers the
        # explicit login HOME submission contract.
        generation=(self.manager/".local/bin").resolve()
        code=("import sys; from pathlib import Path; g=Path(sys.argv.pop(1)); h=Path(sys.argv.pop(1)); "
              "sys.path.insert(0,str(g)); import resource_migration_route as route; "
              "assert Path(route.__file__).resolve().parent==g; "
              "raise SystemExit(route.main(sys.argv[1:],account=lambda:h))")
        return self.run([PY,"-I","-B","-c",code,str(generation),str(self.normal),*args],
                        env={**self.runtime,"HOME":str(self.normal)})

    @staticmethod
    def put(path,data,mode=0o600):
        path.write_bytes(data if type(data) is bytes else json.dumps(data).encode());path.chmod(mode)

    def seed_scale(self,old,dependency,partial=False):
        args=[PY,"-I","-B",str(HERE),"--scale-seed",str(self.root),str(old),dependency]
        if partial:args.append("--partial")
        result=subprocess.run(args,cwd=self.root,env=self.runtime,stdin=subprocess.DEVNULL,capture_output=True,timeout=600)
        self.absent(result.stdout+result.stderr)
        need(result.returncode==0 and not result.stderr)
        value=json.loads(result.stdout);need(value["seeded"]==(1 if partial else 98)
             and value["dependency_failed"]==(0 if partial else 98) and value["partial"] is partial)
        print("COMPATIBLE_NATIVE_SCALE_SEED "+json.dumps(value),flush=True)

    def scenario(self,a,scale=False):
        sys.path.insert(0,str(REPO))
        import resource_compatible_upgrade as update
        import resource_migration_route as route
        import resource_legacy_routing as legacy
        import resource_config as cfg
        import install
        for p in (self.normal,self.root/"producer-tmp",*(self.root/("work-"+mode) for mode in ("terminal","parked","partial","fresh"))):
            p.mkdir(mode=0o700)
        self.normal.chmod(0o755)
        self.stage="old-package"
        self.run([PY,"-B",str(REPO/"install.py"),"install","--target",str(self.manager),
                  "--artifact",a.old_artifact,"--artifact-sha256",a.old_sha256,"--revision",a.old_revision,"--confirm-offline"],
                 env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        old=(self.manager/".local/bin").resolve()
        setup=str(self.manager/".local/bin/resource-protected-setup")
        self.run([setup,"prepare","--confirm-private"]);self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.run([setup,"activate","--confirm-private","--client",self.client,"--daemon-pid",str(self.child.pid),"--enable-dispatch"])
        key=lambda mode:"compatible-fixture-"+mode
        self.stage="old-terminal-parked-interruption"
        terminal=self.direct(key("terminal"),"terminal");self.tick();self.terminal(terminal,"terminal")
        parked=self.direct(key("parked"),"parked")
        if scale:
            self.stage="scale-genuine-dependency-and-direct"
            for mode,command in (("scale-real-direct","printf 'run\\n' >> executions"),("scale-failing-dependency","exit 1")):
                work=self.root/("work-"+mode);work.mkdir(mode=0o700)
                ident=self.run([str(old/"resource-submit"),"unit","--label","compatible-fixture","--disk-mib","128",
                                "--min-free-gib","10","--","/bin/sh","-c",command],cwd=work).strip().decode("ascii")
                if mode=="scale-real-direct":self.terminal(ident,mode)
                else:
                    dependency=ident
                    failed=home["wait_for"](lambda:(lambda row:row if "Done" in row.get("status",{}) else None)(self.rows().get(ident,{})))
                    need(failed["status"]["Done"]["result"]=={"Failed":1})
                    import shlex
                    words=shlex.split(failed["command"]);token=words[words.index("--token")+1]
                    outcome=json.loads((self.state/"resource-outcomes"/(token+"-exit.json")).read_text())
                    need(outcome["task"]==dependency and outcome["exit_code"]==1)
            self.stage="scale-native-seed"
            self.seed_scale(old,dependency)
            previous=set(self.rows());self.seed_scale(old,dependency,True)
            rows=self.rows();partial=(set(rows)-previous).pop()
        else:
            self.direct(key("partial"),"partial",fault=True,expected=75)
            rows=self.rows();partial=(set(rows)-{terminal,parked}).pop()
        need(len(rows)==(103 if scale else 3) and rows[partial]["status"]=={"Stashed":{"enqueue_at":None}}
             and rows[parked]["status"]=={"Stashed":{"enqueue_at":None}}
             and not (self.state/"resource-parked"/(partial+".json")).exists())
        journal=self.state/"resource-park-registration.json";need(journal.exists())
        stable={path:hashlib.sha256(path.read_bytes()).hexdigest() for path in (self.state/"resource-protected-delivery-v1.json",
            self.manager/".config/pueue-admission/config.json",self.q/"queue.yml",
            self.q/"custody/keys-v1.json",self.q/"worker-authority.json")}
        birth={i:r["created_at"] for i,r in rows.items()};daemon_pid=self.child.pid
        self.stage="synthetic-actor-plan"
        local=self.normal/".local";state=local/"state";state.mkdir(parents=True,mode=0o700)
        local.chmod(0o700);(state/"resource-parked").mkdir(mode=0o700)
        self.put(state/"resource-registration-index.json",{});self.put(state/"resource-park-dispatch-frozen",b"frozen\n")
        route_root=local/route.ROOT_NAME;route_root.mkdir(mode=0o700);lock=route_root/"handoff.lock";self.put(lock,b"")
        view=legacy.build_view(legacy.read_registry(state),());need(view.drained)
        self.put(route_root/"legacy-native.json",[])
        activation=self.state/"resource-protected-delivery-v1.json"
        selection={"schema":1,"state":"PROTECTED_ACTIVE","lock":[lock.stat().st_dev,lock.stat().st_ino],
                  "manager_home":str(self.manager),"generation":old.name,"revision":a.old_revision,
                  "artifact_sha256":a.old_sha256,"manager_config":cfg.load_config(self.manager).identity_digest,
                  "activation_digest":hashlib.sha256(activation.read_bytes()).hexdigest(),"legacy_digest":view.digest,
                  "quarantine_digest":None,"legacy_fenced":True}
        selector=route_root/"selector.json";self.put(selector,selection)
        shims=local/"fixed-shims";shims.mkdir(mode=0o700);bindir=local/"bin";bindir.mkdir(mode=0o700)
        shim_pins={}
        for name,role in update.SHIMS.items():
            path=shims/name;self.put(path,update.shim_bytes(old,role),0o700);(bindir/name).symlink_to(path)
            shim_pins[name]={"sha256":update.sha(path.read_bytes()),"mode":0o700}
        launch=self.normal/"Library/LaunchAgents";launch.mkdir(parents=True,mode=0o700)
        timer_pins={}
        for role,(args,interval) in update.TIMERS.items():
            label="fixture.protected."+role;p=launch/(label+".plist")
            self.put(p,plistlib.dumps({"Label":label,"ProgramArguments":[str(old/"resource-migration-route"),*args],
                                      "StartInterval":interval,"RunAtLoad":True}))
            timer_pins[role]={"label":label,"sha256":update.sha(p.read_bytes())}
        plan={"schema":1,"old_generation":old.name,"old_revision":a.old_revision,"old_artifact_sha256":a.old_sha256,
              "new_revision":a.revision,"new_artifact_sha256":a.sha256,"selector_sha256":update.sha(selector.read_bytes()),
              "manager_home":str(self.manager),"manager_config":selection["manager_config"],
              "activation_digest":selection["activation_digest"],"legacy_digest":selection["legacy_digest"],
              "shim_dir":str(shims),"shims":shim_pins,"timers":timer_pins,
              "pending":{"request_id":("partial" if scale else key("partial")),"task_id":partial,"journal_sha256":update.sha(journal.read_bytes())}}
        planpath=self.root/"plan.json";self.put(planpath,plan);plandigest=update.sha(planpath.read_bytes())
        loaded=False
        def actor_fixture(login,p,generation,active):
            # Synthetic actor load-status oracle only; no launchctl invocation.
            need(login==self.normal and p==plan and active==loaded)
        self.stage="switch-closed"
        observations=[];original_observe=update.observe
        # The exact previous v0.1.4 package also requires real inherited
        # host/START/controller lock witnesses. Compare its supported scoped
        # observer, not the removed historical no-FD probe.
        old_observe=runpy.run_path(str(old/"resource_compatible_upgrade.py"))["observe"]
        def observe_fixture(route_,manager,generation,helper,pending,ignore,root,fd,gate_fd,controller_fd):
            start=time.monotonic()
            result=original_observe(route_,manager,generation,helper,pending,ignore,root,fd,gate_fd,controller_fd)
            elapsed=time.monotonic()-start
            need(elapsed<90)
            if not scale:
                baseline=old_observe(route_,manager,generation,old/"resource_registration_recovery.py",pending,ignore,root,fd,gate_fd,controller_fd)
                need(baseline==result)
            observations.append({"side":"old" if generation==old else "new","seconds":round(elapsed,3),
                                 "native_count":result["native_count"],"record_count":result["record_count"]})
            return result
        with patch.object(route,"login_home",return_value=self.normal),patch.object(Path,"home",return_value=self.normal),patch.object(update,"actor_state",side_effect=actor_fixture),patch.object(update,"observe",side_effect=observe_fixture):
            install.manage("upgrade-protected-compatible",self.manager,artifact=Path(a.artifact),
                artifact_sha256=a.sha256,revision=a.revision,compatible_plan=planpath,compatible_plan_sha=plandigest,compatible_phase="switch")
            need(json.loads(selector.read_bytes())["state"]=="CLOSED" and journal.exists())
            need(route.main(["status","--json"],account=lambda:self.normal)==75)
            self.stage="ordinary-recovery-held-before-closed-child"
            new=(self.manager/".local/bin").resolve()
            code='''import os,pwd,runpy,sys
from pathlib import Path
from unittest.mock import patch
generation,login,request_id=sys.argv[1:]
assert sys.flags.isolated and sys.dont_write_bytecode
assert str(Path.home())!=pwd.getpwuid(os.getuid()).pw_dir
assert login!=pwd.getpwuid(os.getuid()).pw_dir
sys.path.insert(0,generation)
import resource_migration_route as route
# Synthetic login is explicit in this child; parent mocks cannot propagate.
with patch.object(route,"login_home",return_value=Path(login)):
    entry=str(Path(generation)/"resource_park.py")
    sys.argv=[entry,"reconcile-registration",request_id]
    runpy.run_path(entry,run_name="__main__")
'''
            saved_intent=journal.read_bytes()
            saved_index=(self.state/"resource-registration-index.json").read_bytes()
            self.run([PY,"-I","-B","-c",code,str(new),str(self.normal),plan["pending"]["request_id"]],expected=75)
            need(journal.read_bytes()==saved_intent and (self.state/"resource-registration-index.json").read_bytes()==saved_index
                 and self.rows()==rows and not (self.state/"resource-parked"/(partial+".json")).exists())
            self.stage="recover-closed"
            install.manage("upgrade-protected-compatible",self.manager,compatible_plan=planpath,
                compatible_plan_sha=plandigest,compatible_phase="recover",confirm_recover=True)
            need(json.loads(selector.read_bytes())["state"]=="CLOSED" and not journal.exists()
                 and (self.state/"resource-parked"/(partial+".json")).exists())
            need(route.main(["tick"],account=lambda:self.normal)==75)
            self.stage="finalize-active";loaded=True
            install.manage("upgrade-protected-compatible",self.manager,compatible_plan=planpath,
                compatible_plan_sha=plandigest,compatible_phase="finalize")
        new=(self.manager/".local/bin").resolve();need(new!=old and old.exists()
            and json.loads(selector.read_bytes())["generation"]==new.name and self.child.pid==daemon_pid)
        need({i:r["created_at"] for i,r in self.rows().items()}==birth and all(update.sha(path.read_bytes())==value for path,value in stable.items()))
        if scale:
            after=self.rows();records={path.stem:json.loads(path.read_bytes()) for path in (self.state/"resource-parked").glob("*.json")}
            index=json.loads((self.state/"resource-registration-index.json").read_bytes())
            need(after==rows and set(records)==set(index) and len(records)==96
                 and all(index[i]==[r.get(k) for k in ("token","fingerprint","request_id","request_hash","created")]
                         for i,r in records.items())
                 and sum(r["status"].get("Done",{}).get("result")=="DependencyFailed" for r in after.values())==98
                 and sum("Stashed" in r["status"] for r in after.values())==2
                 and len(observations)==5 and {x["side"] for x in observations}=={"old","new"}
                 and all(x["native_count"]==103 for x in observations)
                 and {x["record_count"] for x in observations}=={95,96}
                 and not (self.root/"work-scale-only/forbidden").exists())
            self.stage="large-intake-old-stash-drain"
            for ident,mode in ((parked,"parked"),(partial,"partial")):
                need(self.routed("tick").strip()==("DISPATCH "+ident).encode())
                self.terminal(ident,mode)
            prior=self.rows();need(len(prior)==103 and all("Done" in r["status"] for r in prior.values()))
            registry=self.state/"resource-parked";index_path=self.state/"resource-registration-index.json"
            def record_bytes():return {p.name:p.read_bytes() for p in registry.glob("*.json")}
            def same_peers(current,removed,previous):
                need({i:r for i,r in current.items() if i!=removed}==previous)
            def confirm_new(ident,mode):
                need(self.routed("tick").strip()==("DISPATCH "+ident).encode())
                self.terminal(ident,mode)
                receipt=json.loads(self.routed("observe","protected","wait",ident))
                need(receipt["native_state"]=="Done" and receipt["payload_exit_code"]==0
                     and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED")
            self.stage="large-intake-normal"
            start=time.monotonic()
            fresh=self.direct(key("fresh"),"fresh",profile=True)
            seconds=time.monotonic()-start
            current=self.rows()
            need(seconds<15 and fresh not in prior and len(current)==104 and not journal.exists())
            same_peers(current,fresh,prior)
            need(self.direct(key("fresh"),"fresh")==fresh and self.rows()==current)
            confirm_new(fresh,"fresh")
            need(self.direct(key("fresh"),"fresh")==fresh)
            self.stage="large-intake-post-bind-hold"
            (self.root/"work-postbind").mkdir(mode=0o700)
            prior=self.rows();old_records=record_bytes();old_index=index_path.read_bytes()
            self.direct(key("postbind"),"postbind",fault="post-bind",expected=75)
            current=self.rows();added=set(current)-set(prior);need(len(added)==1)
            post=added.pop();same_peers(current,post,prior)
            need(current[post]["status"]=={"Stashed":{"enqueue_at":None}} and journal.exists()
                 and record_bytes()==old_records and index_path.read_bytes()==old_index
                 and not (self.root/"work-postbind/executions").exists())
            intent=json.loads(journal.read_bytes());token=intent["token"]
            history=self.q/"envelopes"
            need((history/(token+".sealed")).is_file() and (history/(token+".bound")).is_file()
                 and not (history/(token+".release")).exists())
            need(self.routed("reconcile-registration",key("postbind")).strip()==post.encode()
                 and not journal.exists() and self.rows()==current)
            confirm_new(post,"postbind")
            need(self.direct(key("postbind"),"postbind")==post)
            self.stage="large-intake-pre-bind-hold"
            (self.root/"work-prebind").mkdir(mode=0o700);(self.root/"work-blocked").mkdir(mode=0o700)
            prior=self.rows();old_records=record_bytes();old_index=index_path.read_bytes()
            self.direct(key("prebind"),"prebind",fault="pre-bind",expected=75)
            current=self.rows();added=set(current)-set(prior);need(len(added)==1)
            pre=added.pop();same_peers(current,pre,prior)
            need(current[pre]["status"]=={"Stashed":{"enqueue_at":None}} and journal.exists()
                 and record_bytes()==old_records and index_path.read_bytes()==old_index)
            original=journal.read_bytes();intent=json.loads(original);token=intent["token"]
            need((history/(token+".reserved")).is_file() and (history/(intent["request_id"]+".intent")).is_file()
                 and (self.state/("resource-payload-token-"+token+".json")).is_file()
                 and not any(os.path.lexists(history/(token+s)) for s in (".sealed",".bound",".release",".invoked",".attempt-observed",".entered",".claimed")))
            self.direct(key("prebind"),"prebind",expected=75)
            self.direct(key("blocked"),"blocked",expected=75)
            need(self.rows()==current and journal.read_bytes()==original and record_bytes()==old_records
                 and index_path.read_bytes()==old_index and not (self.root/"work-prebind/executions").exists()
                 and not (self.root/"work-blocked/executions").exists() and not (self.root/"work-scale-only/forbidden").exists()
                 and self.child.pid==daemon_pid and all(update.sha(path.read_bytes())==value for path,value in stable.items()))
            self.stop();self.scan()
            return {"native_scale_rows":103,"native_scale_observations":observations,
                    "native_scale_real_dependency_failed_rows":98,"native_scale_no_seed_payload":True,
                    "native_scale_same_daemon_ids_registry_custody":True,"large_intake_seconds":round(seconds,3),
                    "large_intake_profile":self.last_intake_profile,
                    "large_intake_fresh_same_id_once":True,"large_intake_post_bind_recovery_once":True,
                    "large_intake_pre_bind_hold_no_replay":True}
        need(len(observations)==5)
        self.stage="same-native-id-dispatch"
        self.routed("status","--json")
        self.routed("tick");self.terminal(parked,"parked")
        self.routed("tick");self.terminal(partial,"partial")
        need(self.direct(key("partial"),"partial")==partial and self.direct(key("parked"),"parked")==parked
             and {i:r["created_at"] for i,r in self.rows().items()}==birth and self.child.pid==daemon_pid)
        self.stage="fresh-new-package-intake"
        fresh=self.direct(key("fresh"),"fresh")
        fresh_rows=self.rows()
        need(fresh not in birth and set(fresh_rows)=={*birth,fresh} and "Stashed" in fresh_rows[fresh]["status"]
             and {i:r["created_at"] for i,r in fresh_rows.items() if i!=fresh}==birth)
        self.routed("tick");self.terminal(fresh,"fresh")
        receipt=json.loads(self.routed("observe","protected","wait",fresh))
        need(receipt["native_state"]=="Done" and receipt["payload_exit_code"]==0
             and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED" and self.direct(key("fresh"),"fresh")==fresh)
        records={path.stem:json.loads(path.read_bytes()) for path in (self.state/"resource-parked").glob("*.json")}
        index=json.loads((self.state/"resource-registration-index.json").read_bytes())
        need(set(records)==set(index)=={*birth,fresh} and update.matches(update.HEX,records[fresh]["request_id"]) and len({r["request_id"] for r in records.values()})==len(records)
             and all(index[i]==[r.get(k) for k in ("token","fingerprint","request_id","request_hash","created")]
                     for i,r in records.items()) and not journal.exists() and self.child.pid==daemon_pid
             and set(self.rows())=={*birth,fresh} and all(update.sha(path.read_bytes())==value for path,value in stable.items()))
        # #84 candidate-native acceptance: the actual final confirmation
        # has completed, but the journal has intentionally not retired.
        # No other task or package actor may be changed by the repair tick.
        self.stage="committed-registration-retirement"
        (self.root/"work-committed").mkdir(mode=0o700)
        before_rows=self.rows();self.direct(key("committed"),"committed",fault="after-commit",expected=75)
        committed_rows=self.rows();new_ids=set(committed_rows)-set(before_rows)
        need(len(new_ids)==1 and {i:r for i,r in committed_rows.items() if i in before_rows}==before_rows)
        committed=new_ids.pop();need(committed_rows[committed]["status"]=={"Stashed":{"enqueue_at":None}} and journal.exists())
        execution=self.root/"work-committed/executions"
        registry=self.state/"resource-parked";index_path=self.state/"resource-registration-index.json"
        def registry_bytes():return {p.name:p.read_bytes() for p in registry.glob("*.json")}
        saved_registry=registry_bytes();saved_index=index_path.read_bytes()
        need(committed in json.loads(saved_index) and (committed+".json") in saved_registry and not execution.exists())
        observed=json.loads(self.routed("status","--json"))["pending_registration"]
        need(observed["state"]=="PENDING_COMMITTED_OBSERVED" and observed["native_id"]==committed
             and type(observed["age_seconds"]) is int and observed["age_seconds"]>=0)
        retirement=self.state/"resource-park-reconcile.json"
        original=journal.read_bytes()
        need(not self.routed("tick").strip() and journal.read_bytes()==original
             and retirement.exists() and json.loads(retirement.read_bytes())["phase"]=="retiring-registration-v1"
             and self.rows()==committed_rows and registry_bytes()==saved_registry
             and index_path.read_bytes()==saved_index and not execution.exists())
        need(not self.routed("tick").strip() and not journal.exists() and not retirement.exists()
             and self.rows()==committed_rows and registry_bytes()==saved_registry
             and index_path.read_bytes()==saved_index and not execution.exists())
        self.stage="committed-same-native-id-child"
        need(self.routed("tick").strip()==("DISPATCH "+committed).encode())
        self.terminal(committed,"committed")
        receipt=json.loads(self.routed("observe","protected","wait",committed))
        need(receipt["native_state"]=="Done" and receipt["payload_exit_code"]==0
             and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED" and self.direct(key("committed"),"committed")==committed
             and execution.read_bytes()==b"run\n" and self.child.pid==daemon_pid
             and {i:r for i,r in self.rows().items() if i!=committed}==before_rows
             and set(self.rows())==set(committed_rows) and index_path.read_bytes()==saved_index
             and not journal.exists() and all(update.sha(path.read_bytes())==value for path,value in stable.items()))
        self.stop();self.scan()
        return {"actual_old_new_installed_packages":True,"same_daemon_no_restart":True,"same_native_ids":True,
                "terminal_history_retained":True,"parked_payload_exit":0,"interrupted_payload_exit":0,
                "actor_load_status_synthetic":True,"closed_denials":True,"only_same_id_reconciliation":True,
                "custody_config_queue_identity_unchanged":True,"daemon_reaped":True,
                "new_active_facade_status_tick_receipt":True,"new_installed_keyed_direct_child_exit":0,
                "new_native_count_delta":1,"new_registry_index_exact":True,
                "committed_journal_retirement_only":True,"committed_same_native_id_child_exit":0,
                "committed_native_count_delta":1,"committed_no_duplicate_execution":True,"compatible_small_scoped_parity":True}


def main():
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__)
    for k in ("pueue","pueued","old-artifact","old-sha256","old-revision","artifact","sha256","revision"):
        parser.add_argument("--"+k,required=True)
    a=parser.parse_args()
    proof={}
    for scale in (False,True):
        with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
            f=UpgradeFixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
            try:proof.update(f.scenario(a,scale=scale))
            except BaseException as exc:
                import traceback
                print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,"frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]}),flush=True)
                raise SystemExit(1) from None
            finally:
                if f.child is not None:
                    if f.child.poll() is None:f.child.terminate()
                    f.child.wait(timeout=8)
    print(json.dumps(proof,sort_keys=True),flush=True)


if __name__=="__main__":
    if sys.argv[1:2]==["--scale-seed"]:
        try:
            need(len(sys.argv) in (5,6) and (len(sys.argv)==5 or sys.argv[5]=="--partial"))
            scale_seed(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4],len(sys.argv)==6)
        except BaseException as exc:
            import traceback
            print(json.dumps({"scale_seed_failure_type":type(exc).__name__,
                              "frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]}),flush=True)
            raise SystemExit(1) from None
    else:main()
