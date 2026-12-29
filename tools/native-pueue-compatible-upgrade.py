#!/usr/bin/env python3
"""Actual isolated old/new protected packages, one real Pueue daemon.

Actor load status and synthetic login account are explicit fixture seams;
never controls a real launchd job or the owner's actual login HOME.
"""
import argparse, hashlib, json, os, plistlib, runpy, sys, tempfile
from pathlib import Path
from unittest.mock import patch

HERE=Path(__file__).resolve()
REPO=HERE.parents[1]
home=runpy.run_path(str(HERE.with_name("native-pueue-payload-home.py")))
Fixture=home["Fixture"];need=home["need"]
PY=sys.executable


class UpgradeFixture(Fixture):
    def direct(self,key,mode,*,fault=False,expected=0):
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
            else:
                # Existing interrupted-before-registry acceptance unchanged.
                interruption=("import resource_park as park; "
                              "park.save=lambda *_: (_ for _ in ()).throw(OSError('fixture interrupted')); ")
            code=prefix+interruption+"sys.argv[0]=str(g/'resource-submit'); runpy.run_path(sys.argv[0],run_name='__main__')"
            command=[PY,"-I","-B","-c",code,str((self.manager/".local/bin").resolve()),*args]
        result=self.run(command,cwd=work,expected=expected)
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

    def scenario(self,a):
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
        self.direct(key("partial"),"partial",fault=True,expected=75)
        rows=self.rows();partial=(set(rows)-{terminal,parked}).pop()
        need(len(rows)==3 and rows[partial]["status"]=={"Stashed":{"enqueue_at":None}}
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
              "pending":{"request_id":key("partial"),"task_id":partial,"journal_sha256":update.sha(journal.read_bytes())}}
        planpath=self.root/"plan.json";self.put(planpath,plan);plandigest=update.sha(planpath.read_bytes())
        loaded=False
        def actor_fixture(login,p,generation,active):
            # Synthetic actor load-status oracle only; no launchctl invocation.
            need(login==self.normal and p==plan and active==loaded)
        self.stage="switch-closed"
        with patch.object(route,"login_home",return_value=self.normal),patch.object(Path,"home",return_value=self.normal),patch.object(update,"actor_state",side_effect=actor_fixture):
            install.manage("upgrade-protected-compatible",self.manager,artifact=Path(a.artifact),
                artifact_sha256=a.sha256,revision=a.revision,compatible_plan=planpath,compatible_plan_sha=plandigest,compatible_phase="switch")
            need(json.loads(selector.read_bytes())["state"]=="CLOSED" and journal.exists())
            need(route.main(["status","--json"],account=lambda:self.normal)==75)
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
                "committed_native_count_delta":1,"committed_no_duplicate_execution":True}


def main():
    os.umask(0o077);parser=argparse.ArgumentParser(description=__doc__)
    for k in ("pueue","pueued","old-artifact","old-sha256","old-revision","artifact","sha256","revision"):
        parser.add_argument("--"+k,required=True)
    a=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
        f=UpgradeFixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
        try:print(json.dumps(f.scenario(a),sort_keys=True),flush=True)
        except BaseException as exc:
            import traceback
            print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,"frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]}),flush=True)
            raise SystemExit(1) from None
        finally:
            if f.child is not None:
                if f.child.poll() is None:f.child.terminate()
                f.child.wait(timeout=8)


if __name__=="__main__":main()
