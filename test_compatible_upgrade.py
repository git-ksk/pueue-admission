"""Real filesystem/locks/selector upgrade transaction with synthetic native/package seams.

Actual packaged old→new native Pueue requires separate macOS acceptance.
"""
import contextlib
import errno
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import install
import resource_compatible_upgrade as update
import resource_migration_route as route
import resource_package as pkg
import test_migration_route as base


class BorrowedLockTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()/".local/pueue-admission-route"
        self.root.mkdir(parents=True,mode=0o700)
        self.home=Path(tmp.name).resolve()/"manager"
        (self.home/".local/state").mkdir(parents=True,mode=0o700)
        self.paths=update.lock_paths(self.root,self.home)
        self.fds=[]
        for p in self.paths:
            fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600)
            self.fds.append(fd);self.addCleanup(os.close,fd)

    def witness(self):
        return update.lock_witness(self.root,self.home,*self.fds)

    def child(self,proof,*,fds=None,sleep=False,timeout=8):
        # Real child inherits the original open file descriptions, not a
        # mocked flock. No installed generation, native endpoint or payload.
        code=("import sys,json,time;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
              "import resource_compatible_upgrade as u;"
              "g,c,check=u.borrowed_locks(json.loads(sys.argv[2]),Path(sys.argv[3]));"
              "check();print('BORROWED_LOCKS_OK',flush=True);"
              "time.sleep(10)" if sleep else
              "import sys,json;from pathlib import Path;sys.path.insert(0,sys.argv[1]);"
              "import resource_compatible_upgrade as u;"
              "g,c,check=u.borrowed_locks(json.loads(sys.argv[2]),Path(sys.argv[3]));"
              "check();print('BORROWED_LOCKS_OK',flush=True)")
        return subprocess.run([sys.executable,"-I","-B","-c",code,str(Path(update.__file__).parent),
                               json.dumps(proof),str(self.home)],stdin=subprocess.DEVNULL,capture_output=True,
                              pass_fds=tuple(self.fds if fds is None else fds),timeout=timeout)

    def lock_all(self,mode=fcntl.LOCK_EX):
        for fd in self.fds:fcntl.flock(fd,mode|fcntl.LOCK_NB)

    def assert_exclusive(self):
        for p in self.paths:
            fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
            try:
                with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            finally:os.close(fd)

    def test_inherited_same_ofd_child_and_reaped_timeout_hold_parent_ex(self):
        self.lock_all();proof=self.witness();r=self.child(proof)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(0,b"BORROWED_LOCKS_OK\n",b""))
        self.assert_exclusive();self.assertEqual(self.witness(),proof)
        with self.assertRaises(subprocess.TimeoutExpired) as caught:self.child(proof,sleep=True,timeout=2)
        self.assertIn(b"BORROWED_LOCKS_OK",caught.exception.stdout)
        self.assert_exclusive();self.assertEqual(self.witness(),proof)

    def test_unheld_shared_and_foreign_ofd_denied(self):
        for mode in (None,fcntl.LOCK_SH):
            with self.subTest(mode=mode):
                if mode is not None:self.lock_all(mode)
                r=self.child(self.witness());self.assertNotEqual(r.returncode,0)
                self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
        for fd in self.fds:fcntl.flock(fd,fcntl.LOCK_UN)
        self.lock_all();other=os.open(self.paths[1],os.O_RDWR|os.O_NOFOLLOW)
        try:
            proof=update.lock_witness(self.root,self.home,self.fds[0],other,self.fds[2])
            r=self.child(proof,fds=(self.fds[0],other,self.fds[2]))
            self.assertNotEqual(r.returncode,0);self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
            self.assert_exclusive()
        finally:os.close(other)

    def test_bad_witness_swapped_duplicate_closed_missing_wrong_pid_replaced(self):
        self.lock_all();proof=self.witness()
        for bad,fds in (({**proof,"fds":[self.fds[0],self.fds[2],self.fds[1]]},None),
                        ({**proof,"fds":[self.fds[0],self.fds[0],self.fds[2]]},None),
                        ({**proof,"parent":os.getpid()+1},None),
                        ({**proof,"pins":proof["pins"][:2]},None),
                        (proof,(self.fds[0],self.fds[2]))):
            with self.subTest(bad=bad["fds"],passed=fds):
                r=self.child(bad,fds=fds);self.assertNotEqual(r.returncode,0)
                self.assertNotIn(b"BORROWED_LOCKS_OK",r.stdout)
        self.assert_exclusive()
        self.paths[1].rename(self.paths[1].with_suffix(".old"))
        self.paths[1].touch(mode=0o600)
        self.assertNotEqual(self.child(proof).returncode,0)

    def test_history_child_rejects_distinct_valid_looking_root_before_observation(self):
        self.lock_all()
        # Genuine distinct private route root, owner-only lock and complete
        # selector shape; the argv root is not the actual borrowed root.
        alternate=self.root.parent.parent/"other-login/.local/pueue-admission-route"
        alternate.mkdir(parents=True,mode=0o700)
        lock=alternate/"handoff.lock";lock.touch(mode=0o600)
        st=lock.stat()
        selector={"schema":1,"state":"CLOSED","manager_home":str(self.home),"generation":"a"*32,
                  "revision":"b"*40,"artifact_sha256":"c"*64,"manager_config":"d"*64,"activation_digest":"e"*64,
                  "legacy_digest":"f"*64,"quarantine_digest":None,"legacy_fenced":True,"lock":[st.st_dev,st.st_ino]}
        raw=update.canonical(selector);p=alternate/"selector.json";p.write_bytes(raw);p.chmod(0o600)
        proof=self.witness()
        generation=Path(update.__file__).resolve().parent
        # In-process entry test represents the trusted parent's own witness;
        # inherited descriptors are genuinely held, and parent PID shape is
        # adapted only here to call the child function directly.
        proof["parent"]=os.getppid()
        with patch.object(update,"borrowed_locks",side_effect=AssertionError("must not borrow wrong root")) as borrow, \
             self.assertRaisesRegex(ValueError,"compatible protected update held"):
            update.history_child([str(generation),str(generation),str(alternate),"build","{}",json.dumps(proof),"{}"])
        borrow.assert_not_called();self.assertEqual(p.read_bytes(),raw)
        self.assert_exclusive()
        self.assertFalse((alternate/update.PROGRESS).exists())

    def test_mode_change_and_nonregular_or_wrong_fd_held(self):
        self.lock_all();proof=self.witness()
        self.paths[0].chmod(0o644)
        self.assertNotEqual(self.child(proof).returncode,0)
        self.paths[0].chmod(0o600)
        wrong=os.open(self.paths[0].parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            bad={**self.witness(),"fds":[wrong,*self.fds[1:]]}
            self.assertNotEqual(self.child(bad,fds=(wrong,*self.fds[1:])).returncode,0)
        finally:os.close(wrong)

    def test_closed_writer_cli_rejects_missing_or_foreign_authority_in_real_child(self):
        self.lock_all();proof=self.witness()
        generation=Path(update.__file__).resolve().parent
        alternate=self.root.parent.parent/"foreign"/".local"/self.root.name
        alternate.mkdir(parents=True,mode=0o700)
        for root,witness,fds in ((alternate,proof,self.fds),(self.root,{**proof,"parent":os.getpid()+1},self.fds),
                                 (self.root,proof,())):
            with self.subTest(root=root,fds=fds):
                r=subprocess.run([sys.executable,"-I","-B",str(generation/"resource_compatible_upgrade.py"),
                    "--recover-registration-closed",str(generation),str(root),str(root/"plan.json"),
                    "a"*64,"b"*64,json.dumps(witness)],cwd=generation,pass_fds=tuple(fds),
                    capture_output=True,stdin=subprocess.DEVNULL,timeout=5)
                self.assertEqual((r.returncode,r.stdout,r.stderr),(75,b"",b"HOLD: compatible update observation unavailable\n"))
                self.assertFalse((root/update.PROGRESS).exists())
        self.assert_exclusive()

    def test_standalone_old_probe_argv_no_authority_is_held(self):
        r=subprocess.run([sys.executable,"-I","-B",str(Path(update.__file__)),
                          "--probe","/missing","/missing","null",""],
                         capture_output=True,stdin=subprocess.DEVNULL,timeout=5)
        self.assertEqual((r.returncode,r.stdout,r.stderr),(75,b"",b"HOLD: compatible update observation unavailable\n"))


class UpgradeTests(unittest.TestCase):
    setUp=base.MigrationRoute.setUp
    put=base.MigrationRoute.put
    call=base.MigrationRoute.call
    read=base.MigrationRoute.read

    def configure(self,pending=True):
        self.old=self.generation
        self.old_selection=self.selector.read_bytes()
        self.artifact=self.root/"new.zip";self.put(self.artifact,b"synthetic artifact");self.artifact.chmod(0o400)
        self.newsha=hashlib.sha256(self.artifact.read_bytes()).hexdigest()
        self.newrev="8"*40
        self.shim_dir=self.login/".local/fixed-shims";self.shim_dir.mkdir(mode=0o700)
        bindir=self.login/".local/bin";bindir.mkdir(mode=0o700)
        shims={}
        for name,role in update.SHIMS.items():
            path=self.shim_dir/name;self.put(path,update.shim_bytes(self.old,role));path.chmod(0o700)
            (bindir/name).symlink_to(path)
            shims[name]={"mode":0o700,"sha256":update.sha(path.read_bytes())}
        launch=self.login/"Library/LaunchAgents";launch.mkdir(parents=True,mode=0o700)
        timers={}
        for role,(args,interval) in update.TIMERS.items():
            label="fixture.protected."+role;p=launch/(label+".plist")
            self.put(p,plistlib.dumps({"Label":label,"ProgramArguments":[str(self.old/"resource-migration-route"),*args],
                                     "RunAtLoad":True,"StartInterval":interval,"KeepAlive":False}))
            timers[role]={"label":label,"sha256":update.sha(p.read_bytes())}
        state=self.manager/".local/state"
        for name in ("resource-park-controller.lock","resource-start.lock"):
            self.put(state/name,b"")
        (state/"resource-parked").mkdir(mode=0o700)
        self.put(state/"resource-registration-index.json",{})
        self.plan={"schema":1,"old_generation":self.old.name,"old_revision":self.selection["revision"],
            "old_artifact_sha256":self.selection["artifact_sha256"],"new_revision":self.newrev,"new_artifact_sha256":self.newsha,
            "selector_sha256":update.sha(self.old_selection),"manager_home":str(self.manager),
            "manager_config":self.selection["manager_config"],"activation_digest":self.selection["activation_digest"],
            "legacy_digest":self.selection["legacy_digest"],"shim_dir":str(self.shim_dir),"shims":shims,"timers":timers,
            "pending":{"request_id":"fixture-new-pending","task_id":"16","journal_sha256":"b"*64} if pending else None}
        self.plan_path=self.root/"plan.json";self.put(self.plan_path,self.plan);self.plan_sha=update.sha(self.plan_path.read_bytes())
        self.progress=self.routes/update.PROGRESS
        self.loaded=False;self.recovered=False;self.probes=[]
        self.proof={"native":"c"*64,"native_count":19,"manager":"a"*64,"groups":"b"*64,
                    "histories":{k:"d"*64 for k in ("envelopes","diagnostics","resource-outcomes","resource-waiting","manager_witnesses","maintenance_policy")},
                    "registry":"e"*64,"record_count":18,"pending":pending,"target_registered":False}
        def manifest(g):
            if g==self.old:return {"version":pkg.PREVIOUS_VERSION,"artifact_sha256":self.selection["artifact_sha256"],
                "revision":self.selection["revision"],"files":{"resource-migration-route":[]}}
            return {"version":pkg.VERSION,"artifact_sha256":self.newsha,"revision":self.newrev,"files":{"resource-migration-route":[]}}
        def actor(login,plan,generation,loaded):
            self.assertEqual(login,self.login)
            update.need(loaded==self.loaded)
        def observe(route_,home,generation,helper,partial,ignore,root,fd,gate_fd,controller_fd):
            self.assertEqual(home,self.manager);self.assertEqual((home/".local/bin").resolve(),generation)
            self.assertTrue(fd>=3 and helper.is_file())
            self.assertEqual(root,self.routes)
            self.assertEqual(len({fd,gate_fd,controller_fd}),3)
            update.lock_witness(root,home,fd,gate_fd,controller_fd)
            self.probes.append((generation,partial is not None,ignore))
            if self.recovered:
                self.assertIsNone(partial);self.assertEqual(ignore,"16")
                return {**self.proof,"pending":False,"record_count":19,"target_registered":True}
            self.assertEqual(partial,self.plan["pending"])
            return self.proof.copy()
        def populate(stage,raw,sha,revision):
            self.assertEqual((sha,revision),(self.newsha,self.newrev))
            self.put(stage/"resource_registration_recovery.py",b"synthetic verified helper")
            self.put(stage/"resource_compatible_upgrade.py",b"synthetic verified updater")
            for child in stage.iterdir():child.chmod(0o400)
            stage.chmod(0o500)
        patches=[patch.object(route,"login_home",return_value=self.login),patch.object(Path,"home",return_value=self.login),
                 patch.object(pkg,"verify_generation",side_effect=manifest),patch.object(pkg,"populate",side_effect=populate),
                 patch.object(pkg,"package_selfcheck"),patch.object(pkg,"parse_artifact",return_value=({"version":pkg.VERSION},{})),
                 patch.object(update,"actor_state",side_effect=actor),patch.object(update,"observe",side_effect=observe)]
        for fixture in patches:fixture.start();self.addCleanup(fixture.stop)

    def phase(self,name,recover=False):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            install.manage("upgrade-protected-compatible",self.manager,
                artifact=self.artifact if name in ("switch","preflight") else None,artifact_sha256=self.newsha if name in ("switch","preflight") else None,
                revision=self.newrev if name in ("switch","preflight") else None,compatible_plan=self.plan_path,
                compatible_plan_sha=self.plan_sha,compatible_phase=name,confirm_recover=recover)
        return out.getvalue()

    def test_inactive_publication_failure_retains_old_active_and_blocks_switch(self):
        self.configure(pending=False)
        real=os.rename
        def rename(source,destination,**kwargs):
            if isinstance(source,str) and source.startswith(".pending-") and kwargs.get("src_dir_fd") is not None:
                raise PermissionError("synthetic inactive generation rename failure")
            return real(source,destination,**kwargs)
        with patch.object(pkg.os,"rename",side_effect=rename) as renamed:
            with self.assertRaisesRegex(ValueError,"^compatible protected update held; inspect selector and progress$"):
                self.phase("switch")
            renamed.assert_called_once()
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.assertFalse(self.progress.exists())
        markers=list(self.packages.glob(".pending-publication-*.json"))
        self.assertEqual(len(markers),1)
        record=pkg.strict_json(markers[0].read_bytes())
        self.assertTrue((self.packages/record["from"]).is_dir())
        self.assertFalse((self.packages/record["to"]).exists())
        with self.assertRaises(ValueError):self.phase("switch")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)

    def test_history_preflight_refusal_leaves_old_active_and_usable(self):
        self.configure(pending=False)
        self.plan.update(schema=2,history_migration={
            "kind":"authenticated-history-index-v1","source_version":"0.1.5","target_version":"0.1.6"})
        self.put(self.plan_path,self.plan);self.plan_sha=update.sha(self.plan_path.read_bytes())
        endpoint=self.manager/".local/state/resource-protected-v1";endpoint.mkdir(mode=0o700)
        (endpoint/"diagnostics").mkdir(mode=0o700)
        paths=list(self.shim_dir.iterdir())+list((self.login/"Library/LaunchAgents").iterdir())
        actor_bytes={p:p.read_bytes() for p in paths}
        def refuse(*args,**kwargs):
            generation=args[2];authority=kwargs["preflight"]
            self.assertEqual(generation,self.old)
            self.assertEqual((self.manager/".local/bin").resolve(),generation)
            self.assertEqual(self.selector.read_bytes(),self.old_selection)
            self.assertEqual(authority["selector"],self.plan["selector_sha256"])
            self.assertFalse(self.progress.exists())
            update.need(False)  # synthetic child HOLD on prospective HOT overflow
        with patch.object(update,"observe",side_effect=refuse) as observe, \
             patch.object(update,"history_observe",side_effect=AssertionError("CLOSED child must not run")) as history:
            with self.assertRaisesRegex(ValueError,"compatible protected update held"):
                self.phase("switch")
            observe.assert_called_once();history.assert_not_called()
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.assertEqual({p:p.read_bytes() for p in paths},actor_bytes)
        self.assertFalse(self.progress.exists())
        self.assertEqual(self.call("status","--json")[0],0)
        self.assertEqual(self.read()["program"],"resource-status")

    def test_standalone_preflight_keeps_loaded_actors_original_generation_and_status(self):
        self.configure(pending=False);self.loaded=True
        self.plan.update(schema=2,history_migration={
            "kind":"authenticated-history-index-v1","source_version":"0.1.5","target_version":"0.1.6"})
        self.put(self.plan_path,self.plan);self.plan_sha=update.sha(self.plan_path.read_bytes())
        endpoint=self.manager/".local/state/resource-protected-v1";endpoint.mkdir(mode=0o700)
        (endpoint/"diagnostics").mkdir(mode=0o700)
        actor_bytes={p:p.read_bytes() for p in list(self.shim_dir.iterdir())+list((self.login/"Library/LaunchAgents").iterdir())}
        generations=set(self.packages.iterdir());seen=[]
        def observed(*args,**kwargs):
            generation,helper=args[2:4];proof=kwargs["preflight"];scratch=Path(proof["scratch"])
            self.assertEqual(generation,self.old);self.assertEqual(helper.parent.parent,scratch)
            self.assertFalse(scratch.is_relative_to(self.manager))
            self.assertEqual(self.selector.read_bytes(),self.old_selection)
            self.assertFalse(self.progress.exists());seen.append(scratch)
            return self.proof,{"cutoff":proof["cutoff"],"hot":1,"archive":2,"archive_bytes":400,
                               "shard_bytes":100,"sha256":"a"*64}
        with patch.object(update,"observe",side_effect=observed) as child, \
             patch.object(update,"history_observe",side_effect=AssertionError("no CLOSED child")):
            result=json.loads(self.phase("preflight"))
            child.assert_called_once()
        self.assertEqual(result["state"],"PREFLIGHT_OK");self.assertEqual(result["disk_lower_bound_bytes"],500)
        self.assertFalse(seen[0].exists());self.assertEqual(set(self.packages.iterdir()),generations)
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.assertEqual({p:p.read_bytes() for p in actor_bytes},actor_bytes)
        self.assertFalse(self.progress.exists())
        self.assertEqual(self.call("status","--json")[0],0)
        # A failed preflight must also release EX without changing the old host.
        with patch.object(update,"observe",side_effect=ValueError("synthetic capacity")):
            with self.assertRaisesRegex(ValueError,"compatible protected update held"):self.phase("preflight")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual(set(self.packages.iterdir()),generations)
        self.assertEqual(self.call("status","--json")[0],0)

    def test_partial_same_id_recovery_then_final_open(self):
        self.configure()
        self.assertIn("READY_CLOSED",self.phase("switch"))
        new=(self.manager/".local/bin").resolve();self.assertNotEqual(new,self.old)
        self.assertTrue(self.old.exists());self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
        self.assertEqual(self.call("status","--json")[0],75)
        # Must not activate a still-pending registry.
        with self.assertRaises(ValueError):self.phase("finalize")
        def recover(argv,**kw):
            self.assertEqual(argv[1:-1],["-I","-B",str(new/"resource_compatible_upgrade.py"),
                "--recover-registration-closed",str(new),str(self.routes),str(self.plan_path),
                self.plan_sha,update.sha(self.progress.read_bytes())])
            proof=json.loads(argv[-1])
            self.assertEqual(tuple(proof["fds"]),kw["pass_fds"])
            self.assertEqual(update.lock_witness(self.routes,self.manager,*kw["pass_fds"]),proof)
            for path,fd,pin in zip(update.lock_paths(self.routes,self.manager),kw["pass_fds"],proof["pins"]):
                update.inherited_exclusive(path,fd,tuple(pin))
            self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
            self.assertEqual(json.loads(self.progress.read_bytes())["phase"],"RECOVERY_IN_PROGRESS")
            self.recovered=True
            return SimpleNamespace(returncode=0,stdout=b"16\n",stderr=b"")
        with patch.object(update.subprocess,"run",side_effect=recover) as call:
            self.assertIn("RECOVERED_CLOSED",self.phase("recover",True));call.assert_called_once()
        self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
        self.loaded=True;self.assertIn("PROTECTED_ACTIVE",self.phase("finalize"))
        selected=json.loads(self.selector.read_bytes());self.assertEqual((selected["generation"],selected["revision"]),(new.name,self.newrev))
        self.assertFalse(self.progress.exists());self.assertTrue((self.routes/("compatible-upgrade-complete-"+new.name+".json")).exists())
        update.actor_files(self.login,self.plan,self.old,new,updated=True)
        self.assertTrue(self.old.exists());self.assertEqual(len(self.probes),5)

    def test_legacy_version_reader_is_not_a_direct_upgrade_source(self):
        self.configure(pending=False)
        prior_verify=pkg.verify_generation.side_effect
        def legacy_manifest(generation):
            row=prior_verify(generation)
            if generation==self.old:row={**row,"version":pkg.LEGACY_VERSION}
            return row
        with patch.object(pkg,"verify_generation",side_effect=legacy_manifest),self.assertRaises(ValueError):
            self.phase("switch")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.assertFalse(self.progress.exists())

    def test_historical_full_reader_is_not_a_direct_upgrade_source(self):
        self.configure(pending=False)
        prior_verify=pkg.verify_generation.side_effect
        def historical_manifest(generation):
            row=prior_verify(generation)
            if generation==self.old:row={**row,"version":pkg.HISTORICAL_FULL_VERSION}
            return row
        with patch.object(pkg,"verify_generation",side_effect=historical_manifest),self.assertRaises(ValueError):
            self.phase("switch")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.assertFalse(self.progress.exists())

    def test_interrupted_actor_write_stays_closed(self):
        self.configure(pending=False)
        normal=update.replace_file
        def fault(path,raw,mode):
            if path.parent==self.shim_dir and path.name=="resource-guard":raise OSError("fixture")
            return normal(path,raw,mode)
        with patch.object(update,"replace_file",side_effect=fault),self.assertRaises(ValueError):self.phase("switch")
        self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
        self.assertEqual(json.loads(self.progress.read_bytes())["phase"],"BIN_SWITCHED")
        self.assertTrue(self.old.exists());self.assertEqual(self.call("status")[0],75)
        self.loaded=True
        with self.assertRaises(ValueError):self.phase("finalize")

    def test_uncertain_recovery_is_one_attempt_and_stays_closed(self):
        self.configure();self.phase("switch")
        with patch.object(update.subprocess,"run",return_value=SimpleNamespace(returncode=75,stdout=b"",stderr=b"")) as call:
            with self.assertRaises(ValueError):self.phase("recover",True)
            call.assert_called_once()
            self.assertEqual(json.loads(self.progress.read_bytes())["phase"],"RECOVERY_IN_PROGRESS")
            self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
            with self.assertRaises(ValueError):self.phase("recover",True)
            call.assert_called_once()

    def test_wrong_shim_and_loaded_actor_refuse_before_switch(self):
        self.configure(pending=False);self.loaded=True
        with self.assertRaises(ValueError):self.phase("switch")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)
        self.loaded=False
        path=self.shim_dir/"resource-submit";path.write_bytes(path.read_bytes()+b"# changed\n")
        with self.assertRaises(ValueError):self.phase("switch")
        self.assertEqual(self.selector.read_bytes(),self.old_selection)
        self.assertEqual((self.manager/".local/bin").resolve(),self.old)

    def _finalization_fault(self,stage):
        self.configure(pending=False);self.phase("switch");self.loaded=True
        normal_replace=update.replace_file;normal_sync=pkg.sync_dir;normal_read=update.private_file
        failed=False
        def active():
            return json.loads(self.selector.read_bytes())["state"]=="PROTECTED_ACTIVE"
        def replace(path,raw,mode):
            nonlocal failed
            if path==self.selector and json.loads(raw)["state"]=="PROTECTED_ACTIVE" and stage=="before-rename":
                failed=True;raise OSError("fixture")
            return normal_replace(path,raw,mode)
        def sync(path):
            nonlocal failed
            if not failed and path==self.routes and active() and ((stage=="after-rename" and self.progress.exists()) or
                    (stage=="after-retirement" and not self.progress.exists())):
                failed=True;raise OSError("fixture")
            return normal_sync(path)
        def read(path,*a,**kw):
            nonlocal failed
            if not failed and stage=="active-readback" and path==self.selector and active():
                failed=True;raise OSError("fixture")
            return normal_read(path,*a,**kw)
        with patch.object(update,"replace_file",side_effect=replace),patch.object(pkg,"sync_dir",side_effect=sync), \
             patch.object(update,"private_file",side_effect=read),self.assertRaisesRegex(update.FinalizationHeld,"CLOSED verified"):
            self.phase("finalize")
        self.assertTrue(failed)
        self.assertFalse(active());self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")
        self.assertEqual(json.loads(self.progress.read_bytes())["phase"],"FINALIZATION_HELD")
        self.assertTrue(list(self.routes.glob("compatible-upgrade-complete-*.json")))
        self.assertEqual(self.call("status")[0],75)
        with self.assertRaises(ValueError):self.phase("finalize")

    def test_finalization_fault_before_selector_rename(self):
        self._finalization_fault("before-rename")

    def test_finalization_fault_after_selector_rename_before_sync(self):
        self._finalization_fault("after-rename")

    def test_finalization_fault_active_readback(self):
        self._finalization_fault("active-readback")

    def test_finalization_fault_after_progress_retirement(self):
        self._finalization_fault("after-retirement")

    def test_finalization_unverified_restore_reports_unknown_with_blocker(self):
        self.configure(pending=False);self.phase("switch");self.loaded=True
        normal=update.replace_file
        def fault(path,raw,mode):
            if path==self.selector:
                if json.loads(raw)["state"]=="PROTECTED_ACTIVE":normal(path,raw,mode)
                raise OSError("fixture")
            return normal(path,raw,mode)
        with patch.object(update,"replace_file",side_effect=fault),self.assertRaisesRegex(update.FinalizationUncertain,"UNKNOWN"):
            self.phase("finalize")
        self.assertEqual(json.loads(self.selector.read_bytes())["state"],"PROTECTED_ACTIVE")
        self.assertEqual(json.loads(self.progress.read_bytes())["phase"],"FINALIZING")
        self.assertEqual(self.call("status")[0],75)
        self.assertTrue(list(self.routes.glob("compatible-upgrade-complete-*.json")))

    def test_allowed_group_cap_change_still_invalidates_finalization(self):
        import resource_admission as ad
        groups={name:{"parallel_tasks":cap,"status":"Running"} for name,cap in ad.CAP.items()}
        groups["default"]={"parallel_tasks":1,"status":"Running"}
        self.configure(pending=False);self.proof["groups"]=update.group_digest(ad,{"groups":groups})
        self.phase("switch");self.loaded=True
        group=next(g for g in ad.CAP if ad.BASE_CAP[g]!=ad.CAP[g])
        groups[group]["parallel_tasks"]=ad.BASE_CAP[group]
        self.proof["groups"]=update.group_digest(ad,{"groups":groups})
        with self.assertRaises(ValueError):self.phase("finalize")
        self.assertEqual(json.loads(self.selector.read_bytes())["state"],"CLOSED")

    def test_apfs_directory_entry_nlink_change_is_compatible(self):
        self.configure(pending=False)
        root=self.routes.lstat();normal_pin=update.pin
        def apfs_pin(st):
            result=normal_pin(st)
            if (st.st_dev,st.st_ino)==(root.st_dev,root.st_ino):
                # APFS directories count regular entries as well as
                # subdirectories. Linux does not, so model this exact stat
                # change while keeping all fixture filesystem checks real.
                return (*result[:4],2+len(list(self.routes.iterdir())),*result[5:])
            return result
        with patch.object(update,"pin",side_effect=apfs_pin):
            self.assertIn("READY_CLOSED",self.phase("switch"))
            self.loaded=True;self.assertIn("PROTECTED_ACTIVE",self.phase("finalize"))
        self.assertFalse(self.progress.exists())

    def test_directory_authority_drift_still_holds(self):
        with update.exclusive(route,self.login) as (root,_,stable,_):
            stable()
            try:
                root.chmod(0o750)
                with self.assertRaises(ValueError):stable()
            finally:root.chmod(0o700)

    def test_idle_switch_requires_actor_rebootstrap(self):
        self.configure(pending=False)
        self.phase("switch")
        with self.assertRaises(ValueError):self.phase("finalize")
        self.loaded=True;self.phase("finalize")
        self.assertEqual(json.loads(self.selector.read_bytes())["state"],"PROTECTED_ACTIVE")


if __name__=="__main__":unittest.main()
