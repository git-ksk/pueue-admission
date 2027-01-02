"""Pure timing/selection/CLI tests; never creates a real Pueue daemon."""
import contextlib
import io
import json
import math
from pathlib import Path
import runpy
import tempfile
import subprocess
import unittest
from unittest.mock import patch

M = runpy.run_path(str(Path(__file__).with_name("native-pueue-history-performance.py")))
stats = M["timing_headroom"]
route_timing = M["route_timing"]
guard = M["guard_sample"]
capacity = M["repeat_capacity"]
args = M["history_args"]
Fixture = M["HistoryFixture"]

GOOD_GUARD = b"free=25.00GiB memory_pressure=1 load=0.42/1.21/2.35\n"


class HistoryHeadroomMetrics(unittest.TestCase):
    def test_intake_targets_do_not_confuse_hard_deadline_and_margin(self):
        self.assertTrue(stats([8,9,12])["headroom_target_met"])
        self.assertTrue(stats([8,8,10])["preferred_median_8_seconds_met"])
        poor = stats([9,10,13.5])
        self.assertEqual(poor["median_seconds"],10)
        self.assertEqual(poor["max_seconds"],13.5)
        self.assertTrue(poor["hard_deadline_met"])
        self.assertFalse(poor["max_target_met"])
        self.assertFalse(poor["headroom_target_met"])
        self.assertFalse(stats([10.01,11,12])["median_target_met"])
        # Classification is against unrounded measurement, not a rounded
        # display value that could mask a tiny threshold crossing.
        self.assertFalse(stats([8,9,12.00000001])["max_target_met"])
        self.assertTrue(stats([14.99999999])["performance_target_met"])
        for duration in (15, 15.25, 20, 25, 29.99999999):
            with self.subTest(duration=duration):
                s=route_timing(duration,None,keyed=False)["intake"]
                self.assertTrue(s["hard_deadline_met"])
                self.assertEqual(s["hard_deadline_seconds"],30)
                self.assertEqual(s["protected_producer_budget_seconds"],20)
                self.assertEqual(s["performance_target_seconds"],15)
                self.assertFalse(s["performance_target_met"])
                self.assertFalse(s["headroom_target_met"])

    def test_dispatcher_targets_and_bounds(self):
        self.assertTrue(stats([3,4,6],dispatch=True)["headroom_target_met"])
        self.assertFalse(stats([3,4,6.01],dispatch=True)["headroom_target_met"])
        self.assertFalse(stats([4.01,5,6],dispatch=True)["median_target_met"])
        for invalid in ([],[8],[-0.01],[math.nan],[math.inf],[True],[1]*6):
            with self.subTest(invalid=str(invalid)),self.assertRaises(RuntimeError):
                stats(invalid,dispatch=True)

    def test_invalid_intake_and_direct_metric_shape(self):
        for invalid in ([30],[30.001],[40],[-1],[math.nan],[math.inf],[False],["8"],[10**1000],[]):
            with self.subTest(invalid=str(invalid)[:50]),self.assertRaises(RuntimeError):
                stats(invalid)
        direct=route_timing(9.1,None,keyed=False)
        self.assertEqual(direct["scope"],"installed_manager_cli_wall")
        self.assertTrue(direct["single_trial_only"])
        self.assertIsNone(direct["dispatcher"])
        keyed=route_timing(9.1,4.5,keyed=True)
        self.assertFalse(keyed["dispatcher"]["median_target_met"])
        self.assertTrue(keyed["dispatcher"]["max_target_met"])
        with self.assertRaises(RuntimeError):route_timing(9.1,0,keyed=False)
        with self.assertRaises(RuntimeError):route_timing(9.1,None,keyed=True)
        json.dumps(keyed,allow_nan=False)

    def test_optional_stage_profile_only_accepts_fixed_safe_fields(self):
        compile(M["PROFILE_ENTRY"],"<profile-fixture-entry>","exec")
        take=M["take_profile"]; marker=M["PROFILE_TAG"]
        valid={"stages":{"intake-start":[1,0.01],"native-bind":[1,3.2]},
               "operations":{"native":[2,1.41],"verify_hot":[4,2.65],"producer_budget":[1,7.5]}}
        parsed, rest=take(marker+json.dumps(valid).encode()+b"\n")
        self.assertEqual(parsed,valid);self.assertEqual(rest,b"")
        hold=b"INTAKE HOLD stage=native-bind\n"
        _,rest=take(hold+marker+json.dumps(valid).encode()+b"\n")
        self.assertEqual(rest,hold)
        for section,key,measurement in (("stages","private-path",[1,1]),
                ("operations","hot_pairs",[True,1]),("operations","release",[1,math.nan]),
                ("operations","_partition",[1,10000]),("operations","native",[1,-0.1])):
            invalid=json.loads(json.dumps(valid));invalid[section][key]=measurement
            with self.subTest(section=section,key=key),self.assertRaises(RuntimeError):
                take(marker+json.dumps(invalid).encode()+b"\n")
        with self.assertRaises(RuntimeError):
            take(marker+json.dumps(valid).encode()+b"\nprivate-stderr\n")

    def test_fixed_guard_proof_and_unexpected_output_denial(self):
        self.assertEqual(guard(GOOD_GUARD,b""),
             {"free_gib":25.0,"memory_pressure":1,"load":[0.42,1.21,2.35],
              "guard_rc0":True,"headroom_warning":False})
        self.assertTrue(guard(GOOD_GUARD,b"WARN: resource headroom reduced\n")["headroom_warning"])
        for out,err in ((GOOD_GUARD,b"BLOCK: unavailable\n"),
              (GOOD_GUARD.replace(b"pressure=1",b"pressure=4"),b""),
              (GOOD_GUARD+b"private",b""),(GOOD_GUARD.replace(b"0.42",b"nan"),b"")):
            with self.subTest(out=out,err=err),self.assertRaises(RuntimeError):guard(out,err)

    def test_conservative_total_repeat_capacity(self):
        self.assertEqual(capacity(3,103),6)
        self.assertEqual(capacity(3,128),6)
        self.assertEqual(capacity(5,245),10)
        for count,prior in ((2,103),(6,103),(True,103),(3,102),(5,246),(3,250)):
            with self.subTest(count=count,prior=prior),self.assertRaises(RuntimeError):
                capacity(count,prior)

    def test_profile_on_numeric_tick_does_not_require_a_second_registration(self):
        with tempfile.TemporaryDirectory() as folder:
            f=Fixture(Path(folder),"/client","/daemon")
            f.profile_stages=True
            result=subprocess.CompletedProcess([],0,b"DISPATCH 1\n",b"")
            with patch.object(subprocess,"run",return_value=result) as run:
                self.assertEqual(f.tick_history(),"DISPATCH 1")
                self.assertIn(M["ENTRY"],run.call_args.args[0])
                values=dict.fromkeys(("controller_wait","selection","registration","dispatch","release","enqueue"),1)
                result.stderr=b"SERVICE_PROFILE "+json.dumps(values).encode()+b"\n"
                f.local("resource_park.py",["service-tick"],traced=True)
                self.assertIn(M["PHASE_ENTRY"],run.call_args.args[0])
                self.assertEqual(f.service_profile,values)

    def test_tick_preserves_command_and_captures_raw_elapsed(self):
        f=object.__new__(Fixture)
        seen=[]
        f.local=lambda name,argv:(seen.append((name,argv)) or b"DISPATCH 7\n",b"")
        with patch("time.monotonic",side_effect=[10.0,16.1]):
            self.assertEqual(f.tick_history(),"DISPATCH 7")
        self.assertAlmostEqual(f.last_tick_seconds,6.1)
        self.assertEqual(seen,[("resource_park.py",["service-tick"])])
        with patch("time.monotonic",side_effect=[20.0,28.0]),self.assertRaises(RuntimeError):
            f.tick_history()
        self.assertIsNone(f.last_tick_seconds)
        self.assertEqual(f.last_tick_wall,8.0)
        self.assertIsNone(M["finite_wall"](math.nan))
        self.assertIsNone(M["finite_wall"](10**1000))

    def test_outer_intake_observation_ceiling_does_not_retry_subprocess(self):
        with tempfile.TemporaryDirectory() as folder:
            f=object.__new__(Fixture)
            f.root=f.manager=f.normal=Path(folder);f.runtime={}
            observed=subprocess.TimeoutExpired("synthetic private argv",30)
            with patch("subprocess.run",side_effect=observed) as run,self.assertRaises(subprocess.TimeoutExpired):
                f.local("resource-submit",["deploy"])
            self.assertEqual(run.call_count,1)
            self.assertEqual(run.call_args.kwargs["timeout"],30)

    def test_intake_local_exception_preserves_actual_wall_without_success_or_retry(self):
        for exc in (RuntimeError("synthetic private error"),subprocess.TimeoutExpired("synthetic private argv",30)):
            with self.subTest(kind=type(exc).__name__),tempfile.TemporaryDirectory() as folder:
                f=object.__new__(Fixture);f.root=Path(folder)
                f.rows=lambda:{"0":{"status":{"Done":{"result":"Success"}}}}
                seen=[]
                def local(*arg,**kw):
                    seen.append(arg[0])
                    raise exc
                f.local=local
                with patch("time.monotonic",side_effect=[0,15.25]),self.assertRaises(type(exc)) as result:
                    f.run_current_route("deploy","heavy","fixture")
                self.assertIs(result.exception,exc)
                self.assertEqual(seen,["resource-submit"])
                self.assertEqual(f.last_route_wall,{"route":"deploy","prior_rows":1,
                                                     "intake_seconds":15.25,"dispatch_seconds":None})
                self.assertNotIn("private",json.dumps(f.last_route_wall))

    def test_dispatch_local_exception_preserves_actual_wall_and_does_not_mark_success(self):
        for exc in (RuntimeError("synthetic local HOLD"),subprocess.TimeoutExpired("synthetic private argv",8)):
            with self.subTest(kind=type(exc).__name__):
                f=object.__new__(Fixture);seen=[]
                def local(*arg):
                    seen.append(arg)
                    raise exc
                f.local=local
                with patch("time.monotonic",side_effect=[1,9.25]),self.assertRaises(type(exc)) as result:
                    f.tick_history()
                self.assertIs(result.exception,exc)
                self.assertEqual(seen,[("resource_park.py",["service-tick"])])
                self.assertIsNone(f.last_tick_seconds)
                self.assertEqual(f.last_tick_wall,8.25)

    def test_original_current_matrix_order_and_extended_work_names(self):
        f=object.__new__(Fixture)
        seen=[]
        f.run_current_route=lambda route,group,mode:(seen.append((route,group,mode)) or {},9,4)
        with tempfile.TemporaryDirectory() as folder:
            f.state=Path(folder)
            f.current_route_matrix()
            self.assertEqual([r[0] for r in seen],
                 ["deploy","direct-unit","review","unit","build","heavy","emulator","simulator"])
            self.assertTrue(all(mode=="current-route-"+route for route,_,mode in seen))
            f.current_route_matrix(extended=True)
            self.assertEqual([r[0] for r in seen[-5:]],
                 ["direct-review","direct-build","direct-heavy","direct-emulator","direct-simulator"])
            self.assertEqual(seen[-4][1],"build")
            self.assertFalse(hasattr(f,"headroom_repeat_results"))

    def test_partial_measurements_survive_failure_and_interrupt(self):
        with tempfile.TemporaryDirectory() as folder:
            f=object.__new__(Fixture)
            f.trial_path=Path(folder)/"events"
            M["exclusive_file"](f.trial_path,b"")
            seen=[]
            f.rows=lambda:dict.fromkeys(range(128+len(seen)))
            f.local=lambda program,argv:(GOOD_GUARD,b"")
            def run(route,*args,**kwargs):
                seen.append(route)
                if len(seen)==4:raise RuntimeError("private")
                return {"seconds":1},1,1 if route=="unit" else None
            f.run_current_route=run
            with self.assertRaises(RuntimeError):f.repeat_headroom(3)
            def stop():raise KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):f.trial("durable",1,132,stop)
            raw=f.trial_path.read_text()
            self.assertNotIn("private",raw)
            self.assertEqual([json.loads(line)["outcome"] for line in raw.splitlines()],
                             ["STARTED","VERIFIED"]*3+["STARTED","FAILED_EFFECT_UNKNOWN","STARTED"])
            f.trial_path.chmod(0o644)
            with self.assertRaises(Exception):f.trial("unit",1,133,lambda:seen.append("unexpected"))
            self.assertEqual(len(seen),4)

    def test_repeat_order_unique_modes_actual_count_and_summary(self):
        f=object.__new__(Fixture)
        seen=[]
        f.rows=lambda:dict.fromkeys(range(113+len(seen)))
        f.local=lambda program,argv:(GOOD_GUARD,b"")
        def fake_route(route,group,mode,*,expected_prior):
            self.assertEqual(expected_prior,113+len(seen))
            seen.append((route,group,mode))
            intake=13.5 if route=="deploy" else 8.0
            tick=None if route=="deploy" else 6.1
            return {"prior_rows":expected_prior,"seconds":intake,"group":group},intake,tick
        f.run_current_route=fake_route
        result=f.repeat_headroom(3)
        self.assertEqual([r[0] for r in seen],["deploy","unit"]*3)
        self.assertEqual(len(set(r[2] for r in seen)),6)
        self.assertEqual(result["first_prior_native_rows"],113)
        self.assertEqual(result["last_prior_native_rows"],118)
        self.assertEqual(result["additional_jobs"],6)
        self.assertEqual(result["groups"]["deploy"]["intake"]["max_seconds"],13.5)
        self.assertIsNone(result["groups"]["deploy"]["dispatcher"])
        self.assertFalse(result["groups"]["unit"]["dispatcher"]["max_target_met"])
        self.assertFalse(result["headroom_target_met"])
        self.assertEqual(result["comparison"],"sequential_growing_history_not_fixed_N")
        self.assertNotIn("request_id",json.dumps(result))
        self.assertNotIn("headroom-repeat",json.dumps(result))
        json.dumps(result,allow_nan=False)

    def test_refactored_route_preserves_direct_and_keyed_argv_and_single_marker(self):
        for route in ("deploy","unit"):
            with self.subTest(route=route),tempfile.TemporaryDirectory() as folder:
                f=object.__new__(Fixture);f.root=Path(folder)
                state={str(i):{"status":{"Done":{"result":"Success"}}} for i in range(2,130)}
                commands=[]
                def local(program,argv,**kw):
                    commands.append((program,argv))
                    if "1" not in state:
                        state["1"]={"status":{"Stashed":{"enqueue_at":None}}}
                    return b"1\n",b""
                f.local=local
                from unittest.mock import Mock
                f.rows=Mock(side_effect=lambda:json.loads(json.dumps(state)))
                f.tick_history=lambda:"DISPATCH 1"
                f.last_tick_seconds=3.1
                def terminal(ident,mode):
                    state["1"]={"status":{"Done":{"result":"Success"}}}
                    (f.root/("work-"+mode)/"executions").write_bytes(b"run\n")
                    return {"group":"unit" if route=="unit" else "heavy"}
                f.terminal=terminal
                f.receipt=lambda ident:{"pueue_state":"Done","payload_exit_code":0,
                                        "cleanup_fence":"NO_FENCE_OBSERVED"}
                with patch("time.monotonic",side_effect=[0,9.0]):
                    proof,_,_=f.run_current_route(route,"unit" if route=="unit" else "heavy",
                                                 "current-route-"+route)
                first=[route,"--label","compatible-fixture"]
                if route=="unit":first+=["--request-id","current-route-unit"]
                first+=["--","/bin/sh","-c","printf 'run\\n' >> executions"]
                self.assertEqual(commands,[("resource-submit",first)]*(3 if route=="unit" else 1))
                self.assertLessEqual(f.rows.call_count,6)
                self.assertEqual(proof["dispatch_seconds"],3.1 if route=="unit" else None)



class ReusableHistoryTests(unittest.TestCase):
    def test_cache_rotates_proof_and_never_reseeds_invalid_state(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder).resolve()/"cache"
            def config():
                return SimpleNamespace(cache_dir=path,seed_count=128,revision="rev",
                                       sha256="zip",reuse=None)
            cache=M["receipt_cache"]
            receipt=dict(candidate="rev",artifact_sha256="zip",dataset="/private/tmp/example",
                         dataset_sha256="a"*64,rows=134)
            with cache(config()) as save:
                with self.assertRaises(BlockingIOError),cache(config()):pass
                save(receipt)
            current=config()
            with cache(current) as save:
                self.assertEqual(current.reuse,Path(receipt["dataset"]))
                self.assertEqual(current.dataset_sha256,"a"*64)
                save(dict(receipt,dataset_sha256="b"*64,rows=140))
            current=config()
            with cache(current):self.assertEqual(current.dataset_sha256,"b"*64)
            for key,value in (("sha256","other"),("revision","other"),("seed_count",200)):
                other=config()
                setattr(other,key,value)
                with self.assertRaises(RuntimeError),cache(other):pass
            file=path/"receipt.json"
            file.chmod(0o644)
            with self.assertRaises(RuntimeError),cache(config()):pass
            file.unlink()
            with self.assertRaises(FileNotFoundError),cache(config()):pass
            file.symlink_to(path/"missing")
            with self.assertRaises(OSError),cache(config()):pass

    def test_explicit_create_or_reuse(self):
        required=[item for key in ("pueue","pueued","artifact","sha256","revision") for item in ("--"+key,"fixture")]
        self.assertEqual(args(required+["--create","128"]).create,128)
        self.assertEqual(args(required+["--cache-dir","/tmp/test","--seed-count","3","--grow-to","200"]).grow_to,200)
        self.assertEqual(args(required+["--reuse","path","--dataset-sha256","digest"]).reuse,Path("path"))
        self.assertEqual(args(required+["--cache-dir","/tmp/test","--seed-count","128","--repeat-headroom","3"]).seed_count,128)
        self.assertTrue(args(required+["--cache-dir","path","--seed-count","3","--small-series"]).small_series)
        for more in ([],["--reuse","path"],["--create","3","--small-series"],
                     ["--cache-dir","path","--seed-count","128","--small-series"],["--create","128","--reuse","path"],
                     ["--create","3","--grow-to","128"],
                     ["--cache-dir","path","--seed-count","200","--grow-to","200"],
                     ["--cache-dir","path","--seed-count","3","--grow-to","128","--measure-durable"],
                     ["--cache-dir","path"],["--seed-count","128","--create","3"],
                     ["--cache-dir","path","--seed-count","3","--repeat-headroom","3"],
                     ["--create","128","--dataset-sha256","x"],["--create","127"],
                     ["--create","3","--repeat-headroom","3"],["--only","aged"]):
            with self.subTest(more=more),contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                args(required+more)

    def test_retained_rows_are_counted_once(self):
        p=dict(identities=10000,hot=1,native=3,retained=2,removed=9997)
        M["verify_population"](p,3)
        for k in p:
            with self.assertRaises(RuntimeError):M["verify_population"]({**p,k:p[k]+1},3)

    def test_manifest_rejects_format_instance_and_tree_changes_before_start(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as folder:
            root=Path(folder).resolve();binary=root/"binary";binary.write_bytes(b"fixture");binary.chmod(0o600)
            f=Fixture(root,str(binary),str(binary))
            a=SimpleNamespace(artifact=binary,sha256=M["digest"](binary.read_bytes()),revision="a"*40)
            state=root/"evidence";state.write_bytes(b"original");state.chmod(0o600)
            pins=M["identity"](f,a)
            data={**pins,"files":M["tree_digest"](root),"count":128,"population":M["hot_population"](128)}
            raw=M["canonical"](data);sha=M["digest"](raw)
            seal=root/M["SEAL"];M["exclusive_file"](seal,raw)
            check=M["load_manifest"]
            self.assertEqual(check(f,a,sha),data)
            with self.assertRaises(RuntimeError):check(f,a,"0"*64)
            for key,bad in (("format","older"),("revision","b"*40),("instance",[]),("count",True),("population",M["hot_population"](127))):
                altered=M["canonical"]({**data,key:bad});seal.write_bytes(altered)
                with self.assertRaises(RuntimeError):check(f,a,M["digest"](altered))
            seal.write_bytes(raw);state.write_bytes(b"tampered")
            with self.assertRaises(RuntimeError):check(f,a,sha)
            state.unlink();state.symlink_to(binary)
            with self.assertRaises(RuntimeError):check(f,a,sha)

if __name__=="__main__":unittest.main()
