#!/usr/bin/env python3
"""Actual isolated v0.1.5→v0.1.6 history acceptance.

Only fixture-only synthetic login/actor-loaded status and +15d observation
clock are injected. Native rows/timestamps, real worker exits, protected
custody, registry/anchor and borrowed locks are actual.
"""
import argparse
import contextlib
import hashlib
import json
import math
import re
import statistics
import os
from pathlib import Path
import plistlib
import runpy
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
prior=runpy.run_path(str(HERE.with_name("native-pueue-compatible-upgrade.py")))
Fixture=prior["UpgradeFixture"];need=prior["need"];PY=sys.executable
maintenance_fixture=runpy.run_path(str(HERE.with_name("native-pueue-fixed-maintenance.py")))


def aged_upgrade_command(argv, root, now):
    """Fixture-only logical clock on the real preflight and history children."""
    if not (len(argv)==12 and argv[1:3]==["-I","-B"] and
            argv[4] in ("--probe-history-preflight","--history")):
        return argv
    fixture=root.parents[2]
    candidate=Path(argv[3])
    need(fixture.name.startswith("pahome-") and root.resolve(strict=True)==root
         and candidate.resolve(strict=True)==candidate and candidate.is_relative_to(fixture)
         and candidate.name=="resource_compatible_upgrade.py")
    code="""import sys
from pathlib import Path
from types import SimpleNamespace
candidate=Path(sys.argv[1]);root=Path(sys.argv[2]);now=float(sys.argv[3]);mode=sys.argv[4];args=sys.argv[5:]
assert root.parents[2].name.startswith('pahome-') and candidate.is_relative_to(root.parents[2])
sys.path.insert(0,str(candidate.parent))
import resource_compatible_upgrade as update
assert Path(update.__file__)==candidate
update.time=SimpleNamespace(time=lambda:now)
if mode=='--probe-history-preflight':
    sys.path.pop(0)
    update.probe(args,history=True,preflight=True)
else:
    assert mode=='--history' and Path(args[2])==root
    import resource_history_runtime as h
    actual=h.migrate_shadow
    h.migrate_shadow=lambda *a,**kw:actual(*a,**kw,_clock=lambda:now)
    update.history_child(args)
"""
    return [*argv[:3],"-c",code,str(candidate),str(root),str(now),*argv[4:]]


@contextlib.contextmanager
def aged_upgrade_clock(update,root,now):
    if now is None:
        yield
        return
    real=update.subprocess
    def run(argv,*args,**kw):
        # Only change the child entry-point, not any inherited lock FD,
        # manager HOME, working directory, proof, timeout, or arguments.
        return real.run(aged_upgrade_command(argv,root,now),*args,**kw)
    with patch.object(update,"time",SimpleNamespace(time=lambda:now)), \
         patch.object(update,"subprocess",SimpleNamespace(**{**vars(real),"run":run})):
        yield



def require_disk_floor_denial(stdout,stderr):
    # The normal Guard check passed just before this negative. Require its
    # actual fixed disk denial, not merely exit75 or an unavailable probe.
    need(type(stdout) is bytes and type(stderr) is bytes)
    free=float(stdout.decode('ascii').split('GiB',1)[0].split('free=',1)[1])
    blocks=[line for line in stderr.splitlines() if line.startswith(b'BLOCK: ')]
    need(0<=free<9999 and blocks==[b'BLOCK: disk below minimum'])


def require_resource_postpone(stdout,stderr,elapsed):
    # service-tick returns 0 for HOLDs as well as normal WAITs. Only this
    # exact admission decision is evidence that the competing work waits.
    need(stdout==b'' and stderr==b'DISPATCH WAIT resource-postpone\n' and 0<=elapsed<8)



def finite_wall(value):
    # Failure proof may report a hard-budget miss, but never NaN/Infinity.
    return round(value,6) if type(value) in (int,float) and 0<=value<10000 and math.isfinite(value) else None


def elapsed_seconds(value, deadline):
    # Gate on the unrounded measured monotonic duration; also keep the old
    # conservative millisecond-rounded intake check in run_current_route.
    need(deadline in (8,15) and type(value) in (int, float) and 0 <= value < deadline and math.isfinite(value))
    return float(value)


def timing_headroom(values, *, dispatch=False):
    """Bounded, exact threshold decisions before display rounding."""
    need(type(values) in (tuple, list) and 1 <= len(values) <= 5)
    deadline, median_target, max_target = (8, 4, 6) if dispatch else (15, 10, 12)
    samples = [elapsed_seconds(v, deadline) for v in values]
    median, maximum = statistics.median(samples), max(samples)
    return {"samples": len(samples), "median_seconds": round(median, 6),
            "max_seconds": round(maximum, 6), "hard_deadline_seconds": deadline,
            "hard_deadline_met": True, "median_target_seconds": median_target,
            "max_target_seconds": max_target, "median_target_met": median <= median_target,
            "max_target_met": maximum <= max_target,
            "headroom_target_met": median <= median_target and maximum <= max_target,
            **({} if dispatch else {"preferred_median_8_seconds_met": median <= 8})}


def route_timing(intake, dispatcher, *, keyed):
    need(type(keyed) is bool and (dispatcher is not None) == keyed)
    intake = elapsed_seconds(intake, 15)
    dispatch = None if dispatcher is None else elapsed_seconds(dispatcher, 8)
    return {"intake": timing_headroom([intake]),
            "dispatcher": timing_headroom([dispatch], dispatch=True) if keyed else None,
            "scope": "installed_manager_cli_wall", "single_trial_only": True}


def guard_sample(stdout, stderr):
    # Exact known resource-guard output only; do not retain paths, argv or
    # unreviewed diagnostics. This check is outside measured intake/tick.
    need(type(stdout) is bytes and type(stderr) is bytes and len(stdout)<=256 and len(stderr)<=256)
    m = re.fullmatch(rb"free=([0-9]+\.[0-9]{2})GiB memory_pressure=([124]) "
                     rb"load=([0-9]+\.[0-9]{2})/([0-9]+\.[0-9]{2})/([0-9]+\.[0-9]{2})\n", stdout)
    need(m is not None)
    free, pressure, *load = m.groups()
    free, pressure, load = float(free), int(pressure), [float(v) for v in load]
    warnings = stderr.splitlines()
    allowed = (b"WARN: disk low; large builds should require at least 15GiB",
               b"WARN: resource headroom reduced")
    need(math.isfinite(free) and free >= 0 and pressure in (1, 2)
         and all(math.isfinite(v) and v >= 0 for v in load)
         and stderr in (b"", allowed[0]+b"\n", allowed[1]+b"\n", allowed[0]+b"\n"+allowed[1]+b"\n"))
    return {"free_gib": free, "memory_pressure": pressure, "load": load,
            "guard_rc0": True, "headroom_warning": bool(warnings)}


def repeat_capacity(count, prior_rows):
    # Conservative total-native-row cap, not a claim that every row counts
    # against HOT. Leave room for the existing final maintenance scenario.
    need(type(count) is int and 3 <= count <= 5 and type(prior_rows) is int
         and 103 <= prior_rows and prior_rows + 2*count + 1 <= 256)
    return 2*count

OLD_SEED_POLL_SECONDS=.25


def old_seed_setup_timeout(count,*,logical):
    # Test-only outer budget: current N128 has a larger genuine prior
    # setup than the measured N103 run. No product/old per-row extension.
    need(type(count) is int and type(logical) is bool
         and count in ((103,200) if logical else (7,103,128,200)))
    return 2400 if count==128 else 1800


def seed(root,generation,count):
    # Old installed path with actual protected writers and Pueue. Small
    # direct terminal payloads really execute, unlike DependencyFailed
    # scale seed. No synthetic exit, native status or receipt.
    need(root.parent==Path("/tmp").resolve() and root.name.startswith("pahome-")
         and root.stat().st_uid==os.getuid() and stat.S_IMODE(root.stat().st_mode)==0o700
         and Path.home()==root/"h" and (root/"h/.local/bin").resolve()==generation)
    sys.path.insert(0,str(generation))
    import resource_runtime as rt
    import resource_park as park
    from resource_payload import Payload,ManagedAttempt
    from resource_protected import InstalledTransport
    rt.activate_protected_fixture_observer();t=rt.SOURCE_DELIVERY
    need(type(t) is InstalledTransport and t.endpoint.root.is_relative_to(root))
    work=root/"history-seed";work.mkdir(mode=0o700)
    before=t.raw()["tasks"];started=time.monotonic();failure=None
    for n in range(count):
        code=1 if n==0 else 0
        # Last two are genuine dependency failures, not started jobs.
        dependency=n>=count-2
        with rt.Gate(wait=30):
            rt.ensure_current_config();rt.check_emergency()
            need(not rt.lease_names() and not park.journal_exists() and not park.REGISTRATION.exists())
            token=t.new_token();lane=t.lane()
            payload=Payload((b"/bin/sh",b"-c",b"exit "+str(code).encode()),os.fsencode(work),
                            t.payload_environment(),b"history-genuine-seed")
            ctx=lane.context(token.encode(),payload,rt.CONFIG.identity_digest,t.policy_digest(),
                approval_context=t.approval_context("direct","unit",128,10.0,"unit","","","",""),
                route="direct",kind="unit",disk=128,floor=10.0,group="unit")
            t.ctx,t.payload=ctx,payload;t.validate_payload(payload,ctx);t.before_register(token,ctx)
            args=["add","--stashed","--group","unit","--label","protected-resource-task-v4","--print-task-id","--escape"]
            if dependency:need(failure is not None);args+=["--after",failure]
            ident=t.endpoint.call([*args,"--",*t.wire(token,ctx)]).strip().decode("ascii")
            native,row=t.native(t.raw(),token,ctx,"Stashed");need(native.task_id==ident)
            lane=t.lane();lane.bind_stashed(ManagedAttempt(native,ctx),payload)
            t.release(native,ctx);t.ctx=t.payload=None
        end=time.monotonic()+40
        while time.monotonic()<end:
            row=t.raw()["tasks"][ident]
            if "Done" in row["status"]:break
            time.sleep(OLD_SEED_POLL_SECONDS)
        expected="DependencyFailed" if dependency else "Success" if code==0 else {"Failed":1}
        need(row["status"]["Done"]["result"]==expected and row["created_at"]==native.created_at)
        if dependency:
            need(not any((t.history/(token+x)).exists() for x in (".attempt-observed",".entered",".claimed")))
        else:
            need(all((t.history/(token+x)).exists() for x in (".attempt-observed",".entered",".claimed")))
            outcome=json.loads((rt.S/"resource-outcomes"/(token+"-exit.json")).read_bytes())
            need(outcome["task"]==ident and outcome["exit_code"]==code)
            if code:failure=ident
        need(not rt.lease_names())
    after=t.raw()["tasks"]
    need(len(after)==len(before)+count and all(after[i]==r for i,r in before.items()))
    print(json.dumps({"seeded":count,"started":count-2,"dependency_failed":2,"seconds":round(time.monotonic()-started,3)}))


class HistoryFixture(Fixture):
    def local(self,program,args,*,cwd=None,expected=0,fault=None,fixture_path=None):
        """Synthetic login seam only in owned private fixture child."""
        generation=(self.manager/".local/bin").resolve()
        prefix="""import sys,runpy
from pathlib import Path
g=Path(sys.argv.pop(1));h=Path(sys.argv.pop(1));sys.path.insert(0,str(g))
assert h.parent.parent==Path('/tmp').resolve() and h.parent.name.startswith('pahome-')
import resource_migration_route as route
route.login_home=lambda:h
"""
        if fault:
            method={"post-bind":"capture_parked_intake","pre-bind":"_native_after_add","after-commit":"confirm_parked_commit"}[fault]
            prefix+=f"""import resource_delivery as d,resource_park as p
original=d.NativeDelivery.{method}
d.NativeDelivery.{method}=lambda self,*a,**kw:(original(self,*a,**kw),(_ for _ in ()).throw(p.TickExpired('fixture boundary')))[0]
"""
        prefix+="sys.argv[0]=str(g/sys.argv.pop(1));runpy.run_path(sys.argv[0],run_name='__main__')"
        import resource_migration_route as route
        env=self.runtime
        if fixture_path is not None:
            # The only PATH override is a private synthetic SDK directory.
            need(fixture_path.parent==self.root and fixture_path.name=="extended-fake-sdk"
                 and fixture_path.is_dir() and not fixture_path.is_symlink())
            env={**env,"PATH":str(fixture_path)}
        with route.select_lock(self.normal) as (_,_,stable,fd):
            result=subprocess.run([PY,"-I","-B","-c",prefix,str(generation),str(self.normal),program,*args],
                env=env,cwd=cwd or self.root,stdin=subprocess.DEVNULL,capture_output=True,
                pass_fds=(fd,),timeout=60)
            stable()
        self.absent(result.stdout+result.stderr);need(result.returncode==expected)
        return result.stdout,result.stderr

    def submit(self,key,mode,*,expect=0,fault=None):
        work=self.root/("work-"+mode)
        work.mkdir(mode=0o700,exist_ok=True)
        start=time.monotonic()
        out,err=self.local("resource-submit",["unit","--label","compatible-fixture","--request-id",key,
            "--disk-mib","128","--min-free-gib","10","--","/bin/sh","-c","printf 'run\\n' >> executions"],
            cwd=work,expected=expect,fault=fault)
        return out.strip().decode(),err,round(time.monotonic()-start,3)

    def current_route_matrix(self,*,extended=False):
        # Real manager CLI, real native rows and receipts, no SDK/production
        # command. Defaults follow the installed class-specific policy.
        if extended:
            results=self.current_route_results
        else:results={};self.current_route_results=results
        # Known regression first: a later class-specific guard/hold cannot
        # erase the completed direct-deploy and direct-unit evidence.
        groups={'deploy':'heavy','direct-unit':'unit','review':'cloud-review','unit':'unit',
                'build':'heavy','heavy':'heavy','emulator':'heavy','simulator':'heavy'}
        if extended:
            # With no active old worker the direct build cutover uses its
            # existing dedicated group unless the existing marker freezes it.
            direct_build='heavy' if (self.state/'resource-build-route-frozen').exists() else 'build'
            groups={'direct-review':'cloud-review','direct-build':direct_build,'direct-heavy':'heavy',
                    'direct-emulator':'heavy','direct-simulator':'heavy'}
        for route,group in groups.items():
            self.stage='history-current-all-hot-route-'+route
            proof, _, _ = self.run_current_route(route,group,'current-route-'+route)
            results[route]=proof
        return results

    def run_current_route(self,route,group,mode,*,expected_prior=None):
        # One immutable synthetic payload and actual protected manager CLI.
        # Default route matrix retains the original commands/workdirs/order.
        kind=route.removeprefix('direct-')
        keyed=not route.startswith('direct-') and route!='deploy'
        work=self.root/('work-'+mode);work.mkdir(mode=0o700)
        args=[kind,'--label','compatible-fixture']
        if keyed:args+=['--request-id',mode]
        args+=['--','/bin/sh','-c',"printf 'run\\n' >> executions"]
        before=self.rows()
        if expected_prior is not None:
            need(len(before)==expected_prior and all(
                'Done' in r['status'] or r['status']=={'Stashed':{'enqueue_at':None}}
                for r in before.values()))
        self.last_route_wall={"route":route,"prior_rows":len(before),"intake_seconds":None,"dispatch_seconds":None}
        start=time.monotonic()
        try:
            out,err=self.local('resource-submit',args,cwd=work)
        finally:
            # A child rc/HOLD/timeout is not a completed sample, but its
            # real outer elapsed time is useful for diagnosing the gate.
            raw=time.monotonic()-start
            self.last_route_wall["intake_seconds"]=finite_wall(raw)
        intake=elapsed_seconds(raw,15)
        seconds=round(intake,3);ident=out.strip().decode()
        need(not err and ident.isdigit() and seconds<15
             and set(self.rows())==set(before)|{ident})
        dispatcher=None
        if keyed:
            stashed=self.rows()
            need(stashed[ident]['status']=={'Stashed':{'enqueue_at':None}})
            again,_=self.local('resource-submit',args,cwd=work)
            need(again.strip().decode()==ident and self.rows()==stashed
                 and not (work/'executions').exists())
            try:
                need(self.tick_history()=='DISPATCH '+ident)
            finally:
                self.last_route_wall["dispatch_seconds"]=getattr(self,"last_tick_wall",None)
            dispatcher=self.last_tick_seconds
        row=self.terminal(ident,mode)
        need(row['group']==group and all(self.rows()[i]==r for i,r in before.items()))
        receipt=self.receipt(ident)
        need(receipt['pueue_state']=='Done' and receipt['payload_exit_code']==0
             and receipt['cleanup_fence']=='NO_FENCE_OBSERVED')
        after=self.rows()
        if keyed:
            again,_=self.local('resource-submit',args,cwd=work)
            need(again.strip().decode()==ident and self.rows()==after)
        need(set(after)==set(before)|{ident} and (work/'executions').read_bytes()==b'run\n')
        return ({"prior_rows":len(before),"seconds":seconds,"group":group,"keyed":keyed,
                 "dispatch_seconds":None if dispatcher is None else round(dispatcher,6),
                 "headroom":route_timing(intake,dispatcher,keyed=keyed)},intake,dispatcher)

    def repeat_headroom(self,count):
        # Optional extra actual jobs only: alternate direct deploy and keyed
        # unit with unique modes/keys. Never re-enqueue a direct response.
        self.stage='history-current-headroom-repeat-preflight'
        initial=len(self.rows())
        repeat_capacity(count,initial)
        results=[];self.headroom_repeat_results=results
        times={'deploy':[], 'unit':[]};dispatch=[]
        for i in range(1,count+1):
            for route,group in (('deploy','heavy'),('unit','unit')):
                self.stage='history-current-headroom-repeat-'+route
                out,err=self.local('resource-guard',['check'])
                host=guard_sample(out,err)
                mode='headroom-repeat-'+route+'-'+str(i)
                proof,intake,tick=self.run_current_route(route,group,mode,
                                  expected_prior=initial+len(results))
                times[route].append(intake)
                if tick is not None:dispatch.append(tick)
                results.append({"route":route,"repetition":i,"guard":host,**proof})
        need(len(results)==repeat_capacity(count,initial) and len(dispatch)==count
             and len(self.rows())==initial+len(results))
        groups={"deploy":{"intake":timing_headroom(times['deploy']),"dispatcher":None},
                "unit":{"intake":timing_headroom(times['unit']),
                        "dispatcher":timing_headroom(dispatch,dispatch=True)}}
        return {"requested_repetitions_per_route":count,"additional_jobs":len(results),
                "first_prior_native_rows":initial,"last_prior_native_rows":results[-1]["prior_rows"],
                "comparison":"sequential_growing_history_not_fixed_N",
                "guard_samples_all_without_warnings":all(not r["guard"]["headroom_warning"] for r in results),
                "scope":"installed_manager_cli_wall_not_outer_old_intake",
                "groups":groups,"headroom_target_met":all(
                    metric is None or metric["headroom_target_met"]
                    for group in groups.values() for metric in group.values()),
                "runs":results}


    def extended_cloudref(self):
        self.stage='history-current-all-hot-cloud-ref'
        # Only the private SDK stand-in is present on the producer PATH; the
        # real SDK can never be selected by this fixture. Exact existing
        # protected manifest grammar and launch path are exercised.
        fake=self.root/'extended-fake-sdk';fake.mkdir(mode=0o700)
        executable=fake/'gcloud'
        self.put(executable,b'#!/bin/sh\n[ "$1" = run ] && [ "$2" = deploy ] && [ "$3" = fixture-service ] || exit 91\n[ "$#" = 11 ] || exit 92\n[ "${11}" = "--update-secrets=FIXTURE_TOKEN=fixture-reference:7" ] || exit 93\nprintf "run\\n" >> executions\n',0o700)
        refs=self.state/'resource-cloud-run-refs';refs.mkdir(mode=0o700,exist_ok=True)
        self.put(refs/'fixture-project.fixture-region.fixture-service.json',
                 {'env':[{'name':'FIXTURE_TOKEN','secret':'fixture-reference','version':'7'}]})
        mode='current-route-cloud-ref';work=self.root/('work-'+mode);work.mkdir(mode=0o700)
        args=['deploy','--label','compatible-fixture','--cloud-run-secret-refs','--','gcloud','run','deploy','fixture-service',
              '--project','fixture-project','--region','fixture-region','--source','.','--no-traffic']
        before=self.rows()
        # Keyed special remains forbidden, no native add. The unkeyed
        # positive only uses the exact fake SDK executable above.
        self.local('resource-submit',[*args[:4],'--request-id','unsupported-cloud-ref',*args[4:]],cwd=work,expected=75,fixture_path=fake)
        need(self.rows()==before and not (work/'executions').exists())
        start=time.monotonic();out,err=self.local('resource-submit',args,cwd=work,fixture_path=fake)
        seconds=round(time.monotonic()-start,3);ident=out.strip().decode()
        need(not err and ident.isdigit() and seconds<15 and set(self.rows())==set(before)|{ident})
        row=self.terminal(ident,mode);receipt=self.receipt(ident)
        need(row['group']=='heavy' and receipt['payload_exit_code']==0 and receipt['cleanup_fence']=='NO_FENCE_OBSERVED'
             and all(self.rows()[i]==r for i,r in before.items()))
        self.current_route_results['cloud-ref']={'prior_rows':len(before),'seconds':seconds,'group':'heavy','keyed':False}
        self.stage='history-current-all-hot-cloud-ref-drift'
        driftmode='current-route-cloud-ref-drift';driftwork=self.root/('work-'+driftmode);driftwork.mkdir(mode=0o700)
        manifest=refs/'fixture-project.fixture-region.fixture-service.json';original=manifest.read_bytes()
        before=self.rows();self.cli('pause','--group','heavy','--wait')
        try:
            out,_=self.local('resource-submit',args,cwd=driftwork,fixture_path=fake)
            drift=out.strip().decode();need(drift.isdigit() and set(self.rows())==set(before)|{drift})
            need('Queued' in self.rows()[drift]['status'])
            self.put(manifest,{'env':[{'name':'FIXTURE_TOKEN','secret':'fixture-reference','version':'8'}]})
            self.cli('start','--group','heavy')
            self.denied(drift,driftmode)
            receipt=self.receipt(drift)
            need(receipt['pueue_state']=='Done' and receipt['payload_exit_code'] is None and not (driftwork/'executions').exists())
            self.current_route_results['cloud-ref-drift']={'native_rows_unchanged_except_denied_task':all(self.rows()[i]==r for i,r in before.items()),'no_payload_marker':True}
            need(self.current_route_results['cloud-ref-drift']['native_rows_unchanged_except_denied_task'])
        finally:
            self.put(manifest,original)
            self.cli('start','--group','heavy')

    def extended_rejections(self):
        self.stage='history-current-all-hot-unsupported-routes'
        before=self.rows();work=self.root/'work-extended-denied';work.mkdir(mode=0o700)
        # Ordinary public facade: rejected grammar cannot invoke any child.
        import resource_migration_route as route
        from unittest.mock import patch
        from contextlib import redirect_stdout,redirect_stderr
        import io
        prior=os.getcwd()
        try:
            os.chdir(work)
            for args in (["submit",kind,"--label","fixture","--","/bin/true"] for kind in ("review","unit","build","heavy","emulator","simulator")):
                with patch.object(route,'run',side_effect=AssertionError('unkeyed facade child')),redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                    need(route.main(args,account=lambda:self.normal)==75)
            for args in (["submit","deploy","--label","fixture","--request-id","unsupported-key","--","/bin/true"],
                         ["submit","review","--label","fixture","--review-profile","astra-readonly","--","/bin/true"],
                         ["submit","parallel","--label","fixture","--","/bin/true"],
                         ["submit","deploy","--label","fixture","--cloud-run-secret-refs","--","/bin/true"]):
                with patch.object(route,'run',side_effect=AssertionError('unsupported facade child')),redirect_stdout(io.StringIO()),redirect_stderr(io.StringIO()):
                    need(route.main(args,account=lambda:self.normal)==75)
        finally:os.chdir(prior)
        # Manager routes also deny unsupported keyed combinations and an
        # arbitrary shell posing as the configured read-only command.
        for args in (["review","--label","fixture","--review-profile","astra-readonly","--request-id","bad-profile","--","/bin/true"],
                     ["review","--label","fixture","--review-profile","astra-readonly","--","/bin/true"],
                     ["deploy","--label","fixture","--request-id","bad-deploy","--","/bin/true"],
                     ["parallel","--label","fixture","--","/bin/true"]):
            self.local('resource-submit',args,cwd=work,expected=75)
        need(self.rows()==before)
        self.current_route_results['unsupported-routes']={'native_rows_unchanged':True,'public_child_not_invoked':True}

    def extended_crossclass(self):
        self.stage='history-current-all-hot-crossclass-guard'
        before=self.rows();out,_=self.local('resource-guard',['check'])
        # Check same actual host without consuming space/memory. An
        # impossible configured reserve must be denied; do not force a run.
        need(float(out.decode().split('GiB',1)[0].split('free=',1)[1])<9999)
        out,err=self.local('resource-guard',['--min-free-gib','9999','check'],expected=75)
        require_disk_floor_denial(out,err)
        need(self.rows()==before)
        self.stage='history-current-all-hot-crossclass-exclusive'
        mode='current-route-active-heavy';work=self.root/('work-'+mode);work.mkdir(mode=0o700)
        # Bounded owned child, only markers. Always release it in finally.
        cmd="printf 'run\\n' >> executions; : > entered; i=0; while [ ! -f release ] && [ $i -lt 90 ]; do /bin/sleep 1; i=$((i+1)); done; [ -f release ]"
        out,_=self.local('resource-submit',['heavy','--label','fixture','--','/bin/sh','-c',cmd],cwd=work)
        ident=out.strip().decode();need(ident.isdigit() and set(self.rows())==set(before)|{ident})
        try:
            end=time.monotonic()+35
            while time.monotonic()<end:
                row=self.rows()[ident]
                if 'Running' in row['status'] and (work/'entered').exists():break
                time.sleep(.1)
            need('Running' in row['status'] and (work/'entered').exists())
            import shlex
            words=shlex.split(row['command']);token=words[words.index('--token')+1]
            lease=self.state/('resource-v2-'+token+'-lease.json')
            old=json.loads(lease.read_bytes());need(old['phase']=='running' and old['task']==ident)
            other=self.root/'work-current-route-blocked-unit';other.mkdir(mode=0o700)
            args=['unit','--label','fixture','--request-id','current-route-blocked-unit','--','/bin/sh','-c',"printf 'run\\n' >> executions"]
            out,_=self.local('resource-submit',args,cwd=other);unit=out.strip().decode()
            need(unit.isdigit() and self.rows()[unit]['status']=={'Stashed':{'enqueue_at':None}})
            parked=self.rows()[unit]
            registry=self.q/'history-v6'/'hot-registry'/(unit+'.json')
            parked_record=registry.read_bytes();record=json.loads(parked_record)
            need(record['id']==unit and record['phase']=='parked' and record['authorized'] is True)
            journals=(self.state/'resource-park-registration.json',self.state/'resource-park-reconcile.json')
            need(not any(os.path.lexists(j) for j in journals))
            # A protected v2 primary must not be treated as legacy heavy-run.
            self.local('resource-submit',['parallel','--label','fixture','--alongside',ident,'--memory-mib','128',
                       '--disk-mib','128','--reason','synthetic fixture','--','/bin/true'],cwd=other,expected=75)
            need(set(self.rows())==set(before)|{ident,unit})
            start=time.monotonic();out,err=self.local('resource_park.py',['service-tick'])
            require_resource_postpone(out,err,time.monotonic()-start)
            need(self.rows()[unit]==parked and registry.read_bytes()==parked_record
                 and not any(os.path.lexists(j) for j in journals) and not (other/'executions').exists())
            current=json.loads(lease.read_bytes())
            need(current['phase']=='running' and all(current[k]==old[k] for k in ('task','created_at','supervisor','supervisor_birth','pgid','leader_birth')))
            active=self.receipt(ident) # observation, not launch clearance
            need(active['pueue_state']=='Running' and active['payload_exit_code'] is None)
        finally:(work/'release').touch(mode=0o600,exist_ok=True)
        self.terminal(ident,mode)
        need(self.tick_history()=='DISPATCH '+unit);self.terminal(unit,'current-route-blocked-unit')
        need(self.receipt(ident)['payload_exit_code']==0 and self.receipt(unit)['payload_exit_code']==0
             and not lease.exists() and all(self.rows()[i]==r for i,r in before.items()))
        again,_=self.local('resource-submit',args,cwd=other);need(again.strip().decode()==unit)
        self.current_route_results['crossclass-exclusive']={'guard_denial':True,'active_lease_preserved':True,
            'protected_primary_parallel_denied':True,'other_parked_until_release':True,'parked_registry_unchanged':True,
            'admission_wait_reason':'resource-postpone','same_id':True}

    def extended_observations(self,*,logical,terminal,fresh,post,committed,revoked,old_rows,old_maintenance):
        self.stage='history-extended-observation-batch10'
        before=self.rows()
        candidates=[i for i,row in old_rows.items() if i not in (terminal,old_maintenance,revoked)
                    and row['status'].get('Done',{}).get('result')=='Success']
        need(len(candidates)>=5)
        ids=[terminal,fresh,post,committed,revoked,*candidates[:5]]
        need(len(set(ids))==10)
        out,_=self.local('resource-status',['--json','--tasks',*ids])
        batch=json.loads(out);receipts=batch['payload_observations']
        need(batch['consistency']=='non_atomic_read_only_snapshot' and [r['task_id'] for r in receipts]==ids)
        for ident,receipt in zip(ids,receipts,strict=True):
            if ident==revoked:
                need(receipt['pueue_state']=='Stashed' and receipt['payload_exit_code'] is None)
            else:need(receipt['pueue_state']=='Done' and receipt['payload_exit_code']==0 and receipt['cleanup_fence']=='NO_FENCE_OBSERVED')
        for ident in (terminal,fresh,revoked):need(self.receipt(ident)==receipts[ids.index(ident)])
        extra=next(i for i in candidates[5:] if i not in ids)
        for invalid in ([*ids,extra],[terminal,terminal]):
            out,_=self.local('resource-status',['--json','--tasks',*invalid],expected=2)
            need(not out)
        # Real facade parsing/normalization and borrowed descriptor, using
        # the exact installed child with only the established account seam.
        self.stage='history-extended-observation-facade'
        import resource_migration_route as route
        from unittest.mock import patch
        from contextlib import redirect_stdout,redirect_stderr
        import io
        generation=(self.manager/'.local/bin').resolve()
        prefix="""import sys,runpy
from pathlib import Path
g=Path(sys.argv.pop(1));h=Path(sys.argv.pop(1));sys.path.insert(0,str(g))
assert h.parent.parent==Path('/tmp').resolve() and h.parent.name.startswith('pahome-')
import resource_migration_route as route
route.login_home=lambda:h
sys.argv[0]=str(g/sys.argv.pop(1));runpy.run_path(sys.argv[0],run_name='__main__')
"""
        def child(manager,selected,program,args,lock_fd,*,capture=False,timeout=10):
            need(manager==self.manager and selected==generation and program=='resource-status' and capture)
            return subprocess.run([str(route.fixed_python()),'-I','-B','-c',prefix,str(generation),str(self.normal),program,*args],
                env=self.runtime,cwd=self.root,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout,pass_fds=(lock_fd,))
        def facade(args,expected=0):
            out=io.StringIO();err=io.StringIO()
            with patch.object(route,'run',side_effect=child),redirect_stdout(out),redirect_stderr(err):
                need(route.main(args,account=lambda:self.normal)==expected)
            self.absent((out.getvalue()+err.getvalue()).encode());return out.getvalue(),err.getvalue()
        for ident in (terminal,fresh):
            expected=route.normalize_protected_receipt(receipts[ids.index(ident)],ident)
            for verb in ('status','log','wait'):
                text,err=facade(['observe','protected',verb,ident]);need(not err and json.loads(text)==expected)
        text,err=facade(['observe','protected','status-batch',*ids]);normalized=json.loads(text)
        need(not err and normalized['receipts']==[route.normalize_protected_receipt(r,i,allow_unknown=True) for i,r in zip(ids,receipts,strict=True)])
        for invalid in ([*ids,extra],[terminal,terminal]):
            text,err=facade(['observe','protected','status-batch',*invalid],expected=75);need(not text and 'HOLD:' in err)
        need(self.rows()==before)
        self.stage='history-extended-telemetry-collect-report'
        root=self.root/'extended-telemetry';db=root/'metrics.sqlite3'
        if logical:
            # Current actual clock cannot observe future-aged cold evidence;
            # collect must fail before sample publication. Existing logical
            # clock capture above checks same original/migrated parity.
            self.local('resource-telemetry',['--root',str(root),'collect'],expected=75)
            need(not db.exists())
            out,_=self.local('resource-telemetry',['--root',str(root),'report'])
            need(json.loads(out)['samples']==0)
        else:
            self.local('resource-telemetry',['--root',str(root),'collect'])
            need(db.is_file());out,_=self.local('resource-telemetry',['--root',str(root),'report'])
            report=json.loads(out);need(report['sample_state']=='current' and report['host_samples']==1)
        need(self.rows()==before)
        return {'hot_and_cold':logical,'native_batch10':True,'facade_status_log_wait':True,'facade_batch10':True,
                'duplicate_oversize_denied':True,'current_collect_report':not logical,'clock_rollback_no_sample':logical}

    def tick_history(self):
        self.last_tick_seconds=None;self.last_tick_wall=None
        start=time.monotonic()
        try:
            out,_=self.local("resource_park.py",["service-tick"])
        finally:
            raw=time.monotonic()-start
            self.last_tick_wall=finite_wall(raw)
        self.last_tick_seconds=elapsed_seconds(raw,8)
        return out.strip().decode()

    def receipt(self,ident):
        out,_=self.local("resource-status",["--json","--task",ident])
        return json.loads(out)["payload_observation"]

    def maintenance(self,mode="normal",expected=0):
        # Existing exact no-op fixed maintenance fixture; only synthetic
        # producer disk pressure, actual native worker and durable receipt.
        out=self.run([PY,"-I","-B",str(HERE.with_name("native-pueue-fixed-maintenance.py")),
            "--producer",str(self.root),mode],expected=expected)
        if expected:return None
        ident=out.strip().decode();need(ident.isdigit())
        end=time.monotonic()+35
        while time.monotonic()<end:
            row=self.rows().get(ident,{})
            if "Done" in row.get("status",{}):break
            time.sleep(.05)
        need(row["status"]["Done"]["result"]=="Success" and row["label"]=="local-disk-maintenance")
        return ident

    def telemetry(self,logical_now,*,expected_hold=False):
        generation=(self.manager/".local/bin").resolve()
        code="""import sys,runpy,json,hashlib,time
from pathlib import Path
g=Path(sys.argv[1]);h=Path(sys.argv[2]);now=float(sys.argv[3]);sys.path.insert(0,str(g))
assert h.parent.name.startswith('pahome-')
import resource_runtime as rt
rt.activate_protected_fixture_observer()
m=runpy.run_path(str(g/'resource-telemetry'));t=rt.SOURCE_DELIVERY
deadline=time.monotonic()+4
try:
 rt.observation_alarm_owner()
 with rt.observation_gate() as gate:
  with rt.observation_budget(deadline):
   if getattr(t,'history_runtime',None) is not None:captured=t.capture_telemetry(gate,deadline,m['inventory'],now=now)
   else:captured=t.capture_telemetry(gate,deadline,m['inventory'])
 _,host,jobs,samples=m['prepare'](captured,{},(0,0,0,0,0,0),now,rt.S)
 # Check each collection time before normalizing it. Keep native birth,
 # enqueue, start, end, results, metrics and queue counts in the comparison.
 assert host[0]==now and all(j[-1]==now for j in jobs) and all(s[0]==now for s in samples)
 comparable=[host[1:],[j[:-1] for j in jobs],[s[1:] for s in samples]]
 print(json.dumps({'count':len(jobs),'samples':len(samples),'digest':hashlib.sha256(json.dumps(comparable,sort_keys=True,separators=(',',':')).encode()).hexdigest()}))
except Exception:
 print('HOLD',file=sys.stderr);raise SystemExit(75) from None
"""
        result=subprocess.run([PY,"-I","-B","-c",code,str(generation),str(self.normal),str(logical_now)],
            env=self.runtime,cwd=self.root,stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
        self.absent(result.stdout+result.stderr)
        if expected_hold:
            need(result.returncode==75 and not result.stdout and result.stderr==b"HOLD\n");return None
        need(result.returncode==0 and not result.stderr)
        return json.loads(result.stdout)

    @contextlib.contextmanager
    def old_fixture_stage(self,name,prior_rows):
        self.stage=name
        if not hasattr(self,'old_fixture_progress'):self.old_fixture_progress=[]
        progress={"stage":name,"prior_rows":prior_rows,"wall_seconds":None,"completed":False}
        self.old_fixture_progress.append(progress)
        started=time.monotonic()
        try:
            yield progress
            progress["completed"]=True
        finally:
            progress["wall_seconds"]=finite_wall(time.monotonic()-started)

    def old_history_inventory(self,old,count,*,logical=False):
        # Genuine prior-package controls. The old fixed-maintenance positive
        # is a small control before the large seed; the high-N old park and
        # telemetry/probe gates stay after it. No synthetic native row,
        # changed seed command, per-row deadline, receipt, provider or clock.
        seed_setup_timeout=old_seed_setup_timeout(count,logical=logical)
        for mode in ("terminal","parked","revoke-old"):(self.root/("work-"+mode)).mkdir(mode=0o700)
        self.old_fixture_progress=[]
        with self.old_fixture_stage("old-keyed-terminal-control",0):
            need(not self.rows())
            terminal=self.direct("history-terminal","terminal");self.tick();self.terminal(terminal,"terminal")
            terminal_rows=self.rows()
            need(set(terminal_rows)=={terminal} and terminal_rows[terminal]["status"]["Done"]["result"]=="Success")
        with self.old_fixture_stage("old-fixed-maintenance-small-control",1):
            (self.root/"maintenance-fixture").write_bytes(b"isolated\n")
            policy_root=self.state/"resource-maintenance-v1";policy_root.mkdir(mode=0o700)
            policy=maintenance_fixture["DUMMY"];self.put(policy_root/"policy.py",policy)
            pin=json.loads((self.state/"resource-protected-delivery-v1.json").read_bytes())
            self.put(policy_root/"policy.json",{"schema":1,"deployment":pin["deployment"],"queue_config":pin["queue_config"],
                "manager_config":pin["manager_config"],"policy_sha256":hashlib.sha256(policy).hexdigest()})
            self.canaries=(*self.canaries,b"synthetic-maintenance-output-canary")
            old_maintenance=self.maintenance()
            controls=self.rows()
            marker=self.state/"dummy-maintenance-runs"
            policy_files={p:p.read_bytes() for p in (policy_root/"policy.py",policy_root/"policy.json")}
            need(old_maintenance!=terminal and set(controls)=={terminal,old_maintenance}
                 and controls[terminal]==terminal_rows[terminal]
                 and controls[old_maintenance]["status"]["Done"]["result"]=="Success"
                 and controls[old_maintenance]["label"]=="local-disk-maintenance"
                 and marker.read_bytes()==b"run\n")
        with self.old_fixture_stage("old-native-genuine-started-scale",2) as stage:
            stage["setup_timeout_seconds"]=seed_setup_timeout
            stage["seed_status_poll_seconds"]=OLD_SEED_POLL_SECONDS
            result=subprocess.run([PY,"-I","-B",str(HERE),"--seed",str(self.root),str(old),str(count-4)],
                env=self.runtime,cwd=self.root,capture_output=True,stdin=subprocess.DEVNULL,timeout=seed_setup_timeout)
            self.absent(result.stdout+result.stderr);need(result.returncode==0 and not result.stderr)
            seeded=json.loads(result.stdout);need(seeded["seeded"]==count-4 and seeded["started"]==count-6
                 and seeded["dependency_failed"]==2)
            after_seed=self.rows()
            seeded_rows=[row for ident,row in after_seed.items() if ident not in controls]
            need(len(after_seed)==count-2 and len(seeded_rows)==count-4
                 and all(after_seed[i]==r for i,r in controls.items())
                 and all("Done" in row["status"] for row in seeded_rows)
                 and sum(row["status"]["Done"]["result"]=="DependencyFailed" for row in seeded_rows)==2
                 and sum(row["status"]["Done"]["result"]=={"Failed":1} for row in seeded_rows)==1
                 and marker.read_bytes()==b"run\n" and all(p.read_bytes()==v for p,v in policy_files.items()))
            stage["seeded"]=seeded["seeded"];stage["started_native"]=seeded["started"]
        # These are deliberately still high-N old intakes. Any timeout here
        # means old compatibility prerequisites not proven, not new .6 failure.
        with self.old_fixture_stage("old-high-history-keyed-park",count-2):
            parked=self.direct("history-parked","parked")
            parked_rows=self.rows()
            need(parked not in after_seed and set(parked_rows)==set(after_seed)|{parked}
                 and parked_rows[parked]["status"]=={"Stashed":{"enqueue_at":None}}
                 and all(parked_rows[i]==r for i,r in after_seed.items()))
        with self.old_fixture_stage("old-high-history-keyed-revoke-control",count-1):
            revoke_old=self.direct("history-revoke-old","revoke-old")
            old_rows=self.rows()
            need(revoke_old not in parked_rows and set(old_rows)==set(parked_rows)|{revoke_old}
                 and len(old_rows)==count and all(old_rows[i]==r for i,r in parked_rows.items())
                 and old_rows[revoke_old]["status"]=={"Stashed":{"enqueue_at":None}}
                 and sorted(old_rows,key=int)[-2:]==[parked,revoke_old]
                 and old_rows[old_maintenance]==controls[old_maintenance]
                 and marker.read_bytes()==b"run\n" and all(p.read_bytes()==v for p,v in policy_files.items()))
        return terminal,old_maintenance,parked,revoke_old,old_rows,seeded

    def scenario_history(self,a,count,*,logical=True):
        sys.path.insert(0,str(REPO))
        import resource_compatible_upgrade as update
        import resource_migration_route as route
        import resource_legacy_routing as legacy
        import resource_config as cfg
        import install
        self.normal.mkdir(mode=0o700);(self.root/"producer-tmp").mkdir(mode=0o700)
        self.normal.chmod(0o755)
        self.stage="old-install"
        self.run([PY,"-B",str(REPO/"install.py"),"install","--target",str(self.manager),"--artifact",a.old_artifact,
                  "--artifact-sha256",a.old_sha256,"--revision",a.old_revision,"--confirm-offline"],
                 env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        old=(self.manager/".local/bin").resolve();setup=str(old/"resource-protected-setup")
        self.run([setup,"prepare","--confirm-private"]);self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.run([setup,"activate","--confirm-private","--client",self.client,"--daemon-pid",str(self.child.pid),"--enable-dispatch"])
        terminal,old_maintenance,parked,revoke_old,old_rows,seeded=self.old_history_inventory(old,count,logical=logical)
        def original_history():
            return {str(p.relative_to(self.q)):update.sha(p.read_bytes()) for folder in ("envelopes","diagnostics")
                    for p in (self.q/folder).iterdir() if p.is_file()}
        original_files=original_history()
        old_daemon=self.child.pid
        # Exact original immutable source bytes and native rows remain.
        stable={p:update.sha(p.read_bytes()) for p in (self.state/"resource-protected-delivery-v1.json",
                self.state/"resource-registration-index.json",self.q/"custody/keys-v1.json",self.q/"queue.yml",
                self.manager/".config/pueue-admission/config.json")}
        local=self.normal/".local";state=local/"state";state.mkdir(parents=True,mode=0o700);local.chmod(0o700)
        (state/"resource-parked").mkdir(mode=0o700)
        self.put(state/"resource-registration-index.json",{});self.put(state/"resource-park-dispatch-frozen",b"frozen\n")
        root=local/route.ROOT_NAME;root.mkdir(mode=0o700);lock=root/"handoff.lock";self.put(lock,b"")
        view=legacy.build_view(legacy.read_registry(state),());need(view.drained)
        self.put(root/"legacy-native.json",[])
        selection={"schema":1,"state":"PROTECTED_ACTIVE","lock":[lock.stat().st_dev,lock.stat().st_ino],
            "manager_home":str(self.manager),"generation":old.name,"revision":a.old_revision,"artifact_sha256":a.old_sha256,
            "manager_config":cfg.load_config(self.manager).identity_digest,
            "activation_digest":update.sha((self.state/"resource-protected-delivery-v1.json").read_bytes()),
            "legacy_digest":view.digest,"quarantine_digest":None,"legacy_fenced":True}
        selector=root/"selector.json";self.put(selector,selection)
        shims=local/"fixed-shims";shims.mkdir(mode=0o700);bindir=local/"bin";bindir.mkdir(mode=0o700)
        shim_pins={}
        for name,role in update.SHIMS.items():
            path=shims/name;self.put(path,update.shim_bytes(old,role),0o700);(bindir/name).symlink_to(path)
            shim_pins[name]={"sha256":update.sha(path.read_bytes()),"mode":0o700}
        launch=self.normal/"Library/LaunchAgents";launch.mkdir(parents=True,mode=0o700);timer_pins={}
        for role,(args,interval) in update.TIMERS.items():
            label="fixture.protected."+role;p=launch/(label+".plist")
            self.put(p,plistlib.dumps({"Label":label,"ProgramArguments":[str(old/"resource-migration-route"),*args],
                                      "StartInterval":interval,"RunAtLoad":True}))
            timer_pins[role]={"label":label,"sha256":update.sha(p.read_bytes())}
        plan={"schema":2,"old_generation":old.name,"old_revision":a.old_revision,"old_artifact_sha256":a.old_sha256,
             "new_revision":a.revision,"new_artifact_sha256":a.sha256,"selector_sha256":update.sha(selector.read_bytes()),
             "manager_home":str(self.manager),"manager_config":selection["manager_config"],
             "activation_digest":selection["activation_digest"],"legacy_digest":view.digest,"shim_dir":str(shims),
             "shims":shim_pins,"timers":timer_pins,"pending":None,
             "history_migration":{"kind":"authenticated-history-index-v1","source_version":"0.1.5","target_version":"0.1.6"}}
        planpath=self.root/"history-plan.json";self.put(planpath,plan);digest=update.sha(planpath.read_bytes())
        loaded=False;fixture_now=time.time()+(15*86400 if logical else 0)
        with self.old_fixture_stage("old-full-history-telemetry",count):
            before_telemetry=self.telemetry(fixture_now)
        def actors(login,p,generation,active):need(login==self.normal and p==plan and active==loaded)
        self.stage="history-closed-switch"
        with patch.object(route,"login_home",return_value=self.normal),patch.object(Path,"home",return_value=self.normal), \
             patch.object(update,"actor_state",side_effect=actors),aged_upgrade_clock(update,root,fixture_now if logical else None):
            install.manage("upgrade-protected-compatible",self.manager,artifact=Path(a.artifact),
                artifact_sha256=a.sha256,revision=a.revision,compatible_plan=planpath,compatible_plan_sha=digest,compatible_phase="switch")
            need(json.loads(selector.read_bytes())["state"]=="CLOSED" and route.main(["status","--json"],account=lambda:self.normal)==75)
            progress=json.loads((root/update.PROGRESS).read_bytes());proof=progress["history"]["parity"]
            inbound={str(dep) for row in old_rows.values() for dep in row["dependencies"]}
            no_start={i for i,row in old_rows.items() if row["status"].get("Done",{}).get("result")=="DependencyFailed"}
            failed_sources={i for i,row in old_rows.items() if row["status"].get("Done",{}).get("result")=={"Failed":1}}
            need(len(no_start)==2 and len(failed_sources)==1)
            expected_hot={parked,revoke_old,*no_start,*(failed_sources&inbound)}
            expected_cold=count-1-len(expected_hot) if logical else 0 # raw maintenance remains HOT, not a protected pair
            need(proof["native_count"]==count and proof["cold_count"]==expected_cold
                 and proof["hot_count"]==(len(expected_hot) if logical else count-1))
            preflight=progress["history_plan"]
            need(preflight["hot"]==proof["hot_count"] and preflight["archive"]==proof["cold_count"]
                 and (not logical or preflight["cutoff"]==int(fixture_now)))
            loaded=True
            install.manage("upgrade-protected-compatible",self.manager,compatible_plan=planpath,compatible_plan_sha=digest,
                           compatible_phase="finalize")
        need(json.loads(selector.read_bytes())["schema"]==2 and json.loads(selector.read_bytes())["state"]=="PROTECTED_ACTIVE"
             and self.rows()==old_rows and self.child.pid==old_daemon and all(update.sha(p.read_bytes())==v for p,v in stable.items()))
        # The current run must observe after the projection watermark.
        # Only the aged fixture shares a fixed logical migration clock.
        self.stage="history-telemetry-parity"
        observed_at=fixture_now if logical else time.time()
        need(observed_at>=preflight["cutoff"] and self.telemetry(observed_at)==before_telemetry)
        if logical:need(self.telemetry(time.time(),expected_hold=True) is None)
        self.stage="history-cold-receipt-and-no-replay"
        cold=self.receipt(terminal)
        need(cold["pueue_state"]=="Done" and cold["payload_exit_code"]==0 and cold["cleanup_fence"]=="NO_FENCE_OBSERVED")
        if logical:
            out,err,_=self.submit("history-terminal","terminal",expect=75)
            need(not out and b"ARCHIVED" in err and self.rows()==old_rows)
        else:need(self.submit("history-terminal","terminal")[0]==terminal and self.rows()==old_rows)
        self.stage="history-fixed-maintenance-after"
        maintenance_new=self.maintenance()
        need(maintenance_new not in old_rows and (self.state/"dummy-maintenance-runs").read_bytes()==b"run\nrun\n"
             and self.rows()[old_maintenance]==old_rows[old_maintenance] and self.child.pid==old_daemon)
        self.stage="history-revoke-migrated-old"
        self.local("resource_park.py",["revoke",revoke_old])
        shadow=self.q/"history-v6";registry=shadow/"hot-registry"
        revoked=json.loads((registry/(revoke_old+".json")).read_bytes())
        need(revoked["phase"]=="revoked" and revoked["authorized"] is False
             and json.loads((self.state/"resource-parked"/(revoke_old+".json")).read_text())["phase"]=="parked")
        self.stage="history-fresh-intake"
        # Old parked tail remains exact; new protected writes are rooted;
        # dispatch/payload acceptance uses actual installed worker process.
        need(self.tick_history()=="DISPATCH "+parked);self.terminal(parked,"parked")
        need(self.rows()[revoke_old]["status"]=={"Stashed":{"enqueue_at":None}})
        before=self.rows();fresh,_,seconds=self.submit("history-fresh","fresh")
        need(seconds<15 and set(self.rows())==set(before)|{fresh}
             and self.submit("history-fresh","fresh")[0]==fresh)
        need(self.tick_history()=="DISPATCH "+fresh);self.terminal(fresh,"fresh")
        need(self.receipt(fresh)["payload_exit_code"]==0 and self.submit("history-fresh","fresh")[0]==fresh)
        batch,_=self.local("resource-status",["--json","--tasks",terminal,fresh])
        receipts=json.loads(batch)["payload_observations"]
        need([r["task_id"] for r in receipts]==[terminal,fresh]
             and all(r["pueue_state"]=="Done" and r["payload_exit_code"]==0 and r["cleanup_fence"]=="NO_FENCE_OBSERVED" for r in receipts))
        token=json.loads((registry/(fresh+".json")).read_bytes())["token"]
        need(all((shadow/"hot-envelopes"/(token+ext)).is_file() for ext in (".invoked",".attempt-observed",".entered",".claimed"))
             and original_history()==original_files)
        self.stage="history-revoke-fresh"
        revoke_new=self.submit("history-revoke-new","revoke-new")[0]
        self.local("resource_park.py",["revoke",revoke_new])
        revoked_new=json.loads((registry/(revoke_new+".json")).read_bytes())
        need(revoked_new["phase"]=="revoked" and revoked_new["authorized"] is False and not self.tick_history()
             and self.rows()[revoke_new]["status"]=={"Stashed":{"enqueue_at":None}})
        self.stage="history-post-bind-recovery"
        before=self.rows();self.submit("history-post","post",expect=75,fault="post-bind")
        added=set(self.rows())-set(before);need(len(added)==1);post=next(iter(added))
        out,_=self.local("resource_park.py",["reconcile-registration","history-post"])
        need(out.strip().decode()==post and self.tick_history()=="DISPATCH "+post);self.terminal(post,"post")
        need(self.receipt(post)["payload_exit_code"]==0)
        self.stage="history-committed-journal-fence"
        before_commit=self.rows();self.submit("history-commit","commit",expect=75,fault="after-commit")
        committed_rows=self.rows();new_ids=set(committed_rows)-set(before_commit);need(len(new_ids)==1)
        committed=next(iter(new_ids));need((registry/(committed+".json")).is_file())
        journal=self.state/"resource-park-registration.json";need(journal.is_file())
        self.submit("history-commit","commit",expect=75)
        self.submit("history-fresh","fresh",expect=75)
        self.submit("history-rejected","rejected",expect=75)
        need(self.rows()==committed_rows and journal.is_file())
        out,_=self.local("resource_park.py",["reconcile-registration","history-commit"])
        need(out.strip().decode()==committed and not journal.exists() and self.tick_history()=="DISPATCH "+committed)
        self.terminal(committed,"commit");need(self.submit("history-commit","commit")[0]==committed)
        route_matrix={}
        if not logical and count>=103:
            self.stage="history-current-all-hot-route-matrix"
            route_matrix=self.current_route_matrix()
            if a.extended:
                self.current_route_matrix(extended=True)
                self.extended_rejections()
                self.extended_cloudref()
                self.extended_crossclass()
        observation_extension={}
        if a.extended:
            observation_extension=self.extended_observations(logical=logical,terminal=terminal,fresh=fresh,post=post,
                committed=committed,revoked=revoke_old,old_rows=old_rows,old_maintenance=old_maintenance)
        repeated=None
        if not logical and getattr(a,"repeat_headroom",None) is not None:
            repeated=self.repeat_headroom(a.repeat_headroom)
        before=self.rows()
        if logical:
            self.stage="history-pre-bind-hold"
            self.submit("history-pre","pre",expect=75,fault="pre-bind")
            after=self.rows();need(len(set(after)-set(before))==1)
            self.submit("history-pre","pre",expect=75);self.submit("history-blocked","blocked",expect=75)
        else:
            self.stage="history-raw-maintenance-lost-response"
            self.maintenance("lost-response",expected=75)
            after=self.rows();need(len(set(after)-set(before))==1)
            self.maintenance("normal",expected=75);self.submit("history-blocked","blocked",expect=75)
        need(self.rows()==after and self.child.pid==old_daemon and original_history()==original_files
             and all(update.sha(p.read_bytes())==v for p,v in stable.items()))
        self.stage="history-final-daemon-stop";self.stop()
        self.stage="history-final-privacy-scan";self.scan()
        return {"native_rows":count,"cold_rows":proof["cold_count"],"started_native_seed":seeded["started"],
                "fresh_intake_seconds":seconds,"same_daemon":True,"terminal_receipt_no_replay":True,
                "post_bind_recovered_same_id":True,"pre_bind_held_no_duplicate":logical,
                "maintenance_before_after":True,"raw_lost_response_hold":not logical,"telemetry_parity":True,
                "old_and_fresh_shadow_revocation":True,"old_envelope_diagnostic_bytes_unchanged":True,
                "committed_journal_blocks_all_keyed_until_reconcile":True,
                "clock_fixture_only":logical,"current_time_all_hot":not logical,"current_route_matrix":route_matrix,
                "old_fixture_progress":self.old_fixture_progress,
                **({'extended_observations':observation_extension} if a.extended else {}),
                **({"repeat_headroom":repeated} if repeated is not None else {})}


def history_args(argv=None):
    p=argparse.ArgumentParser()
    for name in ("pueue","pueued","old-artifact","old-sha256","old-revision","artifact","sha256","revision"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--rows",type=int,choices=(103,200),default=103)
    p.add_argument("--current-rows",type=int,choices=(7,103,128,200),default=7)
    p.add_argument("--only",choices=("both","current","aged"),default="both",
                   help="Run selected isolated fixture phase; default preserves both.")
    p.add_argument("--extended",action="store_true",help="Additional explicit normal/abnormal route coverage after the baseline gate.")
    p.add_argument("--repeat-headroom",type=int,choices=(3,4,5),
                   help="Additional alternating deploy/unit trials per route; valid with explicit current N103/N128/N200 only.")
    a=p.parse_args(argv)
    if a.current_rows==128 and a.only!="current":p.error("current N128 requires explicit --only current")
    if a.extended and a.only!="aged" and a.current_rows<103:p.error("extended current requires at least 103 rows")
    if a.repeat_headroom is not None and (a.only!="current" or a.current_rows<103):
        p.error("repeat headroom requires --only current and --current-rows 103, 128 or 200")
    return a


def main():
    os.umask(0o077);a=history_args();proof=[]
    scenarios=((a.current_rows,False),(a.rows,True))
    if a.only=="current":scenarios=scenarios[:1]
    elif a.only=="aged":scenarios=scenarios[1:]
    for count,logical in scenarios:
        with tempfile.TemporaryDirectory(prefix="pahome-",dir="/tmp") as name:
            f=HistoryFixture(Path(name).resolve(),str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
            try:proof.append(f.scenario_history(a,count,logical=logical))
            except BaseException as exc:
                import traceback
                print(json.dumps({"stage":f.stage,"failure_type":type(exc).__name__,
                    "completed_current_routes":getattr(f,"current_route_results",{}),
                    "completed_headroom_repeats":getattr(f,"headroom_repeat_results",[]),
                    "last_route_wall":getattr(f,"last_route_wall",None),
                    "last_tick_wall":getattr(f,"last_tick_wall",None),
                    "old_fixture_progress":getattr(f,"old_fixture_progress",[]),
                    "frames":[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(exc.__traceback__)]}),flush=True)
                raise SystemExit(1) from None
            finally:
                if f.child is not None:
                    if f.child.poll() is None:f.child.terminate()
                    f.child.wait(timeout=8)
    print(json.dumps({"actual_history_upgrade":proof},sort_keys=True))


if __name__=="__main__":
    if sys.argv[1:2]==["--seed"]:
        try:seed(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]))
        except BaseException as exc:
            import traceback
            print(json.dumps({"failure_type":type(exc).__name__,"frames":[(Path(x.filename).name,x.lineno)
                         for x in traceback.extract_tb(exc.__traceback__)]}),flush=True)
            raise SystemExit(1) from None
    else:main()
