#!/usr/bin/env python3
"""Owner-private fresh native performance dataset. No production queue access."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import shlex
import stat
import statistics
import subprocess
import sys
import tempfile
import time

HERE=Path(__file__).resolve();REPO=HERE.parents[1]
base=runpy.run_path(str(HERE.with_name("native-pueue-payload-home.py")))
Fixture=base["Fixture"];need=base["need"];PY=sys.executable
PROTECTED_INTAKE_BUDGET_SECONDS=20
INTAKE_PERFORMANCE_TARGET_SECONDS=15
INTAKE_OBSERVATION_SECONDS=30
DISPATCH_DEADLINE_SECONDS=8
START_PROBE="""import time
started = time.monotonic_ns()
with open("executions", "ab") as marker:
    marker.write(b"run\\n")
with open("start-ns", "x") as stamp:
    stamp.write(str(started))
"""


def probe_latency(stamp, submit, dispatch, observed):
    # Same host and boot. A payload can start before the tick returns.
    need(re.fullmatch(rb"[0-9]{1,20}",stamp) is not None)
    started=int(stamp)/1_000_000_000
    need(0 <= submit <= dispatch <= started <= observed)
    return {"submit_to_probe_seconds":round(started-submit,6),
            "submit_to_tick_seconds":round(dispatch-submit,6),
            "tick_to_probe_seconds":round(started-dispatch,6)}


def numeric_ack(out,err):
    need(not err and re.fullmatch(rb"(0|[1-9][0-9]*)\n",out) is not None)
    return out[:-1].decode("ascii")


PROFILE_STAGES=("intake-start","reserved-pressure","submission-gate","preparation-deadline","initial-snapshot","context","precommit-budget","registration-journal","pre-add-snapshot",
                "reservation","native-add","native-bind","post-bind-snapshot","registry-commit",
                "index-commit","commit-confirmation","journal-retire")
PROFILE_OPERATIONS=("activation_wait","activation_hold","submission_wait","submission_hold","producer_budget","unfinished_direct","release","native","verify_hot","hot_pairs","_partition")
PROFILE_TAG=b"R6_PROFILE "
maintenance_fixture=runpy.run_path(str(HERE.with_name("native-pueue-fixed-maintenance.py")))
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
    # Use unrounded monotonic duration for hard deadlines. Round only for proof output.
    need(deadline in (DISPATCH_DEADLINE_SECONDS,INTAKE_OBSERVATION_SECONDS) and type(value) in (int, float) and 0 <= value < deadline and math.isfinite(value))
    return float(value)


def timing_headroom(values, *, dispatch=False):
    """Bounded, exact threshold decisions before display rounding."""
    need(type(values) in (tuple, list) and 1 <= len(values) <= 5)
    deadline, median_target, max_target = (DISPATCH_DEADLINE_SECONDS, 4, 6) if dispatch else (INTAKE_OBSERVATION_SECONDS, 10, 12)
    samples = [elapsed_seconds(v, deadline) for v in values]
    median, maximum = statistics.median(samples), max(samples)
    return {"samples": len(samples), "median_seconds": round(median, 6),
            "max_seconds": round(maximum, 6), "hard_deadline_seconds": deadline,
            "hard_deadline_met": True, "median_target_seconds": median_target,
            "max_target_seconds": max_target, "median_target_met": median <= median_target,
            "max_target_met": maximum <= max_target,
            "headroom_target_met": median <= median_target and maximum <= max_target,
            **({} if dispatch else {"preferred_median_8_seconds_met": median <= 8,
                                    "protected_producer_budget_seconds": PROTECTED_INTAKE_BUDGET_SECONDS,
                                    "outer_observation_seconds": INTAKE_OBSERVATION_SECONDS,
                                    "performance_target_seconds": INTAKE_PERFORMANCE_TARGET_SECONDS,
                                    "performance_target_met": maximum < INTAKE_PERFORMANCE_TARGET_SECONDS})}


def route_timing(intake, dispatcher, *, keyed):
    need(type(keyed) is bool and (dispatcher is not None) == keyed)
    intake = elapsed_seconds(intake, INTAKE_OBSERVATION_SECONDS)
    dispatch = None if dispatcher is None else elapsed_seconds(dispatcher, DISPATCH_DEADLINE_SECONDS)
    return {"intake": timing_headroom([intake]),
            "dispatcher": timing_headroom([dispatch], dispatch=True) if keyed else None,
            "scope": "installed_manager_cli_wall", "single_trial_only": True}


def take_profile(stderr):
    # Permit one bounded fixed-shape footer only. Never include arbitrary
    # stderr, paths, argv, keys, run IDs or exception messages in proof output.
    prefix, marker, tail = stderr.rpartition(PROFILE_TAG)
    need(marker==PROFILE_TAG and PROFILE_TAG not in prefix and len(tail)<=2048 and tail.endswith(b"\n") and b"\n" not in tail[:-1])
    parsed=json.loads(tail)
    need(type(parsed) is dict and set(parsed)=={"stages","operations"})
    for section,names in (("stages",PROFILE_STAGES),("operations",PROFILE_OPERATIONS)):
        rows=parsed[section]
        need(type(rows) is dict and rows.keys()<=set(names))
        for count, seconds in rows.values():
            need(type(count) is int and 1<=count<=10000 and finite_wall(seconds) is not None)
    need("intake-start" in parsed["stages"])
    return parsed,prefix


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

class HistoryFixture(Fixture):
    def local(self,program,args,*,cwd=None,expected=0,profile=False,traced=False):
        need(program in ("resource-submit","resource_park.py","resource-status","resource-guard","resource-history-maintenance"))
        # The test subprocess has a separate observation ceiling, not a
        # product retry window. Timeout is failure and must not replay intake.
        timeout=INTAKE_OBSERVATION_SECONDS if program=="resource-submit" else 60
        need(not profile or program=="resource-submit")
        need(not traced or (args==["service-tick"] and program=="resource_park.py" and self.profile_stages))
        entry=PHASE_ENTRY if traced else PROFILE_ENTRY if profile else ENTRY
        result=subprocess.run([PY,"-I","-B","-c",entry,str((self.manager/".local/bin").resolve()),str(self.normal),program,*args],
            env=self.runtime,cwd=cwd or self.root,stdin=subprocess.DEVNULL,capture_output=True,timeout=timeout)
        self.absent(result.stdout+result.stderr)
        stderr=result.stderr
        if traced:
            stderr,marker,raw=stderr.rpartition(b"SERVICE_PROFILE ")
            need(marker and len(raw)<2048)
            values=json.loads(raw)
            need(set(values)=={"controller_wait","selection","registration","dispatch","release","enqueue"}
                 and all(finite_wall(s) is not None for s in values.values()))
            self.service_profile=values
        if profile and PROFILE_TAG in stderr:
            self.last_route_wall["intake_profile"],stderr=take_profile(stderr)
        need(result.returncode==expected)
        if profile:need(self.last_route_wall.get("intake_profile",{}).get("operations",{})
                        .get("producer_budget",[0])[0]==1)
        return result.stdout,stderr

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

    def run_current_route(self,route,group,mode,*,expected_prior=None,baseline=False):
        # One immutable synthetic payload and actual protected manager CLI.
        # Default route matrix retains the original commands/workdirs/order.
        kind=route.removeprefix('direct-')
        keyed=not route.startswith('direct-') and route!='deploy'
        mode=getattr(self,'round_prefix','')+mode
        work=self.root/('work-'+mode);work.mkdir(mode=0o700)
        args=[kind,'--label','compatible-fixture']
        if keyed:args+=['--request-id',mode]
        if baseline:
            need(route=="unit" and expected_prior==0)
            args+=["--",PY,"-I","-B","-c",START_PROBE]
        else:
            args+=['--','/bin/sh','-c',"printf 'run\\n' >> executions"]
        before=self.rows()
        if expected_prior is not None:
            need(len(before)==expected_prior and all(
                'Done' in r['status'] or r['status']=={'Stashed':{'enqueue_at':None}}
                for r in before.values()))
        self.last_route_wall={"route":route,"prior_rows":len(before),"intake_seconds":None,"dispatch_seconds":None}
        start=time.monotonic()
        try:
            options={"profile":True} if getattr(self,"profile_stages",False) else {}
            out,err=self.local('resource-submit',args,cwd=work,**options)
        finally:
            # A child rc/HOLD/timeout is not a completed sample, but its
            # real outer elapsed time is useful for diagnosing the gate.
            raw=time.monotonic()-start
            self.last_route_wall["intake_seconds"]=finite_wall(raw)
        intake=elapsed_seconds(raw,INTAKE_OBSERVATION_SECONDS)
        seconds=round(intake,3);ident=numeric_ack(out,err)
        need(set(self.rows())==set(before)|{ident})
        dispatcher=None
        metrics={}
        if keyed:
            stashed=self.rows()
            need(stashed[ident]['status']=={'Stashed':{'enqueue_at':None}})
            if baseline:
                # Keep duplicate lookup outside the submit-to-start interval.
                tick_start=time.monotonic()
            else:
                need(numeric_ack(*self.local('resource-submit',args,cwd=work))==ident
                     and self.rows()==stashed and not (work/'executions').exists())
            try:
                need(self.tick_history()=='DISPATCH '+ident)
            finally:
                self.last_route_wall["dispatch_seconds"]=getattr(self,"last_tick_wall",None)
            dispatcher=self.last_tick_seconds
        row=self.terminal(ident,mode)
        if baseline:
            metrics=probe_latency((work/"start-ns").read_bytes(),start,tick_start,time.monotonic())
        need(row['group']==group)
        receipt=self.receipt(ident)
        need(receipt['pueue_state']=='Done' and receipt['payload_exit_code']==0
             and receipt['cleanup_fence']=='NO_FENCE_OBSERVED')
        after=self.rows()
        need(all(after[i]==r for i,r in before.items()))
        if keyed:
            need(numeric_ack(*self.local('resource-submit',args,cwd=work))==ident and self.rows()==after)
        if baseline:
            need(receipt["task_id"]==ident)
            for key,expected,field in (
                (mode,{"lookup":"MATCH","payload_observation":receipt},"match_seconds"),
                (mode+"-missing",{"lookup":"NOT_FOUND"},"miss_seconds"),
            ):
                lookup_start=time.monotonic()
                out,err=self.local("resource-status",["--json","--request-id",key])
                metrics[field]=round(time.monotonic()-lookup_start,6)
                need(not err and key.encode() not in out and json.loads(out)==expected
                     and self.rows()==after)
        need(set(after)==set(before)|{ident} and (work/'executions').read_bytes()==b'run\n')
        return ({"prior_rows":len(before),"seconds":seconds,"group":group,"keyed":keyed,**metrics,
                 "dispatch_seconds":None if dispatcher is None else round(dispatcher,6),
                 "headroom":route_timing(intake,dispatcher,keyed=keyed),
                 **({"intake_profile":self.last_route_wall["intake_profile"]}
                    if "intake_profile" in self.last_route_wall else {})},intake,dispatcher)

    def trial(self,route,ordinal,rows,operation):
        path=getattr(self,"trial_path",None)
        if path is None:return operation()
        fields=dict(route=route,ordinal=ordinal,prior_rows=rows)
        append_event(path,dict(fields,outcome="STARTED"))
        try:
            result=operation()
        except Exception:
            append_event(path,dict(fields,outcome="FAILED_EFFECT_UNKNOWN"))
            raise
        proof=result if route=="durable" else result[0]
        append_event(path,dict(fields,outcome="VERIFIED",measurements=proof))
        return result

    def repeat_headroom(self,count,*,small=False):
        # Optional extra actual jobs only: alternate direct deploy and keyed
        # unit with unique modes/keys. Never re-enqueue a direct response.
        self.stage='history-current-headroom-repeat-preflight'
        initial=len(self.rows())
        if small:
            need(initial==3 and count==3)
            expected=6
        else:expected=repeat_capacity(count,initial)
        results=[];self.headroom_repeat_results=results
        times={'deploy':[], 'unit':[]};dispatch=[]
        for i in range(1,count+1):
            for route,group in (('deploy','heavy'),('unit','unit')):
                self.stage='history-current-headroom-repeat-'+route
                out,err=self.local('resource-guard',['check'])
                host=guard_sample(out,err)
                mode='headroom-repeat-'+route+'-'+str(i)
                prior=initial+len(results)
                proof,intake,tick=self.trial(route,i,prior,lambda:
                    self.run_current_route(route,group,mode,expected_prior=prior))
                times[route].append(intake)
                if tick is not None:dispatch.append(tick)
                results.append({"route":route,"repetition":i,"guard":host,**proof})
        need(len(results)==expected and len(dispatch)==count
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

    def prepare(self,a):
        (self.root/"fixture").write_bytes(b"payload-home-fixture\n")
        self.normal.mkdir(mode=0o700);(self.root/"producer-tmp").mkdir(mode=0o700)
        self.run([PY,"-B",str(REPO/"install.py"),"initialize","--target",str(self.manager),
                  "--confirm-instance",str(self.manager),"--artifact",a.artifact,
                  "--artifact-sha256",a.sha256,"--revision",a.revision,"--confirm-offline"],
                 env={"PATH":"/usr/bin:/bin","LC_ALL":"C"})
        self.run([str(self.manager/".local/bin/resource-protected-setup"),"prepare","--confirm-private"])
        self.start()
        for group,cap in (("unit",4),("cloud-review",4),("build",2),("heavy",1),("opportunistic",1)):
            self.cli("group","add",group,"--parallel",str(cap))
        self.cli("parallel","1")
        self.installed("activate","--confirm-private","--client",self.client,"--daemon-pid",
                       str(self.child.pid),"--enable-dispatch")

    def populate(self,count,*,start=0,helpers=False):
        # Use the ordinary private CLI. Every successful seed has a real
        # started worker, exit receipt and unique marker, no imported rows.
        for n in range(start,start+count):
            mode="seed-"+str(n)
            work=self.root/("work-"+mode);work.mkdir(mode=0o700)
            prefix=[]
            if helpers and n in (0,1):
                marker=str(self.manager/".local/bin/resource-owned-helper")
                prefix=([marker,"--helper","/bin/sleep","25","--"] if n==0 else
                        [marker,"--cooperative-helper",PY,"-I","-B","-c",COOPERATIVE,"--"])
            out,err=self.local("resource-submit",["unit","--label","performance-seed",
                 "--disk-mib","128","--min-free-gib","10","--",*prefix,"/bin/sh","-c","printf 'run\\n' >> executions"],cwd=work)
            ident=out.strip().decode()
            need(not err and ident.isdigit())
            self.terminal(ident,mode)
            if (n+1)%16==0:print(json.dumps({"completed":n+1}),flush=True)

    def measure_durable(self,count):
        self.stage="durable-scale"
        key=self.round_prefix+"deferred"
        work=self.root/("work-"+key)
        work.mkdir(mode=0o700)
        before=self.rows()
        need(len(before)==count)
        self.last_route_wall={}
        started=time.monotonic()
        out,err=self.local("resource-submit",["unit","--ack","durable-v1","--request-id",key,
            "--label","compatible-fixture","--",PY,"-I","-B","-c",START_PROBE],cwd=work,profile=self.profile_stages)
        accepted=elapsed_seconds(time.monotonic()-started,INTAKE_OBSERVATION_SECONDS)
        need(not err and json.loads(out)=={"schema":1,"state":"PENDING"} and self.rows()==before)
        start=time.monotonic()
        out,err=self.local("resource_park.py",["service-tick"],traced=self.profile_stages)
        service=finite_wall(time.monotonic()-start)
        rows=self.rows()
        new=set(rows)-set(before)
        need(len(new)==1 and len(rows)==count+1 and not err)
        ident=new.pop()
        need(out.strip()==("DISPATCH "+ident).encode())
        self.terminal(ident,key)
        timing=probe_latency((work/"start-ns").read_bytes(),started,start,time.monotonic())
        after=self.rows()
        receipt=self.receipt(ident)
        need(receipt["payload_exit_code"]==0 and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED")
        latencies={}
        for lookup,status,metric in ((key,"MATCH","match_seconds"),(key+"-missing","NOT_FOUND","miss_seconds")):
            started=time.monotonic()
            out,err=self.local("resource-status",["--json","--durable-request",lookup])
            latencies[metric]=finite_wall(time.monotonic()-started)
            expected={"schema":1,"lookup":status}
            if status=="MATCH":expected["payload_observation"]=receipt
            need(not err and key.encode() not in out and json.loads(out)==expected
                 and latencies[metric] is not None and self.rows()==after)
        if self.profile_stages:
            timing.update(intake_profile=self.last_route_wall["intake_profile"],service_profile=self.service_profile)
        return {"scope":"durable_unit","accepted_seconds":accepted,
                "registration_and_dispatch_seconds":service,"executions":1,**timing,**latencies}

    def exercise_wake(self,mode):
        """Explicit opt-in, single disposable GUI agent on a synthetic login."""
        import plistlib
        self.stage="wake-declaration"
        raw,err=self.local("resource_park.py",["wake-plist"])
        agent=plistlib.loads(raw)
        python,flag,script,action=agent["ProgramArguments"]
        generation=(self.manager/".local/bin").resolve(strict=True)
        need(not err and flag=="-B" and Path(script)==generation/"resource_park.py"
             and action=="wake-tick" and agent["EnvironmentVariables"]["HOME"]==str(self.manager)
             and agent["WatchPaths"]==[str(self.state/"resource-intake-v2.bin")]
             and agent["ThrottleInterval"]==3 and agent["StartInterval"]==30)
        if mode=="timer":del agent["WatchPaths"]
        elif mode=="notification":del agent["StartInterval"]
        else:need(mode=="combined")
        label="com.pueue-admission.test."+os.urandom(16).hex()
        domain="gui/"+str(os.getuid())
        target=domain+"/"+label
        trace=self.root/"wake.log"
        exclusive_file(trace,b"")
        # Simulate only the login selector, as in local(). Keep actual
        # controller, gate, native transport, eligibility and worker checks.
        entry=ENTRY.replace("sys.argv[0]=",WAKE_TRACE+"sys.argv[0]=")
        agent.update(Label=label,StandardOutPath=str(trace),StandardErrorPath=str(trace),
            ProgramArguments=[python,"-I",flag,"-c",entry,str(generation),str(self.normal),Path(script).name,action])
        plist=self.root/"wake.plist"
        exclusive_file(plist,plistlib.dumps(agent))
        def ctl(*args):
            return subprocess.run(["/bin/launchctl",*args],stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15).returncode
        def wait_for(predicate,seconds=65):
            deadline=time.monotonic()+seconds
            while time.monotonic()<deadline:
                lines=trace.read_text().splitlines()
                if predicate(lines):return lines
                time.sleep(.25)
            raise RuntimeError("missing wake evidence")
        self.stage="wake-bootstrap"
        need(ctl("print",domain)==0 and ctl("print",target)!=0)
        key="wake-probe"
        work=self.root/("work-"+key)
        work.mkdir(mode=0o700)
        try:
            need(ctl("bootstrap",domain,str(plist))==0)
            self.stage="wake-idle"
            wait_for(lambda lines:"DISPATCH WAIT idle" in lines and any(x.startswith("EXIT ") for x in lines))
            need(not self.rows())
            self.stage="wake-accept"
            start=time.monotonic()
            out,err=self.local("resource-submit",["unit","--ack","durable-v1","--request-id",key,
                "--label","wake-fixture","--",PY,"-I","-B","-c",START_PROBE],cwd=work)
            ack=time.monotonic()
            need(not err and json.loads(out)=={"schema":1,"state":"PENDING"})
            self.stage="wake-observe"
            lines=wait_for(lambda lines:any(re.fullmatch(r"DISPATCH [0-9]+",x) for x in lines)
                           and lines[-1].startswith("EXIT "))
            rows=self.rows()
            need(len(rows)==1)
            ident=next(iter(rows))
            need(lines.count("DISPATCH "+ident)==1)
            self.terminal(ident,key)
            receipt=self.receipt(ident)
            need(receipt["payload_exit_code"]==0 and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED")
            dispatch=lines.index("DISPATCH "+ident)
            entry=max(i for i in range(dispatch) if lines[i].startswith("ENTER "))
            need(not any(x.startswith("EXIT ") for x in lines[entry:dispatch]))
            entered=float(lines[entry].split()[1])
            latency=probe_latency((work/"start-ns").read_bytes(),start,entered,time.monotonic())
            exits=[x.split() for x in lines[dispatch:] if x.startswith("EXIT ")]
            need(exits and len(exits[0])==5)
            latency.update(service_seconds=round(float(exits[0][1])-entered,6),
                           cpu_seconds=round(float(exits[0][2]),6),
                           in_blocks=int(exits[0][3]),out_blocks=int(exits[0][4]))
            self.stage="wake-idle-check"
            # A quiet window can show looping even when a later timer is absent.
            time.sleep(8)
            lines=wait_for(lambda lines:lines and lines[-1].startswith("EXIT "),15)
            need(len(self.rows())==1 and (work/"executions").read_bytes()==b"run\n"
                 and lines.count("DISPATCH "+ident)==1)
            events=[x for x in lines if x.startswith("ENTER ")]
            need(2<=len(events)<=4 and not any(x.startswith("DISPATCH HOLD") for x in lines))
        finally:
            # The random label was absent before bootstrap. Even if its reply
            # was lost, unload only this fixture's service in this GUI domain.
            if ctl("print",target)==0:
                need(ctl("bootout",target)==0)
            wait_for(lambda _:ctl("print",target)!=0,10)
            need(ctl("print",domain)==0 and ctl("print",target)!=0)
        self.stop()
        print(json.dumps(dict(latency,mode=mode,ack_seconds=round(ack-start,6),invocations=len(events),
              idle_waits=lines.count("DISPATCH WAIT idle"),executions=1,removed=True)),flush=True)

    def exercise_intake(self):
        self.stage="durable-accept"
        key="fresh-async-key"
        work=self.root/("work-"+key)
        work.mkdir(mode=0o700)
        args=["unit","--request-id",key,"--label","fresh-async-label","--",
              "/bin/sh","-c","printf 'run\\n' >> executions"]
        def submit(argv,expected=0):
            out,err=self.local("resource-submit",argv,cwd=work,expected=expected)
            need(key.encode() not in out+err and (not out if expected else not err))
            return out
        def lookup(expected):
            out,err=self.local("resource-status",["--json","--durable-request",key])
            value=json.loads(out)
            need(not err and key.encode() not in out and value["lookup"]==expected and value["schema"]==1)
            return value
        durable=["unit","--ack","durable-v1",*args[1:]]
        pending={"schema":1,"state":"PENDING"}
        slot=self.state/"resource-intake-v2.bin"
        empty=slot.read_bytes()
        need(lookup("NOT_FOUND")=={"schema":1,"lookup":"NOT_FOUND"})
        out,err=self.local("resource-status",["--json","--request-id",key])
        need(not err and json.loads(out)=={"lookup":"NOT_FOUND"})
        out,err=self.local("resource_park.py",["pending-status"])
        need(not err and json.loads(out)["pending"]==0 and not self.rows() and slot.read_bytes()==empty)
        started=time.monotonic()
        need(json.loads(submit(durable))==pending)
        latency=time.monotonic()-started
        need(not self.rows())
        import plistlib
        plist,err=self.local("resource_park.py",["wake-plist"])
        agent=plistlib.loads(plist)
        need(not err and agent["WatchPaths"]==[str(slot)] and agent["StartInterval"]==30
             and agent["ProgramArguments"][-1]=="wake-tick" and agent["ThrottleInterval"]>0)
        def backlog(count):
            out,err=self.local("resource_park.py",["pending-status"])
            need(not err and key.encode() not in out and json.loads(out)["pending"]==count)
        backlog(1)
        proof=slot.read_bytes()
        need(all(v not in proof for v in (key.encode(),b"fresh-async-label",b"executions")))
        self.stage="fixed-maintenance-reservation"
        (self.root/"maintenance-fixture").write_bytes(b"isolated\n")
        maintenance_fixture["configure_dummy"](self)
        def check_reservation():
            maintenance_fixture["MaintenanceFixture"].command(self,"pending",expected=75)
            backlog(1)
            need(not self.rows() and slot.read_bytes()==proof)
        check_reservation()
        self.stage="durable-restart"
        authority=json.loads((self.q/"worker-authority.json").read_bytes())
        self.stop()
        link=self.manager/".local/bin"
        active=os.readlink(link)
        for action in (["uninstall"],["rollback","--generation","0"*32]):
            refused=subprocess.run([PY,"-B",str(REPO/"install.py"),*action,
                "--target",str(self.manager),"--confirm-offline"],cwd=self.root,
                env={"PATH":"/usr/bin:/bin","LC_ALL":"C"},capture_output=True,timeout=30)
            need(refused.returncode==1 and b"preserve compatible generation" in refused.stderr
                 and os.readlink(link)==active and slot.read_bytes()==proof)
        self.restore({**authority,"starts":self.starts,"rows":digest(canonical({}))})
        check_reservation()
        need(lookup("PENDING")=={"schema":1,"lookup":"PENDING"})
        self.local("resource-status",["--json","--request-id",key],expected=75)
        submit(args,75)
        submit(durable[:-1]+["exit 0"],75)
        need(json.loads(submit(durable))==pending and not self.rows() and proof==slot.read_bytes())
        # Simulate process death after journal sync but before the single
        # attempt grant, then after verified bind before slot retirement.
        def interrupted_tick(phase):
            entry=ENTRY.replace("sys.argv[0]=", """
import resource_intake as intake,os
old=intake.transition
def stopped(t,gate,prior,after,**kw):
    if prior is not None and prior.phase==PHASE:os._exit(69)
    return old(t,gate,prior,after,**kw)
intake.transition=stopped
sys.argv[0]=""" .replace("PHASE",repr(phase)))
            result=subprocess.run([PY,"-I","-B","-c",entry,str((self.manager/".local/bin").resolve()),
                                   str(self.normal),"resource_park.py","service-tick"],
                                  env=self.runtime,cwd=self.root,stdin=subprocess.DEVNULL,capture_output=True,timeout=20)
            need(result.returncode==69)
        self.stage="durable-prepared-crash"
        interrupted_tick("ACCEPTED")
        need(not self.rows() and slot.read_bytes()==proof)
        out,err=self.local("resource_park.py",["service-tick"])
        need(not out and b"pending-preparation-recovered" in err and not self.rows())
        self.stage="durable-committed-crash"
        interrupted_tick("ATTEMPTED")
        need(len(self.rows())==1 and not (work/"executions").exists())
        submit(args,75)
        self.local("resource_park.py",["cancel-acceptance",key],expected=75)
        self.stage="durable-tick"
        tick=self.tick_history()
        rows=self.rows()
        need(len(rows)==1)
        ident=next(iter(rows))
        need(tick=="DISPATCH "+ident)
        self.terminal(ident,key)
        self.stage="durable-lookup"
        need(lookup("MATCH")["payload_observation"]==self.receipt(ident))
        need(submit(args)==(ident+"\n").encode())
        need(json.loads(submit(durable))=={"schema":1,"state":"MATCH","task_id":ident})
        need(not self.tick_history() and set(self.rows())=={ident}
             and (work/"executions").read_bytes()==b"run\n")
        self.stage="durable-older-parked"
        older="older-parked"
        older_work=self.root/("work-"+older)
        older_work.mkdir(mode=0o700)
        parked=numeric_ack(*self.local("resource-submit",["unit","--request-id",older,"--label","older",
            "--",PY,"-I","-B","-c",START_PROBE],cwd=older_work))
        need(self.rows()[parked]["status"]=={"Stashed":{"enqueue_at":None}})
        self.stage="durable-cancel"
        key="gone-cwd"
        work=self.root/("work-"+key)
        work.mkdir(mode=0o700)
        extra=["unit","--request-id",key,"--label","gone","--","/usr/bin/true"]
        need(json.loads(submit(["unit","--ack","durable-v1",*extra[1:]]))==pending)
        work.rmdir()
        other="independent-unit"
        other_work=self.root/("work-"+other)
        other_work.mkdir(mode=0o700)
        argv=["unit","--ack","durable-v1","--request-id",other,"--label","independent","--",
              "/bin/sh","-c","printf 'run\\n' >> executions"]
        # Two separate installed CLIs race the same identity under the real gate.
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        barrier=Barrier(2,timeout=5)
        def concurrent_request():
            barrier.wait()
            return self.local("resource-submit",argv,cwd=other_work)
        with ThreadPoolExecutor(2) as pool:
            futures=[pool.submit(concurrent_request) for _ in range(2)]
            for future in futures:
                out,err=future.result()
                need(not err and json.loads(out)==pending)
        need(set(self.rows())=={ident,parked})
        backlog(2)
        # All three coexist. Register B behind C, leaving A's reservation
        # untouched. Only C can start on this pass.
        out,err=self.local("resource_park.py",["wake-tick"])
        need(not err and out.strip()==("DISPATCH "+parked).encode())
        self.terminal(parked,older)
        backlog(1)
        need(len(self.rows())==3 and not (other_work/"executions").exists())
        out,err=self.local("resource_park.py",["service-tick"])
        need(not err)
        next_tick=out.strip().decode()
        added=set(self.rows())-{ident,parked}
        need(len(added)==1 and next_tick=="DISPATCH "+next(iter(added)))
        self.terminal(next(iter(added)),other)
        out,err=self.local("resource_park.py",["wake-tick"])
        need(not out and b"pending-cwd" in err)
        need(lookup("PENDING")=={"schema":1,"lookup":"PENDING"})
        self.local("resource_park.py",["cancel-acceptance",key])
        need(lookup("CANCELLED")=={"schema":1,"lookup":"CANCELLED"})
        work.mkdir(mode=0o700)
        submit(extra,75)
        need(set(self.rows())=={ident,parked}|added and (older_work/"executions").read_bytes()==b"run\n")
        backlog(0)
        self.stage="restored-priority"
        # No controller progress while the first claim is unavailable.
        # Fill all slots, confirm a duplicate at capacity, then restore it.
        pending_keys=["restored-head","waiting-one","waiting-two","waiting-three"]
        accepted={}
        holds=[]
        def queue_claim(name,expected=0):
            directory=self.root/("work-"+name)
            directory.mkdir(mode=0o700,exist_ok=True)
            self.last_route_wall={}
            out,err=self.local("resource-submit",["unit","--ack","durable-v1","--request-id",name,
                "--label","priority","--",PY,"-I","-B","-c",START_PROBE],cwd=directory,expected=expected,
                profile=not expected)
            if not expected:
                ops=self.last_route_wall["intake_profile"]["operations"]
                holds.append({k:ops[k][1] for k in ("activation_wait","activation_hold","submission_wait","submission_hold")})
            if expected:
                need(not out and b"INTAKE HOLD stage=pending-capacity" in err.splitlines())
            else:
                need(not err and json.loads(out)==pending)
                accepted.setdefault(name,time.monotonic())
            return directory
        self.local("resource-history-maintenance",["enable","--confirm-retirement"])
        head=queue_claim(pending_keys[0])
        head.rmdir()
        for name in pending_keys[1:]:queue_claim(name)
        backlog(4)
        prior=self.rows(),slot.read_bytes()
        queue_claim(pending_keys[2])
        queue_claim("overflow",75)
        out,err=self.local("resource-submit",["deploy","--label","blocked-deploy","--","/usr/bin/true"],
                   cwd=other_work,expected=75)
        need(not out and b"INTAKE HOLD stage=initial-snapshot" in err.splitlines())
        out,err=self.local("resource-history-maintenance",["tick"])
        need(not err and out.strip()==b"HISTORY PENDING_RESERVATION")
        need((self.rows(),slot.read_bytes())==prior)
        waits=[]
        def advance(name,left):
            previous=set(self.rows())
            out,err=self.local("resource_park.py",["service-tick"])
            created=set(self.rows())-previous
            need(len(created)==1 and not err)
            task=created.pop()
            need(out.strip()==("DISPATCH "+task).encode())
            self.terminal(task,name)
            start=int((self.root/("work-"+name)/"start-ns").read_text())/1e9
            waits.append(round(start-accepted[name],6))
            backlog(left)
        advance(pending_keys[1],3)
        queue_claim("late-arrival")
        backlog(4)
        head.mkdir(mode=0o700)
        remaining=[pending_keys[0],*pending_keys[2:],"late-arrival"]
        for index,name in enumerate(remaining):advance(name,3-index)
        need(min(waits)>0 and all((self.root/("work-"+name)/"executions").read_bytes()==b"run\n"
             for name in accepted))
        print(json.dumps(dict(restored_order=True,bypasses=1,claims=len(accepted),
              maximum_ack_to_start=max(waits),instrumented_gate_seconds=holds)),flush=True)
        before=self.rows(),slot.read_bytes(),self.receipt(ident)
        self.local("resource_park.py",["freeze"])
        submit(["unit","--ack","durable-v1","--request-id","frozen-new",*extra[3:]],75)
        need((self.rows(),slot.read_bytes(),self.receipt(ident))==before)
        self.stop()
        print(json.dumps({"accepted_seconds":round(latency,6),"restart":True,
                          "registrations":1,"executions":1,"independent_executions":1,"older_parked_executions":1}),flush=True)

    def exercise_pressure(self):
        """Two policy-boundary exits on one disposable 110-row population."""
        def history(*args):
            return self.local("resource-history-maintenance",list(args))[0].strip()
        def status():return json.loads(history("status"))
        def submit(key,expected=0):
            work=self.root/("work-"+key)
            work.mkdir(mode=0o700)
            out,err=self.local("resource-submit",["unit","--ack","durable-v1","--request-id",key,
                "--label","pressure","--",PY,"-I","-B","-c",START_PROBE],cwd=work,expected=expected)
            if expected:need(not out and b"INTAKE HOLD stage=reserved-pressure" in err.splitlines())
            else:need(not err and json.loads(out)=={"schema":1,"state":"PENDING"})
            return work
        def finish(key):
            before=set(self.rows())
            out,err=self.local("resource_park.py",["service-tick"])
            added=set(self.rows())-before
            need(len(added)==1 and not err)
            ident=added.pop()
            need(out.strip()==("DISPATCH "+ident).encode())
            self.terminal(ident,key)
        self.stage="pressure-seed"
        history("enable","--confirm-retirement")
        self.populate(110)
        for action in ("cancel","restore"):
            self.stage="pressure-"+action
            need(status()["hot"]==110)
            missing=action+"-missing"
            work=submit(missing)
            work.rmdir()
            submit(action+"-other")
            finish(action+"-other")
            before=self.rows()
            report=status()
            need(report["hot"]==111 and report["reserved_pressure"] and report["pending_claims"]==1)
            slot=self.state/"resource-intake-v2.bin"
            prior=slot.read_bytes()
            denied=action+"-denied"
            submit(denied,75)
            need(slot.read_bytes()==prior and status()["pending_claims"]==1)
            need(json.loads(self.local("resource-status",["--json","--durable-request",denied])[0])["lookup"]=="NOT_FOUND")
            need(history("tick")==b"HISTORY PENDING_RESERVATION" and self.rows()==before)
            need(json.loads(self.local("resource-status",["--json","--durable-request",missing])[0])["lookup"]=="PENDING")
            if action=="restore":
                work.mkdir(mode=0o700)
                finish(missing)
            else:
                self.local("resource_park.py",["cancel-acceptance",missing])
                need(json.loads(self.local("resource-status",["--json","--durable-request",missing])[0])["lookup"]=="CANCELLED")
            self.stage="pressure-drain-"+action
            times=[]
            for _ in range(1 if action=="cancel" else 2):
                started=time.monotonic()
                need(history("tick")==b"HISTORY ARCHIVED")
                need(history("tick")==b"HISTORY REMOVED")
                times.append(round(time.monotonic()-started,6))
            report=status()
            need(report["hot"]==110 and not report["pending_claims"] and not report["reserved_pressure"])
            print(json.dumps(dict(exit=action,hot=110,pair_seconds=times)),flush=True)
        submit("refill")
        finish("refill")
        need(status()["hot"]==111)
        self.stop()

    def exercise_retirement(self):
        """Reach the smallest supported HOT cap, then refill after each cycle."""
        # Seed workers use the installed command. The payload-HOME fixture
        # substitutes its own worker prefix and cannot attest these rows.
        def history(*args):
            return self.local("resource-history-maintenance",list(args))[0]
        self.stage="retirement-enable"
        history("enable","--confirm-retirement","--hot-high","8","--hot-hard","9")
        self.populate(9,helpers=True)
        ids=sorted(self.rows(),key=int)
        def token_of(row):
            words=shlex.split(row["command"])
            return words[words.index("--token")+1]
        outcomes=self.state/"resource-outcomes"
        first=token_of(self.rows()[ids[0]])
        second=token_of(self.rows()[ids[1]])
        done=outcomes/(first+"-helper-done.json")
        need(done.is_file() and (outcomes/(second+"-helper-armed.json")).is_file())
        # Incomplete evidence must hold only this candidate. Preserve and
        # restore the exact original file inside this disposable fixture.
        saved=self.root/"held-helper-proof"
        done.rename(saved)
        for cycle in range(3):
            self.stage="retirement-capacity"
            before=self.rows()
            status=json.loads(history("status"))
            need(len(before)==status["hot"]==9 and status["pressure"]=="HARD"
                 and status["removed"]==cycle)
            self.local("resource-submit",["unit","--label","capacity-denial","--","/usr/bin/true"],expected=75)
            need(self.rows()==before)
            target=[ids[1],ids[0],ids[2]][cycle]
            token=token_of(before[target])
            def unkeyed_lookup():
                out,err=self.local("resource-status",["--json","--request-id",token],expected=75)
                need(not out and token.encode() not in err)
            unkeyed_lookup()
            self.stage="retirement-archive"
            need(history("tick").strip()==b"HISTORY ARCHIVED" and self.rows()==before)
            need(not list(outcomes.glob(token+"-*")))
            unkeyed_lookup()
            self.stage="retirement-remove"
            need(history("tick").strip()==b"HISTORY REMOVED")
            need(self.rows()=={k:v for k,v in before.items() if k!=target})
            unkeyed_lookup()
            if cycle==0:
                need((outcomes/(first+"-helper-intent.json")).is_file())
                saved.rename(done)
            self.stage="retirement-refill"
            self.populate(1,start=9+cycle)
        status=json.loads(history("status"))
        need(status["removed"]==3 and status["native"]==status["hot"]==9)
        need(all((self.root/f"work-seed-{n}/executions").read_bytes()==b"run\n" for n in range(12)))
        self.stage="bounded-maintenance-batch"
        actions=history("batch").decode().split()[1:]
        need(1<=len(actions)<=4 and actions[0]=="ARCHIVED")
        need(actions==["ARCHIVED","REMOVED","ARCHIVED","REMOVED"][:len(actions)]
             or actions[-1]=="BUDGET" and actions[:-1]==["ARCHIVED","REMOVED","ARCHIVED"][:len(actions)-1])
        status=json.loads(history("status"))
        need(status["native"]==9-actions.count("REMOVED") and status["hot"]==9-actions.count("ARCHIVED"))
        history("disable","--confirm-retirement")
        self.stop()
        print(json.dumps({"capacity_restored":3,"executions":12,"native_before_batch":9,"batch":actions}))

    def audit(self,a,count,*,population=None):
        rows=self.rows()
        need(len(rows)==count and all(row["status"]["Done"]["result"]=="Success" for row in rows.values()))
        value=self.run([PY,"-I","-B","-c",AUDIT,str((self.manager/".local/bin").resolve()),
                        str(self.normal),str(count),a.sha256,a.revision,json.dumps(population or hot_population(count))])
        need(value.strip()==b"VERIFIED" and self.rows()==rows)
        return digest(canonical(rows))

    def restore(self,manifest):
        # Only restart an authenticated, inert disposable daemon. Never
        # launch an existing native task or change any row or receipt.
        auth=self.q/"worker-authority.json"
        raw=auth.read_bytes();data=json.loads(raw)
        need(set(data)=={"client","pid","queue"} and data["client"]==self.client
             and data["pid"]==manifest["pid"] and data["queue"]==manifest["queue"])
        self.starts=manifest["starts"]
        self.start()
        need(digest(canonical(self.rows()))==manifest["rows"] and auth.read_bytes()==raw)
        data["pid"]=self.child.pid
        tmp=auth.with_name("fixture-authority.next")
        exclusive_file(tmp,canonical(data));os.replace(tmp,auth);sync_dir(self.q)
        need(json.loads(auth.read_bytes())==data)

    def seal(self,a,count,*,population=None):
        if population is None:population=hot_population(count)
        verify_population(population,count)
        rows=self.audit(a,count,population=population)
        authority=json.loads((self.q/"worker-authority.json").read_bytes())
        need(self.child.pid==authority["pid"] and self.client==authority["client"])
        self.stop()
        manifest={**identity(self,a),"rows":rows,"count":count,"population":population,"starts":self.starts,
                  "pid":authority["pid"],"queue":authority["queue"],"files":tree_digest(self.root)}
        data=canonical(manifest);exclusive_file(self.root/SEAL,data);sync_dir(self.root)
        need(load_manifest(self,a,digest(data))==manifest)
        receipt={"dataset":str(self.root),"dataset_sha256":digest(data),"rows":count,
                 "candidate":a.revision,"artifact_sha256":a.sha256}
        print(json.dumps(receipt),flush=True)
        return receipt


COOPERATIVE="""import os,sys,subprocess,select,struct
fds=tuple(int(os.environ['RESOURCE_COOPERATIVE_'+key+'_FD']) for key in ('STOP','READY','ACK'))
worker='''
import os,select,struct
stop,ready,ack=(int(os.environ['RESOURCE_COOPERATIVE_'+k+'_FD']) for k in ('STOP','READY','ACK'))
os.write(ready,struct.pack('>I',os.getpid()))
os.close(ready)
assert select.select([ack],[],[],8)[0] and os.read(ack,1)==b'A'
os.close(ack)
assert select.select([stop],[],[],25)[0] and os.read(stop,1)==b''
'''
child=subprocess.Popen([sys.executable,'-I','-B','-c',worker],pass_fds=fds,start_new_session=True)
for fd in fds:os.close(fd)
sys.exit(child.wait(timeout=35))
"""

ENTRY="""import sys,runpy
from pathlib import Path
g=Path(sys.argv.pop(1));h=Path(sys.argv.pop(1));sys.path.insert(0,str(g))
assert h.parent.parent==Path('/tmp').resolve() and h.parent.name.startswith('pahome-')
import resource_migration_route as route
route.login_home=lambda:h
sys.argv[0]=str(g/sys.argv.pop(1));runpy.run_path(sys.argv[0],run_name='__main__')
"""
WAKE_TRACE="""import atexit,time,resource
def completed():
    r=resource.getrusage(resource.RUSAGE_SELF)
    print("EXIT",time.monotonic(),r.ru_utime+r.ru_stime,r.ru_inblock,r.ru_oublock,flush=True)
print("ENTER",time.monotonic(),flush=True)
atexit.register(completed)
"""
PHASE_ENTRY=ENTRY.split("sys.argv[0]=")[0]+"""
import atexit,contextlib,json,time,resource_park as park,resource_runtime as rt
from resource_delivery import NativeDelivery,ConfiguredEndpoint
times={}
def measure(name,fn,*args,**kwargs):
    start=time.monotonic()
    try:return fn(*args,**kwargs)
    finally:
        assert name not in times
        times[name]=round(time.monotonic()-start,6)
lock=rt.lock
@contextlib.contextmanager
def observed_lock(path,*args,**kwargs):
    start=time.monotonic()
    with lock(path,*args,**kwargs) as held:
        if path==rt.S/"resource-park-controller.lock":
            times["controller_wait"]=round(time.monotonic()-start,6)
        yield held
rt.lock=observed_lock
select,register,release,call=park._tick_locked,park._register_pending,NativeDelivery.release,ConfiguredEndpoint.call
park._tick_locked=lambda *a,**kw:measure("dispatch" if kw.get("after_registration") else "selection",select,*a,**kw)
park._register_pending=lambda *a,**kw:measure("registration",register,*a,**kw)
NativeDelivery.release=lambda *a,**kw:measure("release",release,*a,**kw)
def native(self,args,**kw):
    if args[0]=="enqueue":return measure("enqueue",call,self,args,**kw)
    return call(self,args,**kw)
ConfiguredEndpoint.call=native
atexit.register(lambda:print("SERVICE_PROFILE "+json.dumps(times),file=sys.stderr,flush=True))
"""+ENTRY[ENTRY.index("sys.argv[0]="):]
PROFILE_ENTRY=ENTRY.split("sys.argv[0]=")[0]+"""
import contextlib,functools,json,time
from resource_delivery import NativeDelivery,PROTECTED_INTAKE_BUDGET_SECONDS
from resource_history_runtime import RuntimeHistory
import resource_park as park
stages={};operations={};started=None
def accumulate(result,name,start,end):
    count,seconds=result.get(name,(0,0.0))
    result[name]=(count+1,seconds+end-start)
def emit():
    proof={"stages":stages,"operations":operations}
    for rows in proof.values():
        for name,(count,seconds) in rows.items():rows[name]=(count,round(seconds,6))
    print("R6_PROFILE "+json.dumps(proof,separators=(",",":"),allow_nan=False),file=sys.stderr,flush=True)
import resource_runtime as runtime
gate_init,gate_close=runtime.Gate.__init__,runtime.Gate.close
def timed_init(self,*args,**kwargs):
    begin=time.perf_counter()
    gate_init(self,*args,**kwargs)
    self.profile_name="activation" if started is None else "submission"
    self.profile_start=time.perf_counter()
    accumulate(operations,self.profile_name+"_wait",begin,self.profile_start)
def timed_close(self):
    active=self.fd is not None
    gate_close(self)
    if active:accumulate(operations,self.profile_name+"_hold",self.profile_start,time.perf_counter())
runtime.Gate.__init__,runtime.Gate.close=timed_init,timed_close
original_diagnostics=NativeDelivery.intake_diagnostics
@contextlib.contextmanager
def diagnostics(self):
    global started
    try:
        with original_diagnostics(self):
            started=("intake-start",time.perf_counter())
            try:yield
            finally:
                if started is not None:
                    accumulate(stages,*started,time.perf_counter())
                    started=None
    finally:
        # The real fixed HOLD (if any) precedes this isolated fixture footer.
        emit()
NativeDelivery.intake_diagnostics=diagnostics
original_stage=NativeDelivery.intake_stage
def stage(self,name):
    global started
    original_stage(self,name)
    if started is not None:
        now=time.perf_counter()
        accumulate(stages,*started,now)
        started=(name,now)
NativeDelivery.intake_stage=stage
original_budget=park.tick_budget
@contextlib.contextmanager
def budget(*args,**kwargs):
    with original_budget(*args,**kwargs):
        if started is None or kwargs.get("seconds")!=PROTECTED_INTAKE_BUDGET_SECONDS:
            yield
        else:
            start=time.perf_counter()
            try:yield
            finally:accumulate(operations,"producer_budget",start,time.perf_counter())
park.tick_budget=budget
def observe(cls,name):
    original=getattr(cls,name)
    @functools.wraps(original)
    def timed(*args,**kwargs):
        if started is None:return original(*args,**kwargs)
        start=time.perf_counter()
        try:return original(*args,**kwargs)
        finally:accumulate(operations,name,start,time.perf_counter())
    setattr(cls,name,timed)
for name in ("unfinished_direct","release","native"):observe(NativeDelivery,name)
for name in ("verify_hot","hot_pairs","_partition"):observe(RuntimeHistory,name)
"""+ENTRY[ENTRY.index("sys.argv[0]="):]
AUDIT=ENTRY.split("sys.argv[0]=")[0]+"""import resource_runtime as rt,resource_package as pkg
import resource_park as park
assert rt.H==h.parent/'h' and rt.B.resolve()==g
count=int(sys.argv[1]);m=pkg.verify_generation(g)
assert m['artifact_sha256']==sys.argv[2] and m['revision']==sys.argv[3] and m['version']=='0.1.9'
rt.activate_protected_fixture_observer();t=rt.SOURCE_DELIVERY
with rt.lock(rt.S/'resource-park-controller.lock') as controller,rt.Gate() as gate:
 rt.check_emergency()
 assert not rt.lease_names() and not park.journal_exists() and not rt.exists_strict(park.REGISTRATION)
 import json
 population=json.loads(sys.argv[4])
 runtime=t.history_runtime.read_root()[1]["runtime"]
 assert t.endpoint.activation['schema']==3 and t.history_runtime.index.audit()==population["identities"]
 assert runtime["pair_count"]==population["identities"] and runtime["native_count"]==count
 assert runtime["hot"]["count"]==population["hot"] and runtime["cold"]["count"]==population["retained"]
 assert runtime["removed_count"]==population["removed"] and not runtime["aborted_count"] and not runtime["raw"]["count"]
 obs=t.capture_dispatch(gate,controller)
 assert len(obs.evidence["rows"])==population["hot"]
 if not population["retained"]:assert len(obs.state["tasks"])==count
 park._registration_queue_proof(obs.state,park.read(),obs.fingerprint)
 obs.check()
print('VERIFIED')
"""
SEAL="fixture-seal.json"
FORMAT="fresh-v6-started-2"

def hot_population(count):
    return dict(identities=count,hot=count,native=count,retained=0,removed=0)

def verify_population(data,count):
    # Fresh fixture only. Every HOT identity is bound, retained rows count
    # towards both native and archived populations, removed ones only once.
    need(type(data) is dict and set(data)==set(hot_population(count))
         and all(type(n) is int and n>=0 for n in data.values())
         and data["hot"]+data["retained"]==data["native"]==count
         and data["native"]+data["removed"]==data["identities"])


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def digest(data):
    return hashlib.sha256(data).hexdigest()

def exclusive_file(path,raw):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(),0o600);stream.write(raw);stream.flush();os.fsync(stream.fileno())

def append_event(path,event):
    raw=canonical(event)+b"\n"
    fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_APPEND|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
             and stat.S_IMODE(st.st_mode)==0o600 and st.st_size<1024*1024)
        need(os.write(fd,raw)==len(raw))
        os.fsync(fd)
        need(os.path.samestat(st,path.lstat()))
    finally:
        os.close(fd)


def sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def identity(f,a):
    root=f.root;st=root.lstat()
    need(root.parent==Path("/tmp").resolve() and root.resolve(strict=True)==root
         and re.fullmatch("pahome-[a-z0-9_]{8}",root.name) and stat.S_ISDIR(st.st_mode)
         and st.st_uid==os.geteuid()!=0 and stat.S_IMODE(st.st_mode)==0o700)
    need(digest(Path(a.artifact).read_bytes())==a.sha256)
    return {"format":FORMAT,"instance":[str(root),st.st_dev,st.st_ino],"revision":a.revision,
            "artifact":a.sha256,"programs":[[p,digest(Path(p).read_bytes())] for p in (f.client,f.daemon)]}

def tree_digest(root):
    result=[]
    def visit(directory):
        for name in sorted(os.listdir(directory)):
            p=directory/name
            if p==root/SEAL:continue
            st=p.lstat();need(st.st_uid==os.geteuid())
            if stat.S_ISLNK(st.st_mode):
                need(p==root/"h/.local/bin" and p.resolve(strict=True).parent==root/"h/.local/admission-versions")
                content=os.readlink(p)
            elif stat.S_ISDIR(st.st_mode):content=None;visit(p)
            else:
                need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size<=64*1024*1024)
                content=digest(p.read_bytes())
            need(st.st_mode&0o022==0 or stat.S_ISLNK(st.st_mode))
            result.append([str(p.relative_to(root)),st.st_dev,st.st_ino,st.st_mode,content])
    visit(root)
    return digest(canonical(result))

def load_manifest(f,a,expected):
    pins=identity(f,a);path=f.root/SEAL;st=path.lstat()
    need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid()
         and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=4096)
    raw=path.read_bytes();need(digest(raw)==expected);data=json.loads(raw)
    need(raw==canonical(data) and all(data[k]==v for k,v in pins.items())
         and type(data["count"]) is int and 1<=data["count"]<256
         and data["files"]==tree_digest(f.root))
    verify_population(data.get("population"),data["count"])
    return data

@contextlib.contextmanager
def receipt_cache(a):
    """A missing receipt in an existing directory is never a cache miss."""
    folder=a.cache_dir
    if folder is None:
        yield None
        return
    need(folder.is_absolute() and folder.parent.resolve(strict=True)==folder.parent)
    try:
        folder.mkdir(mode=0o700)
        fresh=True
    except FileExistsError:
        fresh=False
    fd=os.open(folder,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        st=os.fstat(fd)
        need(st.st_uid==os.geteuid()!=0 and stat.S_IMODE(st.st_mode)==0o700)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        path=folder/"receipt.json"
        if not fresh:
            handle=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(handle,"rb") as stream:
                st=os.fstat(handle)
                need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                     and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=4096)
                receipt=json.loads(stream.read(4097))
            need(receipt["candidate"]==a.revision and receipt["artifact_sha256"]==a.sha256
                 and receipt["seed"]==a.seed_count and re.fullmatch("[0-9a-f]{64}",receipt["dataset_sha256"]))
            a.reuse=Path(receipt["dataset"])
            a.dataset_sha256=receipt["dataset_sha256"]
        def save(receipt):
            tmp=folder/"receipt.next"
            exclusive_file(tmp,canonical(dict(receipt,seed=a.seed_count)))
            os.replace(tmp,path)
            sync_dir(folder)
        yield save
    finally:
        os.close(fd)

def history_args(argv=None):
    p=argparse.ArgumentParser()
    for name in ("pueue","pueued","artifact","sha256","revision"):p.add_argument("--"+name,required=True)
    choice=p.add_mutually_exclusive_group(required=True)
    choice.add_argument("--create",type=int,choices=(3,128,200))
    choice.add_argument("--exercise-pressure",action="store_true")
    choice.add_argument("--exercise-retirement",action="store_true")
    choice.add_argument("--exercise-wake",choices=("combined","notification","timer"),help="temporarily load a disposable GUI LaunchAgent")
    choice.add_argument("--exercise-intake",action="store_true")
    choice.add_argument("--baseline-keyed",action="store_true",
                        help="one synchronous keyed unit on an empty disposable queue")
    choice.add_argument("--reuse",type=Path)
    choice.add_argument("--cache-dir",type=Path,help="private receipt directory, created once")
    p.add_argument("--seed-count",type=int,choices=(3,128,200))
    p.add_argument("--dataset-sha256")
    p.add_argument("--small-series",action="store_true",help="three numeric pairs from three terminal rows, outside R6")
    p.add_argument("--repeat-headroom",type=int,choices=(3,4,5))
    p.add_argument("--profile-stages",action="store_true")
    p.add_argument("--measure-durable",action="store_true")
    p.add_argument("--grow-to",type=int,choices=(128,200),
                   help="append only the missing real terminal rows to a verified fixture")
    a=p.parse_args(argv)
    if a.small_series and (not a.cache_dir or a.seed_count!=3 or a.measure_durable or a.grow_to or a.repeat_headroom):
        p.error("small series requires a separate three-row cache")
    if a.grow_to and (not (a.cache_dir or a.reuse) or a.profile_stages or a.repeat_headroom or a.measure_durable):
        p.error("grow a verified dataset separately from measurements")
    if a.measure_durable and (a.repeat_headroom or not (a.reuse or a.cache_dir)):
        p.error("measure durable separately with a verified dataset")
    if (a.reuse is not None)!=(a.dataset_sha256 is not None):p.error("reuse requires an external dataset digest")
    if bool(a.cache_dir)!=bool(a.seed_count):p.error("cache-dir and seed-count must be used together")
    if a.grow_to and a.seed_count and a.seed_count>=a.grow_to:p.error("growth target must exceed seed")
    if a.repeat_headroom and a.seed_count==3 and not a.cache_dir.exists():p.error("headroom needs at least 128 rows")
    if not (a.reuse or a.cache_dir) and (a.repeat_headroom or a.profile_stages):p.error("measure only a verified dataset")
    return a

def main():
    a=history_args();os.umask(0o077)
    with receipt_cache(a) as save:
        measure(a,save)

def measure(a,save):
    root=a.reuse or Path(tempfile.mkdtemp(prefix="pahome-",dir="/tmp")).resolve()
    f=HistoryFixture(root,str(Path(a.pueue).resolve(strict=True)),str(Path(a.pueued).resolve(strict=True)))
    identity(f,a)
    f.profile_stages=a.profile_stages
    fd=os.open(root,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.exercise_wake:
            f.prepare(a);f.exercise_wake(a.exercise_wake)
            return
        if a.exercise_intake:
            f.prepare(a);f.exercise_intake()
            return
        if a.baseline_keyed:
            f.stage="baseline-prepare"
            f.prepare(a)
            f.stage="baseline-keyed"
            result=f.run_current_route("unit","unit","baseline",expected_prior=0,baseline=True)[0]
            f.stop()
            print(json.dumps({"scope":"synchronous_keyed_manual_tick","scale_gate":False,
                              "revision":a.revision,"artifact_sha256":a.sha256,"result":result}),flush=True)
            return
        if a.exercise_pressure:
            f.prepare(a);f.exercise_pressure()
            return
        if a.exercise_retirement:
            f.prepare(a);f.exercise_retirement()
            return
        if a.create:
            f.prepare(a);f.populate(a.create);f.seal(a,a.create)
            return
        if save and not a.reuse:
            f.prepare(a);f.populate(a.seed_count)
            receipt=f.seal(a,a.seed_count)
            a.dataset_sha256=receipt["dataset_sha256"]
            f=HistoryFixture(root,f.client,f.daemon)
            f.profile_stages=a.profile_stages
        manifest=load_manifest(f,a,a.dataset_sha256)
        count=manifest["count"];need(count+(2*a.repeat_headroom if a.repeat_headroom else 1)<256)
        need(manifest["population"]==hot_population(count))  # this workflow is the all-HOT comparison
        if a.grow_to:need(count<a.grow_to)
        if a.repeat_headroom:need(count>=128)
        if a.small_series:need(count==3)
        if a.measure_durable or a.repeat_headroom or a.small_series:
            # Keep the evidence outside the sealed population. A STARTED
            # without VERIFIED is unknown, even if the native job finished.
            folder=a.cache_dir or root.parent
            need(not folder.resolve().is_relative_to(root.resolve()))
            f.trial_path=folder/("trials-"+a.dataset_sha256+"-"+os.urandom(8).hex()+".jsonl")
            exclusive_file(f.trial_path,canonical(dict(schema=1,candidate=a.revision,artifact=a.sha256,
                dataset=a.dataset_sha256,rows=count,repetitions=3 if a.small_series else a.repeat_headroom or 1))+b"\n")
            sync_dir(folder)
        # Consume the receipt before startup. A failed or ambiguous attempt
        # cannot be retried with this token, even after a process crash.
        (root/SEAL).rename(root/("consumed-"+a.dataset_sha256));sync_dir(root)
        f.restore(manifest);need(f.audit(a,count,population=manifest["population"])==manifest["rows"])
        if a.grow_to:
            f.populate(a.grow_to-count,start=count)
            receipt=f.seal(a,a.grow_to)
            if save:save(receipt)
            return
        f.round_prefix="round-"+str(count)+"-"
        if a.measure_durable:result=f.trial("durable",1,count,lambda:f.measure_durable(count))
        elif a.small_series:result=f.repeat_headroom(3,small=True)
        elif a.repeat_headroom:result=f.repeat_headroom(a.repeat_headroom)
        else:
            result=f.run_current_route("unit","unit","keyed",expected_prior=count)[0]
            if count==3:
                # Standalone owner lookup, without the host selector or the
                # original submit directory. Keep it outside measured intake.
                prior=f.rows()
                key=f.round_prefix+"keyed"
                out,err=f.local("resource-status",["--json","--request-id",key])
                observed=json.loads(out)
                need(not err and key.encode() not in out and observed["lookup"]=="MATCH"
                     and observed["payload_observation"]==f.receipt(max(prior,key=int))
                     and f.rows()==prior)
        print(json.dumps({"prior_rows":count,"scale_gate":count>=128 and not a.profile_stages and not a.measure_durable,
                          "instrumented":a.profile_stages,"result":result}),flush=True)
        receipt=f.seal(a,len(f.rows()))
        if save:save(receipt)
    except BaseException:
        print(json.dumps({"stage":f.stage,"last_route_wall":getattr(f,"last_route_wall",None)}),flush=True)
        raise
    finally:
        if f.child is not None:
            if f.child.poll() is None:f.child.terminate()
            f.child.wait(timeout=8)
        os.close(fd)

if __name__=="__main__":main()
