"""Bounded independent C history retirement actor.

The normal producer, dispatcher and observers never perform retirement.
An owner-authenticated policy enables this separate one-stage operation;
any uncertain archive/remove journal remains HOLD, not a retry request.
"""
import contextlib
from dataclasses import dataclass,field
from datetime import datetime
import hashlib
import hmac
import os
import shlex
import time

from resource_payload import PrivateRecords
import resource_history_index as hi

POLICY="retirement-policy.json"
LOCK="retirement-actor.lock"
HEALTH="retirement-health.json"
ACTOR="retirement-agent.plist"
LIMIT=4096
INTERVAL=180
# Provisional conservative initial served-history envelope. Explicit owner
# policy, not a universal performance guarantee or a change to hard 15/8s.
DEFAULT={"hot_high":96,"hot_hard":112,"native_high":112,"native_hard":128,"interval":INTERVAL}
SAFE_START_SECONDS=12
CLEANUP_RESERVE_SECONDS=4
_STATUS_REASONS=("ARCHIVED","REMOVED","DISABLED","BUSY","PENDING_RESERVATION","NO_ELIGIBLE_TERMINAL","HOLD","BUDGET")

def _policy_values(value):
    hi._need(hi._shape(value,tuple(DEFAULT))
             and hi._integer(value["hot_high"],8,hi.HOT_LIMIT-16)
             and hi._integer(value["hot_hard"],value["hot_high"]+1,hi.HOT_LIMIT-8)
             and hi._integer(value["native_high"],value["hot_high"],512)
             and hi._integer(value["native_hard"],max(value["native_high"]+1,value["hot_hard"]+8),512)
             and hi._integer(value["interval"],120,300))
    return value

def _policy_data(root,values,enabled):
    _policy_values(values);hi._need(type(enabled) is bool and hi._c_enabled(root["runtime"]))
    return {"schema":1,"epoch":root["epoch"],"manifest":root["manifest_sha256"],
            "configuration":root["config_digest"],"policy":root["runtime"]["policy"],"enabled":enabled,"limits":values}

def _tag(history,domain,data):
    return hmac.new(history.keys["mode"],domain+b"\0"+hi._canonical(data),hashlib.sha256).hexdigest()

def _signed(history,domain,data):
    raw=hi._canonical({"data":data,"tag":_tag(history,domain,data)})
    hi._need(len(raw)<=LIMIT);return raw

def _read_policy(history,root):
    with PrivateRecords(history.root)._directory() as fd:
        if hi._absent(fd,POLICY):return None,None
        raw,pin=hi._read(fd,POLICY,LIMIT);value=hi._parse(raw)
        hi._need(hi._shape(value,("data","tag")) and hi._shape(value["data"],
                   ("schema","epoch","manifest","configuration","policy","enabled","limits")))
        data=value["data"];expected=_policy_data(root,data["limits"],data["enabled"])
        hi._need(raw==_signed(history,b"history-retirement-policy-v1",expected))
        hi._same_file(fd,POLICY,pin);return data,pin

def _write_policy(history,root,values,enabled):
    data=_policy_data(root,values,enabled);raw=_signed(history,b"history-retirement-policy-v1",data)
    current,pin=_read_policy(history,root)
    with PrivateRecords(history.root)._directory() as fd:
        if current is None:hi._publish_new(fd,POLICY,raw)
        elif hi._canonical(current)!=hi._canonical(data):hi._replace(fd,POLICY,raw,pin)
    hi._need(_read_policy(history,root)[0]==data)
    return data

def pressure(runtime,policy):
    hi._need(hi._c_enabled(runtime))
    hot=runtime["hot"]["count"];native=runtime["native_count"];retained=runtime["cold"]["count"]
    limits=_policy_values(policy["limits"]) if policy is not None else None
    if limits is None:state="HIGH" if hot>=hi.HOT_LIMIT-16 else "LOW"
    elif hot>=limits["hot_hard"] or native>=limits["native_hard"]:state="HARD"
    elif hot>=limits["hot_high"] or native>=limits["native_high"]:state="HIGH"
    else:state="LOW"
    return {"pressure":state,"hot":hot,"native":native,"retained":retained,
            "removed":runtime["removed_count"],"raw":runtime["raw"]["count"],"aborted":runtime["aborted_count"]}

def check_new_admission(history,root,*,count=1):
    """Constant selected marker read, no native scan/write; call before intent."""
    import resource_runtime as rt
    if not hi._c_enabled(root["runtime"]):return
    policy,_=_read_policy(history,root)
    if policy is not None and policy["enabled"]:
        p=pressure(root["runtime"],policy)
        if any(p[k]+count>policy["limits"][k+"_hard"] for k in ("hot","native")):
            raise rt.Deferred("history retirement pressure; new registration held")

@dataclass(frozen=True)
class Choice:
    operation:str
    ident:str=field(repr=False)
    token:str=field(repr=False)
    age_seconds:int
    oldest_eligible_age_seconds:int

def choose(tasks,hot_by_id,cold_by_id,tail,blocked,eligible,now):
    """Pure candidate selection; caller independently reproves the one choice."""
    hi._need(type(tasks) is dict and type(hot_by_id) is dict and type(cold_by_id) is dict
             and not(set(hot_by_id)&set(cold_by_id)) and set(hot_by_id)|set(cold_by_id)<=set(tasks)
             and hi._finite_time(now))
    inbound=set()
    for ident,row in tasks.items():
        hi._need(hi._hex(ident,hi._NATIVE_ID) and type(row) is dict and type(row.get("id")) is int and str(row["id"])==ident)
        status=row.get("status")
        hi._need(type(status) is dict and len(status)==1 and set(status)<=({"Done","Stashed","Running","Queued","Paused"}))
        if set(status)=={"Stashed"}:hi._need(status["Stashed"]=={"enqueue_at":None})
        deps=row.get("dependencies")
        hi._need(type(deps) is list and all(type(v) is int and v>=0 for v in deps) and len(set(deps))==len(deps))
        inbound.update(deps)
    if any(set(row["status"])!={"Done"} and set(row["status"])!={"Stashed"} for row in tasks.values()):
        return None,"BUSY"
    # Retained removal first to bound unavoidable native status reads.
    # Both sorts use validated native IDs, oldest first; no cold archive
    # file or payload is opened merely to choose a candidate.
    selected=None
    oldest=None
    for operation,values in (("remove",cold_by_id),("archive",hot_by_id)):
        for ident in sorted(values,key=int):
            token=values[ident]
            hi._need(hi._hex(token,hi._HEX32))
            row=tasks[ident]
            if ident==tail or int(ident) in inbound or token in blocked or set(row["status"])!={"Done"}:continue
            end=row["status"]["Done"].get("end")
            hi._stamp(end);ended=datetime.fromisoformat(end).timestamp()
            hi._need(hi._finite_time(ended) and ended<=now)
            # Check additional candidates only if they could increase the age.
            age=int(now-ended)
            if oldest is not None and age<=oldest:continue
            if eligible(operation,ident,token,row) is not True:continue
            oldest=age
            if selected is None:selected=(operation,ident,token,age)
    if selected is not None:return Choice(*selected,oldest),"READY"
    return None,"NO_ELIGIBLE_TERMINAL"

@contextlib.contextmanager
def _actor_lock(t):
    from resource_compatible_upgrade import lock_pin
    path=t.history_runtime.root/LOCK
    with t.rt.lock(path) as fd:
        pin=lock_pin(path,fd)
        def check():
            hi._need(lock_pin(path,fd)==pin)
            return True
        check();yield check;check()

def no_start_clear(t,h,token):
    from resource_waiting import OUTCOME_SUFFIXES
    paths=[h.envelopes/(token+suffix) for suffix in (".invoked",".attempt-observed",".entered",".claimed")]
    paths.extend(h.diagnostics/(token+".diagnostic-"+channel) for channel in ("stdout","stderr","index"))
    paths.append(t.rt.S/"resource-waiting"/(token+".json"))
    paths.extend(t.rt.S/"resource-outcomes"/(token+suffix) for suffix in OUTCOME_SUFFIXES)
    return not any(t.rt.exists_strict(path) for path in paths)

def _manager_selection(t,now):
    import resource_history_runtime as hr
    import resource_history_retirement as retirement
    import resource_history_cold as hc
    import resource_delivery as delivery
    import resource_park as park
    import resource_recovery as recovery
    import runpy
    from pathlib import Path
    from resource_compatible_upgrade import migration_output_fence,verify_output_quiescent,output_snapshot
    h=t.history_runtime
    with retirement._retirement_host_scope(t) as authority,t.rt.lock(t.rt.S/"resource-park-controller.lock") as controller,t.rt.Gate(wait=0) as gate:
        authority();witness,root=h.read_root()
        policy,_=_read_policy(h,root)
        if policy is None or not policy["enabled"]:return None,"DISABLED",root,policy
        import resource_intake
        if resource_intake.read(t) is not None:return None,"PENDING_RESERVATION",root,policy
        if t.rt.lease_names():return None,"BUSY",root,policy
        hi._need(not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists() and not t.rt.exists_strict(park.FREEZE))
        t.rt.check_emergency()
        raw=hr._migration_raw(t)
        if any(set(row.get("status",{})) in ({"Running"},{"Paused"},{"Queued"}) for row in raw["tasks"].values()):
            return None,"BUSY",root,policy
        records,pin=park._dispatch_registry()
        hi._need(not any(rec["phase"]=="dispatching" for rec in records.values()))
        with migration_output_fence(t.endpoint.root) as (output_check,_):
            output_digest=verify_output_quiescent(t,output_check)
            obs=t.capture_dispatch(gate,controller)
            hi._need(delivery._dispatch_digest(raw)==obs.evidence["raw"])
            park._registration_queue_proof(obs.state,records,obs.fingerprint)
            t.unfinished_direct()
            with t.dispatch_read_scope(gate):
                lane=t.lane()
                with lane.snapshot_generation():
                    verified=h.verify_hot(lane);hi._need(verified[0]==witness)
                    _,cold,_,_=h._partition(raw,verified)
                    hot={r["binding"]["task_id"]:token for token,r in verified[2] if r["binding"] is not None}
                    cold_ids={ident:t.binding(ident,row)[0].token for ident,row in cold.items()}
                    blocked=set()
                    control=output_snapshot(t.endpoint.root)["dirs"]["output-control"]
                    if control is not None:
                        from resource_output import OutputService,OutputPolicy
                        service=OutputService(t,OutputPolicy(),t.endpoint.root/"output-control",t.endpoint.root/"output-exports")
                        with PrivateRecords(t.endpoint.root/"output-control")._directory() as fd:
                            for name,_ in control[1]:
                                if name.endswith(".grant"):blocked.add(service.control.signed(lane,fd,name)["request"]["token"])
                    status=runpy.run_path(str(Path(t.rt.__file__).resolve().parent/"resource-status"))
                    identity_index=status["payload_identity_index"](obs.state)
                    # One listing per selection. The writer independently
                    # pins and verifies the exact files before retiring any.
                    outcomes={}
                    outcome_root=t.rt.S/"resource-outcomes"
                    if t.rt.exists_strict(outcome_root):
                        with PrivateRecords(outcome_root)._directory() as fd:
                            names=os.listdir(fd)
                            hi._need(len(names)<=retirement._MAX_DIRECTORY_ENTRIES)
                            for name in names:
                                outcomes.setdefault(name.partition("-")[0],set()).add(name)
                    def eligible(operation,ident,token,row):
                        if operation=="remove":
                            if outcomes.get(token):return False
                            record=h.index.lookup_token(token)
                            return (record is not None and record["state"]=="ARCHIVED" and record["native_presence"]=="RETAINED"
                                    and record["binding"]["task_id"]==ident and "terminal_facts" in record)
                        bound=obs.evidence["rows"][ident][0];rec=records.get(ident)
                        if bound.context.route=="park" and (rec is None or rec["phase"]!="dispatched" or not rec["authorized"]):return False
                        receipt=status["payload_observation"](obs.state,ident,index=identity_index)
                        if receipt["cleanup_fence"]!="NO_FENCE_OBSERVED":return False
                        result=row["status"]["Done"].get("result")
                        if result=="DependencyFailed" or hi._shape(result,("FailedToSpawn",)):
                            binding=dict(verified[2])[token]["binding"]
                            hc.no_start_terminal(row,binding)
                            if receipt["payload_state"]!="UNKNOWN" or receipt["wrapper_result"] is not None:return False
                            return not outcomes.get(token) and no_start_clear(t,h,token)
                        if recovery._terminal(row["status"]) is None:return False
                        if receipt["payload_state"]!="EXIT_OBSERVED":return False
                        projected=obs.state["tasks"][ident]
                        words=shlex.split(projected["command"])
                        try:
                            expected=retirement.started_outcomes(t,token,ident,projected,words[words.index("--")+1:])
                        except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError):
                            return False
                        return outcomes.get(token)==expected
                    choice,reason=choose(raw["tasks"],hot,cold_ids,root["native_tail"]["task_id"] if root["native_tail"] else None,
                                         blocked,eligible,now)
                t._reconfirm_dispatch()
            hi._need(h.index.current()==witness and delivery._dispatch_digest(hr._migration_raw(t))==obs.evidence["raw"]
                     and t._snapshot_metadata_pin()==obs.evidence["metadata"] and park._dispatch_registry(records)[1]==pin
                     and verify_output_quiescent(t,output_check)==output_digest and authority() is True)
    return choice,reason,root,policy

def _health(history,root,result,age,now,oldest=None):
    """Advisory only; never authority for a native write or retry."""
    hi._need(result in _STATUS_REASONS and (age is None or hi._integer(age)) and hi._finite_time(now))
    domain=b"history-retirement-health-v1"
    with PrivateRecords(history.root)._directory() as fd:
        prior=pin=success=None;deferred=0
        if not hi._absent(fd,HEALTH):
            raw,pin=hi._read(fd,HEALTH,LIMIT);previous=hi._parse(raw)
            hi._need(hi._shape(previous,("data","tag")) and hi._shape(previous["data"],("schema","epoch","time","reason","age_seconds","consecutive_deferred","last_success","oldest_eligible_age_seconds"))
                     and raw==_signed(history,domain,previous["data"]))
            prior=previous["data"]
            hi._need(prior["epoch"]==root["epoch"] and hi._integer(prior["consecutive_deferred"])
                     and hi._finite_time(prior["time"]) and now>=prior["time"])
            deferred=prior["consecutive_deferred"]
            success=prior["last_success"]
            hi._need(success is None or hi._finite_time(success) and success<=prior["time"])
        hi._need(oldest is None or hi._integer(oldest))
        if result in ("ARCHIVED","REMOVED"):success=now
        data={"schema":1,"epoch":root["epoch"],"time":now,"reason":result,"age_seconds":age,
              "last_success":success,"oldest_eligible_age_seconds":oldest,
              "consecutive_deferred":0 if result in ("ARCHIVED","REMOVED","DISABLED","NO_ELIGIBLE_TERMINAL") else min(hi.MAX_SEQ,deferred+1)}
        raw=_signed(history,domain,data)
        if prior is None:hi._publish_new(fd,HEALTH,raw)
        else:hi._replace(fd,HEALTH,raw,pin)
        hi._need(hi._read(fd,HEALTH,LIMIT)[0]==raw)

def status(t):
    h=t.history_runtime;_,root=h.read_root();policy,_=_read_policy(h,root)
    result=pressure(root["runtime"],policy);result.update(schema=1,enabled=policy is not None and policy["enabled"],
        limits=policy["limits"] if policy else None,last=None)
    with PrivateRecords(h.root)._directory() as fd:
        if not hi._absent(fd,HEALTH):
            raw,pin=hi._read(fd,HEALTH,LIMIT);value=hi._parse(raw)
            hi._need(hi._shape(value,("data","tag")) and value["data"]["epoch"]==root["epoch"]
                     and raw==_signed(h,b"history-retirement-health-v1",value["data"]))
            result["last"]={k:v for k,v in value["data"].items() if k!="epoch"}
            hi._same_file(fd,HEALTH,pin)
    import resource_intake
    if resource_intake.enabled(t):
        claims,_=resource_intake.inventory(t)
        result["pending_claims"]=len(claims)
        # An ATTEMPTED claim may already be counted in HOT. Do not
        # double-count it or imply the next registration has authority.
        result["reserved_pressure"]=None
        if result["enabled"] and all(c.phase=="ACCEPTED" for c in claims):
            result["reserved_pressure"]=any(result[k]+len(claims)>=policy["limits"][k+"_hard"]
                                            for k in ("hot","native"))
    # A busy gate or unavailable authority can prevent even the advisory
    # timeout write. Never present an old sample as proof of a live actor.
    last=result["last"]
    result["stale"]=bool(result["enabled"] and (last is None or
        not 0<=time.time()-last["time"]<=2*policy["limits"]["interval"]))
    return result

def actor_identity(t,values):
    """Exact private pinned-generation LaunchAgent declaration, not loaded."""
    import plistlib
    import resource_package as pkg
    from pathlib import Path
    _policy_values(values);generation=Path(t.rt.__file__).resolve().parent
    hi._need(t.rt.INSTALLED and t.rt.B.resolve(strict=True)==generation)
    manifest=pkg.verify_generation(generation);hi._need(manifest["version"]==pkg.VERSION
                       and "resource-history-maintenance" in manifest["files"])
    label="com.pueue-admission.history-maintenance."+t.endpoint.queue
    hi._need(hi._hex(t.endpoint.queue,hi._HEX32))
    value={"Label":label,"ProgramArguments":[str(generation/"resource-history-maintenance"),"batch"],
           "EnvironmentVariables":{"HOME":str(t.rt.H),"PATH":"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"},
           "StartInterval":values["interval"],"RunAtLoad":False,"ProcessType":"Background","LowPriorityIO":True,
           "StandardOutPath":"/dev/null","StandardErrorPath":"/dev/null"}
    return label,plistlib.dumps(value,sort_keys=True)


def _prepare_actor(t,values,previous):
    _,raw=actor_identity(t,values);history=t.history_runtime
    with PrivateRecords(history.root)._directory() as fd:
        if hi._absent(fd,ACTOR):hi._publish_new(fd,ACTOR,raw)
        else:
            existing,pin=hi._read(fd,ACTOR,LIMIT)
            hi._need(existing==raw or previous is not None and not previous["enabled"]
                     and existing==actor_identity(t,previous["limits"])[1])
            if existing!=raw:hi._replace(fd,ACTOR,raw,pin)
        hi._need(hi._read(fd,ACTOR,LIMIT)[0]==raw)


def configure(t,values,enabled):
    from resource_history_retirement import _retirement_host_scope
    with _actor_lock(t),_retirement_host_scope(t) as check,t.rt.lock(t.rt.S/"resource-park-controller.lock"),t.rt.Gate(wait=0):
        check();_,root=t.history_runtime.read_root()
        old,_=_read_policy(t.history_runtime,root)
        if not enabled and old is not None:values=old["limits"]
        if enabled:
            # A newly enabled hard limit must not invalidate outstanding
            # reservations while the actor itself is fenced by those claims.
            import resource_intake
            if old is None or not old["enabled"]:
                hi._need(resource_intake.read(t) is None)
            hi._need(old is None or not old["enabled"] or hi._canonical(old["limits"])==hi._canonical(values))
            # Inert exact private plist first; the owner/clean setup
            # explicitly loads the unique actor after this operation.
            _prepare_actor(t,values,old)
        result=_write_policy(t.history_runtime,root,values,enabled)
        check();return result["limits"]

class SafeStartDeferred(RuntimeError):
    pass


def batch(t):
    """One shared start budget. Reacquire all locks and reselect for each action."""
    deadline=time.monotonic()+SAFE_START_SECONDS
    results=[]
    for _ in range(4):
        if deadline-time.monotonic()<=CLEANUP_RESERVE_SECONDS:
            break
        result=tick(t,deadline=deadline)
        results.append(result)
        if result not in ("ARCHIVED","REMOVED"):
            break
    return results


def tick(t,*,deadline=None):
    import resource_history_retirement as archive
    import resource_history_remove as remove
    h=t.history_runtime
    if deadline is None:deadline=time.monotonic()+SAFE_START_SECONDS
    def before_mutation():
        # Do not start a durable transaction if the provisional cleanup
        # reserve has already elapsed. Once a journal is published, NEVER
        # alarm/cancel an atomic write or native/fsync completion on time.
        if deadline-time.monotonic()<CLEANUP_RESERVE_SECONDS:
            raise SafeStartDeferred("history maintenance safe-start budget")
        import resource_intake
        hi._need(verify_actor() and _read_policy(h,root)==(policy,policy_pin)
                 and resource_intake.read(t) is None)
        return True
    with _actor_lock(t) as verify_actor:
        now=time.time()
        try:
            # Bounded read-only selection only; alarm is DISARMED before
            # entering any actual archive or native remove transaction.
            with t.rt.observation_budget(deadline-CLEANUP_RESERVE_SECONDS):
                choice,reason,root,policy=_manager_selection(t,now)
        except t.rt.ObservationExpired:
            # Selection may have timed out before establishing authority.
            # Reacquire it before writing health. Never start retirement here.
            with archive._retirement_host_scope(t) as check,t.rt.Gate(wait=0):
                hi._need(verify_actor() and check())
                _,root=h.read_root()
                policy,_=_read_policy(h,root)
                if policy and policy["enabled"]:_health(h,root,"BUDGET",None,time.time())
            return "BUDGET"
        if choice is None:
            _health(h,root,reason,None,time.time())
            return reason
        try:
            current,policy_pin=_read_policy(h,root)
            hi._need(current==policy and policy["enabled"])
            before_mutation()
            if choice.operation=="archive":archive.archive_one(t,choice.token,before_mutation=before_mutation);result="ARCHIVED"
            else:remove.remove_one(t,choice.token,before_mutation=before_mutation);result="REMOVED"
        except SafeStartDeferred:
            # The callback is called by the writer immediately before the
            # journal, never after a possible native/write action.
            _health(h,root,"BUDGET",choice.age_seconds,time.time(),choice.oldest_eligible_age_seconds)
            return "BUDGET"
        _,after=h.read_root();hi._need(after["epoch"]==root["epoch"])
        try:_health(h,after,result,choice.age_seconds,time.time(),choice.oldest_eligible_age_seconds)
        except (OSError,ValueError,TypeError,KeyError,RuntimeError):
            # Advisory health publication is not the archive/remove result.
            # Existing index state has already proved the completed action.
            pass
        return result
