"""C4 exact single native removal after authenticated terminal archive.

Only explicit owner-authorized retirement; no producer/dispatch callsite,
no replay, no raw/foreign deletion or lock-file reclamation.
"""
import contextlib
import gzip
import hashlib
import hmac
import io
import os
from pathlib import Path
import stat
import subprocess
import time

import resource_history_index as hi
from resource_payload import PrivateRecords, _strict_json

_STATE_LIMIT=64*1024*1024
_NATIVE_LIMIT=25000
_SECONDS=30
_ERROR="native retirement unavailable; hold"

def need(ok):
    if not ok:raise hi.HistoryHeld(_ERROR)

def _remaining(deadline):
    value=deadline-time.monotonic()
    need(value>0)
    return value

def _raw(t,deadline):
    data=t.endpoint.call(["status","--json"],timeout=min(4,_remaining(deadline)))
    need(type(data) is bytes and 0<len(data)<=_STATE_LIMIT)
    result=_strict_json(data)
    need(type(result) is dict and type(result.get("tasks")) is dict and type(result.get("groups")) is dict
         and len(result["tasks"])<=_NATIVE_LIMIT)
    _remaining(deadline)
    return result

def _digest(value):
    # Exact type-sensitive canonical witness stays private/in-process, only
    # domain-bound HMAC of the entire source is persisted in the journal.
    from resource_delivery import _dispatch_digest
    return _dispatch_digest(value).hex()

def _expected_remove(raw,ident,tail):
    need(type(raw) is dict and type(raw.get("tasks")) is dict and type(raw.get("groups")) is dict
         and hi._hex(ident,hi._NATIVE_ID))
    tasks=raw["tasks"]
    need(0<len(tasks)<=_NATIVE_LIMIT and ident in tasks and tail is not None
         and type(tail) is dict and ident!=tail.get("task_id"))
    ids=set()
    for key,row in tasks.items():
        need(hi._hex(key,hi._NATIVE_ID) and int(key)<2**64 and type(row) is dict
             and type(row.get("id")) is int and str(row["id"])==key)
        hi._stamp(row["created_at"]);ids.add(int(key))
    need(tail["task_id"]==max(tasks,key=int))
    for key,row in tasks.items():
        deps=row.get("dependencies");status=row.get("status")
        need(type(deps) is list and all(type(d) is int and 0<=d<2**64 for d in deps)
             and len(set(deps))==len(deps) and int(key) not in deps and set(deps)<=ids
             and int(ident) not in deps and type(status) is dict
             and (set(status)=={"Done"} or status=={"Stashed":{"enqueue_at":None}}))
    need(set(tasks[ident]["status"])=={"Done"} and tasks[tail["task_id"]]["created_at"]==tail["created_at"])
    # Caller owns a strict parsed/authenticated complete raw observation.
    # Exact header and all peer fields, including opaque metadata, remain.
    return {**raw,"tasks":{k:r for k,r in tasks.items() if k!=ident}}

def _persisted(root,expected,deadline,*,sync):
    """Owner-only exact persisted State, plain OR gzip, no partial/coexisting
    variant. Pueue 4.0.5 save renames without explicit fsync; after the native
    ACK, sync this actual file and its parent and reconfirm exact identity.
    No rewriting native state, never infer from status alone.
    """
    root=Path(root)
    need(type(sync) is bool)
    with PrivateRecords(root)._directory() as fd:
        parent=hi._dir_pin(os.fstat(fd))
        need(root.resolve(strict=True)==root and hi._dir_pin(root.lstat())==parent)
        def selection():
            need(all(hi._absent(fd,n) for n in ("state.json.partial","state.json.gz.partial")))
            names=[n for n in ("state.json","state.json.gz") if not hi._absent(fd,n)]
            need(len(names)==1);return names[0]
        name=selection()
        handle=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        with os.fdopen(handle,"rb") as stream:
            st=os.fstat(stream.fileno());pin=hi._pin(st)
            need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                 and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1 and 0<st.st_size<=_STATE_LIMIT)
            hi._same_file(fd,name,pin);_remaining(deadline)
            raw=stream.read(_STATE_LIMIT+1)
            need(len(raw)==st.st_size and len(raw)<=_STATE_LIMIT and hi._pin(os.fstat(stream.fileno()))==pin)
            if name.endswith(".gz"):
                with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:raw=gz.read(_STATE_LIMIT+1)
            need(0<len(raw)<=_STATE_LIMIT and _digest(_strict_json(raw))==expected)
            _remaining(deadline);hi._same_file(fd,name,pin)
            if sync:
                os.fsync(stream.fileno());os.fsync(fd)
            need(hi._pin(os.fstat(stream.fileno()))==pin and selection()==name)
            hi._same_file(fd,name,pin)
        need(hi._dir_pin(os.fstat(fd))==parent==hi._dir_pin(root.lstat()) and selection()==name)
        _remaining(deadline)
    return True

def _logs(t,ident,archive_items,deadline,*,removed=False,sync=False):
    """Pin all peer log metadata, exact target archived bytes or absence.
    Native remove owns target log unlink. Do not manually delete any log.
    A nonempty unarchived target is HOLD; C archive preserves exact log.
    """
    from resource_history_retirement import _native_log
    root=t.endpoint.root/"data"/"task_logs";name=ident+".log";key="native-log/"+name
    # C3 captures raw log bytes separately from protected diagnostics.
    need(all(k==key or not k.startswith("native-log/") for k in archive_items))
    before=_native_log(t,ident)
    if len(before[0])==2:
        # A genuine absent log directory is valid for no-start; pin its
        # exact existing parent and absence without creating anything.
        with PrivateRecords(root.parent)._directory() as fd:
            parent=hi._dir_pin(os.fstat(fd))
            need(parent==before[0][-1]==hi._dir_pin(root.parent.lstat())
                 and hi._absent(fd,root.name) and before[1:]==(None,None)
                 and key not in archive_items)
            if sync:os.fsync(fd)
            need(_native_log(t,ident)==before and hi._absent(fd,root.name))
            return (before[0],None,())
    need(len(before[0])==3)
    with PrivateRecords(root)._directory() as fd:
        parent=hi._dir_pin(os.fstat(fd))
        def inventory():
            names=sorted(os.listdir(fd));need(len(names)<=_NATIVE_LIMIT)
            items={}
            for n in names:
                _remaining(deadline)
                need(n.endswith(".log") and hi._hex(n[:-4],hi._NATIVE_ID))
                st=os.stat(n,dir_fd=fd,follow_symlinks=False)
                need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                     and stat.S_IMODE(st.st_mode) in (0o400,0o600) and st.st_nlink==1)
                items[n]=hi._pin(st)
            need(sorted(os.listdir(fd))==names and hi._dir_pin(os.fstat(fd))==parent==hi._dir_pin(root.lstat()))
            return items
        peers=inventory()
        need(before[1]==peers.get(name))
        if removed:need(name not in peers and before[2] is None)
        # Exact absence distinct from empty. Refuse unarchived even empty
        # changed log in a newly authored C record; no historical guess.
        else:need(before[2]==archive_items.get(key))
        if sync:os.fsync(fd)
        need(inventory()==peers and _native_log(t,ident)==before)
    return (before[0],parent,tuple(sorted(peers.items())))

def _after_logs(pin,ident):
    return (pin[0],pin[1],tuple((n,s) for n,s in pin[2] if n!=ident+".log"))

def _artifacts(t,history,token,record,ident):
    """Archived target HOT/source names must be absent; pin exact peer
    waiting/outcome metadata. No unlink of worker/health or any source here.
    """
    from resource_history_retirement import _source_specs,_directory_inventory
    out=[]
    for category,root,predicate in _source_specs(t,history,token,record,ident):
        if category in ("waiting","outcome"):
            with PrivateRecords(root.parent)._directory() as fd:
                if hi._absent(fd,root.name):
                    parent=hi._dir_pin(os.fstat(fd))
                    need(record["terminal_facts"]["proof_kind"]=="VERIFIED_NO_START"
                         and parent==hi._dir_pin(root.parent.lstat()) and hi._absent(fd,root.name))
                    out.append((category,parent,None));continue
        with PrivateRecords(root)._directory() as fd:
            parent,entries=_directory_inventory(fd)
            need(parent==hi._dir_pin(root.lstat()) and not any(predicate(n) is True for n in entries))
            if category=="outcome":need(not any(n.startswith(token+"-") for n in entries))
            out.append((category,parent,tuple(sorted(entries.items()))))
    return tuple(out)

def _archive_proof(history,record,raw_row,witness):
    import resource_history_runtime as hr
    import resource_history_lookup as hl
    import resource_history_cold as hc
    from resource_history_retirement import _verify_existing_archive
    ctx=[history.index.scope,history.index.identity_ref,witness.epoch]
    items=_verify_existing_archive(history.archive,record,history.keys["archive"],ctx)
    need(type(items) is dict and items["native/row.json"]==hi._canonical(raw_row))
    issuance=hc.ColdIssuance(hr._scope_tuple(history.index.scope),hr._ref_tuple(history.index.identity_ref),
        witness.epoch,record["alias"],record["contract"],hl.Binding(**record["binding"]),hr._ref_tuple(record["key_ref"]),
        record["key_proof"],record["manager_config"],record["policy"],record["projected_fingerprint"],
        record["terminal"],record["archive"],True,record["native_row_proof"])
    facts=record["terminal_facts"]
    hi._terminal_facts(facts,record["binding"],record["terminal"],"ARCHIVED")
    if facts["proof_kind"]=="STARTED_EXIT":
        fields=hc.issue_retained_fields(raw_row,issuance,history.keys["cold"])
    elif facts["proof_kind"]=="VERIFIED_NO_START":
        # Dedicated C3 authenticated no-execution archive domain only.
        fields=hc.issue_no_start_fields(raw_row,issuance,facts,history.keys["cold"])
    else:raise hi.HistoryHeld(_ERROR)
    need(set(fields)=={"native_presence","native_row_proof","projected_fingerprint","manager_config","policy"}
         and hi._canonical(fields)==hi._canonical({k:record[k] for k in fields}) )
    return items

def _projection_read(history,descriptor,facts,now):
    import resource_history_projection as projection
    jobs=projection.read_facts(history,descriptor,now)
    fact=facts["telemetry"]
    relevant=[row for row in jobs if row[0]==fact["key"] or row[1]==fact["task_id"]]
    if fact["ended"]>=now-14*86400:
        expected=(fact["key"],fact["task_id"],fact["created"],fact["kind"],fact["repo_hash"],fact["command_hash"],
                  "Done",fact["enqueued"],fact.get("reported_start",fact["started"]),fact["ended"],
                  fact["result"],fact["exit_code"],None,now)
        need(len(relevant)==1 and hi._canonical(relevant[0])==hi._canonical(expected))
    else:need(not relevant)
    return _digest(jobs)

def _source_proof(key,raw_digest,hot,records,registry_pin,metadata,artifacts,logs,archive,projection,output):
    return hmac.new(key,b"history-retirement-remove-source-v1\0"+hi._canonical([
        raw_digest,hot,records,registry_pin,metadata,artifacts,logs,archive,projection,output]),hashlib.sha256).hexdigest()

def _remove_locked(t,token,gate,controller,check_host,check_worker,output_check,now,deadline,*,before_mutation=None):
    """Actual single operation, caller holds all existing authority fences.
    On any failure after journal creation, retain it. Never compensate or
    repeat native remove, including a lost or malformed acknowledgement.
    """
    import resource_history_runtime as hr
    import resource_park as park
    from resource_compatible_upgrade import verify_output_quiescent
    from resource_history_retirement import _verify_no_target_output
    history=t.history_runtime
    need(history is not None and history.transport is t and hi._hex(token,hi._HEX32)
         and t.history==history.envelopes and t.manager_root==history.manager
         and t.diagnostic_root==history.diagnostics and park.ROOT==history.registry
         and park.INDEX==history.registration_index and hi._finite_time(now))
    lock=park.dispatch_lock_pin(gate,controller)
    def fence():
        _remaining(deadline)
        need(check_host() is True and check_worker() is True
             and park.dispatch_lock_pin(gate,controller)==lock and not t.rt.lease_names()
             and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists()
             and not t.rt.exists_strict(park.FREEZE) and time.time()>=now)
        t.rt.ensure_current_config();t.rt.check_emergency();t.endpoint.verify()
        return True
    fence();output_digest=verify_output_quiescent(t,output_check);_verify_no_target_output(t,token)
    records,registry_pin=park._dispatch_registry()
    need(not any(r["phase"]=="dispatching" for r in records.values()))
    t.unfinished_direct()
    obs=t.capture_dispatch(gate,controller);raw=_raw(t,deadline)
    need(_digest(raw)==obs.evidence["raw"].hex())
    park._registration_queue_proof(obs.state,records,obs.fingerprint)
    with t.dispatch_read_scope(gate):
        lane=t.lane()
        with lane.snapshot_generation():
            witness,root,pairs=history.verify_hot(lane)
            need(hi._c_enabled(root["runtime"]))
            record=history.index.lookup_token(token)
            need(record is not None and record["state"]=="ARCHIVED" and record["native_presence"]=="RETAINED"
                 and record.get("terminal_facts",{}).get("proof_kind") in ("STARTED_EXIT","VERIFIED_NO_START")
                 and record["binding"]["config_digest"]==root["runtime"]["endpoint_config"]
                 and record["manager_config"]==root["config_digest"]
                 and record["policy"]==root["runtime"]["policy"]
                 and history.index.current()==witness)
            ident=record["binding"]["task_id"]
            need(ident not in records and token not in dict(pairs))
            _,cold,_,_=history._partition(raw,(witness,root,pairs))
            need(ident in cold and t.binding(ident,cold[ident])[0].token==token)
            t._reconfirm_dispatch()
    tail=root["native_tail"]
    need(hi._canonical(hr.native_tail(raw,t,history.keys["tail"]))==hi._canonical(tail))
    expected=_expected_remove(raw,ident,tail)
    items=_archive_proof(history,record,raw["tasks"][ident],witness)
    artifacts=_artifacts(t,history,token,record,ident)
    logs=_logs(t,ident,items,deadline)
    projected=root["runtime"]["projection"]
    facts=record["terminal_facts"];projection_digest=_projection_read(history,projected,facts,now)
    need(_persisted(t.endpoint.root/"data",_digest(raw),deadline,sync=False))
    hot=hi.runtime_projection(pairs);metadata=t._snapshot_metadata_pin()
    need(metadata==obs.evidence["metadata"])
    cold_after=hr.retained_descriptor({i:r for i,r in cold.items() if i!=ident},
                                      hr.aggregate_context(history.index,root),history.keys["aggregate"])
    def source_proof(raw_digest,log_pin,observed_hot):
        return _source_proof(history.keys["archive"],raw_digest,observed_hot,records,registry_pin,
                             metadata,artifacts,log_pin,record["archive"],projected,output_digest)
    before=source_proof(_digest(raw),logs,hot)
    after=source_proof(_digest(expected),_after_logs(logs,ident),hot)
    removed={**record,"native_presence":"REMOVED"}
    plan=history.index.plan_retirement(witness,token,removed,pairs,cold_after,projected,before,after)
    plan_sha=hi._sha(hi._canonical(plan))
    def common():
        fence();obs.check();t._recheck_dispatch_keys(obs.evidence["custody"])
        need(t._snapshot_metadata_pin()==metadata and park._dispatch_registry(records)[1]==registry_pin
             and _artifacts(t,history,token,record,ident)==artifacts
             and _archive_proof(history,record,raw["tasks"][ident],witness)==items
             and _projection_read(history,projected,facts,now)==projection_digest
             and verify_output_quiescent(t,output_check)==output_digest)
    common()
    need(_digest(_raw(t,deadline))==_digest(raw) and _logs(t,ident,items,deadline)==logs
         and _persisted(t.endpoint.root/"data",_digest(raw),deadline,sync=False)
         and history.index.current()==witness)
    if before_mutation is not None:need(before_mutation() is True)
    root_witness=history.index.begin_retirement(witness,plan,pairs)
    def pending(phase):
        with history._retirement_active_scope(plan,phase) as (_,pending_root):
            need(hi._canonical(pending_root["native_tail"])==hi._canonical(tail)
                 and hi._canonical(pending_root["runtime"]["projection"])==hi._canonical(projected))
            with t.dispatch_read_scope(gate):
                lane=t.lane()
                with lane.snapshot_generation():
                    observed_hot=hi.runtime_projection(history.hot_pairs(lane))
                    need(hi._canonical(observed_hot)==hi._canonical(hot)==hi._canonical(pending_root["runtime"]["hot"]))
                    t._reconfirm_dispatch()
            return observed_hot
    common();pending("prepared")
    need(_digest(_raw(t,deadline))==_digest(raw) and _logs(t,ident,items,deadline)==logs
         and _persisted(t.endpoint.root/"data",_digest(raw),deadline,sync=False))
    fence()
    # Official Pueue4.0.5 exact one-ID request. Failure, lost ACK or unexpected
    # output leaves authenticated journal; do not re-remove or auto-reconcile.
    ack=t.endpoint.call(["remove",ident],timeout=min(4,_remaining(deadline)))
    need(ack==("Tasks removed from list: "+ident+"\n").encode("ascii"))
    phase=["prepared"]
    def verify(actual,stage):
        need(stage=="native_removed" and hi._canonical(actual)==hi._canonical(plan))
        common();observed_hot=pending(phase[0])
        fresh=_raw(t,deadline)
        need(_digest(fresh)==_digest(expected))
        actual_logs=_logs(t,ident,items,deadline,removed=True,sync=True)
        need(actual_logs==_after_logs(logs,ident)
             and _persisted(t.endpoint.root/"data",_digest(expected),deadline,sync=True)
             and _digest(_raw(t,deadline))==_digest(expected)
             and _logs(t,ident,items,deadline,removed=True)==actual_logs)
        common();pending(phase[0])
        proof=source_proof(_digest(fresh),actual_logs,observed_hot)
        need(proof==after)
        phase[0]="verified"
        return {"plan_sha256":plan_sha,"stage":stage,"archive":record["archive"],
                "projection":projected,"source_proof":proof}
    result=history.index.finish_remove(root_witness,plan_sha,pairs,verify)
    common();w,active=history.read_root()
    need(w==result and history.index.lookup_token(token)==removed
         and hi._canonical(active["runtime"]["projection"])==hi._canonical(projected)
         and _digest(_raw(t,deadline))==_digest(expected)
         and _logs(t,ident,items,deadline,removed=True)==_after_logs(logs,ident)
         and _persisted(t.endpoint.root/"data",_digest(expected),deadline,sync=True))
    return result

def remove_one(transport,token,*,before_mutation=None):
    """Only a single previously authenticated archive may be removed."""
    from resource_compatible_upgrade import migration_output_fence
    from resource_history_retirement import _lock_target_worker,_retirement_host_scope
    t=transport;history=t.history_runtime
    need(history is not None and hi._hex(token,hi._HEX32))
    deadline=time.monotonic()+_SECONDS
    with _retirement_host_scope(t) as check_host:
        with t.rt.lock(t.rt.S/"resource-park-controller.lock") as controller,t.rt.Gate(wait=0) as gate:
            with contextlib.ExitStack() as stack:
                history.read_root();record=history.index.lookup_token(token)
                need(record is not None and record["state"]=="ARCHIVED" and record["native_presence"]=="RETAINED"
                     and record.get("terminal_facts",{}).get("proof_kind") in ("STARTED_EXIT","VERIFIED_NO_START"))
                facts=record["terminal_facts"]
                check_worker=_lock_target_worker(t,token,facts["kind"],stack,allow_absent=facts["proof_kind"]=="VERIFIED_NO_START")
                output_check,_=stack.enter_context(migration_output_fence(t.endpoint.root))
                return _remove_locked(t,token,gate,controller,check_host,check_worker,output_check,time.time(),deadline,before_mutation=before_mutation)
