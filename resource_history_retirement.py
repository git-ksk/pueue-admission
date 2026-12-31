"""Private C3 retirement file primitives.

These functions do not establish native/worker/START authority. The narrow
retirement orchestrator must hold those existing fences, prove eligibility,
and authenticate the exact index plan before invoking the write operations.
Never call from normal submission or dispatcher paths.
"""
from dataclasses import dataclass, field
import contextlib
import base64
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat

# Authenticate package dependencies before directly importing cryptography.
from resource_payload import PrivateRecords
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import resource_history_index as hi

ARCHIVE_LIMIT=32*1024*1024
_MAX_DIRECTORY_ENTRIES=8192
_COMPONENT=re.compile(r"[A-Za-z0-9_.-]{1,255}",re.ASCII)

def _name(value):
    hi._need(type(value) is str and value not in (".","..") and _COMPONENT.fullmatch(value) is not None)
    return value

def _manifest(items,key):
    return [[name,len(value),hmac.new(key,b"history-archive-file-v1\0"+name.encode()+b"\0"+value,
                 hashlib.sha256).hexdigest()] for name,value in sorted(items.items())]

@dataclass(frozen=True)
class _PreparedArchive:
    # Sensitive bytes never appear in repr/logs or the index plan.
    token: str
    raw: bytes=field(repr=False)
    descriptor: dict
    aad: bytes=field(repr=False)

def _prepare_archive(token,items,key,context):
    """Prepare exact ciphertext and commitment BEFORE the durable plan."""
    hi._need(hi._hex(token,hi._HEX32) and type(key) is bytes and len(key)==32
             and type(items) is dict and items
             and all(type(k) is str and len(k.split("/"))==2 and all(_name(n) for n in k.split("/"))
                     and type(v) is bytes for k,v in items.items())
             and sum(len(v) for v in items.values())<=ARCHIVE_LIMIT)
    aad=hi._canonical(["history-archive-v1",context,token])
    manifest=_manifest(items,key)
    plain=hi._canonical({"manifest":manifest,"items":{k:base64.b64encode(v).decode("ascii") for k,v in items.items()}})
    hi._need(len(plain)<=ARCHIVE_LIMIT*2)
    nonce=secrets.token_bytes(12);raw=nonce+AESGCM(key).encrypt(nonce,plain,aad)
    descriptor={"kind":"terminal","ref":token,"manifest_sha256":hi._sha(hi._canonical(manifest)),
                "bytes":len(raw),"proof_sha256":hi._sha(raw)}
    hi._archive(descriptor,token,"ARCHIVED")
    return _PreparedArchive(token,raw,descriptor,aad)

def _read_archive(root,prepared,items,key):
    """Authenticate exact still-present archive bytes/manifest, no plaintext output."""
    hi._need(type(prepared) is _PreparedArchive and type(key) is bytes and len(key)==32)
    manifest=_manifest(items,key)
    expected=hi._canonical({"manifest":manifest,"items":{k:base64.b64encode(v).decode("ascii") for k,v in items.items()}})
    with PrivateRecords(root)._directory() as fd:
        raw,pin=hi._read(fd,prepared.token+".archive",ARCHIVE_LIMIT*2+64)
        hi._need(raw==prepared.raw and len(raw)==prepared.descriptor["bytes"]
                 and hi._sha(raw)==prepared.descriptor["proof_sha256"]
                 and hi._sha(hi._canonical(manifest))==prepared.descriptor["manifest_sha256"]
                 and AESGCM(key).decrypt(raw[:12],raw[12:],prepared.aad)==expected)
        hi._same_file(fd,prepared.token+".archive",pin)
    return prepared.descriptor.copy()

def _verify_existing_archive(root,record,key,context):
    """C4 offline exact ciphertext/manifest readback; private bytes only.
    Caller must bind the returned native row to the authenticated tombstone.
    """
    token=record["binding"]["token"];descriptor=record["archive"]
    hi._archive(descriptor,token,"ARCHIVED")
    with PrivateRecords(root)._directory() as fd:
        encrypted,pin=hi._read(fd,token+".archive",ARCHIVE_LIMIT*2+64)
        hi._need(len(encrypted)==descriptor["bytes"] and hi._sha(encrypted)==descriptor["proof_sha256"])
        aad=hi._canonical(["history-archive-v1",context,token])
        plain=AESGCM(key).decrypt(encrypted[:12],encrypted[12:],aad)
        archive=hi._parse(plain)
        hi._need(len(plain)<=ARCHIVE_LIMIT*2 and hi._canonical(archive)==plain
                 and hi._shape(archive,("manifest","items")) and type(archive["items"]) is dict)
        items={name:base64.b64decode(value,validate=True) for name,value in archive["items"].items()}
        hi._need(items and sum(len(v) for v in items.values())<=ARCHIVE_LIMIT
                 and all(len(k.split("/"))==2 and all(_name(n) for n in k.split("/")) for k in items))
        manifest=_manifest(items,key)
        hi._need(hi._canonical(manifest)==hi._canonical(archive["manifest"])
                 and hi._sha(hi._canonical(manifest))==descriptor["manifest_sha256"])
        hi._same_file(fd,token+".archive",pin)
        return items


def _publish_archive(root,prepared,items,key,check_plan):
    """Exactly one O_EXCL archive write; caller verifies the prepared fence."""
    hi._need(type(prepared) is _PreparedArchive and check_plan() is True)
    with PrivateRecords(root)._directory() as fd:
        hi._publish_new(fd,prepared.token+".archive",prepared.raw)
    hi._need(check_plan() is True)
    return _read_archive(root,prepared,items,key)

def _directory_inventory(fd):
    parent=hi._dir_pin(os.fstat(fd))
    names=sorted(os.listdir(fd));hi._need(len(names)<=_MAX_DIRECTORY_ENTRIES)
    entries={}
    for name in names:
        _name(name);st=os.stat(name,dir_fd=fd,follow_symlinks=False)
        hi._need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid()
                 and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in (0o400,0o600))
        entries[name]=hi._pin(st)
    hi._need(parent==hi._dir_pin(os.fstat(fd)))
    return parent,entries

def _read_source(fd,name,expected,limit):
    h=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
    with os.fdopen(h,"rb") as f:
        hi._need(hi._pin(os.fstat(f.fileno()))==expected and 0<=expected[5]<=limit)
        data=f.read(limit+1)
        hi._need(len(data)==expected[5] and hi._pin(os.fstat(f.fileno()))==expected
                 and hi._pin(os.stat(name,dir_fd=fd,follow_symlinks=False))==expected)
        return data

@dataclass(frozen=True)
class _SourceDirectory:
    category:str
    root:Path
    parent:tuple
    entries:dict=field(repr=False)
    selected:tuple
    present:bool=True

@dataclass(frozen=True)
class _SourceFiles:
    directories:tuple
    items:dict=field(repr=False)

def _capture_sources(specifications):
    """Capture only named target files, with exact peer metadata pins.

    Each specification is (category, owner-private root, predicate).
    Shared identity/generation files and peer records remain outside target.
    """
    directories=[];items={};total=0;parents=set();categories=set()
    for category,root,select in specifications:
        _name(category);hi._need(category not in categories)
        categories.add(category);root=Path(root)
        if category in ("waiting","outcome"):
            with PrivateRecords(root.parent)._directory() as fd:
                if hi._absent(fd,root.name):
                    parent=hi._dir_pin(os.fstat(fd))
                    hi._need(parent==hi._dir_pin(root.parent.lstat()) and hi._absent(fd,root.name))
                    directories.append(_SourceDirectory(category,root,parent,{},(),False));continue
        with PrivateRecords(root)._directory() as fd:
            parent,entries=_directory_inventory(fd)
            hi._need(parent not in parents and parent==hi._dir_pin(root.lstat()))
            parents.add(parent)
            selected=tuple(name for name in entries if select(name) is True)
            for name in selected:
                data=_read_source(fd,name,entries[name],ARCHIVE_LIMIT-total)
                items[category+"/"+name]=data;total+=len(data)
            hi._need(_directory_inventory(fd)==(parent,entries))
        directories.append(_SourceDirectory(category,root,parent,entries,selected))
    hi._need(total<=ARCHIVE_LIMIT and items)
    return _SourceFiles(tuple(directories),items)

def _check_sources(source,*,retired=False):
    """Compare exact known originals/peer entries; never infer from absence."""
    hi._need(type(source) is _SourceFiles and type(retired) is bool)
    for directory in source.directories:
        if not directory.present:
            with PrivateRecords(directory.root.parent)._directory() as fd:
                hi._need(hi._dir_pin(os.fstat(fd))==directory.parent==hi._dir_pin(directory.root.parent.lstat())
                         and hi._absent(fd,directory.root.name))
            continue
        with PrivateRecords(directory.root)._directory() as fd:
            expected={n:p for n,p in directory.entries.items() if not retired or n not in directory.selected}
            hi._need(_directory_inventory(fd)==(directory.parent,expected)
                     and hi._dir_pin(directory.root.lstat())==directory.parent)
            if not retired:
                for name in directory.selected:
                    value=source.items[directory.category+"/"+name]
                    hi._need(_read_source(fd,name,expected[name],len(value))==value)
            hi._need(_directory_inventory(fd)==(directory.parent,expected))
    return True

def _retire_sources(source,check_committed,check_archive):
    """Retire exact captured originals only after durable tombstone+archive.

    No retry or compensation. If any unlink, fsync or peer check fails while
    the caller's journal is still active, the runtime must remain HOLD.
    """
    hi._need(check_committed() is True and check_archive() is True and _check_sources(source))
    for directory in source.directories:
        if not directory.present:continue
        with PrivateRecords(directory.root)._directory() as fd:
            expected=dict(directory.entries)
            for name in directory.selected:
                hi._need(check_committed() is True and check_archive() is True
                         and hi._dir_pin(directory.root.lstat())==directory.parent
                         and _directory_inventory(fd)==(directory.parent,expected))
                raw=source.items[directory.category+"/"+name]
                hi._need(_read_source(fd,name,expected[name],len(raw))==raw)
                hi._same_file(fd,name,expected[name])
                os.unlink(name,dir_fd=fd);os.fsync(fd)
                del expected[name]
                hi._need(_directory_inventory(fd)==(directory.parent,expected))
    hi._need(_check_sources(source,retired=True) and check_committed() is True and check_archive() is True)


def _native_log(t,ident,limit=ARCHIVE_LIMIT):
    """One exact Pueue 4.0.5 task log, never remove at archive time.

    Each existing parent is owner-only/no-follow. Genuine absent log (e.g.
    dependency failure before spawn) is pinned separately; other errors HOLD.
    """
    hi._need(hi._hex(ident,hi._NATIVE_ID) and type(limit) is int and 0<=limit<=ARCHIVE_LIMIT)
    root=t.endpoint.root;parents=[]
    for name in ("data","task_logs"):
        with PrivateRecords(root)._directory() as fd:
            pin=hi._dir_pin(os.fstat(fd));hi._need(pin==hi._dir_pin(root.lstat()))
            parents.append(pin)
            if hi._absent(fd,name):return (tuple(parents),None,None)
        root=root/name
    with PrivateRecords(root)._directory() as fd:
        pin=hi._dir_pin(os.fstat(fd));hi._need(pin==hi._dir_pin(root.lstat()))
        parents.append(pin);name=ident+".log"
        if hi._absent(fd,name):return (tuple(parents),None,None)
        st=os.stat(name,dir_fd=fd,follow_symlinks=False)
        hi._need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1
                 and stat.S_IMODE(st.st_mode) in (0o400,0o600) and st.st_size<=limit)
        file_pin=hi._pin(st);raw=_read_source(fd,name,file_pin,limit)
        hi._need(hi._dir_pin(os.fstat(fd))==pin==hi._dir_pin(root.lstat()))
        return tuple(parents),file_pin,raw


def _native_log_identity(observation):
    parents,pin,data=observation
    return [parents,pin,None if data is None else hi._sha(data)]


def _source_identity(source,retired):
    # Only HMAC of this private identity is stored in the plan. Include exact
    # peers as well as selected filenames; never export raw payload or paths.
    return [[d.category,d.present,list(d.parent),[[n,list(p)] for n,p in d.entries.items()
                 if not retired or n not in d.selected]] for d in source.directories]

def _source_proof(key,raw,hot,records,source,index_bytes,retired):
    return hmac.new(key,b"history-retirement-source-v1\0"+hi._canonical([
        raw.hex(),hot,records,_source_identity(source,retired),hi._sha(index_bytes),retired]),hashlib.sha256).hexdigest()

def started_outcomes(t,token,ident,row,argv):
    """Only retire helper files bound to the verified payload launch."""
    import resource_owned_helper as helper
    import resource_waiting as waiting
    names={token+"-launch.json",token+"-exit.json"}
    split=helper.split(argv,t.rt.B/"resource-owned-helper")
    if split is not None:
        protocol=split[2]
        state=t.rt.S
        launch=waiting.verified_launch(state,waiting.read_waiting_for_outcome(state,token),
            task=ident,created=row["created_at"],token=token,kind=row["_protected_info"][0],
            native=waiting.native_attempt(row["status"]))
        helper.terminal(state,launch,protocol)
        names.update(token+"-helper-"+part+".json" for part in ("intent","start","done"))
        if protocol==helper.COOPERATIVE_PROTOCOL:names.add(token+"-helper-armed.json")
    return names

def _source_specs(t,history,token,record,ident):
    from resource_waiting import OUTCOME_SUFFIXES
    outcomes={token+s for s in OUTCOME_SUFFIXES}
    return (("envelope",history.envelopes,lambda n:n.startswith(token+".") or n==record["alias"]+".intent"),
            ("diagnostic",history.diagnostics,lambda n:n.startswith(token+".")),
            ("manager",history.manager,lambda n:n=="resource-payload-token-"+token+".json"),
            ("waiting",t.rt.S/"resource-waiting",lambda n:n==token+".json"),
            ("outcome",t.rt.S/"resource-outcomes",lambda n:n in outcomes),
            ("registry",history.registry,lambda n:n==ident+".json"))

def _verify_no_target_output(t,token):
    """Existing controls are not retired by C3. Preserve their access rights."""
    from resource_compatible_upgrade import output_snapshot
    from resource_output import OutputService,OutputPolicy
    root=t.endpoint.root;control=output_snapshot(root)["dirs"]["output-control"]
    if control is None:return
    names=[name for name,_ in control[1] if name.endswith(".grant")]
    if not names:return
    service=OutputService(t,OutputPolicy(),root/"output-control",root/"output-exports")
    lane=t.lane()
    with PrivateRecords(root/"output-control")._directory() as fd:
        for name in names:
            grant=service.control.signed(lane,fd,name)
            hi._need(grant["request"]["token"]!=token)

def _lock_target_worker(t,token,kind,stack,*,allow_absent=False):
    """Nonblocking existing lock acquisition, no worker creation or stop."""
    import fcntl
    from resource_compatible_upgrade import lock_pin
    slot="extra" if kind=="parallel" else "v2-"+token
    names=["resource-"+slot+("-slot" if slot=="extra" else "")+".lock",
           "resource-"+slot+"-health.lock"]
    with PrivateRecords(t.rt.S)._directory() as fd:
        missing=[hi._absent(fd,name) for name in names]
        parent=hi._dir_pin(os.fstat(fd));hi._need(parent==hi._dir_pin(t.rt.S.lstat()))
    if any(missing):
        hi._need(allow_absent and all(missing))
        def absent_check():
            with PrivateRecords(t.rt.S)._directory() as fd:
                hi._need(hi._dir_pin(os.fstat(fd))==parent==hi._dir_pin(t.rt.S.lstat())
                         and all(hi._absent(fd,name) for name in names))
            return True
        return absent_check
    held=[]
    for name in names:
        p=t.rt.S/name
        fd=os.open(p,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
        stack.callback(os.close,fd)
        pin=lock_pin(p,fd,empty=False)
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        hi._need(lock_pin(p,fd,empty=False)==pin)
        held.append((p,fd,pin))
    def check():
        hi._need(all(lock_pin(p,fd,empty=False)==pin for p,fd,pin in held))
        return True
    return check

def _archive_locked(t,token,gate,controller,check_host,check_worker,output_check,now,*,before_mutation=None):
    """One real Gate/controller-held, already-terminal archive transition.

    Does not remove a native row, start a job, resolve ambiguity or retry a
    journal. A partial operation is denied by the authenticated index fence.
    """
    import runpy
    import resource_delivery as delivery
    import resource_history_runtime as hr
    import resource_history_lookup as hl
    import resource_history_cold as hc
    import resource_history_projection as projection
    import resource_migration_route as route
    import resource_park as park
    import resource_waiting as waiting
    from resource_compatible_upgrade import verify_output_quiescent
    from resource_payload import _json,_strict_json
    history=t.history_runtime
    hi._need(history is not None and history.transport is t and hi._hex(token,hi._HEX32)
             and t.history==history.envelopes and t.manager_root==history.manager
             and t.diagnostic_root==history.diagnostics and park.ROOT==history.registry
             and park.INDEX==history.registration_index and hi._finite_time(now))
    lock=park.dispatch_lock_pin(gate,controller)
    def fence():
        hi._need(check_host() is True and check_worker() is True
                 and park.dispatch_lock_pin(gate,controller)==lock and not t.rt.lease_names()
                 and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists()
                 and not t.rt.exists_strict(park.FREEZE))
        t.rt.ensure_current_config();t.rt.check_emergency();t.endpoint.verify()
        return True
    fence()
    output_digest=verify_output_quiescent(t,output_check)
    _verify_no_target_output(t,token)
    records,registry_pin=park._dispatch_registry()
    hi._need(not any(rec["phase"]=="dispatching" for rec in records.values()))
    t.unfinished_direct()
    obs=t.capture_dispatch(gate,controller);raw=hr._migration_raw(t)
    hi._need(delivery._dispatch_digest(raw)==obs.evidence["raw"]
             and all(set(row["status"]) in ({"Done"},{"Stashed"}) for row in raw["tasks"].values()))
    park._registration_queue_proof(obs.state,records,obs.fingerprint)
    with t.dispatch_read_scope(gate):
        lane=t.lane()
        with lane.snapshot_generation():
            witness,root,pairs=history.verify_hot(lane)
            hi._need(hi._c_enabled(root["runtime"]))
            pair=dict(pairs).get(token)
            hi._need(pair is not None and pair["binding"] is not None)
            ident=pair["binding"]["task_id"]
            hi._need(root["native_tail"] is not None and int(ident)<int(root["native_tail"]["task_id"])
                     and ident in obs.evidence["rows"])
            for row in raw["tasks"].values():
                deps=row["dependencies"]
                hi._need(type(deps) is list and all(type(v) is int and v>=0 for v in deps) and int(ident) not in deps)
            bound,digest,contract,_=obs.evidence["rows"][ident]
            hi._need(bound.token==token and pair["contract"]==contract and bound.context.request_alias==pair["alias"]
                     and hi._canonical(hr._record(lane,bound.context,bound.native))==hi._canonical(pair))
            row=obs.state["tasks"][ident]
            hi._need(set(row["status"])=={"Done"})
            lane.verify_release(bound)
            status_module=runpy.run_path(str(Path(t.rt.__file__).resolve().parent/"resource-status"))
            receipt=status_module["payload_observation"](obs.state,ident)
            native_result=raw["tasks"][ident]["status"]["Done"]["result"]
            no_start=native_result=="DependencyFailed" or hi._shape(native_result,("FailedToSpawn",))
            if no_start:
                terminal=hc.no_start_terminal(raw["tasks"][ident],pair["binding"])
                proof_kind="VERIFIED_NO_START"
                # Actual observer must corroborate absence of any cleanup
                # fence/child result; its legacy wrapper=None is intentional.
                hi._need(receipt["pueue_state"]=="Done" and receipt["wrapper_result"] is None
                         and receipt["payload_state"]=="UNKNOWN" and receipt["payload_exit_code"] is None
                         and receipt["cleanup_fence"]=="NO_FENCE_OBSERVED")
                if native_result=="DependencyFailed":
                    deps=raw["tasks"][ident]["dependencies"]
                    hi._need(bool(deps) and any(str(d) in raw["tasks"] and
                         set(raw["tasks"][str(d)]["status"])=={"Done"}
                         and raw["tasks"][str(d)]["status"]["Done"]["result"]!="Success" for d in deps))
            else:
                attempt=waiting.native_attempt(row["status"]);hi._need(attempt is not None)
                lane.verify_entered(bound,attempt)
                terminal=route.normalize_protected_receipt(receipt,ident)
                proof_kind="STARTED_EXIT";hi._terminal(terminal,pair["binding"])
                hi._need(terminal["payload_state"]=="EXIT_OBSERVED")
            payload=lane.inspect(bound)
            telemetry=runpy.run_path(str(Path(t.rt.__file__).resolve().parent/"resource-telemetry"))
            hashes=lane.telemetry_digests(row,list(map(os.fsdecode,payload.argv)))
            info=telemetry["managed"](row,lookup=lambda r,argv:hashes if r is row and argv==list(map(os.fsdecode,payload.argv)) else None)
            hi._need(info is not None and info[:2]==(bound.context.kind,token))
            rec=records.get(ident);order=None
            if bound.context.route=="park":
                hi._need(rec is not None and rec["phase"]=="dispatched" and rec["authorized"] is True
                         and rec["token"]==token and rec["request_id"]==pair["alias"] and rec["request_hash"]==contract
                         and rec["task_created_at"]==pair["binding"]["created_at"] and rec["fingerprint"]==digest)
                order=rec["created"]
            else:hi._need(rec is None)
            inventory_fact=(ident,row["created_at"],telemetry["timestamp"](row["created_at"]),
                            telemetry["job_key"](ident,row),info,telemetry["state_fields"](row))
            # Exact existing telemetry semantics, including no fabricated
            # payload result or registry order when no dispatch record exists.
            fact=projection.from_verified_inventory(inventory_fact,pair["binding"],terminal,
                proof_kind=proof_kind,registry_created=order)
            facts={"schema":1,"proof_kind":proof_kind,"kind":info[0],"group":row["group"],"telemetry":projection.fact_fields(fact)}
            hi._terminal_facts(facts,pair["binding"],terminal,"ARCHIVED")
            _,cold,_,_=history._partition(raw,(witness,root,pairs))
            t._reconfirm_dispatch()
    # No read-only custody view survives any journal, ciphertext, registry,
    # index or source mutation. The exact captured private bytes are bounded.
    source=_capture_sources(_source_specs(t,history,token,pair,ident))
    # Bind helper proof to this attempt. The pre-journal _check_sources
    # below revalidates the captured bytes and identities after this read.
    outcomes=next(d for d in source.directories if d.category=="outcome")
    expected_outcomes=set() if no_start else started_outcomes(t,token,ident,row,payload.argv)
    hi._need({n for n in outcomes.entries if n.startswith(token+"-")}==expected_outcomes
             and set(outcomes.selected)==expected_outcomes)
    envelope={k.split("/",1)[1] for k in source.items if k.startswith("envelope/")}
    expected={pair["alias"]+".intent",*(token+s for s in (".reserved",".sealed",".bound",".release"))}
    if bound.context.route!="park":expected.add(token+".direct-returned")
    hi._need("manager/resource-payload-token-"+token+".json" in source.items
             and ("registry/"+ident+".json" in source.items)==(ident in records))
    if no_start:
        hi._need(envelope==expected and not any(k.startswith(("waiting/","outcome/","diagnostic/"))
                                                for k in source.items))
    else:
        expected.update(token+s for s in (".invoked",".attempt-observed",".entered",".claimed"))
        invocation={"schema":4,"queue":bound.native.queue,"config":bound.native.config_digest,"token":token,
                    "route":bound.context.route,"kind":bound.context.kind,"disk_mib":bound.context.disk_mib,
                    "floor_gib":bound.context.floor_gib}
        hi._need(envelope==expected and hi._canonical(_strict_json(source.items["envelope/"+token+".invoked"]))==hi._canonical(invocation)
                 and source.items["envelope/"+token+".claimed"]==b"claimed\n"
                 and "waiting/"+token+".json" in source.items and "outcome/"+token+"-launch.json" in source.items
                 and "outcome/"+token+"-exit.json" in source.items)
    # Full source proof establishes the exact historical raw row and
    # ciphertext, before changing the HOT identity or any artifact.
    items={**source.items,"native/row.json":hi._canonical(raw["tasks"][ident])}
    log=_native_log(t,ident,ARCHIVE_LIMIT-sum(map(len,items.values())))
    if log[2] is not None:items["native-log/"+ident+".log"]=log[2]
    context=[history.index.scope,history.index.identity_ref,witness.epoch]
    prepared=_prepare_archive(token,items,history.keys["archive"],context)
    issuance=hc.ColdIssuance(hr._scope_tuple(history.index.scope),hr._ref_tuple(history.index.identity_ref),
        witness.epoch,pair["alias"],contract,hl.Binding(**pair["binding"]),hr._ref_tuple(pair["key_ref"]),
        pair["key_proof"],bound.context.manager_config,bound.context.policy,digest,terminal,prepared.descriptor,True)
    if no_start:
        pinned=hc.pin_no_start_source(raw["tasks"][ident],issuance,facts,history.keys["cold"],no_execution_verified=True)
        fields=hc.issue_no_start_fields(raw["tasks"][ident],pinned,facts,history.keys["cold"])
    else:
        pinned=hc.pin_full_auth_source(raw["tasks"][ident],issuance,history.keys["cold"])
        fields=hc.issue_retained_fields(raw["tasks"][ident],pinned,history.keys["cold"])
    archived={**pair,"state":"ARCHIVED","terminal":terminal,"archive":prepared.descriptor,
              **fields,"terminal_facts":facts}
    projected=projection.prepare_append(history,root["runtime"]["projection"],facts,now)
    hot_after=[(k,v) for k,v in pairs if k!=token];records_after={i:r for i,r in records.items() if i!=ident}
    index_path=history.registration_index
    with PrivateRecords(index_path.parent)._directory() as fd:
        index_bytes,index_pin=hi._read(fd,index_path.name,max(park.REGISTRATION_INDEX_LIMIT,park._index_size(park.registration_index(records))))
    index_after=_json(park.registration_index(records_after)) if rec is not None else index_bytes
    hi._need(park._exact_index(park._validate_index(_strict_json(index_bytes)),park.registration_index(records)))
    cold_after=hr.retained_descriptor({**cold,ident:raw["tasks"][ident]},hr.aggregate_context(history.index,root),history.keys["aggregate"])
    def source_digest(retired,observed_hot,observed_records,observed_index):
        return _source_proof(history.keys["archive"],obs.evidence["raw"],hi.runtime_projection(observed_hot),
                             observed_records,source,observed_index,retired)
    before=source_digest(False,pairs,records,index_bytes);after=source_digest(True,hot_after,records_after,index_after)
    plan=history.index.plan_retirement(witness,token,archived,pairs,cold_after,projected.projection_after,before,after)
    plan_sha=hi._sha(hi._canonical(plan))
    fence();obs.check();t._recheck_dispatch_keys(obs.evidence["custody"])
    hi._need(t._snapshot_metadata_pin()==obs.evidence["metadata"] and park._dispatch_registry(records)[1]==registry_pin
             and delivery._dispatch_digest(hr._migration_raw(t))==obs.evidence["raw"]
             and verify_output_quiescent(t,output_check)==output_digest and _check_sources(source)
             and _native_log(t,ident)==log)
    if before_mutation is not None:hi._need(before_mutation() is True)
    root_witness=history.index.begin_retirement(witness,plan,pairs)
    phase=["prepared"]
    def check_plan():
        fence()
        with history._retirement_active_scope(plan,phase[0]):pass
        hi._need(output_check()==output_digest)
        return True
    _publish_archive(history.archive,prepared,items,history.keys["archive"],check_plan)
    projection.publish(projected,check_plan)
    def check_archive():
        return (_read_archive(history.archive,prepared,items,history.keys["archive"])==archived["archive"]
                and projection.verify(projected,plan["projection_after"]) is True)
    def verify(expected,stage):
        hi._need(hi._canonical(expected)==hi._canonical(plan))
        retired=stage=="archive_retired"
        if retired and phase[0]=="archive_committed" and verify.finished:phase[0]="verified"
        check_plan();hi._need(check_archive() and _check_sources(source,retired=retired)
             and delivery._dispatch_digest(hr._migration_raw(t))==obs.evidence["raw"]
             and verify_output_quiescent(t,output_check)==output_digest and _native_log(t,ident)==log)
        t._recheck_dispatch_keys(obs.evidence["custody"])
        with t.dispatch_read_scope(gate):
            fresh=t.lane()
            with fresh.snapshot_generation():
                observed_hot=history.hot_pairs(fresh)
                with history._retirement_active_scope(plan,phase[0]) as (_,pending_root):
                    hi._need(hi.runtime_projection(observed_hot)==pending_root["runtime"]["hot"])
                t._reconfirm_dispatch()
        observed_records=park.read()
        with PrivateRecords(index_path.parent)._directory() as fd:
            observed_index,_=hi._read(fd,index_path.name,max(park.REGISTRATION_INDEX_LIMIT,len(index_bytes),len(index_after)))
        hi._need(hi._canonical(observed_records)==hi._canonical(records_after if retired else records)
                 and observed_index==(index_after if retired else index_bytes))
        proof=source_digest(retired,observed_hot,observed_records,observed_index)
        hi._need(proof==(after if retired else before))
        if retired:verify.finished=True
        return {"plan_sha256":plan_sha,"stage":stage,"archive":archived["archive"],
                "projection":projected.projection_after,"source_proof":proof}
    verify.finished=False
    root_witness=history.index.commit_archive(root_witness,plan_sha,pairs,verify)
    phase[0]="archive_committed"
    projection.reclaim_obsolete(projected,plan["projection_after"],check_plan)
    _retire_sources(source,check_plan,check_archive)
    if rec is not None:
        check_plan()
        with PrivateRecords(index_path.parent)._directory() as fd:
            hi._need(hi._read(fd,index_path.name,max(park.REGISTRATION_INDEX_LIMIT,len(index_bytes)))==(index_bytes,index_pin))
            hi._replace(fd,index_path.name,index_after,index_pin)
    result=history.index.finish_archive(root_witness,plan_sha,hot_after,verify)
    fence()
    hi._need(history.read_root()[0]==result and _check_sources(source,retired=True) and check_archive()
             and hi._canonical(park.read())==hi._canonical(records_after)
             and delivery._dispatch_digest(hr._migration_raw(t))==obs.evidence["raw"] and _native_log(t,ident)==log)
    return result

@contextlib.contextmanager
def _retirement_host_scope(t):
    """Exact active manager scope for migrated and fresh-private C roots."""
    import resource_migration_route as route
    import resource_history_runtime as hr
    history=t.history_runtime
    hi._need(history is not None and history.transport is t)
    history.read_root();required=history.expected(t)
    if hr.fresh_activation(t):
        # Standalone genesis deliberately has NO host route to borrow.
        # Recheck exact independent exclusion and immutable activation on
        # every pending-plan stage; never read an unrelated manager queue.
        root=hr.fresh_host_exclusion(t.rt.H);raw=t.endpoint.activation_raw
        def check_host():
            hi._need(hr.fresh_host_exclusion(t.rt.H)==root and t.endpoint.activation_raw==raw
                     and history.expected(t)==required)
            t.endpoint.verify();t.rt.ensure_current_config()
            return True
        check_host();yield check_host;check_host()
        return
    login=Path(required["data"]["host_root"]).parent.parent
    with route.select_lock(login) as (host,lock,stable,_):
        raw,selected,manager,generation=route.read_active(host,lock,login)
        hi._need(manager==t.rt.H and selected.get("schema")==2
                 and Path(t.rt.__file__).resolve()==generation/"resource_runtime.py")
        def check_host():
            stable()
            hi._need(route.package.private_file(host/"selector.json",16384,0o600)==raw
                     and not os.path.lexists(host/"compatible-upgrade-pending.json")
                     and history.expected(t)==required)
            route.verify_manager(manager,generation,selected)
            return True
        check_host();yield check_host;check_host()


def archive_one(transport,token,*,before_mutation=None):
    """One explicit owner-authorized C operation; no default/periodic call yet."""
    import time
    from resource_compatible_upgrade import migration_output_fence
    t=transport;history=t.history_runtime
    hi._need(history is not None and hi._hex(token,hi._HEX32))
    # Selected authority precedes manager locks, never borrowed from
    # unrelated manager. Ordinary index reads deny pending transactions.
    with _retirement_host_scope(t) as check_host:
        with t.rt.lock(t.rt.S/"resource-park-controller.lock") as controller,t.rt.Gate(wait=0) as gate:
            with contextlib.ExitStack() as stack:
                # Determine kind only from actual scoped authenticated B3
                # binding; _archive_locked independently recaptures all.
                with t.dispatch_read_scope(gate):
                    lane=t.lane()
                    _,_,pairs=history.verify_hot(lane)
                    pair=dict(pairs).get(token)
                    hi._need(pair is not None and pair["binding"] is not None)
                    binding=__import__("resource_payload").ManagedBinding(**pair["binding"])
                    kind=lane.bound_attempt(binding).context.kind
                    row=t.raw()["tasks"][binding.task_id]
                    native_result=row.get("status",{}).get("Done",{}).get("result")
                    no_start=native_result=="DependencyFailed" or hi._shape(native_result,("FailedToSpawn",))
                    if no_start:
                        import resource_history_cold as hc
                        hc.no_start_terminal(row,pair["binding"])
                    t._reconfirm_dispatch()
                check_worker=_lock_target_worker(t,token,kind,stack,allow_absent=no_start)
                output_check,_=stack.enter_context(migration_output_fence(t.endpoint.root))
                return _archive_locked(t,token,gate,controller,check_host,check_worker,output_check,time.time(),before_mutation=before_mutation)
