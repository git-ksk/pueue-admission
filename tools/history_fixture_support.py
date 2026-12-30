"""Construct legacy test states for isolated retirement and output regressions.

Excluded from release packages. Never run against an operational manager.
"""
import base64
import contextlib
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import stat
import time
from datetime import datetime
from types import MappingProxyType, SimpleNamespace
from resource_payload import PrivateRecords, KeyRef, _json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import resource_history_index as hi
import resource_history_cold as hc
import resource_history_lookup as hl

from resource_history_runtime import (
    ANCHOR_ROOT, ARCHIVE_LIMIT, MARKER, MODE_LIMIT, REQUIRED, SHADOW,
    RuntimeHistory, _same_private, _migration_raw, _need, _ref_tuple, _scope_tuple,
    _sync_dir, _terminal, _write, native_tail, raw_descriptor, retained_descriptor,
)


def _archive(root, token, items, key, context):
    """Encrypt exact old owner-private ciphertext/receipt bytes, no payload decode."""
    _need(type(items) is dict and items and all(type(v) is bytes for v in items.values()))
    _need(sum(len(v) for v in items.values()) <= ARCHIVE_LIMIT)
    aad = hi._canonical(["history-archive-v1", context, token])
    manifest = [[name, len(data), hmac.new(key, b"history-archive-file-v1\0"+name.encode()+b"\0"+data,
                                          hashlib.sha256).hexdigest()]
                for name,data in sorted(items.items())]
    plain = hi._canonical({"manifest": manifest, "items": {k:base64.b64encode(v).decode("ascii") for k,v in items.items()}})
    _need(len(plain) <= ARCHIVE_LIMIT*2)
    nonce = secrets.token_bytes(12)
    raw = nonce + AESGCM(key).encrypt(nonce, plain, aad)
    _write(root, token+".archive", raw)
    durable = _same_private(root, token+".archive", ARCHIVE_LIMIT*2+64)
    _need(durable == raw and AESGCM(key).decrypt(durable[:12], durable[12:], aad) == plain)
    return {"kind":"terminal", "ref":token, "manifest_sha256":hi._sha(hi._canonical(manifest)),
            "bytes":len(raw), "proof_sha256":hi._sha(raw)}


def _manifest_digest(key, name, value):
    return hmac.new(key, b"history-migration-inventory-v1\0"+name.encode()+b"\0"+hi._canonical(value), hashlib.sha256).hexdigest()


def _file_names(root):
    if not os.path.lexists(root):return ()
    with PrivateRecords(root)._directory() as fd:return tuple(os.listdir(fd))


def _read_matching(root, predicate, *, modes=(0o600,), names=None):
    from resource_package import private_file
    if names is None:names=_file_names(root)
    result={}
    for name in names:
        if not predicate(name):continue
        mode=stat.S_IMODE((root/name).lstat().st_mode)
        _need(mode in modes)
        result[name]=private_file(root/name,ARCHIVE_LIMIT,mode)
    return result


def _migration_name_index(names, separator):
    """Group the immutable name snapshot once; do not interpret unrelated names."""
    by_token={}
    for name in names:
        prefix,delimiter,_=name.partition(separator)
        if delimiter:by_token.setdefault(prefix,[]).append(name)
    return MappingProxyType({token:tuple(files) for token,files in by_token.items()})


def _migration_archive_names(indexes,exact,token,alias):
    envelope=indexes["envelope"].get(token,())
    intent=alias+".intent"
    if intent in exact["envelope"] and intent not in envelope:envelope+=intent,
    manager=f"resource-payload-token-{token}.json"
    waiting=token+".json"
    return {"envelope":envelope,
            "diagnostic":indexes["diagnostic"].get(token,()),
            "manager":(manager,) if manager in exact["manager"] else (),
            "waiting":(waiting,) if waiting in exact["waiting"] else (),
            "outcome":indexes["outcome"].get(token,())}


def _migration_archive_size(lengths):
    """Exact canonical JSON/base64 and AEAD framing size without loading bytes."""
    _need(bool(lengths) and sum(lengths.values())<=ARCHIVE_LIMIT)
    manifest=[[name,size,"0"*64] for name,size in sorted(lengths.items())]
    empty={"manifest":manifest,"items":dict.fromkeys(lengths,"")}
    plain=len(hi._canonical(empty))+sum(4*((size+2)//3) for size in lengths.values())
    _need(plain<=ARCHIVE_LIMIT*2)
    return plain+28  # 12-byte nonce + 16-byte authentication tag


def _migration_archive_file_size(root,name,modes):
    path=root/name
    st=path.lstat()
    _need(path.resolve(strict=True)==path and stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid()
          and st.st_nlink==1 and stat.S_IMODE(st.st_mode) in modes and 0<=st.st_size<=ARCHIVE_LIMIT)
    return st.st_size


def _migration_disk_space(root,needed):
    """Archive and shard byte floor; other files and filesystem overhead remain."""
    usage=os.statvfs(root)
    return 0<=needed<=usage.f_bavail*usage.f_frsize


def _migration_archive_sources(t,old_names,old_history,old_diag,old_manager):
    roots={"envelope":old_history,"diagnostic":old_diag,"manager":old_manager,
           "waiting":t.rt.S/"resource-waiting","outcome":t.rt.S/"resource-outcomes"}
    indexes={kind:_migration_name_index(old_names[roots[kind]],separator)
             for kind,separator in (("envelope","."),("diagnostic","."),("outcome","-"))}
    exact={kind:frozenset(old_names[roots[kind]]) for kind in ("envelope","manager","waiting")}
    return roots,indexes,exact


def _migration_shard_sizes(pairs,terminals,archives,facts):
    """Measure typed JSON with fixed-width placeholders, never sign/publish it."""
    shards=[{} for _ in range(hi.BUCKETS)]
    placeholder="0"*64
    for token,record in pairs:
        value=record
        if terminals[token] is not None:
            value={**record,"state":"ARCHIVED","terminal":terminals[token],"archive":{
                "kind":"terminal","ref":token,"manifest_sha256":placeholder,
                "bytes":archives[token],"proof_sha256":placeholder},
                "native_presence":"RETAINED","native_row_proof":placeholder,
                "projected_fingerprint":placeholder,"manager_config":placeholder,"policy":placeholder,
                "terminal_facts":facts[token]}
        for key,entry in (("token:"+token,value),("alias:"+record["alias"],{"token":token,"contract":record["contract"]})):
            _,_,bucket=hi._typed_key(key)
            shard=shards[bucket]
            _need(key not in shard and len(shard)<hi.SHARD_ENTRIES)
            shard[key]=entry
    sizes=[len(hi._canonical({"data":shard,"tag":placeholder})) for shard in shards]
    for size,shard in zip(sizes,shards):
        reserve=sum(hi.TERMINAL_RECORD_LIMIT-len(hi._canonical(v))
                    for k,v in shard.items() if k.startswith("token:") and v["state"]=="HOT")
        _need(reserve>=0 and size+reserve<=hi.SHARD_LIMIT
              and all(len(hi._canonical(v))<=hi.TERMINAL_RECORD_LIMIT for k,v in shard.items() if k.startswith("token:")))
    return sizes


def _archive_modes(category):
    return (0o400,0o600) if category in ("waiting","outcome") else (0o600,)



class _MigrationParents:
    """One CLOSED migration's exact expected namespace additions.

    APFS changes a parent's nlink on child publication. No observer's
    original witness is relaxed: authenticate the complete direct inventories
    under held canonical directory FDs, permit only our named creations, and
    remember the actual subsequent parent stat. This also accounts for the
    endpoint parent itself being a direct child of the manager state parent.
    """
    def __init__(self,stack,history):
        self.state=history.anchor.parent;self.endpoint=history.root.parent
        _need(self.state!=self.endpoint)
        self.allowed=(history.root,history.anchor)
        self.marker=history.marker
        self.fds={}
        for path in (self.state,self.endpoint):
            _need(path.is_absolute() and path.resolve(strict=True)==path)
            self.fds[path]=stack.enter_context(PrivateRecords(path)._directory())
        self.current=self._capture()
        self.original=self.current
        _need(self.current[self.state][0][:2]!=self.current[self.endpoint][0][:2])
        _need(all(path.name not in self.current[path.parent][1] for path in (*self.allowed,self.marker)))
        self.created={}

    def _capture(self):
        result={}
        for path,fd in self.fds.items():
            pin=hi._pin(os.fstat(fd))
            _need(path.resolve(strict=True)==path and hi._pin(path.lstat())==pin
                  and stat.S_ISDIR(pin[3]) and pin[2]==os.geteuid() and stat.S_IMODE(pin[3])==0o700)
            names=set(os.listdir(fd))
            entries={name:hi._pin(os.stat(name,dir_fd=fd,follow_symlinks=False)) for name in names}
            _need(set(os.listdir(fd))==names and hi._pin(os.fstat(fd))==pin
                  and hi._pin(path.lstat())==pin)
            result[path]=(pin,entries)
        # If nested, the complete direct entry for that independently held
        # parent must agree, not merely its (potentially changed) nlink.
        for path,(pin,_) in result.items():
            if path.parent in result:_need(result[path.parent][1].get(path.name)==pin)
        for path,(pin,entries) in result.items():
            fd=self.fds[path]
            _need(hi._pin(os.fstat(fd))==pin and hi._pin(path.lstat())==pin
                  and set(os.listdir(fd))==set(entries)
                  and all(hi._pin(os.stat(name,dir_fd=fd,follow_symlinks=False))==value
                          for name,value in entries.items()))
        return result

    def check(self):
        _need(self._capture()==self.current)

    def _addition(self,path,kind,previous):
        fresh=self._capture();parent=path.parent
        for directory,(before,entries) in previous.items():
            after,observed=fresh[directory]
            _need(after[:4]==before[:4] if directory==parent else after==before)
            _need(set(observed)==set(entries)|({path.name} if directory==parent else set()))
            for name,pin in entries.items():
                child=directory/name
                # This particular old entry is another independently owned
                # parent; only its exact checked post-creation stat may differ.
                expected=fresh[child][0] if child==parent and child in fresh else pin
                _need(observed[name]==expected)
        pin=fresh[parent][1][path.name]
        _need(pin[2]==os.geteuid() and stat.S_IMODE(pin[3])==(0o700 if kind=="dir" else 0o600)
              and (stat.S_ISDIR(pin[3]) if kind=="dir" else stat.S_ISREG(pin[3]) and pin[4]==1))
        self.current=fresh
        return pin

    def mkdir(self,path):
        _need(path in self.allowed and path not in self.created)
        self.check();previous=self.current
        fd=self.fds[path.parent]
        os.mkdir(path.name,mode=0o700,dir_fd=fd);os.fsync(fd)
        pin=self._addition(path,"dir",previous)
        child=os.open(path.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        try:_need(hi._pin(os.fstat(child))==pin and not os.listdir(child))
        finally:os.close(child)
        self.created[path]=pin[:4]

    def seal(self):
        """The new directories were populated by the index/archive writers.
        Their exact full entry stats now become part of the final witness.
        All original entries and both already pinned parents remain exact.
        """
        _need(set(self.created)==set(self.allowed))
        fresh=self._capture()
        for path,(parent,entries) in self.current.items():
            observed_parent,observed=fresh[path]
            _need(observed_parent==parent and set(observed)==set(entries))
            for name,pin in entries.items():
                child=path/name
                _need(observed[name][:4]==self.created[child] if child in self.created else observed[name]==pin)
        self.current=fresh
        self.check()

    def metadata(self,t,original):
        # The only pre-existing observer directory affected by our allowed
        # additions is the manager witness parent in the installed layout.
        # Independently checked direct inventories bind its actual new
        # nlink; all original filtered records and other directory pins stay
        # byte-for-byte exact. Never modify obs.evidence or a shared pin API.
        self.check();expected=original
        if t.manager_root==self.state:
            prior,entries=original[1]
            _need(prior==self.original[t.manager_root][0][:5])
            expected=(original[0],(self.current[t.manager_root][0][:5],entries),original[2])
        _need(t._snapshot_metadata_pin()==expected)
        self.check()

    def publish_marker(self,raw):
        self.check();previous=self.current
        hi._publish_new(self.fds[self.marker.parent],self.marker.name,raw)
        pin=self._addition(self.marker,"file",previous)
        _need(pin[5]==len(raw))
        self.check()


def _old_terminal(status_module, projected, ident, binding, now, inbound, tail, record, pending_created, *, identity_index=None):
    import resource_migration_route as route
    import resource_recovery as recovery
    row=projected["tasks"][ident]
    done=recovery._terminal(row["status"])
    if done is None or ident==tail["task_id"] or int(ident) in inbound:return None
    ended=datetime.fromisoformat(done["end"]).timestamp()
    # Existing telemetry retains exact terminal attempts at the cutoff too.
    # Existing diagnostic grant max TTL is shorter (7d). Do not archive
    # recent jobs or anything with a still-relevant younger/backfill count.
    if not ended < now-14*86400:return None
    if record is not None and not (record.get("phase")=="dispatched" and record.get("authorized") is True
            and type(record.get("created")) in (int,float) and record["created"]<pending_created):
        return None
    value=status_module["payload_observation"](projected,ident,index=identity_index)
    terminal=route.normalize_protected_receipt(value,ident)
    if (terminal["payload_state"]!="EXIT_OBSERVED" or terminal["cleanup_fence"]!="NO_FENCE_OBSERVED"
            or terminal["wrapper_result"] not in ("Success","Failed","Killed","Errored")):return None
    hi._terminal(terminal,binding)
    return terminal


def migrate_shadow(transport,gate,controller,source_revision,verify_closed,*,host_root,_clock=time.time,output_check=None,preflight=None,before=None):
    from resource_compatible_upgrade import migration_output_fence
    with contextlib.ExitStack() as stack:
        if output_check is None:
            # Standalone isolated callers still acquire exactly the existing lock.
            # Production compatible host passes its continuously held EX proof.
            output_check,_=stack.enter_context(migration_output_fence(transport.endpoint.root))
        return _migrate_shadow(transport,gate,controller,source_revision,verify_closed,host_root=host_root,_clock=_clock,
                               output_check=output_check,stack=stack,preflight=preflight,before=before)


def _plan_migration_inputs(transport,gate,controller,source_revision,verify_source,*,cutoff,output_snapshot):
    """Read-only full-auth classification, identical before close and before publication."""
    import resource_park as park
    import resource_dispatch as dispatch
    import resource_delivery as delivery
    import runpy
    t=transport
    _need(not RuntimeHistory.present(t) and hi._hex(source_revision,hi._REV)
          and verify_source() is True and not t.rt.lease_names()
          and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists())
    t.rt.check_emergency()
    output_digest=output_snapshot()
    lock=park.dispatch_lock_pin(gate,controller)
    records,registry_pin=park._dispatch_registry()
    raw=_migration_raw(t);obs=t.capture_dispatch(gate,controller)
    _need(delivery._dispatch_digest(raw)==obs.evidence["raw"])
    t.unfinished_direct()
    # The installed 0.1.5 transport reads manager proofs directly from
    # rt.S. Preserve an explicit witness directory on newer transports.
    old_manager=getattr(t,"manager_root",t.rt.S)
    old_history,old_diag,old_registry=t.history,t.diagnostic_root,park.ROOT
    now=cutoff
    _need(type(now) in (int,float) and 0<now<2**53)
    status_module=runpy.run_path(str(Path(t.rt.__file__).resolve().parent/"resource-status"))
    identity_index=status_module["payload_identity_index"](obs.state)
    with t.dispatch_read_scope(gate):
        lane=t.lane();history=RuntimeHistory(t,lane)
        current=lane._current();ref=KeyRef(current.key_id,current.version)
        generation={"key_ref":ref.record(),"key_proof":lane._commitment(ref,current.key)}
        old_pairs=history.hot_pairs(lane,migration=True)
        identity=lane._identity_ref.record()
        t._reconfirm_dispatch()
    pairs_by_token=dict(old_pairs)
    _need(len(pairs_by_token)==len(old_pairs) and all(r["binding"] is not None for _,r in old_pairs))
    protected={i:bound for i,(bound,_,_,_) in obs.evidence["rows"].items()}
    _need({b.token for b in protected.values()}==set(pairs_by_token)
          and len(protected)==len(pairs_by_token)
          and all(r["binding"]["task_id"] in protected and protected[r["binding"]["task_id"]].token==token
                  for token,r in old_pairs))
    # Old retired/reused numeric identities require a verified explicit
    # migration proof not available here; never discard unmatched evidence.
    _need(len({r["binding"]["task_id"] for _,r in old_pairs})==len(old_pairs))
    _need(all(set(row["status"]) in ({"Done"},{"Stashed"}) for row in raw["tasks"].values()))
    tail=native_tail(raw,t,history.keys["tail"])
    inbound=set()
    for row in raw["tasks"].values():
        deps=row.get("dependencies")
        _need(type(deps) is list and all(type(x) is int and x>=0 for x in deps))
        inbound.update(deps)
    pending_created=min((r["created"] for r in records.values()
                         if r["phase"] in ("parked","dispatching","held","revoked")),default=float("inf"))
    _need(not any(r["phase"]=="dispatching" for r in records.values()))
    for i,bound in protected.items():
        row=obs.state["tasks"][i];rec=records.get(i)
        if bound.context.route=="park":
            _need(rec is not None and rec.get("token")==bound.token and rec.get("task_created_at")==bound.native.created_at
                  and rec.get("request_id")==bound.context.request_alias and rec.get("request_hash")==obs.evidence["rows"][i][2]
                  and rec.get("fingerprint")==obs.fingerprint(row))
            if "Stashed" in row["status"]:
                _need(rec["phase"]=="parked" and dispatch.eligible_record(rec,row,digest=obs.fingerprint))
                t.assert_unreleased_registration(bound.token)
        else:
            _need(rec is None and "Done" in row["status"])
    # The existing terminal classification is deterministic under the same
    # EX/START/controller/worker/output fences. Validate the prospective
    # bounded HOT projection BEFORE creating any shadow/anchor/archive. A
    # foreseeable capacity refusal must not leave a partial new history
    # namespace. Reuse this exact classification, not a later second pass.
    terminals={}
    for token,record in old_pairs:
        ident=record["binding"]["task_id"];bound=protected[ident]
        terminals[token]=None if bound.context.route=="parallel" else _old_terminal(
            status_module,obs.state,ident,record["binding"],now,inbound,tail,records.get(ident),pending_created,
            identity_index=identity_index)
    # C projection is derived from the exact already-authenticated old
    # virtual rows, not raw wrapper metadata or invented payload timing.
    import resource_history_projection as projection
    telemetry=runpy.run_path(str(Path(t.rt.__file__).resolve().parent/"resource-telemetry"))
    facts={}
    with t.dispatch_read_scope(gate):
        lane=t.lane()
        with lane.snapshot_generation():
            for token,record in old_pairs:
                terminal=terminals[token]
                if terminal is None:continue
                ident=record["binding"]["task_id"];row=obs.state["tasks"][ident];bound=protected[ident]
                _need(obs.fingerprint(row)==obs.evidence["rows"][ident][1])
                def lookup(current,argv):
                    _need(current is row)
                    return lane.telemetry_digests(current,argv)
                info=telemetry["managed"](row,lookup=lookup)
                _need(info is not None and info[:2]==(bound.context.kind,token))
                fact=projection.from_verified_inventory((ident,row["created_at"],telemetry["timestamp"](row["created_at"]),
                    telemetry["job_key"](ident,row),info,telemetry["state_fields"](row)),record["binding"],
                    terminal,proof_kind="STARTED_EXIT",registry_created=records[ident]["created"] if ident in records else None)
                value={"schema":1,"proof_kind":"STARTED_EXIT","kind":info[0],"group":row["group"],"telemetry":projection.fact_fields(fact)}
                hi._terminal_facts(value,record["binding"],terminal,"ARCHIVED");facts[token]=value
        t._reconfirm_dispatch()
    summary=projection.archive_bootstrap(cutoff,[projection.Fact(**v["telemetry"]) for v in facts.values()])
    hi._projection(summary)
    hot=[(token,record) for token,record in old_pairs if terminals[token] is None]
    hot_witness=hi.runtime_projection(hot)
    _need(set(records)<=set(raw["tasks"]) and verify_source() is True
          and park.dispatch_lock_pin(gate,controller)==lock and t._snapshot_metadata_pin()==obs.evidence["metadata"]
          and park._dispatch_registry(records)[1]==registry_pin and delivery._dispatch_digest(_migration_raw(t))==obs.evidence["raw"])
    t._recheck_dispatch_keys(obs.evidence["custody"]);obs.check();t.rt.check_emergency()
    old_names={path:_file_names(path) for path in (old_history,old_diag,old_manager,old_registry,
                    t.rt.S/"resource-waiting",t.rt.S/"resource-outcomes")}
    roots,indexes,exact=_migration_archive_sources(t,old_names,old_history,old_diag,old_manager)
    archive_sizes={};native_logs={}
    from resource_history_retirement import _native_log,_native_log_identity
    for token,record in old_pairs:
        if terminals[token] is None:continue
        ident=record["binding"]["task_id"]
        filenames=_migration_archive_names(indexes,exact,token,record["alias"])
        lengths={category+"/"+name:_migration_archive_file_size(roots[category],name,_archive_modes(category))
                 for category,names in filenames.items() for name in names}
        if ident in records:
            lengths["registry/"+ident+".json"]=_migration_archive_file_size(old_registry,ident+".json",(0o600,))
        lengths["native/row.json"]=len(hi._canonical(raw["tasks"][ident]))
        observation=_native_log(t,ident,ARCHIVE_LIMIT-sum(lengths.values()))
        native_logs[token]=_native_log_identity(observation)
        if observation[2] is not None:lengths["native-log/"+ident+".log"]=len(observation[2])
        archive_sizes[token]=_migration_archive_size(lengths)
    archive_bytes=sum(archive_sizes.values())
    shard_sizes=_migration_shard_sizes(old_pairs,terminals,archive_sizes,facts)
    shard_bytes=sum(shard_sizes)
    _need(_migration_disk_space(t.endpoint.root,archive_bytes+shard_bytes))
    _need(output_snapshot()==output_digest and verify_source() is True)
    plan={"cutoff":cutoff,"hot":len(hot),"archive":len(archive_sizes),"archive_bytes":archive_bytes,"shard_bytes":shard_bytes,
          "sha256":_manifest_digest(history.keys["mode"],"preflight",[
              source_revision,cutoff,obs.evidence["raw"].hex(),t.rt.CONFIG.identity_digest,
              t.policy_digest(),t.endpoint.config_digest,identity,generation,output_digest,
              sorted(records.items()),sorted(old_pairs),sorted(terminals.items()),sorted(facts.items()),summary,hot_witness,
              [sorted(names) for names in old_names.values()],sorted(archive_sizes.items()),sorted(native_logs.items()),shard_sizes])}
    return SimpleNamespace(plan=plan,t=t,history=history,identity=identity,generation=generation,
        old_pairs=old_pairs,old_names=old_names,old_history=old_history,old_diag=old_diag,
        old_manager=old_manager,old_registry=old_registry,records=records,registry_pin=registry_pin,
        raw=raw,obs=obs,protected=protected,terminals=terminals,hot=hot,hot_witness=hot_witness,
        output_digest=output_digest,tail=tail,lock=lock,archive_sources=(roots,indexes,exact),archive_sizes=archive_sizes,
        terminal_facts=facts,projection=summary,native_logs=native_logs)


def migration_preflight(transport,gate,controller,source_revision,verify_source,*,cutoff,output_snapshot):
    """Return only a summary; no old key view survives this child."""
    return _plan_migration_inputs(transport,gate,controller,source_revision,verify_source,
                                  cutoff=cutoff,output_snapshot=output_snapshot).plan


def _migrate_shadow(transport,gate,controller,source_revision,verify_closed,*,host_root,_clock,output_check,stack,preflight,before):
    """One explicit CLOSED migration. Original state is never moved or removed."""
    import resource_park as park
    import resource_delivery as delivery
    from resource_package import private_file
    from resource_compatible_upgrade import verify_output_quiescent
    t=transport
    now=_clock()
    cutoff=now if preflight is None else preflight["cutoff"]
    _need(0<cutoff<=now<2**53)
    inputs=_plan_migration_inputs(t,gate,controller,source_revision,verify_closed,cutoff=cutoff,
        output_snapshot=lambda:verify_output_quiescent(t,output_check))
    _need(preflight is None or inputs.plan==preflight)
    if before is not None:
        _verify_original_history(t,inputs.raw,before,inputs.output_digest)
        _need(verify_closed() is True and park.dispatch_lock_pin(gate,controller)==inputs.lock
              and t._snapshot_metadata_pin()==inputs.obs.evidence["metadata"])
    history,identity,generation=inputs.history,inputs.identity,inputs.generation
    old_pairs,old_names=inputs.old_pairs,inputs.old_names
    old_history,old_diag,old_manager,old_registry=inputs.old_history,inputs.old_diag,inputs.old_manager,inputs.old_registry
    records,registry_pin,raw,obs=inputs.records,inputs.registry_pin,inputs.raw,inputs.obs
    protected,terminals,hot,hot_witness=inputs.protected,inputs.terminals,inputs.hot,inputs.hot_witness
    output_digest,tail,lock=inputs.output_digest,inputs.tail,inputs.lock
    epoch=secrets.token_hex(16)
    # O_EXCL owned dirs and authenticated root/anchor make partial publication
    # a permanent HOLD, only after the fresh CLOSED proof matches preflight.
    namespace=_MigrationParents(stack,history)
    namespace.metadata(t,obs.evidence["metadata"])
    for path in (history.root,history.anchor):
        namespace.mkdir(path)
    for path in (history.envelopes,history.diagnostics,history.manager,history.registry,history.archive,history.root/"index",history.root/"projection"):
        path.mkdir(mode=0o700)
    _sync_dir(history.root)
    for name,data in _read_matching(old_history,lambda n:n==".identity-v4" or n.startswith(".generation-"),names=old_names[old_history]).items():
        _write(history.envelopes,name,data)
    _write(history.manager,delivery._MANAGER_IDENTITY,private_file(old_manager/delivery._MANAGER_IDENTITY,4096,0o600))
    archive_roots,archive_index,archive_exact=inputs.archive_sources
    out=[];cold_rows={};cold_ids=set();hot_tokens=set()
    for token,record in old_pairs:
        ident=record["binding"]["task_id"];bound=protected[ident]
        terminal=terminals[token]
        if terminal is None:
            out.append((token,record));hot_tokens.add(token);continue
        files={}
        names=_migration_archive_names(archive_index,archive_exact,token,record["alias"])
        for category,filenames in names.items():
            modes=_archive_modes(category)
            files.update({category+"/"+name:data for name,data in _read_matching(
                archive_roots[category],lambda _:True,modes=modes,names=filenames).items()})
        if ident in records:files["registry/"+ident+".json"]=private_file(old_registry/(ident+".json"),ARCHIVE_LIMIT,0o600)
        # Exact raw row stays encrypted, never emitted. Original files remain
        # byte-for-byte in their old locations; no archive-before-remove needed.
        files["native/row.json"]=hi._canonical(raw["tasks"][ident])
        from resource_history_retirement import _native_log,_native_log_identity
        observation=_native_log(t,ident,ARCHIVE_LIMIT-sum(map(len,files.values())))
        _need(hi._canonical(_native_log_identity(observation))==hi._canonical(inputs.native_logs[token]))
        if observation[2] is not None:files["native-log/"+ident+".log"]=observation[2]
        ar=_archive(history.archive,token,files,history.keys["archive"],[history.index.scope,identity,epoch])
        _need(ar["bytes"]==inputs.archive_sizes[token])
        issuance=hc.ColdIssuance(_scope_tuple(history.index.scope),_ref_tuple(identity),epoch,
            record["alias"],record["contract"],hl.Binding(**record["binding"]),_ref_tuple(record["key_ref"]),
            record["key_proof"],bound.context.manager_config,bound.context.policy,obs.fingerprint(obs.state["tasks"][ident]),
            terminal,ar,True)
        pinned=hc.pin_full_auth_source(raw["tasks"][ident],issuance,history.keys["cold"])
        value={**record,"state":"ARCHIVED","terminal":terminal,"archive":ar,
               **hc.issue_retained_fields(raw["tasks"][ident],pinned,history.keys["cold"]),
               "terminal_facts":inputs.terminal_facts[token]}
        out.append((token,value));cold_rows[ident]=raw["tasks"][ident];cold_ids.add(ident)
    _need([(token,r) for token,r in out if r["state"]=="HOT"]==hot)
    aliases={r["alias"] for _,r in hot}
    for name,data in _read_matching(old_history,lambda n:n.split(".",1)[0] in hot_tokens
                                   or n.endswith(".intent") and n.split(".",1)[0] in aliases,names=old_names[old_history]).items():
        _write(history.envelopes,name,data)
    for name,data in _read_matching(old_diag,lambda n:n.split(".",1)[0] in hot_tokens,names=old_names[old_diag]).items():
        _write(history.diagnostics,name,data)
    for token in hot_tokens:
        name=f"resource-payload-token-{token}.json"
        _write(history.manager,name,private_file(old_manager/name,4096,0o600))
    retained_records={i:r for i,r in records.items() if i not in cold_ids}
    for ident,record in retained_records.items():
        _write(history.registry,ident+".json",private_file(old_registry/(ident+".json"),ARCHIVE_LIMIT,0o600))
    # Original equality was independently checked, including accepted raw
    # registry; rebuild only the exact equivalent hot projection.
    _write(history.root,history.registration_index.name,_json(park.registration_index(retained_records)))
    config=t.rt.CONFIG.identity_digest;policy=t.policy_digest();endpoint=t.endpoint.config_digest
    context=[history.index.scope,identity,epoch,config,generation,policy,endpoint]
    runtime={"pair_count":len(out),"native_count":len(raw["tasks"]),
             "cold":retained_descriptor(cold_rows,context,history.keys["aggregate"]),"hot":hot_witness,
             "policy":policy,"endpoint_config":endpoint,"pending_token":None,"raw_pending":None,
             "raw":raw_descriptor({i:r for i,r in raw["tasks"].items() if i not in protected},context,history.keys["aggregate"]),
             "cold_registry_max_created":max((records[i]["created"] for i in cold_ids if i in records),default=None),
             "retirement":None,"projection":inputs.projection,"removed_count":0,"aborted_count":0}
    inventory={}
    for name,items in (("native",raw["tasks"]),("registry",records),("manager",old_pairs),("lineage",generation)):
        inventory[name]={"digest":_manifest_digest(history.keys["mode"],name,items),"count":1 if name=="lineage" else len(items)}
    manifest={"schema":1,"source_schema":4,"source_version":"0.1.5","source_revision":source_revision,
        "deployment":t.endpoint.queue,"config_digest":config,"pairs":len(out),"projection_sha256":hi.projection_digest(out),
        "inventory":inventory,"generation":generation,"native_tail":tail}
    witness=history.index.initialize(out,manifest,generation,tail,epoch,runtime=runtime)
    _need(history.index.audit()==len(out) and history.index.current()==witness)
    # Parity through real old source/registry pins while borrowed locks held.
    namespace.seal();namespace.metadata(t,obs.evidence["metadata"])
    _need(verify_closed() is True and park.dispatch_lock_pin(gate,controller)==lock
          and park._dispatch_registry(records)[1]==registry_pin
          and delivery._dispatch_digest(_migration_raw(t))==obs.evidence["raw"]
          and not t.rt.lease_names() and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists())
    t._recheck_dispatch_keys(obs.evidence["custody"]);obs.check();t.rt.check_emergency()
    _need(verify_output_quiescent(t,output_check)==output_digest)
    witness,root=history.index.runtime_root();mode=history._mode(root)
    raw_mode=hi._canonical({"data":mode,"tag":history._mode_tag(mode)})
    _need(len(raw_mode)<=MODE_LIMIT)
    _need(type(host_root) is Path or isinstance(host_root,Path))
    _need(host_root.is_absolute() and host_root.resolve(strict=True)==host_root and host_root.name=="pueue-admission-route")
    adoption={"epoch":witness.epoch,"manifest":root["manifest_sha256"],"marker_sha256":hi._sha(raw_mode),
              "host_root":str(host_root)}
    namespace.metadata(t,obs.evidence["metadata"])
    _write(history.required.parent,history.required.name,hi._canonical(
        {"data":adoption,"tag":history._mode_tag(["adoption",adoption])}))
    namespace.metadata(t,obs.evidence["metadata"])
    namespace.publish_marker(raw_mode)
    _need(history.read_root()[0]==witness and verify_closed() is True
          and verify_output_quiescent(t,output_check)==output_digest)
    namespace.metadata(t,obs.evidence["metadata"])
    return history,{"root":witness.root_sha256,"epoch":witness.epoch,"seq":witness.seq,
                    "native_count":len(raw["tasks"]),"cold_count":len(cold_rows),"hot_count":len(hot),
                    "registry_count":len(retained_records),"manifest":root["manifest_sha256"],"marker_sha256":hi._sha(raw_mode)}


def _verify_original_history(t,raw,before,output_digest):
    """Candidate CLOSED verifier reads original immutable bytes, not old executable.

    The old .5 full-auth proof was established before repinning local/bin.
    Thereafter exact original ciphertext/metadata plus new typed parity
    prove continuity without re-enabling the old generation.
    """
    import resource_compatible_upgrade as cu
    from resource_package import private_file
    endpoint=t.endpoint;endpoint.verify()
    authority=[t.rt.CONFIG.identity_digest,cu.sha(endpoint.private(endpoint.marker,4096)),
               endpoint.queue,endpoint.config_digest,endpoint.authority_snapshot]
    _need(cu.sha(cu.canonical(authority))==before["manager"] and cu.group_digest(t.ad,raw)==before["groups"])
    def digest_dir(root,modes=(0o600,)):
        values=[]
        for path in sorted(root.iterdir()):
            mode=stat.S_IMODE(path.lstat().st_mode);_need(mode in modes)
            values.append((path.name,cu.sha(private_file(path,32*1024*1024,mode))))
        return cu.sha(cu.canonical(values))
    histories={"envelopes":digest_dir(endpoint.root/"envelopes"),"diagnostics":digest_dir(endpoint.root/"diagnostics")}
    for kind in ("resource-outcomes","resource-waiting"):
        path=t.rt.S/kind
        histories[kind]=digest_dir(path,(0o400,0o600)) if os.path.lexists(path) else cu.sha(b"absent")
    _,histories["maintenance_policy"]=cu.history_maintenance(t,raw)
    witnesses=[]
    for path in sorted(t.rt.S.iterdir()):
        if path.name=="resource-payload-delivery-identity.json" or path.name.startswith("resource-payload-token-"):
            witnesses.append((path.name,cu.sha(private_file(path,4096))))
    histories["manager_witnesses"]=cu.sha(cu.canonical(witnesses))
    histories["output_quiescence"]=output_digest
    _need(histories==before["histories"])


def _read_original_index(path,old_records):
    """Preserve .5's exact historical bound; observed size grants nothing."""
    import resource_park as park
    from resource_package import private_file,strict_json
    expected=park._validate_index(park.registration_index(old_records))
    limit=max(park.REGISTRATION_INDEX_LIMIT,park._index_size(expected))
    actual=park._validate_index(strict_json(private_file(path,limit,0o600)))
    _need(park._exact_index(actual,expected))
    return actual


def verify_migrated(transport,gate,controller,before,verify_closed,*,output_check=None):
    from resource_compatible_upgrade import migration_output_fence
    if output_check is None:
        with migration_output_fence(transport.endpoint.root) as (check,_):
            return _verify_migrated(transport,gate,controller,before,verify_closed,output_check=check)
    return _verify_migrated(transport,gate,controller,before,verify_closed,output_check=output_check)


def _verify_migrated(transport,gate,controller,before,verify_closed,*,output_check):
    """Explicit offline parity; all index/archives verified only at cutover."""
    import resource_park as park
    import resource_delivery as delivery
    import resource_compatible_upgrade as cu
    from resource_package import private_file,strict_json
    t=transport;h=t.history_runtime
    _need(h is not None and verify_closed() is True and not t.rt.lease_names()
          and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists())
    lock=park.dispatch_lock_pin(gate,controller);t.rt.check_emergency()
    output_digest=cu.verify_output_quiescent(t,output_check)
    _need(output_digest==before["histories"]["output_quiescence"])
    raw=t.raw();obs=t.capture_dispatch(gate,controller)
    _need(delivery._dispatch_digest(raw)==obs.evidence["raw"])
    witness,root=h.read_root()
    audited,pairs=h.index.audit_pairs()
    _need(audited==witness and root["seq"]==0 and root["runtime"]["pending_token"] is None and root["runtime"]["raw_pending"] is None)
    hot,cold={},{}
    for token,r in pairs:
        _need(r["binding"] is not None)
        ident=r["binding"]["task_id"]
        if r["state"]=="HOT":hot[ident]=r
        else:
            _need(r["state"]=="ARCHIVED" and r["native_presence"]=="RETAINED")
            ar=r["archive"];encrypted=private_file(h.archive/(token+".archive"),ARCHIVE_LIMIT*2+64,0o600)
            _need(len(encrypted)==ar["bytes"] and hi._sha(encrypted)==ar["proof_sha256"])
            aad=hi._canonical(["history-archive-v1",[h.index.scope,h.index.identity_ref,witness.epoch],token])
            plain=AESGCM(h.keys["archive"]).decrypt(encrypted[:12],encrypted[12:],aad)
            archive=hi._parse(plain)
            _need(hi._shape(archive,("manifest","items")) and hi._sha(hi._canonical(archive["manifest"]))==ar["manifest_sha256"])
            files={name:base64.b64decode(data,validate=True) for name,data in archive["items"].items()}
            manifest=[[name,len(data),hmac.new(h.keys["archive"],b"history-archive-file-v1\0"+name.encode()+b"\0"+data,
                                             hashlib.sha256).hexdigest()] for name,data in sorted(files.items())]
            _need(manifest==archive["manifest"] and strict_json(files["native/row.json"])==raw["tasks"][ident])
            from resource_history_retirement import _native_log
            log=_native_log(t,ident)
            _need(files.get("native-log/"+ident+".log")==log[2])
            cold[ident]=r
    _need(set(hot)==set(obs.evidence["rows"]) and not(set(hot)&set(cold))
          and set(cold)==(set(raw["tasks"])-set(obs.state["tasks"])))
    full=[]
    for i,row in sorted(raw["tasks"].items()):
        digest=cold[i]["projected_fingerprint"] if i in cold else obs.fingerprint(obs.state["tasks"][i])
        full.append((i,row["created_at"],row["status"],digest))
    _need(cu.sha(cu.canonical(full))==before["native"] and len(full)==before["native_count"])
    old_dir=t.rt.S/"resource-parked";old_records={}
    with PrivateRecords(old_dir)._directory() as fd:
        for name in os.listdir(fd):
            _need(re.fullmatch(r"[0-9]+\.json",name) is not None)
            old_records[Path(name).stem]=strict_json(private_file(old_dir/name,ARCHIVE_LIMIT,0o600))
    maximum=max((old_records[i]["created"] for i in cold if i in old_records),default=None)
    anchored=root["runtime"]["cold_registry_max_created"]
    _need(type(maximum) is type(anchored) and maximum==anchored)
    # Every archived fact and the compact projection came from the exact
    # old full-auth preflight/recomputed build. Recheck exact retained
    # source receipt/registry relation and root summary before ACTIVE.
    _need(hi._c_enabled(root["runtime"]))
    import resource_history_projection as projection
    fact_rows=[]
    for ident,record in cold.items():
        fields=record["terminal_facts"]["telemetry"]
        expected=old_records[ident]["created"] if ident in old_records else None
        _need(hi._canonical(fields["registry_created"])==hi._canonical(expected))
        fact_rows.append(projection.Fact(**fields))
    compact=projection.archive_bootstrap(root["runtime"]["projection"]["watermark"],fact_rows)
    _need(hi._canonical(compact)==hi._canonical(root["runtime"]["projection"])
          and not os.listdir(h.root/"projection"))
    h.order_after_cold(anchored,park.read())
    _need(cu.sha(cu.canonical(old_records))==before["registry"])
    _read_original_index(t.rt.S/"resource-registration-index.json",old_records)
    _need(park.read()=={i:r for i,r in old_records.items() if i not in cold})
    _verify_original_history(t,raw,before,output_digest)
    _need(h.index.current()==witness and verify_closed() is True and park.dispatch_lock_pin(gate,controller)==lock
          and t._snapshot_metadata_pin()==obs.evidence["metadata"] and delivery._dispatch_digest(t.raw())==obs.evidence["raw"]
          and not t.rt.lease_names() and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists())
    t._recheck_dispatch_keys(obs.evidence["custody"]);obs.check()
    _need(cu.verify_output_quiescent(t,output_check)==output_digest)
    return {"root":witness.root_sha256,"epoch":witness.epoch,"seq":witness.seq,
            "native_count":len(full),"cold_count":len(cold),"hot_count":len(hot),"registry_count":len(park.read()),
            "manifest":root["manifest_sha256"],"marker_sha256":hi._sha(t.endpoint.private(h.marker,MODE_LIMIT))}
