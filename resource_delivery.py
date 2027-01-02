"""Managed native delivery transport. No implicit activation or live custody.

A verified endpoint supplies native calls, immutable queue identity and a
neutral cwd/environment. A scoped custody provider supplies the separate
identity and encryption keys. Installed activation remains unavailable
until an owner-authorized provider and maintenance protocol exist.
"""
import contextlib
from datetime import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import stat
import sys
import threading
import time

from resource_payload import (ManagedLane,ManagedContext,ManagedAttempt,ManagedBinding,
    Payload,PrivateRecords,CustodyScope,KeyMaterial,KeyRef,PayloadUnavailable,attempt_record,_json,reject)
from resource_diagnostics import ProtectedCapture

NATIVE_LABEL="protected-resource-task-v4"
_ROUTES=frozenset(("direct","park","readonly","deploy","cloud-run","parallel"))
PROTECTED_INTAKE_BUDGET_SECONDS=20
# The Mac N134 profile spent ~10s after the first durable registration
# boundary. Leave two seconds of margin. This never extends the hard alarm.
INTAKE_COMMIT_RESERVE_SECONDS=12
# Equivalent protected producer reads only. Parallel and special profile/SDK
# routes keep their existing path. No request-ID support added.
_SCOPED_INTAKE_ROUTES=frozenset(("park","direct","deploy"))
_TOKEN=re.compile(r"[0-9a-f]{32}",re.ASCII)
_REQUEST=re.compile(r"[A-Za-z0-9._-]{1,128}",re.ASCII)
_NATIVE_PHASES=("Stashed","Queued","Running","Paused","Done")
_MANAGER_IDENTITY="resource-payload-delivery-identity.json"
_MANAGER_TOKEN=re.compile(r"resource-payload-token-([0-9a-f]{32})\.json",re.ASCII)


class TransportAuthority:
    """Only the actual release/final worker boundary may grant authority."""
    def __init__(self,transport):self.transport=transport
    def release(self,bound):return self.transport.authorized("release",bound,None)
    def claim(self,bound,attempt):return self.transport.authorized("claim",bound,attempt)


class _DispatchCustody:
    """Read-only, per-manager-gate key view for one dispatch inspection.

    This is not launch authority. A fresh provider read must reconfirm the
    exact view before release and enqueue. No persistence, TTL, cross-thread
    or cross-process reuse; close drops only references, not a memory-wipe claim.
    """
    def __init__(self,provider,scope,gate):
        scope.record()
        self.provider=provider
        self.scope=scope
        self.gate=gate
        self.pid=os.getpid()
        self.thread=threading.get_ident()
        self._identity=self._current=None
        self._refs={}
        self.active=True

    def _check(self,scope):
        if (not self.active or self.gate.fd is None or os.getpid()!=self.pid
                or threading.get_ident()!=self.thread or scope!=self.scope):
            raise reject()
        scope.record()

    @staticmethod
    def _material(value):
        if type(value) is not KeyMaterial:raise reject()
        KeyRef(value.key_id,value.version).record()
        if type(value.key) is not bytes or len(value.key)!=32:raise reject()
        return value

    @staticmethod
    def _bytes(value):
        if type(value) is not bytes or len(value)!=32:raise reject()
        return value

    @staticmethod
    def _same(a,b):
        return (a.key_id,a.version)==(b.key_id,b.version) and hmac.compare_digest(a.key,b.key)

    def identity(self,scope):
        self._check(scope)
        if self._identity is None:self._identity=self._material(self.provider.identity(scope))
        return self._identity

    def current_encrypt_key(self,scope):
        self._check(scope)
        if self._current is None:self._current=self._material(self.provider.current_encrypt_key(scope))
        return self._current

    def decrypt_key(self,scope,ref):
        self._check(scope)
        if type(ref) is not KeyRef:raise reject()
        ref.record()
        if ref not in self._refs:self._refs[ref]=self._bytes(self.provider.decrypt_key(scope,ref))
        return self._refs[ref]

    def reconfirm(self):
        self._check(self.scope)
        if (self._identity is None or not self._same(self._identity,
                self._material(self.provider.identity(self.scope)))):
            raise reject()
        if self._current is not None and not self._same(self._current,
                self._material(self.provider.current_encrypt_key(self.scope))):
            raise reject()
        for ref,key in self._refs.items():
            if not hmac.compare_digest(key,self._bytes(self.provider.decrypt_key(self.scope,ref))):
                raise reject()

    def witness(self):
        self._check(self.scope)
        self.reconfirm()
        def material(value):
            if value is None:return None
            return (value.key_id,value.version,hashlib.sha256(value.key).digest())
        return (material(self._identity),material(self._current),
                tuple(sorted((ref.key_id,ref.version,hashlib.sha256(key).digest())
                             for ref,key in self._refs.items())))

    def close(self):
        self.active=False
        self._identity=self._current=None
        self._refs.clear()
        self.provider=None
        self.gate=None


def _dispatch_digest(value):
    # In-memory exact typed witness only, never emitted or persisted.
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),
                                      ensure_ascii=True,allow_nan=False).encode("ascii")).digest()


class _DispatchObservation:
    """One authenticated read, not a launch permit or durable cache."""
    def __init__(self,transport,gate,controller,state,evidence):
        self.transport=transport;self.gate=gate;self.controller=controller
        self.owner=(os.getpid(),threading.get_ident())
        self.state=state;self.evidence=evidence

    def check(self):
        import resource_park as park
        if self.owner!=(os.getpid(),threading.get_ident()) or self.evidence is None:raise reject()
        if park.dispatch_lock_pin(self.gate,self.controller)!=self.evidence["lock"]:raise reject()

    def fingerprint(self,row):
        self.check()
        ident=str(row.get("id"))
        if self.state["tasks"].get(ident) is not row:raise reject()
        if ident not in self.evidence["rows"]:
            if row.get("_source_opaque") or row.get("_protected_delivery"):raise reject()
            return self.transport.ad.command_digest(row)
        bound,digest,contract,witness=self.evidence["rows"][ident]
        if _dispatch_digest(row)!=witness:raise reject()
        return digest

    def target(self,ident,record,phase):
        self.check()
        row=self.state["tasks"].get(ident)
        if row is None or ident not in self.evidence["rows"]:raise reject()
        bound,digest,contract,_=self.evidence["rows"][ident]
        if self.fingerprint(row)!=digest or not _verified_park_record(ident,record,phase,row,bound,digest,contract):raise reject()
        return _DispatchTarget(self.transport,self.gate,self.controller,self.evidence,bound,record)


def _verified_park_record(ident,record,phase,row,bound,digest,contract):
    # Common authenticated binding check for exact dispatch targets and
    # committed-registration diagnostics. Supplies no launch authority.
    ctx=bound.context
    return (ctx.route=="park" and set(record)=={
            "id","version","phase","authorized","fingerprint","token","created",
            "task_created_at","request_id","request_hash"}
            and record["phase"]==phase and type(record["version"]) is int
            and record["version"]==2 and record["authorized"] is True
            and record["id"]==ident and record["token"]==bound.token
            and record["task_created_at"]==bound.native.created_at
            and record["request_id"]==ctx.request_alias and record["request_hash"]==contract
            and record["fingerprint"]==digest and row["status"]=={"Stashed":{"enqueue_at":None}})


class _DispatchTarget:
    """Single-use same-lock witness. Contains no projected plaintext or keys."""
    def __init__(self,transport,gate,controller,evidence,bound,record):
        self.transport=transport;self.gate=gate;self.controller=controller
        self.owner=(os.getpid(),threading.get_ident());self.bound=bound
        self.record=dict(record);self.used=False
        self.pin=tuple(evidence[key] for key in ("lock","raw","metadata","custody"))

    def check(self):
        import resource_park as park
        if (self.owner!=(os.getpid(),threading.get_ident())
                or park.dispatch_lock_pin(self.gate,self.controller)!=self.pin[0]):
            raise reject()

    def take(self):
        self.check()
        if self.used:raise reject()
        self.used=True


class NativeDelivery:
    """Common transport used by producer, dispatcher, worker and readers.

    endpoint is a verified private native endpoint and must expose only
    read/status, add, or enqueue against the selected queue. All real
    admission, lease, profile and primary checks remain in existing routes.
    """
    def __init__(self,rt,ad,endpoint,provider,scope,history,diagnostics,*,worker_spec=None,manager_root=None,history_invocation=False):
        self.rt,self.ad,self.endpoint=rt,ad,endpoint
        self.scope=scope;scope.record()
        self.history=Path(history);self.diagnostic_root=Path(diagnostics)
        self.manager_root=self.rt.S if manager_root is None else Path(manager_root)
        self.history_runtime=None;self._history_invocation=history_invocation
        self.provider=provider
        self._dispatch_custody=None
        self.permit=None;self.bound=None;self.attempt=None
        self.ctx=self.payload=self.prepared=None
        self.endpoint.verify()
        if self.endpoint.queue!=scope.deployment:raise reject()
        for root in (self.history,self.diagnostic_root):
            with PrivateRecords(root)._directory():pass
        # Denial-only invocation survives unavailable custody/native status.
        self.observed=self.observe_invocation(worker_spec) if worker_spec is not None else None
        self._identity_pin=self.provider.identity(scope)
        self.authority=TransportAuthority(self)

    @contextlib.contextmanager
    def dispatch_read_scope(self,gate):
        if self._dispatch_custody is not None or gate.fd is None:raise reject()
        view=_DispatchCustody(self.provider,self.scope,gate)
        self._dispatch_custody=view
        try:
            # Establish an identity even in a mixed/legacy inspection.
            fresh=view.identity(self.scope)
            if ((fresh.key_id,fresh.version)!=(self._identity_pin.key_id,self._identity_pin.version)
                    or not hmac.compare_digest(fresh.key,self._identity_pin.key)):
                raise reject()
            yield
        finally:
            self._dispatch_custody=None
            view.close()

    @contextlib.contextmanager
    def intake_observation_scope(self,gate,*,deadline=None):
        if getattr(self,"_intake_observation",None) is not None or gate.fd is None:raise reject()
        pin=(gate,os.getpid(),threading.get_ident())
        self._intake_deadline=time.monotonic()+PROTECTED_INTAKE_BUDGET_SECONDS
        if deadline is not None:self._intake_deadline=min(self._intake_deadline,deadline)
        self._intake_observation=pin
        try:yield
        finally:
            self._intake_observation=None
            self._intake_deadline=None

    def require_commit_budget(self):
        if (self.history_runtime is not None and getattr(self,"_intake_deadline",None) is not None
                and self._intake_deadline-time.monotonic()<=INTAKE_COMMIT_RESERVE_SECONDS):
            self.intake_stage("precommit-budget")
            raise self.rt.Deferred("insufficient registration time; no new registration")

    @contextlib.contextmanager
    def _intake_read_lane(self):
        """One bounded pure read under the existing producer start gate."""
        intake=getattr(self,"_intake_observation",None)
        if intake is None:
            yield self.lane()
            return
        gate,pid,thread=intake
        if (gate.fd is None or pid!=os.getpid() or thread!=threading.get_ident()
                or self._dispatch_custody is not None):raise reject()
        with self.dispatch_read_scope(gate):
            pin=self._snapshot_metadata_pin()
            yield self.lane()
            if self._snapshot_metadata_pin()!=pin:raise reject()
            self._reconfirm_dispatch()

    def intake_stage(self,stage):
        # Constant, privacy-safe failure diagnostics. No request ID/argv/tokens.
        if stage not in ("reserved-pressure","submission-gate","preparation-deadline","pending-capacity","precommit-budget","initial-snapshot","context","registration-journal","pre-add-snapshot",
                         "reservation","native-add","native-bind","post-bind-snapshot",
                         "registry-commit","index-commit","commit-confirmation","journal-retire"):raise reject()
        if getattr(self,"_intake_active",False):
            self._intake_stage=stage

    @contextlib.contextmanager
    def intake_diagnostics(self):
        if getattr(self,"_intake_active",False):raise reject()
        self._intake_active=True;self._intake_stage="intake-start"
        try:yield
        except (Exception,KeyboardInterrupt):
            print("INTAKE HOLD stage="+self._intake_stage,file=sys.stderr,flush=True)
            raise
        finally:
            self._intake_active=False;self._intake_stage=None

    def _reconfirm_dispatch(self):
        view=getattr(self,"_dispatch_custody",None)
        if view is not None:
            self.rt.ensure_current_config()
            self.endpoint.verify()
            view.reconfirm()

    def lane(self,*,initialize=False):
        self.endpoint.verify()
        provider=getattr(self,"_dispatch_custody",None) or self.provider
        fresh=provider.identity(self.scope)
        if (fresh.key_id,fresh.version)!=(self._identity_pin.key_id,self._identity_pin.version) or not hmac.compare_digest(fresh.key,self._identity_pin.key):
            raise reject()
        lane=ManagedLane(self.history,self.scope,provider,self.authority)
        manager=PrivateRecords(self.manager_root)
        local=os.path.lexists(self.history/".identity-v4")
        remote=os.path.lexists(self.manager_root/_MANAGER_IDENTITY)
        expected={"schema":4,"scope":self.scope.record(),"identity":lane._identity_ref.record()}
        if initialize and not local and not remote:
            if list(self.history.iterdir()) or list(self.diagnostic_root.iterdir()):raise reject()
            self.initial_history_is_raw()
            with manager._directory() as fd:
                manager._publish_record(fd,_MANAGER_IDENTITY,lane._encode_record(_MANAGER_IDENTITY,expected))
            lane.initialize()
        elif not local or not remote:
            # Either durable half missing is an uncertain installation,
            # never permission to adopt a new identity key or alias.
            raise reject()
        else:lane._continuity()
        if _json(self.manager_read(lane,_MANAGER_IDENTITY))!=_json(expected):raise reject()
        self.manager_proofs(lane)
        with PrivateRecords(self.diagnostic_root)._directory() as fd:
            names=os.listdir(fd)
        diagnostic_tokens=set()
        for name in names:
            match=re.fullmatch(r"([0-9a-f]{32})\.diagnostic-(?:stdout|stderr|index)",name)
            if not match:raise reject()
            diagnostic_tokens.add(match[1])
        for token in sorted(diagnostic_tokens):
            saved=lane._read_record(token+".bound")
            native=ManagedBinding(**saved["native"])
            if native.token!=token:raise reject()
            lane.bound_attempt(native)
        return lane

    def manager_read(self,lane,name):
        if name!=_MANAGER_IDENTITY and not _MANAGER_TOKEN.fullmatch(name):raise reject()
        return lane._decode_record(name,self.endpoint.private(self.manager_root/name,4096))

    def manager_proof(self,lane,ctx,token):
        return {"schema":4,"token":token,"alias":ctx.request_alias,"contract":lane.request_digest(ctx)}

    def manager_proofs(self,lane):
        manager=PrivateRecords(self.manager_root)
        with manager._directory() as fd:names=os.listdir(fd)
        with lane.store._directory() as fd:history=os.listdir(fd)
        observed={}
        for name in names:
            if not name.startswith("resource-payload-token-"):continue
            match=_MANAGER_TOKEN.fullmatch(name)
            if not match:raise reject()
            token=match[1];value=self.manager_read(lane,name)
            if (type(value) is not dict or set(value)!={"schema","token","alias","contract"}
                    or type(value["schema"]) is not int or value["schema"]!=4 or value["token"]!=token
                    or not all(type(value[k]) is str and re.fullmatch(r"[0-9a-f]{64}",value[k]) for k in ("alias","contract"))):
                raise reject()
            observed[token]=value
        expected={}
        for name in history:
            if not re.fullmatch(r"[0-9a-f]{64}\.intent",name):continue
            record=lane._read_record(name);ctx=lane.decode_context(record["context"]);token=record["token"]
            if name!=ctx.request_alias+".intent" or not _TOKEN.fullmatch(token) or token in expected:raise reject()
            expected[token]=self.manager_proof(lane,ctx,token)
        if _json(observed)!=_json(expected):
            # Dict iteration order isn't part of the identity.
            if set(observed)!=set(expected) or any(_json(observed[t])!=_json(expected[t]) for t in expected):raise reject()

    def raw_token(self,row):
        words=shlex.split(row["command"])
        if not words:return None
        exe=words[0]
        submit=exe==str(self.rt.B/"resource-submit")
        parallel=exe==str(self.rt.B/"resource-parallel")
        if not (submit and len(words)>1 and words[1] in ("v2-run","heavy-run","review-run") or parallel):
            return None
        # Only manager wrapper options, not an arbitrary manual command's
        # payload arguments, can establish an old native token.
        if "--" not in words:return None
        opts=words[2:words.index("--")] if submit else words[1:words.index("--")]
        if "--token" not in opts:return None
        if opts.count("--token")!=1 or opts.index("--token")+1>=len(opts):raise reject()
        token=opts[opts.index("--token")+1]
        if not _TOKEN.fullmatch(token):raise reject()
        return token

    def durable_tokens(self):
        # Filename evidence is denial-only even before a key is available.
        # An authenticated witness is checked separately under lane().
        # A historical protected reservation never becomes a raw token.
        result=set()
        with PrivateRecords(self.manager_root)._directory() as fd:
            for name in os.listdir(fd):
                if name.startswith("resource-payload-token-"):
                    match=_MANAGER_TOKEN.fullmatch(name)
                    if not match:raise reject()
                    result.add(match[1])
        with PrivateRecords(self.history)._directory() as fd:
            for name in os.listdir(fd):
                match=re.fullmatch(r"([0-9a-f]{32})\.(?:reserved|bound|sealed|release|invoked|attempt-observed|entered|claimed|direct-returned)",name)
                if match:result.add(match[1])
        return result

    def token_inventory(self,raw,*,lane=None):
        if self.history_runtime is not None:
            raw,_,_,_=self.history_runtime.partition(raw,lane or self.lane())
        return self._hot_token_inventory(raw)

    def _hot_token_inventory(self,raw):
        result={}
        durable=self.durable_tokens()
        if self.history_runtime is not None:self.endpoint.verify()
        parse=self._binding_fields if self.history_runtime is not None else self.binding
        for ident,row in raw["tasks"].items():
            if type(row.get("id")) is not int or str(row["id"])!=ident:raise reject()
            protected=self.candidate(row)
            token=parse(ident,row)[0].token if protected else self.raw_token(row)
            if token is None:continue
            if not protected and token in durable:raise reject()
            result.setdefault(token,[]).append((ident,row.get("created_at"),protected))
        for items in result.values():
            if any(item[2] for item in items) and len(items)!=1:raise reject()
        if self.history_runtime is not None:self.endpoint.verify()
        return result

    def initial_history_is_raw(self):
        import resource_park as park
        import resource_waiting as waiting
        if any(name.startswith("resource-payload-token-") for name in os.listdir(self.manager_root)):
            raise reject()
        if os.path.lexists(park.REGISTRATION) or os.path.lexists(park.JOURNAL):raise reject()
        raw=self.raw();inventory=self.token_inventory(raw)
        if any(self.candidate(row) for row in raw["tasks"].values()):raise reject()
        for entry in park.read().values():
            if inventory.get(entry["token"])!=[(entry["id"],entry["task_created_at"],False)]:raise reject()
        if any(name.endswith("-emergency.json") for name in self.rt.state_names()):raise reject()
        for name in self.rt.lease_names():
            record=waiting._read(self.rt.S/name,waiting.LEASE_LIMIT)
            if (type(record) is not dict or not any(items==[(record.get("task"),record.get("created_at"),False)]
                        for items in inventory.values())):raise reject()
        for name,pattern in (
            ("resource-waiting",r"([0-9a-f]{32})\.json"),
            ("resource-outcomes",r"([0-9a-f]{32})-(launch|exit)\.json")):
            root=self.rt.S/name
            if not os.path.lexists(root):continue
            with PrivateRecords(root)._directory() as fd:entries=os.listdir(fd)
            for basename in entries:
                match=re.fullmatch(pattern,basename)
                if not match:raise reject()
                value=waiting._read(root/basename,waiting.LEASE_LIMIT)
                if (type(value) is not dict or value.get("token")!=match[1]
                        or inventory.get(match[1])!=[(value.get("task"),value.get("created_at"),False)]):raise reject()

    def new_token(self):
        return secrets.token_hex(16)

    def preflight_token(self,token,*,own_registration=False,after_raw_journal=False,lane=None,raw=None):
        import resource_park as park
        if type(token) is not str or not _TOKEN.fullmatch(token):raise reject()
        if self.rt.exists_strict(park.JOURNAL):raise reject()
        if self.history_runtime is not None and self.history_runtime.index.lookup_token(token) is not None:raise reject()
        if (token in self.durable_tokens() or token in self.token_inventory(self.raw() if raw is None else raw,lane=lane)
                or any(rec.get("token")==token for rec in park.read().values())):
            raise reject()
        if os.path.lexists(self.manager_root/("resource-payload-token-"+token+".json")):raise reject()
        for root,names in (
            (self.rt.S/"resource-waiting",(token+".json",)),
            (self.rt.S/"resource-outcomes",tuple(token+x for x in ("-launch.json","-pending.json","-exit.json", "-helper-intent.json", "-helper-start.json", "-helper-done.json", "-helper-armed.json")))):
            if os.path.lexists(root):
                with PrivateRecords(root)._directory() as fd:
                    if any(name in os.listdir(fd) for name in names):raise reject()
        if any(os.path.lexists(self.rt.S/name) for name in (
            "resource-v2-"+token+"-lease.json","resource-v2-"+token+"-emergency.json",
            "resource-v2-"+token+"-recovery-emergency.json")):raise reject()
        if os.path.lexists(park.REGISTRATION):
            if after_raw_journal:
                from resource_payload import _strict_json
                raw=_strict_json(self.endpoint.private(park.REGISTRATION,4096))
                if type(raw) is not dict or raw.get("phase")!="registering" or raw.get("token")!=token:raise reject()
                return
            if not own_registration or self.ctx is None or self.ctx.route!="park":raise reject()
            from resource_payload import _strict_json
            record=_strict_json(self.endpoint.private(park.REGISTRATION,4096))
            expected={"phase":"registering","token":token,"class":self.ctx.kind,"group":self.ctx.native_group,
                      "payload_hash":(lane or self.lane()).request_digest(self.ctx),"request_id":self.ctx.request_alias}
            if type(record) is not dict or any(type(record.get(k)) is not type(v) or record[k]!=v for k,v in expected.items()):
                raise reject()

    def legacy_preflight(self,kind,label,cmd,cwd,token):
        self.preflight_token(token)
        self.endpoint.legacy_preflight(kind,label,cmd,cwd)

    def policy_digest(self):
        import resource_config as rc
        policy=rc._fields(self.rt.CONFIG.policy)
        for key in ("class_caps","disk_mib","free_floor_gib","minimum_disk_mib","minimum_floor_gib"):
            policy[key]=dict(policy[key])
        policy["thresholds"]=rc._fields(self.rt.CONFIG.policy.thresholds)
        policy["review_profile"]=rc._fields(self.rt.CONFIG.policy.review_profile)
        return hashlib.sha256(json.dumps(policy,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")).hexdigest()

    def approval_context(self,route,kind,disk,floor,group,profile,ref,primary,child):
        # Actual approved route and manager generation, never free-form
        # label, argv, environment, rationale or user identity in metadata.
        return _json([4,route,kind,disk,float(floor),group,profile,ref,primary,child,
                      self.rt.CONFIG.identity_digest,self.policy_digest()])

    def approval_valid(self,lane,ctx):
        approval=self.approval_context(ctx.route,ctx.kind,ctx.disk_mib,ctx.floor_gib,ctx.native_group,
                               ctx.review_profile,ctx.cloud_ref_digest,ctx.primary_binding,ctx.child_binding)
        tag=hmac.new(lane._approval_key,_json([ctx.route,ctx.kind,ctx.native_group])+b"\0"+approval,hashlib.sha256).hexdigest()
        return hmac.compare_digest(tag,ctx.approval)

    def authorized(self,operation,bound,attempt):
        if self.permit!=(operation,bound,attempt):return False
        self.rt.ensure_current_config();self.endpoint.verify()
        return self.approval_valid(self.lane(),bound.context)

    @contextlib.contextmanager
    def authorize(self,operation,bound,attempt=None):
        if self.permit is not None:raise reject()
        self.permit=(operation,bound,attempt)
        try:yield
        finally:self.permit=None

    def spec(self,token,route,kind,disk,floor):
        if (type(token) is not str or not _TOKEN.fullmatch(token) or route not in _ROUTES
                or type(floor) not in (int,float)):
            raise reject()
        if route=="parallel":
            if kind!="parallel" or type(disk) is not int or not 0<=disk<=2048 or float(floor)!=float(self.ad.THRESHOLDS.extra_unit_reserve_gib):
                raise reject()
        elif not self.ad.valid_estimates(kind,disk,floor):raise reject()
        return token,route,kind,disk,float(floor)

    def wire_spec(self,token,route,kind,disk,floor):
        self.spec(token,route,kind,disk,floor)
        return [*self.endpoint.worker_prefix,"protected-run","--token",token,"--protected-route",route,
                "--class",kind,"--disk-mib",str(disk),"--min-free-gib",str(float(floor)),
                *self.rt.config_worker_args(),"--protected-worker",*self.endpoint.worker_flags]

    def wire(self,token,ctx):
        return self.wire_spec(token,ctx.route,ctx.kind,ctx.disk_mib,ctx.floor_gib)

    def raw(self,*,timeout=None):
        self.endpoint.verify()
        options={} if timeout is None else {"timeout":timeout}
        from resource_payload import _strict_json
        parser=_strict_json if self.history_runtime is not None or self._history_invocation else json.loads
        raw=parser(self.endpoint.call(["status","--json"],**options))
        if type(raw) is not dict or type(raw.get("tasks")) is not dict:raise reject()
        return raw

    def candidate(self,row):
        if type(row) is not dict or type(row.get("command")) is not str:raise reject()
        words=shlex.split(row["command"])
        prefix=words[:len(self.endpoint.worker_prefix)+1]==[*self.endpoint.worker_prefix,"protected-run"]
        opts=words[:words.index("--")] if "--" in words else words
        return prefix or "--protected-worker" in opts or row.get("label")==NATIVE_LABEL

    def binding(self,ident,row):
        self.endpoint.verify()
        return self._binding_fields(ident,row)

    def _binding_fields(self,ident,row):
        # Only parse an already captured row. Bulk readers verify the
        # endpoint on both sides of each pass. Single-target authority
        # checks continue to use binding() immediately before use.
        if (type(row.get("id")) is not int or str(row["id"])!=ident
                or row.get("command")!=row.get("original_command") or row.get("path")!=str(self.endpoint.cwd)
                or row.get("label")!=NATIVE_LABEL or type(row.get("status")) is not dict
                or len(row["status"])!=1 or next(iter(row["status"])) not in _NATIVE_PHASES):
            raise reject()
        words=shlex.split(row["command"])
        if ("--token" not in words or words.count("--token")!=1
                or "--protected-worker" not in words or words.count("--protected-worker")!=1):
            raise reject()
        i=words.index("--token")+1
        if i>=len(words):raise reject()
        native=ManagedBinding(self.endpoint.queue,words[i],ident,row["created_at"],self.endpoint.config_digest)
        native.aad()
        return native,words

    def validate_context(self,ctx,row,lane):
        ctx.record()
        if (ctx.manager_config!=self.rt.CONFIG.identity_digest or ctx.policy!=self.policy_digest()
                or ctx.native_group!=row["group"] or ctx.route not in _ROUTES or not self.approval_valid(lane,ctx)):
            raise reject()
        self.spec("0"*32,ctx.route,ctx.kind,ctx.disk_mib,ctx.floor_gib)

    def primary_info(self,payload,ctx=None):
        # Parallel-specific encrypted raw options; only exact existing
        # native identity/compatibility is accepted by rt.primary.
        if len(payload.route_options)!=4:raise reject()
        reason,mem,ident,created=map(os.fsdecode,payload.route_options)
        try:memory=int(mem)
        except ValueError:raise reject() from None
        if not reason.strip() or str(memory)!=mem or not 1<=memory<=2048 or not ident.isdigit() or not created:
            raise reject()
        return reason,memory,ident,created

    def validate_payload(self,payload,ctx):
        if ctx.route=="parallel":
            self.primary_info(payload,ctx)
        elif payload.route_options:raise reject()
        cwd=Path(os.fsdecode(payload.cwd))
        if (cwd.resolve(strict=True)!=cwd or not cwd.is_dir() or cwd==Path("/") or cwd==self.rt.H):
            raise reject()
        argv=list(map(os.fsdecode,payload.argv))
        if ctx.route=="readonly" and (ctx.review_profile!=self.ad.REVIEW_PROFILE or not self.ad.readonly_command(argv)):
            raise reject()
        self.validate_execution(payload,ctx)
        if ctx.route=="cloud-run":
            if self.reference_digest(payload)!=ctx.cloud_ref_digest:raise reject()
            self.endpoint.deploy_launch(argv,payload,ctx)
        return payload

    def validate_execution(self,payload,ctx):
        # Real transport does not broaden the installed env contract.
        # Environment policy is supplied at producer, persisted as bytes,
        # and checked again at worker. SDK authority is separately checked.
        if not self.endpoint.payload_allowed(payload,ctx):raise reject()

    def reference_digest(self,payload):
        import resource_cloud_run as cloud_run
        cmd=list(map(os.fsdecode,payload.argv))
        filename=cloud_run.check_command(cmd)
        digest,_=cloud_run.read_bindings(filename,Path(os.fsdecode(payload.cwd)),protected=True)
        return digest

    def virtual(self,token,ctx,payload):
        if ctx.route=="parallel":
            reason,memory,ident,created=self.primary_info(payload,ctx)
            return [str(self.rt.B/"resource-parallel"),"--token",token,"--created-at",created,"--alongside",ident,
                    "--memory-mib",str(memory),"--disk-mib",str(ctx.disk_mib),"--reason="+reason,
                    *self.rt.config_worker_args(),"run","--",*map(os.fsdecode,payload.argv)]
        return [str(self.rt.B/"resource-submit"),"v2-run","--class",ctx.kind,"--token",token,
                "--disk-mib",str(ctx.disk_mib),"--min-free-gib",str(float(ctx.floor_gib)),
                *(["--parked","v2"] if ctx.route=="park" else []),
                *(["--review-profile",ctx.review_profile] if ctx.review_profile else []),
                *(["--cloud-run-ref-digest",ctx.cloud_ref_digest] if ctx.cloud_ref_digest else []),
                *self.rt.config_worker_args(),"--",*map(os.fsdecode,payload.argv)]

    def inspect_row(self,ident,row):
        return self._inspect_row(ident,row,self.lane())

    def _inspect_row(self,ident,row,lane):
        native,words=self.binding(ident,row)
        return self._inspect_binding(row,lane,native,words)

    def _inspect_binding(self,row,lane,native,words):
        bound=lane.bound_attempt(native)
        self.validate_context(bound.context,row,lane)
        if words!=self.wire(native.token,bound.context):raise reject()
        payload=lane.inspect(bound)
        if set(row["status"])!={"Done"}:
            self.validate_payload(payload,bound.context)
        return bound,payload

    def _snapshot(self,raw,lane=None,*,evidence=None,metrics=None,intake_target=None,cold_observation=None):
        rows={}
        if self.history_runtime is not None:
            if lane is None:raise reject()
            raw,cold,history_witness,history_root=self.history_runtime.partition(raw,lane)
            if cold_observation is not None:cold_observation.extend((cold,history_witness,history_root))
        self._hot_token_inventory(raw)
        # A verified partition has already matched every HOT binding to a
        # unique native row with the protected label and exact birth. Only
        # pre-index managers need a second scan for raw impersonation.
        known={}
        if self.history_runtime is None and (os.path.lexists(self.manager_root/_MANAGER_IDENTITY)
                or list(self.history.iterdir()) or list(self.diagnostic_root.iterdir())
                or any(name.startswith("resource-payload-token-") for name in os.listdir(self.manager_root))):
            observation=lane or self.lane()
            with observation.store._directory() as fd:entries=os.listdir(fd)
            for name in entries:
                if re.fullmatch(r"[0-9a-f]{32}\.bound",name):
                    data=observation._read_record(name);native=ManagedBinding(**data["native"])
                    bound=observation.bound_attempt(native)
                    identity=(native.task_id,native.created_at)
                    if identity in known:raise reject()
                    known[identity]=bound.token
        bulk=self.history_runtime is not None and lane is not None
        if bulk:self.endpoint.verify()
        for ident,row in raw["tasks"].items():
            if (type(row.get("id")) is not int or str(row["id"])!=ident or "_source_opaque" in row
                    or "_protected_delivery" in row or type(row.get("status")) is not dict or len(row["status"])!=1):
                raise reject()
            if not self.candidate(row):
                if (ident,row.get("created_at")) in known:raise reject()
                rows[ident]=row;continue
            if bulk:bound,payload=self._inspect_binding(row,lane,*self._binding_fields(ident,row))
            else:bound,payload=(self._inspect_row(ident,row,lane) if lane is not None else self.inspect_row(ident,row))
            if intake_target is not None and ident==intake_target[0]:
                if (lane is None or bound.native.task_id!=ident or bound.token!=intake_target[1]
                        or bound.context!=self.ctx or payload!=self.payload
                        or bound.context.route!="park" or row["status"]!={"Stashed":{"enqueue_at":None}}):
                    raise reject()
            projected=shlex.join(self.virtual(bound.token,bound.context,payload))
            rows[ident]={**row,"command":projected,"original_command":projected,"path":os.fsdecode(payload.cwd),
                         "_protected_delivery":bound.token,"_protected_route":bound.context.route,
                         "_protected_info":(bound.context.kind,bound.token,bound.context.disk_mib,bound.context.floor_gib),
                         "_source_opaque":bound.token}
            if evidence is not None:
                if lane is None:raise reject()
                value=rows[ident]
                evidence[ident]=(bound,lane.fingerprint(value),lane.request_digest(bound.context),_dispatch_digest(value))
            if metrics is not None:
                if lane is None:raise reject()
                value=rows[ident]
                metrics[ident]=(bound.native.created_at,bound.token,_dispatch_digest(value),
                                lane.telemetry_digests(value,list(map(os.fsdecode,payload.argv))))
        if bulk:self.endpoint.verify()
        return {**raw,"tasks":rows}

    def _snapshot_metadata_pin(self):
        """Bound metadata integrity, not plaintext diagnostics or payload data."""
        def identity(st,content):
            common=(st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink)
            return common+(st.st_size,st.st_mtime_ns,st.st_ctime_ns) if content else common
        captured=[]
        for path,scope in ((self.history,"history"),(self.manager_root,"manager"),(self.diagnostic_root,"diagnostic")):
            with PrivateRecords(path)._directory() as fd:
                before=os.fstat(fd)
                names=os.listdir(fd)
                if scope=="manager":
                    names=[n for n in names if n==_MANAGER_IDENTITY or n.startswith("resource-payload-token-")]
                values=[]
                for name in sorted(names):
                    st=os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:raise reject()
                    # Diagnostic ciphertext can legitimately grow while a
                    # worker runs. Only its names and identity (not data) are
                    # part of lane()'s existing authority inspection.
                    values.append((name,identity(st,scope!="diagnostic")))
                if identity(before,False)!=identity(os.fstat(fd),False):raise reject()
                captured.append((identity(before,False),tuple(values)))
        return tuple(captured)

    def _scoped_snapshot(self,raw,*,evidence=None):
        # Observational only: create a new lane and verified history scope for
        # EACH snapshot. Never cache this across add/bind/registry writes.
        self._reconfirm_dispatch()
        pin=self._snapshot_metadata_pin()
        has_history=bool(pin[0][1] or pin[1][1] or pin[2][1])
        options={} if evidence is None or "metrics" not in evidence else {"metrics":evidence["metrics"]}
        if evidence is not None and "intake_target" in evidence:
            options["intake_target"]=evidence["intake_target"]
        if evidence is not None and self.history_runtime is not None:
            # This is the *outer* read evidence. _snapshot's evidence
            # argument below is strictly a native-id→row witness dictionary.
            options["cold_observation"]=evidence.get("cold_observation",[])
            if options["cold_observation"]:raise reject()
        if not has_history:
            result=self._snapshot(raw,evidence=None if evidence is None else evidence["rows"],**options)
        else:
            lane=self.lane()
            with lane.snapshot_generation(project_first=self.history_runtime is not None):
                result=self._snapshot(raw,lane,evidence=None if evidence is None else evidence["rows"],**options)
        # Reauthenticate global manager proof after the pass, and compare exact
        # relevant directory/file identities. Custody/key drift must not escape.
        if has_history:self.lane()._current()
        if self._snapshot_metadata_pin()!=pin:raise reject()
        self._reconfirm_dispatch()
        if evidence is not None:
            if self.history_runtime is not None:
                import resource_history_index as hi
                _,_,history_root=options["cold_observation"]
                runtime=history_root["runtime"]
                if hi._c_enabled(runtime):
                    hi._projection(runtime["projection"])
                    evidence["history_latest"]=tuple(tuple(v) for v in runtime["projection"]["latest"])
            evidence.update(raw=_dispatch_digest(raw),metadata=pin,custody=self._dispatch_custody.witness())
        return result

    def capture_dispatch(self,gate,controller):
        import resource_park as park
        evidence={"lock":park.dispatch_lock_pin(gate,controller),"rows":{}}
        # New full authenticated snapshot each time; drop lane/key view before
        # the caller changes any persistent record.
        with self.dispatch_read_scope(gate):
            state=self._scoped_snapshot(self.raw(),evidence=evidence)
        result=_DispatchObservation(self,gate,controller,state,evidence)
        result.check()
        return result

    def capture_status(self,gate,deadline,*,pending_diagnostic=False,requested=None):
        # Read-only projection. Do not issue a dispatch observation/permit
        # or retain a BoundAttempt, key view or authority after this call.
        with self.dispatch_read_scope(gate):
            remaining=deadline-time.monotonic()
            if remaining<=0:raise reject()
            evidence={"rows":{}}
            if self.history_runtime is not None and requested is not None:evidence["cold_observation"]=[]
            raw=self.raw(timeout=remaining)
            state=self._scoped_snapshot(raw,evidence=evidence)
            fingerprints={ident:(bound.native.created_at,bound.token,witness,digest)
                          for ident,(bound,digest,_,witness) in evidence["rows"].items()}
            if fingerprints.keys()!={i for i,row in state["tasks"].items() if row.get("_protected_delivery")}:
                raise reject()
            raw_fingerprint=self.ad.command_digest
            def fingerprint(row):
                ident=str(row.get("id"))
                if state["tasks"].get(ident) is not row:raise reject()
                saved=fingerprints.get(ident)
                if saved is None:
                    if row.get("_source_opaque") or row.get("_protected_delivery"):raise reject()
                    return raw_fingerprint(row)
                created,token,witness,digest=saved
                if (row.get("created_at")!=created or row.get("_protected_delivery")!=token
                        or _dispatch_digest(row)!=witness):raise reject()
                return digest
            if pending_diagnostic:
                # The raw native endpoint cannot supply this advisory entry.
                # Only a sanitized result may escape the existing read scope;
                # no request alias, payload, key or additional native capture.
                from resource_park import pending_registration_summary
                state.pop("_pending_registration_diagnostic",None)
                summary=pending_registration_summary(self,state,evidence,fingerprint,deadline)
                if summary is not None:state["_pending_registration_diagnostic"]=summary
            if requested is not None:
                cold={} if self.history_runtime is None else self.history_runtime.cold_receipts(
                    gate,raw,requested,evidence["cold_observation"])
                if self._snapshot_metadata_pin()!=evidence["metadata"]:raise reject()
                self._reconfirm_dispatch()
                return state,fingerprint,cold
        return state,fingerprint

    def producer_gate(self):
        deadline=getattr(self,"_producer_gate_deadline",None)
        remaining=30 if deadline is None else deadline-time.monotonic()
        if remaining<=0:
            self.intake_stage("preparation-deadline")
            raise self.rt.LockBusy()
        self.intake_stage("submission-gate")
        gate=self.rt.Gate(wait=remaining)
        if deadline is not None and time.monotonic()>=deadline:
            gate.close()
            raise self.rt.LockBusy()
        return gate

    def observe_request(self,gate,deadline,request,*,durable=False):
        """Read-only correlation. Never constructs a submission or invokes recovery."""
        import resource_park as park
        from resource_history_runtime import _record
        h=self.history_runtime
        if h is None or not _REQUEST.fullmatch(request):raise reject()
        def check():
            if (time.monotonic()>=deadline or self.rt.exists_strict(park.REGISTRATION)
                    or park.journal_exists()):raise reject()
        check()
        with self.dispatch_read_scope(gate):
            records,pin=park._dispatch_registry(leases=False)
            if any(r["phase"]=="dispatching" for r in records.values()):raise reject()
            lane=self.lane()
            alias=lane.request_alias(request.encode("ascii"))
            import resource_intake
            intake_pin=resource_intake.observation_pin(self)
            pending,cancelled=resource_intake.observed(self,gate,alias)
            witness=h.index.current()
            check()
            evidence={"rows":{}}
            raw=self.raw(timeout=deadline-time.monotonic())
            state=self._scoped_snapshot(raw,evidence=evidence)
            self.unfinished_direct()
            matches=[(i,r) for i,r in records.items() if r.get("request_id")==alias]
            targets=[i for i,(b,*_) in evidence["rows"].items() if b.context.request_alias==alias]
            entry=h.index.lookup_alias(alias)
            ident=None
            if entry is None:
                if matches or targets:raise reject()
                result="NOT_FOUND"
                if alias in cancelled:
                    if not durable:raise reject()
                    result="CANCELLED"
                if pending and pending.context.request_alias==alias:
                    if not durable or pending.phase!="ACCEPTED":raise reject()
                    result="PENDING"
            else:
                if alias in cancelled:raise reject()
                if pending and pending.context.request_alias==alias:raise reject()
                record=h.index.resolve_alias(alias,entry["contract"]).record
                if record is None:raise reject()
                if record["state"]=="ARCHIVED":
                    # Unkeyed routes use a token-derived alias. Only a
                    # verified park registration had a registry timestamp.
                    if (matches or targets or
                            record["terminal_facts"]["telemetry"]["registry_created"] is None):raise reject()
                    result="ARCHIVED"
                else:
                    if len(matches)!=1 or len(targets)!=1:raise reject()
                    ident,reg=matches[0]
                    if targets!=[ident]:raise reject()
                    bound,digest,contract,_=evidence["rows"][ident]
                    row=state["tasks"][ident]
                    if (entry["token"]!=bound.token or record!=_record(lane,bound.context,bound.native)
                            or contract!=entry["contract"] or digest!=reg["fingerprint"]):raise reject()
                    self.park_record(reg,bound,row,("parked","dispatched"),lane=lane)
                    if reg["phase"]=="parked":
                        if row["status"]!={"Stashed":{"enqueue_at":None}}:raise reject()
                    elif not set(row["status"])<={"Queued","Running","Paused","Done"}:raise reject()
                    result="MATCH"
            check()
            fresh=self.raw(timeout=deadline-time.monotonic())
            self._verify_intake_queue(raw,fresh,ident)
            if (_dispatch_digest(raw)!=evidence["raw"]
                    or resource_intake.observation_pin(self)!=intake_pin
                    or h.index.current()!=witness or self._snapshot_metadata_pin()!=evidence["metadata"]
                    or park._dispatch_witness(leases=False)!=pin):raise reject()
            self._reconfirm_dispatch()
            check()
            return result,ident,state

    def capture_telemetry(self,gate,deadline,classify,*,now=None):
        # Same verified lane as the projection, not per-row reauthentication.
        def raw_with_budget():
            remaining=deadline-time.monotonic()
            if remaining<=0:raise reject()
            return self.raw(timeout=remaining)
        with self.dispatch_read_scope(gate):
            evidence={"rows":None,"metrics":{}}
            if self.history_runtime is not None:evidence["cold_observation"]=[]
            state=self._scoped_snapshot(raw_with_budget(),evidence=evidence)
            descriptor=None
            if self.history_runtime is not None:
                import resource_history_index as hi
                cold,_,root=evidence["cold_observation"]
                if hi._c_enabled(root["runtime"]):
                    descriptor=root["runtime"]["projection"]
                else:self.history_runtime.check_telemetry_cutoff(cold,now)
            metrics=evidence["metrics"]
            if metrics.keys()!={i for i,row in state["tasks"].items() if row.get("_protected_delivery")}:
                raise reject()
            def lookup(row,argv):
                ident=str(row.get("id"))
                if state["tasks"].get(ident) is not row or ident not in metrics:raise reject()
                created,token,witness,digests=metrics[ident]
                if (row.get("created_at")!=created or row.get("_protected_delivery")!=token
                        or _dispatch_digest(row)!=witness):raise reject()
                words=shlex.split(row["command"])
                if argv!=words[words.index("--")+1:]:raise reject()
                return digests
            # The caller's existing parser returns sanitized facts only.
            # Neither a projection nor a digest/custody callback escapes.
            projected=classify(state,lookup=lookup)
            if descriptor is not None:
                from resource_history_projection import merge_inventory
                projected=merge_inventory(self.history_runtime,descriptor,now,projected)
            if _dispatch_digest(raw_with_budget())!=evidence["raw"] or self._snapshot_metadata_pin()!=evidence["metadata"]:
                raise reject()
            self._reconfirm_dispatch()
        return projected

    def _recheck_dispatch_keys(self,witness):
        def material(value):
            if type(value) is not KeyMaterial or type(value.key) is not bytes or len(value.key)!=32:raise reject()
            KeyRef(value.key_id,value.version).record()
            return (value.key_id,value.version,hashlib.sha256(value.key).digest())
        identity,current,refs=witness
        if identity is None or current is None:raise reject()
        if material(self.provider.identity(self.scope))!=identity:raise reject()
        if material(self.provider.current_encrypt_key(self.scope))!=current:raise reject()
        for key,version,value in refs:
            fresh=self.provider.decrypt_key(self.scope,KeyRef(key,version))
            if type(fresh) is not bytes or len(fresh)!=32 or not hmac.compare_digest(hashlib.sha256(fresh).digest(),value):
                raise reject()

    def recheck_dispatch_target(self,target,*,released=False):
        if target.transport is not self:raise reject()
        view=self._dispatch_custody
        if view is not None:
            if released or view.gate is not target.gate:raise reject()
            view._check(self.scope)
        target.check();self.rt.ensure_current_config();self.endpoint.verify()
        lock,raw_pin,metadata,custody=target.pin
        native=target.bound.native
        def read_native(lane=None):
            raw=self.raw()
            if _dispatch_digest(raw)!=raw_pin:raise reject()
            inventory=self.token_inventory(raw) if lane is None else self.token_inventory(raw,lane=lane)
            if inventory.get(native.token)!=[(native.task_id,native.created_at,True)]:raise reject()
            row=raw["tasks"][native.task_id]
            if row["status"]!={"Stashed":{"enqueue_at":None}} or self.binding(native.task_id,row)[0]!=native:raise reject()
            return raw
        def metadata_check():
            fresh=self._snapshot_metadata_pin()
            if released:
                # Only the exact target release file may have appeared since
                # the authenticated read; verify its signature separately.
                name=native.token+".release"
                if sum(n==name for n,_ in fresh[0][1])!=1:raise reject()
                # Darwin/APFS can change a directory's link count when a
                # regular entry is published. Only the history directory's
                # link count may differ for this exact sole addition; retain
                # device/inode/owner/mode and every preexisting file pin.
                if fresh[0][0][:4]!=metadata[0][0][:4]:raise reject()
                without=((metadata[0][0],tuple(item for item in fresh[0][1] if item[0]!=name)),*fresh[1:])
            else:without=fresh
            if without!=metadata:raise reject()
            return fresh
        if self.history_runtime is None:
            raw=read_native()
        else:
            # Every independent recheck still authenticates the entire HOT
            # inventory, its retained complement, and the exact native target.
            # Only this pure read shares a verified key/lineage view. In the
            # pre-release fence the original transaction already owns the
            # same Gate's custody view; never nest or retain a lane across a
            # writer, and the released boundary always acquires a new view.
            scope=self.dispatch_read_scope(target.gate) if view is None else contextlib.nullcontext()
            with scope:
                read_pin=metadata_check()
                lane=self.lane()
                with lane.snapshot_generation(project_first=True):
                    raw=read_native(lane)
                self._reconfirm_dispatch()
                if metadata_check()!=read_pin or _dispatch_digest(self.raw())!=raw_pin:raise reject()
                target.check()
        before=metadata_check()
        self._recheck_dispatch_keys(custody)
        if not released:self.assert_unreleased_registration(native.token)
        else:
            # Fresh key view for this verification alone, after the release
            # transaction's own view has closed. No state mutation here.
            with self.dispatch_read_scope(target.gate):
                self.lane().verify_release(target.bound)
                self._reconfirm_dispatch()
            self._recheck_dispatch_keys(custody)
            if metadata_check()!=before or _dispatch_digest(self.raw())!=raw_pin:raise reject()
        target.check()
        return raw

    def recheck_raw_dispatch(self,ident,raw_pin):
        self.rt.ensure_current_config()
        raw=self.raw()
        if _dispatch_digest(raw)!=raw_pin or self.candidate(raw["tasks"][ident]):raise reject()

    def release_dispatch_target(self,target,record,registry_fence):
        # A target witness cannot be reused, even if a check or publication
        # fails. A new tick can only recover a provably never-released intent.
        target.take()
        if _dispatch_digest(record)!=_dispatch_digest({**target.record,"phase":"dispatching"}):raise reject()
        raw=self.recheck_dispatch_target(target)
        ident=target.bound.native.task_id
        with self.dispatch_read_scope(target.gate):
            lane=self.lane()
            with lane.snapshot_generation():
                bound,payload=self._inspect_row(ident,raw["tasks"][ident],lane)
                words=shlex.join(self.virtual(bound.token,bound.context,payload))
                projected={**raw["tasks"][ident],"command":words,"original_command":words,
                           "path":os.fsdecode(payload.cwd)}
                if bound!=target.bound:raise reject()
                self.park_record(record,bound,projected,("dispatching",),lane=lane)
            self._reconfirm_dispatch()
        # One independent key view for the release transaction itself; it
        # closes before the independent post-release proof and native enqueue.
        def fence(released):
            registry_fence()
            self.recheck_dispatch_target(target,released=released)
            registry_fence()
        return self.release(bound.native,bound.context,dispatch_fence=fence,dispatch_gate=target.gate)

    def snapshot(self,raw=None):
        raw=self.raw() if raw is None else raw
        # Already-scoped dispatcher reads retain their per-gate key view, but
        # still create a new immutable-history view at every snapshot.
        view=getattr(self,"_dispatch_custody",None)
        if view is not None:
            view._check(self.scope)
            return self._scoped_snapshot(raw)
        intake=getattr(self,"_intake_observation",None)
        if intake is not None:
            gate,pid,thread=intake
            if gate.fd is None or pid!=os.getpid() or thread!=threading.get_ident():raise reject()
            # The producer's cache is created/dropped INSIDE this read, so
            # native add, seal, reservation, and registry writes never use it.
            with self.dispatch_read_scope(gate):
                return self._scoped_snapshot(raw)
        # Worker/status without a proven Gate do not acquire any new cache.
        if self.history_runtime is not None:
            return self._snapshot(raw,self.lane())
        return self._snapshot(raw)

    def native(self,raw,token,ctx,phase,*,lane=None):
        # token_inventory already validates every candidate's binding and
        # rejects a duplicate protected token. Select that exact singleton;
        # keep a fresh binding/context/endpoint check for the selected row.
        if self.history_runtime is not None and phase=="Stashed":
            lane=lane or self.lane()
            pending,filtered=self.history_runtime.stashed_partition(raw,lane,token,ctx)
            if pending is not None:
                matches=[(pending.task_id,pending.created_at,True)]
            else:
                matches=self._hot_token_inventory(filtered).get(token,[])
        else:
            matches=self.token_inventory(raw).get(token,[])
        if len(matches)!=1 or matches[0][2] is not True:raise reject()
        ident,birth,_=matches[0]
        lane=lane or self.lane()
        row=raw["tasks"][ident]
        native,words=self.binding(ident,row)
        if native.token!=token or native.task_id!=ident or native.created_at!=birth:raise reject()
        self.validate_context(ctx,row,lane)
        if words!=self.wire(token,ctx) or set(row["status"])!={phase}:raise reject()
        if phase=="Stashed" and row["status"]!={"Stashed":{"enqueue_at":None}}:raise reject()
        return native,row

    @staticmethod
    def _verify_intake_queue(raw,fresh,target):
        # Native completion is not serialized by the manager START gate:
        # a worker can exit after releasing it and Pueue can mark it Done
        # during this producer read. Intake has no launch permit. Preserve
        # every immutable peer fact, group/member set and the entire target,
        # and allow only native forward lifecycle changes of other tasks.
        if (_dispatch_digest({k:v for k,v in raw.items() if k!="tasks"})
                !=_dispatch_digest({k:v for k,v in fresh.items() if k!="tasks"})
                or set(raw["tasks"])!=set(fresh["tasks"])):raise reject()
        for ident,previous in raw["tasks"].items():
            current=fresh["tasks"][ident]
            if _dispatch_digest(previous)==_dispatch_digest(current):continue
            if ident==target:raise reject()
            before,after=previous["status"],current["status"]
            if type(before) is not dict or type(after) is not dict or len(before)!=1 or len(after)!=1:raise reject()
            phase,new_phase=next(iter(before)),next(iter(after))
            if new_phase not in {"Queued":{"Running","Done"},"Running":{"Done"}}.get(phase,set()):raise reject()
            # Pueue 4.0.5 adds/overwrites only these two daemon-owned
            # environment fields on native process start. A quickly
            # completed queued dependency may never start. Preserve every
            # other field and never allow this delta on the target.
            excluded={"status","envs"} if phase=="Queued" else {"status"}
            if (_dispatch_digest({k:v for k,v in previous.items() if k not in excluded})
                    !=_dispatch_digest({k:v for k,v in current.items() if k not in excluded})):raise reject()
            if phase=="Queued":
                old_env,new_env=previous.get("envs"),current.get("envs")
                if (type(old_env) is not dict or type(new_env) is not dict
                        or not all(type(k) is str and type(v) is str for k,v in old_env.items())
                        or not all(type(k) is str and type(v) is str for k,v in new_env.items())
                        or type(previous.get("group")) is not str or type(previous.get("id")) is not int
                        or str(previous["id"])!=ident):raise reject()
                # Worker ID is the daemon's group slot, not the task ID.
                worker=new_env.get("PUEUE_WORKER_ID")
                started=(type(worker) is str and re.fullmatch(r"(?:0|[1-9][0-9]{0,9})",worker)
                         and new_env=={**old_env,"PUEUE_GROUP":previous["group"],"PUEUE_WORKER_ID":worker})
                if not started and not (new_phase=="Done" and new_env==old_env):raise reject()
            old_data,new_data=before[phase],after[new_phase]
            if type(old_data) is not dict or type(new_data) is not dict:raise reject()
            if set(old_data)!=({"enqueued_at"} if phase=="Queued" else {"enqueued_at","start"}):raise reject()
            if new_phase=="Running" and set(new_data)!={"enqueued_at","start"}:raise reject()
            # Reuse existing strict native enqueue/start and terminal
            # evidence checks; no optimistic interpretation of a peer.
            from resource_package import valid_stamp
            from resource_waiting import native_attempt
            if (phase=="Queued" and not valid_stamp(old_data.get("enqueued_at"))
                    or phase=="Running" and native_attempt(before) is None
                    or native_attempt(after) is None):raise reject()
            if new_phase=="Done":
                from resource_legacy_routing import _native_status
                _native_status(after)
            for key in ("enqueued_at","start"):
                if key in old_data and old_data[key] is not None and new_data.get(key)!=old_data[key]:raise reject()

    def capture_parked_intake(self,ident,token,intent,owned):
        # Only the ordinary producer's existing exclusive start gate is
        # eligible. Older direct fixture calls retain their original path.
        intake=getattr(self,"_intake_observation",None)
        if intake is None:return None
        gate,pid,thread=intake
        if (gate.fd is None or pid!=os.getpid() or thread!=threading.get_ident()
                or self._dispatch_custody is not None):raise reject()
        import resource_park as park
        with self.dispatch_read_scope(gate):
            journal=park._registration_witness(self)
            if (journal[0]!=intent or park.registration_identity(park.REGISTRATION.lstat())!=owned
                    or self.ctx is None or self.ctx.request_alias!=intent["request_id"]
                    or token!=intent["token"] or self.ctx.kind!=intent["class"]
                    or self.ctx.native_group!=intent["group"]):raise reject()
            evidence={"rows":{},"intake_target":(ident,token)}
            raw=self.raw()
            state=self._scoped_snapshot(raw,evidence=evidence)
            row=state["tasks"][ident]
            bound,digest,contract,witness=evidence["rows"][ident]
            if (bound.token!=token or bound.context!=self.ctx or bound.native.task_id!=ident
                    or bound.native.created_at!=row["created_at"] or contract!=intent["payload_hash"]
                    or _dispatch_digest(row)!=witness):raise reject()
            self.assert_unreleased_registration(token)
            if (park._registration_witness(self)!=journal
                    or park.registration_identity(park.REGISTRATION.lstat())!=owned
                    or self._snapshot_metadata_pin()!=evidence["metadata"]
                    or _dispatch_digest(raw)!=evidence["raw"]):raise reject()
            self._verify_intake_queue(raw,self.raw(),ident)
            self._reconfirm_dispatch()
            # No lane, key, bound witness or mutation permit escapes. The
            # independent commit confirmation still opens its own fresh scope.
        return row,digest,contract

    def _native_after_add(self,token,ctx):
        # Existing read-only intake scope may cache authenticated key
        # material only while identifying the newly added native stash.
        # The subsequent fresh bind/seal writer has no such view.
        intake=getattr(self,"_intake_observation",None)
        if intake is None or ctx.route not in _SCOPED_INTAKE_ROUTES:return self.native(self.raw(),token,ctx,"Stashed")
        gate,pid,thread=intake
        if (gate.fd is None or pid!=os.getpid() or thread!=threading.get_ident()
                or self._dispatch_custody is not None):raise reject()
        with self.dispatch_read_scope(gate):
            pin=self._snapshot_metadata_pin()
            raw=self.raw()
            native,row=self.native(raw,token,ctx,"Stashed",lane=self.lane())
            if self._snapshot_metadata_pin()!=pin:raise reject()
            self._verify_intake_queue(raw,self.raw(),native.task_id)
            self._reconfirm_dispatch()
        return native,row

    def registration_recovery_proof(self,intent,request_id,records):
        from resource_registration_recovery import registration_recovery_proof
        return registration_recovery_proof(self,intent,request_id,records)

    def assert_unreleased_registration(self,token):
        from resource_registration_recovery import assert_unreleased_registration
        return assert_unreleased_registration(self,token)

    def sample(self):
        return self.endpoint.sample(self.ad)

    def parallel_sample(self):
        return self.endpoint.parallel_sample()

    def authenticated_projection(self,row):
        token=row.get("_protected_delivery")
        if type(token) is not str or not _TOKEN.fullmatch(token):raise reject()
        lane=self.lane();saved=lane._read_record(token+".bound")
        native=ManagedBinding(**saved["native"])
        bound=lane.bound_attempt(native);payload=lane.inspect(bound)
        if (native.token!=token or type(row.get("id")) is not int or str(row["id"])!=native.task_id
                or row.get("created_at")!=native.created_at or row.get("group")!=bound.context.native_group
                or row.get("path")!=os.fsdecode(payload.cwd)
                or self.rt.words(row)!=self.virtual(token,bound.context,payload)):
            raise reject()
        return lane,payload

    def telemetry_digests(self,row,argv):
        lane,payload=self.authenticated_projection(row)
        if argv!=list(map(os.fsdecode,payload.argv)):raise reject()
        return lane.telemetry_digests(row,argv)

    def fingerprint(self,row):
        if not row.get("_protected_delivery"):
            return self.ad.command_digest(row)
        lane,_=self.authenticated_projection(row)
        return lane.fingerprint(row)

    def request_hash(self,kind,label,disk,floor,cmd,cwd):
        if self.ctx is None or self.ctx.route!="park":
            return hashlib.sha256(json.dumps([kind,label,int(disk),float(floor),list(cmd),str(cwd)],separators=(",",":")).encode()).hexdigest()
        p=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),self.payload.env,os.fsencode(label))
        if ((kind,disk,float(floor))!=(self.ctx.kind,self.ctx.disk_mib,self.ctx.floor_gib) or p!=self.payload):
            raise reject()
        with self._intake_read_lane() as lane:
            return lane.request_digest(self.ctx)

    def history_preflight_capacity(self,token):
        if self.history_runtime is not None:
            with self._intake_read_lane() as lane:
                self.history_runtime.check_capacity(lane,token,self.ctx)

    def before_register(self,token,ctx):
        if ctx.route in _SCOPED_INTAKE_ROUTES and getattr(self,"_intake_observation",None) is not None:
            # Token collision/lineage inspection is read-only; reservation and
            # manager/envelope publication use a fresh, unscoped writer.
            with self._intake_read_lane() as lane:
                raw=self.raw()
                self.preflight_token(token,own_registration=ctx.route=="park",lane=lane,raw=raw)
                self._verify_intake_queue(raw,self.raw(),None)
        else:self.preflight_token(token,own_registration=ctx.route=="park")
        lane=self.lane()
        name="resource-payload-token-"+token+".json"
        store=PrivateRecords(self.manager_root)
        if self.history_runtime is not None:
            if ctx.route!="park":self.require_commit_budget()
            if getattr(self,"_deferred_registration",None) is not None:
                import resource_intake
                resource_intake.begin_reservation(self,token,ctx)
            self.history_runtime.reserve(lane,token,ctx)
        # Independent state witness precedes envelope reservation/native add.
        # Lost/partial publication on either side is a permanent HOLD.
        with store._directory() as fd:
            store._publish_record(fd,name,lane._encode_record(name,self.manager_proof(lane,ctx,token)))
        lane.reserve(ctx,token)

    def add(self,token,ctx,payload):
        self.rt.ensure_current_config()
        # All payload/route/size/approval claims are checked before native add.
        self.validate_payload(payload,ctx)
        if ctx.route in _SCOPED_INTAKE_ROUTES:
            with self._intake_read_lane() as lane:
                self.validate_context(ctx,{"group":ctx.native_group},lane)
                if not hmac.compare_digest(ctx.payload_proof,lane._proof(payload)):raise reject()
        else:
            lane=self.lane();self.validate_context(ctx,{"group":ctx.native_group},lane)
            if not hmac.compare_digest(ctx.payload_proof,lane._proof(payload)):raise reject()
        self.intake_stage("pre-add-snapshot")
        snap=self.snapshot()
        if ctx.route=="parallel":
            if ctx.native_group!="opportunistic" or not self.rt.valid(snap):raise reject()
            p,c=self.primary_proof(lane,payload,snap,token,ctx.disk_mib)
            if (p,c)!=(ctx.primary_binding,ctx.child_binding):raise reject()
        else:
            if not self.ad.group_ok(snap):raise reject()
            group=self.ad.GROUP[ctx.kind] if ctx.route=="park" else self.ad.submit_group(ctx.kind,snap)
            if ctx.native_group!=group:raise reject()
        self.intake_stage("reservation")
        self.before_register(token,ctx)
        self.intake_stage("native-add")
        before=datetime.now().astimezone()
        ident=self.endpoint.call(["add","--stashed","--group",ctx.native_group,"--label",NATIVE_LABEL,
                                 "--print-task-id","--escape","--",*self.wire(token,ctx)]).strip().decode("ascii")
        self.intake_stage("native-bind")
        native,row=self._native_after_add(token,ctx)
        if native.task_id!=ident or not before<=datetime.fromisoformat(native.created_at)<=datetime.now().astimezone():raise reject()
        lane=self.lane()
        if self.history_runtime is not None:
            prior=self.history_runtime.verify_hot(lane,allow_pending=True)
        lane.bind_stashed(ManagedAttempt(native,ctx),payload)
        if self.history_runtime is not None:
            self.history_runtime.finish_bind(prior,native,ctx,payload)
        self.after_add()
        return native

    def after_add(self):pass
    def after_enqueue(self):pass
    def invocation_fault(self,handle):pass
    def after_invocation(self):pass

    def _confirm_parked_record(self,ident,record,projected,*,lane=None):
        self.rt.ensure_current_config()
        native,row=self.native(self.raw(),record["token"],self.ctx,"Stashed",lane=lane)
        if native.task_id!=ident or native.created_at!=record["task_created_at"]:raise reject()
        bound,payload=self.inspect_row(ident,row) if lane is None else self._inspect_row(ident,row,lane)
        if bound.native!=native or bound.context!=self.ctx or payload!=self.payload:raise reject()
        self.park_record(record,bound,projected,("parked",),lane=lane)
        import resource_park as park
        if park.read().get(ident)!=record:raise reject()

    def confirm_parked_commit(self,ident,record,projected):
        # Fresh target-only confirmation after durable registry/index and
        # before journal retirement. Normal intake already owns the Gate;
        # reuse one operation-local authenticated lane instead of repeatedly
        # rescanning history for native, payload, and fingerprint checks.
        if getattr(self,"_dispatch_custody",None) is not None:raise reject()
        intake=getattr(self,"_intake_observation",None)
        if intake is None:return self._confirm_parked_record(ident,record,projected)
        gate,pid,thread=intake
        if gate.fd is None or pid!=os.getpid() or thread!=threading.get_ident():raise reject()
        with self.dispatch_read_scope(gate):
            self._reconfirm_dispatch()
            pin=self._snapshot_metadata_pin()
            lane=self.lane()
            with lane.snapshot_generation():
                self._confirm_parked_record(ident,record,projected,lane=lane)
            self.lane()._current()
            if self._snapshot_metadata_pin()!=pin:raise reject()
            self._reconfirm_dispatch()
        # The view is closed when the caller retires its journal.

    def add_parked(self,token,kind,label,disk,floor,cmd,cwd,argv):
        if self.ctx is None or self.ctx.route!="park":
            # Legacy raw registration stays in the verified native endpoint.
            self.preflight_token(token,after_raw_journal=True)
            return self.endpoint.legacy_add(kind,label,argv,cwd)
        self.request_hash(kind,label,disk,floor,cmd,cwd)
        expected=self.virtual(token,self.ctx,self.payload)
        # Numeric formatting in the existing default route is exact.
        if argv!=expected:raise reject()
        return self.add(token,self.ctx,self.payload).task_id

    def release(self,native,ctx,*,dispatch_fence=None,dispatch_gate=None):
        if (dispatch_fence is None)!=(dispatch_gate is None):raise reject()
        if dispatch_gate is not None and ctx.route!="park":raise reject()
        scoped_direct=(dispatch_gate is None and ctx.route in _SCOPED_INTAKE_ROUTES-{"park"}
                       and getattr(self,"_intake_observation",None) is not None)
        if scoped_direct:
            # The direct producer's gate permits one pure, fresh native and
            # exact-bound read. Close its key/lineage view before authorization
            # or any release, enqueue or acknowledgement mutation.
            with self._intake_read_lane() as lane:
                self.rt.ensure_current_config()
                raw=self.raw()
                fresh,_=self.native(raw,native.token,ctx,"Stashed",lane=lane)
                if fresh!=native:raise reject()
                bound=ManagedAttempt(native,ctx)
                if lane.bound_attempt(native)!=bound:raise reject()
                self.pre_release(bound)
                self._verify_intake_queue(raw,self.raw(),native.task_id)
            with self.authorize("release",bound):self.lane().authorize_release(bound)
            # Fresh independent observation after publishing release, before
            # native enqueue. A lost/ambiguous release is never retried.
            with self._intake_read_lane() as lane:
                raw=self.raw()
                fresh,_=self.native(raw,native.token,ctx,"Stashed",lane=lane)
                if fresh!=native:raise reject()
                lane.verify_release(bound)
                self._verify_intake_queue(raw,self.raw(),native.task_id)
        else:
            # Dispatcher and parallel retain their existing authority path.
            scope=self.dispatch_read_scope(dispatch_gate) if dispatch_gate is not None else contextlib.nullcontext()
            with scope:
                self.rt.ensure_current_config()
                fresh,_=self.native(self.raw(),native.token,ctx,"Stashed")
                if fresh!=native:raise reject()
                bound=ManagedAttempt(native,ctx)
                self.pre_release(bound)
                self._reconfirm_dispatch()
                if dispatch_fence is not None:dispatch_fence(False)
                with self.authorize("release",bound):self.lane().authorize_release(bound)
                # Fresh provider checks detect a lock/rotation after the durable
                # release. Never replay an uncertain or already released attempt.
                self._reconfirm_dispatch()
        if dispatch_fence is not None:dispatch_fence(True)
        self.endpoint.call(["enqueue",native.task_id])
        self.after_enqueue()
        if ctx.route!="park":
            lane=self.lane();name=bound.token+".direct-returned"
            # Lost enqueue acknowledgement remains a durable hold on any
            # later new direct registration, not a launch/retry authority.
            with lane.store._directory() as fd:
                lane.store._publish_record(fd,name,lane._encode_record(name,self.direct_receipt(bound)))

    def pre_release(self,bound):pass

    def park_record(self,record,bound,row,phases,*,lane=None):
        ctx=bound.context;lane=lane or self.lane()
        if (ctx.route!="park" or record.get("phase") not in phases or record.get("authorized") is not True
                or record.get("token")!=bound.token or record.get("id")!=bound.native.task_id
                or record.get("task_created_at")!=bound.native.created_at
                or record.get("request_id")!=ctx.request_alias or record.get("request_hash")!=lane.request_digest(ctx)
                or record.get("fingerprint")!=lane.fingerprint(row)):
            raise reject()

    def enqueue_parked(self,ident):
        import resource_park as park
        snapshot=self.snapshot();row=snapshot["tasks"][ident]
        raw=self.raw()["tasks"][ident]
        if not row.get("_protected_delivery"):
            import resource_dispatch as dispatch
            record=park.read().get(ident)
            info=self.ad.task_info(raw)
            if (row!=raw or not record or record.get("phase")!="dispatching"
                    or record.get("authorized") is not True or not info
                    or record.get("id")!=ident or record.get("token")!=info[1]
                    or record.get("task_created_at")!=self.rt.identity(raw)
                    or dispatch.record_state({**record,"phase":"parked"},raw)!="eligible"):
                raise reject()
            self.endpoint.raw_enqueue_allowed(raw)
            self._reconfirm_dispatch()
            self.endpoint.call(["enqueue",ident]);return
        bound,payload=self.inspect_row(ident,raw)
        self.park_record(park.read()[ident],bound,row,("dispatching",))
        return self.release(bound.native,bound.context)

    def observe_invocation(self,spec):
        import resource_waiting as waiting
        token,route,kind,disk,floor=self.spec(*spec)
        if Path.cwd()!=self.endpoint.cwd:raise reject()
        identity={"schema":4,"queue":self.endpoint.queue,"config":self.endpoint.config_digest,
                  "token":token,"route":route,"kind":kind,"disk_mib":disk,"floor_gib":floor}
        store=PrivateRecords(self.history)
        try:
            with store._directory() as fd:
                handle=store._open_new(fd,token+".invoked")
                self.invocation_fault(handle)
                store._write_private(handle,_json(identity));os.fsync(fd)
            self.after_invocation()
            found=[]
            raw=self.raw()
            if not self._history_invocation:self.token_inventory(raw)
            for i,row in raw["tasks"].items():
                if not self.candidate(row):
                    if self._history_invocation and self.raw_token(row)==token:raise reject()
                    continue
                if self._history_invocation:
                    # Denial-only marker, before key access. Parse every
                    # opaque token for ambiguity, authenticate only the
                    # target native wire now; full aggregate and provider
                    # verification are mandatory under Gate before launch.
                    opts=shlex.split(row["command"])
                    if opts.count("--token")!=1 or opts.index("--token")+1>=len(opts):raise reject()
                    if opts[opts.index("--token")+1]!=token:continue
                native,words=self.binding(i,row)
                if native.token!=token:continue
                if (words!=self.wire_spec(*spec) or row["group"]!=os.environ.get("PUEUE_GROUP")
                        or set(row["status"])!={"Running"}):raise reject()
                attempt=waiting.native_attempt(row["status"])
                if attempt is None:raise reject()
                found.append((native,attempt))
            if len(found)!=1:raise reject()
            native,attempt=found[0]
            with store._directory() as fd:
                store._write_private(store._open_new(fd,token+".attempt-observed"),_json(attempt_record(native,attempt)))
                os.fsync(fd)
            return native,attempt
        except OSError:raise reject() from None

    def direct_receipt(self,bound):
        return {"schema":4,"token":bound.token,"task":bound.native.task_id,"created_at":bound.native.created_at}

    def unfinished_direct(self,*,scoped=False):
        scope=self._intake_read_lane() if scoped else contextlib.nullcontext(self.lane())
        with scope as lane:
            with lane.store._directory() as fd:
                names=set(os.listdir(fd))
            for name in names:
                if not re.fullmatch(r"[0-9a-f]{64}\.intent",name):continue
                record=lane._read_record(name)
                ctx=lane.decode_context(record["context"])
                if ctx.route!="park":
                    token=record["token"]
                    if token+".bound" not in names or token+".direct-returned" not in names:raise reject()
                    saved=lane._read_record(token+".bound")
                    native=ManagedBinding(**saved["native"])
                    bound=lane.bound_attempt(native)
                    if _json(lane._read_record(token+".direct-returned"))!=_json(self.direct_receipt(bound)):raise reject()

    def primary_proof(self,lane,payload,snapshot,token,disk):
        reason,memory,ident,created=self.primary_info(payload)
        primary=self.rt.primary(snapshot,ident,created,os.fsdecode(payload.cwd))
        lease_path=self.rt.lease_path("heavy")
        info=lease_path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1):raise reject()
        lease=json.loads(self.endpoint.private(lease_path,1024*1024))
        opts=self.rt.words(primary)
        if opts.count("--token")!=1 or opts.index("--token")+1>=len(opts):raise reject()
        primary_token=opts[opts.index("--token")+1]
        from resource_waiting import native_attempt
        attempt=native_attempt(primary["status"])
        if (not _TOKEN.fullmatch(primary_token) or attempt is None or lease.get("phase")!="running"
                or lease.get("task")!=ident or lease.get("created_at")!=created or lease.get("health_protocol")!=1):
            raise reject()
        identity=[ident,created,primary_token,primary["group"],*attempt,lease["task"],lease["created_at"],
                  lease["supervisor"],lease["supervisor_birth"],lease["pgid"],lease["leader_birth"]]
        p=hmac.new(lane._native_key,b"primary\0"+_json(identity),hashlib.sha256).hexdigest()
        c=hmac.new(lane._native_key,b"child\0"+_json([token,p,disk,memory,lane._proof(payload)]),hashlib.sha256).hexdigest()
        return p,c

    def verify_primary(self,bound,payload,snapshot):
        if bound.context.route=="parallel":
            p,c=self.primary_proof(self.lane(),payload,snapshot,bound.token,bound.context.disk_mib)
            if (p,c)!=(bound.context.primary_binding,bound.context.child_binding):raise reject()

    def submit(self,kind,label,cmd,disk,floor,request_id=None,review_profile="",cloud_refs=False,
               *,env,parallel_options=(),allow_legacy_lookup=True):
        import resource_park as park
        import resource_intake
        durable=getattr(self,"durable_ack",False)
        if durable and (kind!="unit" or not request_id or not resource_intake.enabled(self)
                        or self.history_runtime is None):raise reject()
        cwd=Path.cwd().resolve()
        if cwd in (Path("/"),self.rt.H) or not label:raise reject()
        route=("parallel" if kind=="parallel" else "park" if request_id is not None
               else "readonly" if review_profile else "cloud-run" if cloud_refs else "deploy" if kind=="deploy" else "direct")
        if request_id is not None and (kind not in self.ad.DURABLE or review_profile or cloud_refs
                 or not _REQUEST.fullmatch(request_id)):
            raise reject()
        payload=Payload(tuple(map(os.fsencode,cmd)),os.fsencode(cwd),env,os.fsencode(label),parallel_options)
        token=self.new_token()
        self.spec(token,route,kind,disk,floor)
        self.endpoint.preflight_payload(payload,route,review_profile,cloud_refs)
        ref=self.reference_digest(payload) if cloud_refs else ""
        with self.intake_diagnostics(),self.producer_gate() as gate,park.tick_budget(seconds=PROTECTED_INTAKE_BUDGET_SECONDS),self.intake_observation_scope(gate):
            self.intake_stage("initial-snapshot")
            self.rt.ensure_current_config()
            claims,cancelled=resource_intake.inventory(self)
            pending=resource_intake.select(claims)
            if pending and route!="park":raise reject()
            if (route in _SCOPED_INTAKE_ROUTES and (os.path.lexists(self.history/".identity-v4")
                    or os.path.lexists(self.manager_root/_MANAGER_IDENTITY))):
                # Never scope the first-time identity publication. Existing
                # identity validation is a pure read, closed before snapshot.
                with self._intake_read_lane():pass
            else:
                lane=self.lane(initialize=True)
            snap=self.snapshot();self.unfinished_direct(scoped=route in _SCOPED_INTAKE_ROUTES)
            self.intake_stage("context")
            if route=="parallel":
                if not self.rt.valid(snap):raise reject()
                group="opportunistic"
                primary,child=self.primary_proof(lane,payload,snap,token,disk)
                if self.parallel_preflight(payload,disk,token) is not True:raise reject()
            else:
                if not self.ad.group_ok(snap):raise reject()
                group=self.ad.GROUP[kind] if route=="park" else self.ad.submit_group(kind,snap)
                primary=child=""
            approval=self.approval_context(route,kind,disk,float(floor),group,review_profile,ref,primary,child)
            old=None
            if request_id is not None:
                if self.history_runtime is not None and self.rt.exists_strict(park.REGISTRATION):raise reject()
                # A legacy raw ID must not be registered again as an opaque
                # alias during coexistence; exact old receipt may be returned.
                records=park.read()
                old=park.request_outcome(request_id,kind,label,disk,float(floor),cmd,cwd,snap,records)
            if old is not None:
                if durable:raise reject()
                # Legacy raw request receipts have no authenticated payload
                # HOME. Explicit separation never fabricates equality or
                # re-registers an existing raw task under another identity.
                if allow_legacy_lookup is not True:raise reject()
                ident=old
            else:
                # Context construction reads custody/lineage. No scoped
                # lane survives the subsequent journal or reservation write.
                context_scope=self._intake_read_lane() if route in _SCOPED_INTAKE_ROUTES else contextlib.nullcontext(lane)
                with context_scope as context_lane:
                    self.ctx=context_lane.context(os.fsencode(request_id) if request_id is not None else token.encode(),
                                payload,self.rt.CONFIG.identity_digest,self.policy_digest(),approval_context=approval,route=route,
                                kind=kind,disk=disk,floor=float(floor),group=group,review_profile=review_profile,
                                cloud_ref_digest=ref,primary_binding=primary,child_binding=child)
                self.payload=payload
                self.validate_payload(payload,self.ctx)
                if self.ctx.request_alias in cancelled:raise reject()
                if route=="park":
                    if self.history_runtime is not None:
                        if self.rt.exists_strict(park.REGISTRATION):raise reject()
                        from resource_history_lookup import DecisionKind
                        with self._intake_read_lane() as lane:
                            decision,self.ctx=self.history_runtime.decide_request(gate,lane,self.ctx)
                        matching=resource_intake.select(claims,self.ctx.request_alias)
                        if matching:
                            pending=matching
                            if (not durable or pending.phase!="ACCEPTED" or pending.context!=self.ctx
                                    or pending.payload!=payload or decision.kind is not DecisionKind.VERIFIED_MISS):
                                raise reject()
                            resource_intake.confirm(self,gate,pending)
                            return self.durable_receipt()
                        if decision.kind is DecisionKind.HOT_EXISTING:
                            ident=decision.existing.binding.task_id
                        elif decision.kind is DecisionKind.ARCHIVED:
                            # No recycled numeric ID, no success-as-new-
                            # registration. A typed historical receipt is
                            # diagnostic only; never a replay permission.
                            from dataclasses import asdict
                            print(json.dumps({"state":"ARCHIVED","historical":asdict(decision.historical)},
                                         separators=(",",":")),file=sys.stderr,flush=True)
                            return 75
                        elif decision.kind is DecisionKind.VERIFIED_MISS:
                            if pending and (not durable or pending.phase!="ACCEPTED"):raise reject()
                            ident=park.auto_intake(kind,label,disk,float(floor),cmd,cwd,snap,request_id=self.ctx.request_alias)
                            if durable and ident is resource_intake.PENDING:return self.durable_receipt()
                        else:raise reject()
                    else:ident=park.auto_intake(kind,label,disk,float(floor),cmd,cwd,snap,request_id=self.ctx.request_alias)
                    if ident is None:raise reject()
                else:
                    bind=self.add(token,self.ctx,payload);self.release(bind,self.ctx);ident=bind.task_id
        return self.durable_receipt(ident) if durable else self.return_id(ident)

    @staticmethod
    def durable_receipt(ident=None):
        value={"schema":1,"state":"PENDING" if ident is None else "MATCH"}
        if ident is not None:value["task_id"]=ident
        print(json.dumps(value,separators=(",",":")),flush=True)
        return 0

    @staticmethod
    def return_id(ident):
        print(ident,flush=True);return 0

    def parallel_preflight(self,payload,disk,token):
        # Run the actual existing resource-parallel check under the start
        # gate. The hook supplies only the isolated test platform probe.
        reason,memory,ident,created=self.primary_info(payload)
        return self.endpoint.parallel_check(token,created,ident,memory,disk,reason)

    def tick(self):
        import resource_park as park
        ident=park.tick()
        if ident is not None:print(ident,flush=True)
        return 0

    def worker(self,spec,main):
        import resource_waiting as waiting
        token,route,kind,disk,floor=self.spec(*spec)
        if Path.cwd()!=self.endpoint.cwd:raise reject()
        # Producer/dispatcher holds the same gate until the immutable
        # release acknowledgement transaction finishes.
        with self.rt.Gate(wait=30):
            matches=[]
            raw=self.raw()
            if self.history_runtime is not None:
                raw,_,_,_=self.history_runtime.partition(raw,self.lane())
            for ident,row in raw["tasks"].items():
                if self.candidate(row):
                    native,words=self.binding(ident,row)
                    if native.token==token:matches.append((*self.inspect_row(ident,row),row))
            if len(matches)!=1:raise reject()
            bound,payload,row=matches[0];ctx=bound.context
            if ((ctx.route,ctx.kind,ctx.disk_mib,ctx.floor_gib)!=(route,kind,disk,floor)
                    or set(row["status"])!={"Running"}):raise reject()
            lane=self.lane();lane.verify_release(bound)
            attempt=waiting.native_attempt(row["status"])
            if attempt is None or self.observed!=(bound.native,attempt):raise reject()
            self.bind_worker_environment(ctx,row)
            lane.enter(bound,attempt)
            self.ctx,self.payload,self.bound,self.prepared,self.attempt=ctx,payload,bound,payload,attempt
        self.rt.ensure_current_config();os.chdir(payload.cwd)
        sys.argv=self.virtual(token,ctx,payload)
        if route=="parallel":
            return runpy.run_path(str(Path(__file__).resolve().parent/"resource-parallel"))["main"](self)
        return main(self)

    def bind_worker_environment(self,ctx,row):pass
    def verify_worker_environment(self,row):pass
    def execution_environment(self):return self.prepared.env

    def deploy_launch(self,argv):
        return self.endpoint.deploy_launch(argv,self.prepared,self.ctx)

    def output_guard(self,settings):
        def checked():
            fresh=self.endpoint.output_settings()
            if fresh is None or fresh[:3]!=settings[:3]:raise reject()
        return checked

    def output_service(self):
        from resource_output import OutputService
        settings=self.endpoint.output_settings()
        if settings is None:raise reject()
        return OutputService(self,*settings,guard=self.output_guard(settings))

    def diagnostics(self):
        from resource_output import OutputControl,UnavailableControl
        try:
            settings=self.endpoint.output_settings()
            if settings is None:
                return ProtectedCapture(self.diagnostic_root,self.lane,self.bound,self.attempt)
            policy,root,_,clock=settings
            control=OutputControl(root,self.diagnostic_root,self.lane,policy,clock,self.output_guard(settings))
        except (OSError,RuntimeError,ValueError,TypeError,KeyError,AttributeError):
            # Unknown optional output policy never falls back to unapproved
            # retention and never changes the child launch/exit contract.
            control=UnavailableControl()
        return ProtectedCapture(self.diagnostic_root,self.lane,self.bound,self.attempt,control)

    def diagnostics_authorized(self,capture):
        return type(capture) is ProtectedCapture and capture.vault.bound==self.bound and capture.vault.attempt==self.attempt

    def project(self,*,gate=None):
        import resource_waiting as waiting
        if gate is not None and getattr(gate,"fd",None) is None:raise reject()
        raw=self.raw();fresh,row=self.native(raw,self.bound.token,self.ctx,"Running")
        if fresh!=self.bound.native or waiting.native_attempt(row["status"])!=self.attempt:raise reject()
        if gate is None:snap=self.snapshot(raw)
        else:
            # Only this one authenticated snapshot uses the existing view.
            # Drop it before primary, worker or claim authority checks.
            with self.dispatch_read_scope(gate):snap=self.snapshot(raw)
        self.verify_primary(self.bound,self.prepared,snap)
        return snap["tasks"][fresh.task_id]

    def _claim_checks(self,*,gate=None):
        # Claim authority remains uncached, including the fresh identity,
        # current generation and exact ref/commitment in lane.consume.
        if getattr(self,"_dispatch_custody",None) is not None:raise reject()
        self.rt.ensure_current_config()
        row=self.project(gate=gate)
        self.verify_worker_environment(row)
        if self.bound.context!=self.ctx or self.policy_digest()!=self.ctx.policy:raise reject()
        if self.ctx.route=="park":
            import resource_park as park
            park.worker_authorized(self.bound.native.task_id,row,list(map(os.fsdecode,self.prepared.argv)),self.ctx.kind,self.bound.token)
            self.park_record(park.read()[self.bound.native.task_id],self.bound,row,("dispatching","dispatched"))
        self.validate_payload(self.prepared,self.ctx)
        return self.lane()

    def claim(self,*,gate=None):
        lane=self._claim_checks(gate=gate)
        with self.authorize("claim",self.bound,self.attempt):
            actual=lane.consume(self.bound,self.prepared,self.attempt)
        if actual!=self.payload or os.fsencode(os.getcwd())!=actual.cwd:raise reject()
        self.after_claim()
        self._owned_claim=(self.bound,self.attempt,self.prepared)

    def recheck_claim(self,*,gate=None):
        # Verify the same already-consumed attempt without authorizing or
        # consuming again. Current native/worker/config authority and the
        # authenticated envelope plus private one-time fence must all agree.
        if getattr(self,"_owned_claim",None)!=(self.bound,self.attempt,self.prepared):raise reject()
        lane=self._claim_checks(gate=gate)
        self.endpoint.verify()
        if not self.approval_valid(lane,self.ctx):raise reject()
        lane.verify_entered(self.bound,self.attempt)
        if (lane.inspect(self.bound)!=self.prepared or self.payload!=self.prepared
                or os.fsencode(os.getcwd())!=self.prepared.cwd
                or self.endpoint.private(self.history/(self.bound.token+".claimed"),8)!=b"claimed\n"):
            raise reject()

    def after_claim(self):pass

class ConfiguredEndpoint:
    """Owner-prepared exact endpoint; not an installer or daemon manager.

    The currently accepted fixture uses the same native Pueue endpoint
    implementation. Actual deployment must supply/authorize this exact
    endpoint and custody separately; no fallback to default Pueue.
    """
    ENV_NAMES=frozenset(b"HOME USER LOGNAME PATH SHELL TMPDIR LANG LC_ALL LC_CTYPE TERM".split())

    def __init__(self,rt,ad,root,worker_prefix,worker_flags=()):
        import subprocess
        self.rt,self.ad=rt,ad
        self.root=Path(root);self.cwd=self.root
        self.worker_prefix=tuple(worker_prefix);self.worker_flags=tuple(worker_flags)
        if (not self.root.is_absolute() or self.root.resolve()!=self.root
                or not self.worker_prefix or any(type(v) is not str or not v for v in self.worker_prefix)
                or any(type(v) is not str or not v.startswith("--") for v in self.worker_flags)):
            raise reject()
        self.subprocess=subprocess
        self.authority_snapshot=None
        self.sdk_identity=None
        self.queue,self.config_digest=self.verify()

    def private(self,path,limit):
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            identity=lambda x:(x.st_dev,x.st_ino,x.st_uid,x.st_mode,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
            if (not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o600
                    or st.st_nlink!=1 or not 0<st.st_size<=limit):raise reject()
            raw=f.read(limit+1)
            if len(raw)!=st.st_size or identity(os.fstat(f.fileno()))!=identity(st):raise reject()
            return raw

    def verify(self):
        root=self.root
        if root.resolve()!=root or self.rt.H!=Path.home():raise reject()
        for p in (root,*(root/x for x in ("data","run","tmp","conf","cache","state"))):
            st=p.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=0o700
                    or p.resolve()!=p):raise reject()
        config=json.dumps({"shared":{"pueue_directory":str(root/"data"),
                  "runtime_directory":str(root/"run"),"unix_socket_path":str(root/"p.sock"),
                  "unix_socket_permissions":0o700,"pid_path":str(root/"p.pid"),
                  "alias_file":str(root/"aliases.yml"),"use_unix_socket":True}}).encode()
        if self.private(root/"queue.yml",8192)!=config:raise reject()
        from resource_payload import _strict_json
        meta=_strict_json(self.private(root/"worker-authority.json",4096))
        if (type(meta) is not dict or set(meta)!={"queue","pid","client"}
                or type(meta["queue"]) is not str or not _TOKEN.fullmatch(meta["queue"])
                or type(meta["pid"]) is not int or meta["pid"]<=1 or type(meta["client"]) is not str):
            raise reject()
        client=Path(meta["client"])
        if not client.is_absolute() or client.resolve()!=client or client.name!="pueue":raise reject()
        cs=client.lstat();sock=(root/"p.sock").lstat();pidfile=(root/"p.pid").lstat()
        if (not stat.S_ISREG(cs.st_mode) or not os.access(client,os.X_OK)
                or not stat.S_ISSOCK(sock.st_mode) or sock.st_uid!=os.geteuid() or stat.S_IMODE(sock.st_mode)!=0o700
                or not stat.S_ISREG(pidfile.st_mode) or pidfile.st_uid!=os.geteuid() or pidfile.st_nlink!=1):raise reject()
        fd=os.open(root/"p.pid",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as f:
            st=os.fstat(f.fileno())
            if ((st.st_dev,st.st_ino)!=(pidfile.st_dev,pidfile.st_ino)
                    or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.geteuid() or st.st_nlink!=1
                    or not 0<st.st_size<=32 or f.read(33).strip()!=str(meta["pid"]).encode()):raise reject()
        os.kill(meta["pid"],0)
        digest=hashlib.sha256(config).hexdigest()
        current=(meta,digest,(sock.st_dev,sock.st_ino),(pidfile.st_dev,pidfile.st_ino),
                 (cs.st_dev,cs.st_ino,cs.st_size,cs.st_mtime_ns,cs.st_ctime_ns))
        if self.authority_snapshot is None:self.authority_snapshot=current
        elif self.authority_snapshot!=current:raise reject()
        return meta["queue"],digest

    def native_env(self):
        root=self.root
        return {"HOME":str(self.rt.H),"PATH":"/opt/homebrew/bin:/usr/bin:/bin",
                "LC_ALL":"C","SHELL":"/bin/sh","TMPDIR":str(root/"tmp"),
                **{f"XDG_{name.upper()}_HOME":str(root/folder) for name,folder in (
                    ("config","conf"),("data","data"),("state","state"),("cache","cache"))},
                "XDG_RUNTIME_DIR":str(root/"run")}

    def call(self,args,*,cwd=None,env=None,timeout=4):
        self.verify()
        meta=self.authority_snapshot[0]
        result=self.subprocess.run([meta["client"],"--config",str(self.root/"queue.yml"),"--color","never",*args],
            cwd=self.cwd if cwd is None else cwd,env=self.native_env() if env is None else env,
            stdin=self.subprocess.DEVNULL,capture_output=True,timeout=min(4,timeout))
        if result.returncode:raise reject()
        return result.stdout

    def output_settings(self):
        # No production retention or export activation in this candidate.
        return None

    def legacy_preflight(self,kind,label,cmd,cwd):
        pass

    def raw_enqueue_allowed(self,row):
        pass

    def legacy_add(self,kind,label,argv,cwd):
        # Explicitly old raw route; using this is not protected activation.
        return self.call(["add","--stashed","--group",self.ad.GROUP[kind],"--label",label,
                         "--print-task-id","--escape","--",*argv],cwd=cwd,
                         env={k:v for k,v in os.environ.items() if os.fsencode(k) in self.ENV_NAMES}).strip().decode("ascii")

    def preflight_payload(self,payload,route,profile,cloud_refs):
        if not set(payload.env)<=self.ENV_NAMES:raise reject()

    def payload_allowed(self,payload,ctx):
        return set(payload.env)<=self.ENV_NAMES

    def sample(self,ad):
        # Same real platform probe, not a guessed resource admission.
        return ad.native_sample()

    def parallel_sample(self):
        from resource_platform import MacOSPlatform
        host=MacOSPlatform(disk_path=self.rt.CONFIG.paths.disk_volume)
        return host.pressure(timeout=8),host.load_averages()[0],host.disk_free_bytes()/2**30,host.free_memory_mib()

    def parallel_check(self,token,created,ident,memory,disk,reason):
        old=sys.argv
        try:
            sys.argv=[str(self.rt.B/"resource-parallel"),"--token",token,"--created-at",created,
                      "--alongside",ident,"--memory-mib",str(memory),"--disk-mib",str(disk),
                      "--reason="+reason,*self.rt.config_worker_args(),"check"]
            return runpy.run_path(str(Path(__file__).resolve().parent/"resource-parallel"))["main"]()==0
        finally:sys.argv=old

    def deploy_launch(self,argv,payload,ctx):
        import shutil
        if ctx.route!="cloud-run" or not argv or argv[0]!="gcloud":raise reject()
        path=payload.env.get(b"PATH")
        if path is None:raise reject()
        exe=shutil.which("gcloud",path=os.fsdecode(path))
        if not exe:raise reject()
        target=Path(exe).resolve(strict=True);st=target.lstat()
        identity=(str(target),st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (0,os.geteuid()) or st.st_mode&0o022 or not os.access(target,os.X_OK):
            raise reject()
        if self.sdk_identity is None:self.sdk_identity=identity
        elif self.sdk_identity!=identity:raise reject()
        return [str(target),*argv[1:]]
