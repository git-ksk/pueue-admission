"""Owner-selected installed transport activation, never implicit provisioning.

The owner explicitly prepares an isolated queue endpoint and private file
custody separately. No file/key/queue creation, repair or install here.
Absent, changed or invalid activation is a fixed HOLD, not raw fallback.
"""
import json
import os
from pathlib import Path
import pwd
import re
import stat
import sys
import time

from resource_delivery import ConfiguredEndpoint,NativeDelivery
from resource_file_custody import FileCustody
from resource_payload import CustodyScope,PrivateRecords,_strict_json,reject

MARKER="resource-protected-delivery-v1.json"
ENDPOINT="resource-protected-v1"
FRESH_INTENT="resource-history-fresh-required-v1.json"
_HEX32=re.compile(r"[0-9a-f]{32}",re.ASCII)
_HEX64=re.compile(r"[0-9a-f]{64}",re.ASCII)


def selected(rt):
    """Denial-only evidence, before importing or reading any key."""
    if any(os.path.lexists(rt.S/name) for name in (MARKER,ENDPOINT,FRESH_INTENT,"resource-history-active-v1.json","resource-history-anchor-v1")) or os.path.lexists(rt.H/".local/resource-history-required-v1.json"):return True
    if not os.path.lexists(rt.S):return False
    with PrivateRecords(rt.S)._directory() as fd:
        return any(name.startswith(("resource-payload","resource-envelope","resource-diagnostics"))
                   for name in os.listdir(fd))


def pin_file(path):
    st=path.lstat()
    return st.st_dev,st.st_ino,st.st_uid,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns


class InstalledEndpoint(ConfiguredEndpoint):
    def __init__(self,rt,ad,*,invoking=False):
        self._invoking=invoking
        if not rt.INSTALLED or rt.CONFIG.is_default:raise reject()
        self.rt,self.ad=rt,ad
        self.marker=rt.S/MARKER
        with PrivateRecords(rt.S)._directory():pass
        self.activation_pin=pin_file(self.marker)
        self.activation_raw=self.private(self.marker,4096)
        if pin_file(self.marker)!=self.activation_pin:raise reject()
        data=_strict_json(self.activation_raw)
        self.fresh_intent=None
        base={"schema","provider","deployment","manager_config","queue_config","key_file_sha256"}
        fresh={"state","mode","closed_sha256","history"}
        if (type(data) is not dict or type(data.get("schema")) is not int or data["schema"] not in (2,3)
                or set(data)!=(base|fresh if data["schema"]==3 else base) or data["provider"]!="file"
                or any(type(data[k]) is not str or not regex.fullmatch(data[k])
                       for k,regex in (("deployment",_HEX32),("manager_config",_HEX64),
                                       ("queue_config",_HEX64),("key_file_sha256",_HEX64)))
                or data["deployment"]=="0"*32 or data["manager_config"]!=rt.CONFIG.identity_digest):
            raise reject()
        self.activation=data
        if data["schema"]==3:
            import hashlib
            import resource_package as pkg
            value=data["history"]
            if (data["state"]!="PROTECTED_ACTIVE" or data["mode"]!="fresh-private"
                or type(data["closed_sha256"]) is not str or not _HEX64.fullmatch(data["closed_sha256"])
                or type(value) is not dict or set(value)!={"epoch","manifest","marker_sha256"}
                or not all(type(value[k]) is str and pattern.fullmatch(value[k]) for k,pattern in
                           (("epoch",_HEX32),("manifest",_HEX64),("marker_sha256",_HEX64)))):raise reject()
            path=rt.S/FRESH_INTENT
            raw=pkg.private_file(path,4096,0o600);intent=pkg.strict_json(raw)
            manifest=pkg.verify_generation(Path(rt.__file__).resolve().parent)
            if (hashlib.sha256(raw).hexdigest()!=data["closed_sha256"] or type(intent) is not dict
                or set(intent)!={"schema","mode","state","revision","artifact_sha256","manager_config","deployment","queue_config","enable_dispatch"}
                or intent["schema"]!=1 or intent["mode"]!="fresh-private" or intent["state"]!="CLOSED"
                or intent["revision"]!=manifest["revision"] or intent["artifact_sha256"]!=manifest["artifact_sha256"]
                or any(intent[k]!=data[k] for k in ("manager_config","deployment","queue_config"))
                or type(intent["enable_dispatch"]) is not bool):raise reject()
            self.fresh_intent=(raw,pin_file(path))
        elif os.path.lexists(rt.S/FRESH_INTENT):raise reject()
        super().__init__(rt,ad,rt.S/ENDPOINT,(str(rt.B/"resource-submit"),))
        self.custody_root=self.root/"custody"
        for root in (self.root/"envelopes",self.root/"diagnostics"):
            with PrivateRecords(root)._directory():pass
        # Do not access the custody path before the worker's denial-only
        # invocation fence. The provider verifies the file only on the
        # first authorized read.

    def verify(self):
        self.rt.ensure_current_config()
        if self.private(self.marker,4096)!=self.activation_raw:raise reject()
        if getattr(self,"fresh_intent",None) is not None:
            from resource_package import private_file
            from resource_history_runtime import fresh_host_exclusion
            if not getattr(self,"_invoking",False):fresh_host_exclusion(self.rt.H)
            path=self.rt.S/FRESH_INTENT
            if ((private_file(path,4096,0o600),pin_file(path))!=self.fresh_intent
                or pin_file(self.marker)!=self.activation_pin):raise reject()
        queue,digest=super().verify()
        if (queue,digest)!=(self.activation["deployment"],self.activation["queue_config"]):
            raise reject()
        return queue,digest

    @staticmethod
    def account_home(value):
        """Explicit registered login HOME only; no arbitrary environment override."""
        if (type(value) is not str or os.getuid()!=os.geteuid() or os.geteuid()==0
                or len(value)>4096 or any(ord(c)<32 or 127<=ord(c)<=159 or 0xd800<=ord(c)<=0xdfff for c in value)):
            raise reject()
        account=pwd.getpwuid(os.geteuid()).pw_dir
        path=Path(value)
        if (path==Path("/") or not path.is_absolute() or str(path)!=value or value!=account
                or path.resolve(strict=True)!=path):raise reject()
        st=path.lstat()
        if (not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or st.st_mode&0o022):raise reject()
        # Return exactly the explicitly validated account path; never read,
        # copy or discover credentials or configuration under it.
        return os.fsencode(value)

    def environment(self,cloud_refs=False,*,payload_home=None):
        # Exact effective old allowlist, encoded without changing bytes.
        env={k:v for k,v in os.environb.items() if k in self.ENV_NAMES}
        env.setdefault(b"HOME",os.fsencode(self.rt.H))
        env.setdefault(b"PATH",b"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        if payload_home is not None:
            if cloud_refs:raise reject()
            env[b"HOME"]=self.account_home(payload_home)
        return env

    def effective_home_allowed(self,payload,route):
        if not {b"HOME",b"PATH"}<=set(payload.env):return False
        raw=payload.env[b"HOME"]
        value=os.fsdecode(raw)
        # Preserve the existing private HOME behavior (including lexical
        # representations already accepted by Path.home/runtime_config).
        if Path(value)==self.rt.H:return True
        if route not in ("park","direct","deploy"):return False
        try:
            return self.account_home(value)==raw and Path(os.fsdecode(payload.cwd))!=Path(value)
        except (OSError,RuntimeError,ValueError,TypeError,KeyError):
            return False

    def preflight_payload(self,payload,route,profile,cloud_refs):
        super().preflight_payload(payload,route,profile,cloud_refs)
        if not self.effective_home_allowed(payload,route):raise reject()

    def payload_allowed(self,payload,ctx):
        return super().payload_allowed(payload,ctx) and self.effective_home_allowed(payload,ctx.route)

    def output_settings(self):
        from resource_output import OutputPolicy,ensure_dir
        self.verify()
        control=ensure_dir(self.root/"output-control")
        exports=ensure_dir(self.root/"output-exports")
        def identity(path):
            st=path.lstat()
            return st.st_dev,st.st_ino,st.st_uid,st.st_mode
        pin=(identity(control),identity(exports))
        if getattr(self,"_output_pin",pin)!=pin:raise reject()
        self._output_pin=pin
        # Existing v5 allocation/TTL, no automatic eviction or raw output.
        return OutputPolicy(),control,exports,time.time

    def worker_metadata(self,ctx,row):
        # Pueue v4.0.5 spawn.rs injects exactly these native metadata
        # values and saves them into the task's envs on start.
        if ctx.route=="cloud-run":return {}
        envs=row.get("envs")
        group=ctx.native_group
        worker=envs.get("PUEUE_WORKER_ID") if type(envs) is dict else None
        if (type(envs) is not dict or envs.get("PUEUE_GROUP")!=group
                or type(worker) is not str or not re.fullmatch(r"0|[1-9][0-9]{0,9}",worker)):
            raise reject()
        values={b"PUEUE_GROUP":os.fsencode(group),b"PUEUE_WORKER_ID":os.fsencode(worker)}
        if any(os.environb.get(k)!=v for k,v in values.items()):raise reject()
        return values

    def legacy_preflight(self,kind,label,cmd,cwd):
        # Existing raw workers may drain; no new raw registration.
        raise reject()

    def legacy_add(self,kind,label,argv,cwd):
        raise reject()

    def raw_worker_allowed(self,args,cmd):
        """Only an existing exact raw native worker may use the old route."""
        raw=json.loads(self.call(["status","--json"]))
        if not args.token or not re.fullmatch(r"[0-9a-f]{32}",args.token):raise reject()
        expected=[str(self.rt.B/"resource-submit"),*sys.argv[1:]]
        matches=[]
        for row in raw["tasks"].values():
            words=self.rt.words(row)
            if words!=expected:continue
            if (row.get("command")!=row.get("original_command")
                    or row.get("path")!=str(Path.cwd().resolve())
                    or row.get("label")=="protected-resource-task-v4"
                    or set(row.get("status",{}))!={"Running"}
                    or row.get("group")!=os.environ.get("PUEUE_GROUP")):raise reject()
            matches.append(row)
        if len(matches)!=1:raise reject()


class InstalledTransport(NativeDelivery):
    def __init__(self,rt,ad,worker_spec=None):
        endpoint=InstalledEndpoint(rt,ad,invoking=worker_spec is not None)
        scope=CustodyScope(os.geteuid(),"pueue-admission",endpoint.queue)
        provider=FileCustody(scope,endpoint.custody_root,endpoint.activation["key_file_sha256"])
        from types import SimpleNamespace
        from resource_history_runtime import RuntimeHistory,preselect,SHADOW
        # Select the exact physical mode before the denial-only worker
        # invocation record. No identity/key access is needed for selection.
        selection=SimpleNamespace(rt=rt,endpoint=endpoint)
        if worker_spec is not None and endpoint.fresh_intent is not None:
            # A drifted login HOME must not make a denied attempt replayable.
            # Before host verification only pin the local invocation path.
            from resource_history_runtime import fresh_invocation_path
            shadow=fresh_invocation_path(selection)
        else:shadow=preselect(selection)
        root=endpoint.root/SHADOW
        super().__init__(rt,ad,endpoint,provider,scope,
                         root/"hot-envelopes" if shadow else endpoint.root/"envelopes",
                         root/"hot-diagnostics" if shadow else endpoint.root/"diagnostics",
                         worker_spec=worker_spec,manager_root=root/"hot-manager" if shadow else rt.S,
                         history_invocation=shadow)
        if shadow:
            from resource_payload import ManagedLane
            history=RuntimeHistory(self,ManagedLane(self.history,self.scope,self.provider,self.authority))
            history.activate();self.history_runtime=history
        rt.activate_installed_delivery(self)

    def after_invocation(self):
        # NativeDelivery has durably created the exclusive invocation marker.
        # Recheck full authority before any native call or custody access.
        self.endpoint._invoking=False
        if self.endpoint.fresh_intent is not None:
            from resource_history_runtime import preselect
            if not preselect(self):raise reject()
            self.endpoint.verify()

    def payload_environment(self,cloud_refs=False,*,payload_home=None):
        return self.endpoint.environment(cloud_refs,payload_home=payload_home)

    def bind_worker_environment(self,ctx,row):
        self._worker_metadata=self.endpoint.worker_metadata(ctx,row)

    def verify_worker_environment(self,row):
        if self.endpoint.worker_metadata(self.ctx,row)!=self._worker_metadata:raise reject()

    def execution_environment(self):
        return {**self.prepared.env,**self._worker_metadata}


def activate(rt,ad,worker_spec=None,*,producer=False):
    if not rt.INSTALLED or rt.SOURCE_DELIVERY is not None:raise reject()
    if producer:
        if worker_spec is not None:raise reject()
        # The initial root witness must not race a publisher. Release this
        # gate before payload preparation. submit acquires its own gate and
        # revalidates mutable state before any admission or publication.
        deadline=time.monotonic()+30
        stage="activation-gate"
        try:
            with rt.Gate(wait=30):
                if time.monotonic()>=deadline:raise rt.LockBusy()
                stage="activation-authority"
                if not selected(rt):raise reject()
                transport=InstalledTransport(rt,ad)
                transport._producer_gate_deadline=deadline
                return transport
        except Exception:
            print("INTAKE HOLD stage="+stage,file=sys.stderr,flush=True)
            raise
    if not selected(rt):raise reject()
    return InstalledTransport(rt,ad,worker_spec=worker_spec)
