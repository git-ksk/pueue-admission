"""Owner-selected installed transport activation, never implicit provisioning.

The owner prepares an isolated queue endpoint and dedicated file Keychain
helper separately. No file/key/queue creation, ACL repair or install here.
Absent, changed or invalid activation is a fixed HOLD, not raw fallback.
"""
import json
import os
from pathlib import Path
import re
import sys
import time

from resource_delivery import ConfiguredEndpoint,NativeDelivery
from resource_keychain import DirectKeychainCustody
from resource_payload import CustodyScope,PrivateRecords,_strict_json,reject

MARKER="resource-protected-delivery-v1.json"
ENDPOINT="resource-protected-v1"
_HEX32=re.compile(r"[0-9a-f]{32}",re.ASCII)
_HEX64=re.compile(r"[0-9a-f]{64}",re.ASCII)


def selected(rt):
    """Denial-only evidence, before importing or reading any key."""
    if os.path.lexists(rt.S/MARKER) or os.path.lexists(rt.S/ENDPOINT):return True
    if not os.path.lexists(rt.S):return False
    with PrivateRecords(rt.S)._directory() as fd:
        return any(name.startswith(("resource-payload","resource-envelope","resource-diagnostics"))
                   for name in os.listdir(fd))


class InstalledEndpoint(ConfiguredEndpoint):
    def __init__(self,rt,ad):
        if not rt.INSTALLED or rt.CONFIG.is_default:raise reject()
        self.rt,self.ad=rt,ad
        self.marker=rt.S/MARKER
        with PrivateRecords(rt.S)._directory():pass
        self.activation_raw=self.private(self.marker,4096)
        data=_strict_json(self.activation_raw)
        if (type(data) is not dict or set(data)!={"schema","deployment","manager_config","queue_config","helper_sha256"}
                or type(data["schema"]) is not int or data["schema"]!=1
                or any(type(data[k]) is not str or not regex.fullmatch(data[k])
                       for k,regex in (("deployment",_HEX32),("manager_config",_HEX64),
                                       ("queue_config",_HEX64),("helper_sha256",_HEX64)))
                or data["deployment"]=="0"*32 or data["manager_config"]!=rt.CONFIG.identity_digest):
            raise reject()
        self.activation=data
        super().__init__(rt,ad,rt.S/ENDPOINT,(str(rt.B/"resource-submit"),))
        self.helper=self.root/"custody"/"keychain-direct"
        for root in (self.root/"envelopes",self.root/"diagnostics"):
            with PrivateRecords(root)._directory():pass
        # Do not access the custody path before the worker's denial-only
        # invocation fence. The pinned helper verifies its dedicated
        # Keychain/lock path on the first private read.

    def verify(self):
        self.rt.ensure_current_config()
        if self.private(self.marker,4096)!=self.activation_raw:raise reject()
        queue,digest=super().verify()
        if (queue,digest)!=(self.activation["deployment"],self.activation["queue_config"]):
            raise reject()
        return queue,digest

    def environment(self,cloud_refs=False):
        # Exact effective old allowlist, encoded without changing bytes.
        env={k:v for k,v in os.environb.items() if k in self.ENV_NAMES}
        env.setdefault(b"HOME",os.fsencode(self.rt.H))
        env.setdefault(b"PATH",b"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin")
        return env

    def preflight_payload(self,payload,route,profile,cloud_refs):
        super().preflight_payload(payload,route,profile,cloud_refs)
        if not {b"HOME",b"PATH"}<=set(payload.env):raise reject()

    def payload_allowed(self,payload,ctx):
        return super().payload_allowed(payload,ctx) and {b"HOME",b"PATH"}<=set(payload.env)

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
        endpoint=InstalledEndpoint(rt,ad)
        scope=CustodyScope(os.geteuid(),"pueue-admission",endpoint.queue)
        provider=DirectKeychainCustody(scope,endpoint.helper,endpoint.activation["helper_sha256"],
                                       defer_verify=True)
        super().__init__(rt,ad,endpoint,provider,scope,endpoint.root/"envelopes",endpoint.root/"diagnostics",
                         worker_spec=worker_spec)
        rt.activate_installed_delivery(self)

    def payload_environment(self,cloud_refs=False):
        return self.endpoint.environment(cloud_refs)

    def bind_worker_environment(self,ctx,row):
        self._worker_metadata=self.endpoint.worker_metadata(ctx,row)

    def verify_worker_environment(self,row):
        if self.endpoint.worker_metadata(self.ctx,row)!=self._worker_metadata:raise reject()

    def execution_environment(self):
        return {**self.prepared.env,**self._worker_metadata}


def activate(rt,ad,worker_spec=None):
    if not rt.INSTALLED or rt.SOURCE_DELIVERY is not None:raise reject()
    if not selected(rt):raise reject()
    return InstalledTransport(rt,ad,worker_spec=worker_spec)
