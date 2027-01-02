"""Authenticated history for a fresh private queue.

Admission and observation cannot retire jobs. Independent retirement uses
the START gate and revalidates authority before each durable transition.
"""
import contextlib
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import shlex
import stat
import time
import threading
from dataclasses import replace
from datetime import datetime

# resource_payload authenticates the installed generation and its pinned
# dependencies before any direct cryptography import (also when this is
# the first module imported by the isolated compatible-upgrade child).
from resource_payload import ManagedLane, ManagedBinding, PrivateRecords, KeyRef, _json, _strict_json
import resource_history_index as hi
import resource_history_cold as hc
import resource_history_lookup as hl

MARKER = "resource-history-active-v1.json"
FRESH_INTENT = "resource-history-fresh-required-v1.json"
REQUIRED = "resource-history-required-v1.json"
SHADOW = "history-v6"
ANCHOR_ROOT = "resource-history-anchor-v1"
ARCHIVE_LIMIT = 32 * 1024 * 1024
MODE_LIMIT = 4096
TOKEN = re.compile(r"[0-9a-f]{32}", re.ASCII)
ALIAS = re.compile(r"[0-9a-f]{64}", re.ASCII)


def _need(condition):
    hi._need(condition)


def _present(path):
    try:path.lstat()
    except FileNotFoundError:return False
    return True


def _terminal(state):
    return type(state) is dict and set(state) == {"Done"}


def _scope_tuple(scope):
    return tuple(scope[k] for k in ("owner", "application", "deployment"))


def _ref_tuple(ref):
    return ref["key_id"], ref["version"]


def _record(lane, ctx, native=None):
    return {"alias": ctx.request_alias, "contract": lane.request_digest(ctx),
            "key_ref": {"key_id": ctx.key_id, "version": ctx.key_version}, "key_proof": ctx.key_proof,
            "state": "HOT", "binding": None if native is None else dict(queue=native.queue, token=native.token,
                task_id=native.task_id, created_at=native.created_at, config_digest=native.config_digest),
            "terminal": None, "archive": None}


def _frame(mac, value):
    mac.update(len(value).to_bytes(8, "big")); mac.update(value)


def retained_descriptor(rows, context, key):
    """Exact aggregate of actual raw retained rows, no cold shard/archive read."""
    _need(type(key) is bytes and len(key) == 32 and type(rows) is dict)
    mac = hmac.new(key, b"history-retained-native-complement-v1\0", hashlib.sha256)
    _frame(mac, hi._canonical(context))
    tokens = set()
    for ident in sorted(rows, key=int):
        row = rows[ident]
        _need(hi._hex(ident, hi._NATIVE_ID) and type(row) is dict
              and type(row.get("id")) is int and str(row["id"]) == ident
              and _terminal(row.get("status")) and row.get("label") == hc._NATIVE_LABEL)
        hi._stamp(row["created_at"])
        words = shlex.split(row["command"])
        _need(words.count("--token") == 1 and words.count("--protected-worker") == 1
              and words.index("--token")+1 < len(words))
        token = words[words.index("--token")+1]
        _need(hi._hex(token, hi._HEX32) and token not in tokens)
        tokens.add(token)
        _, raw = hc._bounded_json(row)
        # Exact sorted identity and full canonical row, domain bound. No
        # unkeyed raw/virtual digest is exported or persisted.
        _frame(mac, hi._canonical([ident, row["created_at"], token]))
        _frame(mac, raw)
    return {"count": len(rows), "digest": mac.hexdigest()}


def raw_descriptor(rows,context,key):
    """All unprotected HOT identity facts; native status/env may evolve."""
    mac=hmac.new(key,b"history-hot-raw-inventory-v1\0",hashlib.sha256)
    _frame(mac,hi._canonical(context))
    for ident in sorted(rows,key=int):
        row=rows[ident]
        _need(type(row.get("id")) is int and str(row["id"])==ident)
        hi._stamp(row["created_at"])
        _frame(mac,hi._canonical([ident, row["created_at"], row["group"],row["command"],row["original_command"],
                                  row["path"],row["label"],row["dependencies"]]))
    return {"count":len(rows),"digest":mac.hexdigest()}


def native_tail(raw, transport, key):
    tasks = raw["tasks"]
    if not tasks:return None
    ident = max(tasks, key=int);row = tasks[ident]
    _need(hi._hex(ident, hi._NATIVE_ID) and type(row.get("id")) is int and str(row["id"]) == ident)
    hi._stamp(row["created_at"])
    if transport.candidate(row):
        native, _ = transport.binding(ident, row)
        return {"task_id": ident, "created_at": native.created_at, "queue": native.queue,
                "config_digest": native.config_digest, "kind": "protected", "identity": native.token}
    # Legacy raw identity excludes mutable lifecycle fields, but exact
    # command/birth/group/path are bound by a separate domain keyed HMAC.
    identity = hmac.new(key, b"history-raw-tail-identity-v1\0"+hi._canonical(
        [ident, row["created_at"], row["group"], row["command"], row["path"]]), hashlib.sha256).hexdigest()
    return {"task_id": ident, "created_at": row["created_at"], "queue": transport.endpoint.queue,
            "config_digest": transport.endpoint.config_digest, "kind": "raw", "identity": identity}


def aggregate_context(index, root):
    return [index.scope, index.identity_ref, root["epoch"], root["config_digest"], root["generation"],
            root["runtime"]["policy"], root["runtime"]["endpoint_config"]]


def _same_private(root, name, limit, mode=0o600):
    from resource_package import private_file
    path = root / name
    return private_file(path, limit, mode)


def _write(root, name, value):
    with PrivateRecords(root)._directory() as fd:
        hi._publish_new(fd, name, value)


def _dir(path):
    with PrivateRecords(path)._directory():pass


_CLOSED_OBSERVATION=None


@contextlib.contextmanager
def closed_observation(root,manager,generation,gate,controller,check,*,expect_history=None):
    """Internal child-only borrow of the actual compatible EX/START locks.

    The caller is the existing verified compatible observer; this is not a
    public CLI option or an inherited environment flag.
    """
    global _CLOSED_OBSERVATION
    import resource_park as park
    import resource_migration_route as route
    from resource_package import private_file,strict_json
    _need(_CLOSED_OBSERVATION is None and (expect_history is None or type(expect_history) is bool))
    check();pin=park.dispatch_lock_pin(gate,controller)
    raw=private_file(root/"selector.json",16384,0o600);selector=strict_json(raw)
    schema=selector.get("schema") if type(selector) is dict else None
    lock=(root/"handoff.lock").lstat()
    _need(type(schema) is int and schema in (1,2)
          and set(selector)==(route.FIXED|({"history"} if schema==2 else set()))
          and selector["manager_home"]==str(manager) and selector["state"] in ("CLOSED","PROTECTED_ACTIVE")
          and selector["legacy_fenced"] is True
          and hi._hex(selector["generation"],hi._HEX32) and hi._hex(selector["revision"],hi._REV)
          and all(hi._hex(selector[k],hi._HEX64) for k in ("artifact_sha256","manager_config","activation_digest","legacy_digest"))
          and (selector["quarantine_digest"] is None or hi._hex(selector["quarantine_digest"],hi._HEX64))
          and type(selector["lock"]) is list and all(type(x) is int for x in selector["lock"])
          and selector["lock"]==[lock.st_dev,lock.st_ino]
          and (manager/".local/bin").resolve()==generation)
    if schema==2:
        mode=selector["history"]
        _need(hi._shape(mode,("epoch","manifest","marker_sha256")) and hi._hex(mode["epoch"],hi._HEX32)
              and all(hi._hex(mode[k],hi._HEX64) for k in ("manifest","marker_sha256")))
    if selector["state"]=="PROTECTED_ACTIVE":
        # The borrowed handoff EX already pins this actual lock. Reuse the
        # ordinary active-selector verification without reacquiring SH.
        # CLOSED intentionally permits the old selector while the new bin
        # is repinned; ACTIVE must agree with the exact installed artifact.
        active_raw,active,active_manager,active_generation=route.read_active(root,lock,root.parent.parent)
        _need(active_raw==raw and active==selector and active_manager==manager and active_generation==generation)
        check()
    def stable():
        check()
        _need(park.dispatch_lock_pin(gate,controller)==pin and private_file(root/"selector.json",16384,0o600)==raw)
    _CLOSED_OBSERVATION=(root,manager,generation,selector,expect_history,stable)
    try:yield
    finally:
        try:stable()
        finally:_CLOSED_OBSERVATION=None


def _host_selection(root,home):
    """Validate host selector identity without borrowing a foreign queue or lock."""
    import resource_migration_route as route
    from resource_package import private_file,strict_json
    if not _present(root):return None
    selector=root/"selector.json"
    route.safe_home(root,private=True)
    root_pin=route.identity(root.lstat())[:4]
    # Determine ownership before requiring the host transition to be
    # ACTIVE. This is not authority to inspect an unrelated queue.
    _need(_present(selector))
    raw=private_file(selector,16384,0o600)
    data=strict_json(raw)
    schema=data.get("schema") if type(data) is dict else None
    _need(type(schema) is int and schema in (1,2,3)
          and set(data)==(route.FIXED|({"history"} if schema in (2,3) else set()))
          and data["state"] in ("PROTECTED_ACTIVE","CLOSED") and data["legacy_fenced"] is True
          and type(data["manager_home"]) is str and Path(data["manager_home"]).is_absolute()
          and hi._hex(data["generation"],hi._HEX32) and hi._hex(data["revision"],hi._REV)
          and all(hi._hex(data[k],hi._HEX64) for k in ("artifact_sha256","manager_config","activation_digest","legacy_digest"))
          and (data["quarantine_digest"] is None or hi._hex(data["quarantine_digest"],hi._HEX64)))
    if schema in (2,3):
        mode=data["history"]
        _need(hi._shape(mode,("epoch","manifest","marker_sha256")) and hi._hex(mode["epoch"],hi._HEX32)
              and all(hi._hex(mode[k],hi._HEX64) for k in ("manifest","marker_sha256")))
    lock=(root/"handoff.lock").lstat()
    _need(stat.S_ISREG(lock.st_mode) and stat.S_IMODE(lock.st_mode)==0o600
          and lock.st_uid==os.geteuid() and lock.st_nlink==1 and lock.st_size==0
          and type(data["lock"]) is list and all(type(x) is int for x in data["lock"])
          and data["lock"]==[lock.st_dev,lock.st_ino])
    login=root.parent.parent
    manager=Path(data["manager_home"])
    _need(manager==route.safe_home(manager,private=True) and str(manager)==data["manager_home"]
          and manager!=login and manager not in login.parents
          and not manager.is_relative_to(login/".local/state") and not manager.is_relative_to(root))
    if manager!=home:
        own=route.safe_home(home,private=True)
        manager_pin=route.identity(manager.lstat())[:4]
        own_pin=route.identity(own.lstat())[:4]
        _need(manager_pin[:2]!=own_pin[:2] and manager not in own.parents and own not in manager.parents)
        # A different manager never borrows this host lock or uses
        # its state. Refuse a moving or unverified selector.
        _need(private_file(selector,16384,0o600)==raw
              and route.identity(root.lstat())[:4]==root_pin
              and route.identity((root/"handoff.lock").lstat())==route.identity(lock)
              and route.identity(manager.lstat())[:4]==manager_pin and route.identity(own.lstat())[:4]==own_pin)
    return raw,manager


def fresh_activation(t):
    activation=getattr(t.endpoint,"activation",None)
    return type(activation) is dict and activation.get("schema")==3


def fresh_host_exclusion(home):
    import resource_migration_route as route
    root=route.login_home()/".local"/route.ROOT_NAME
    selected=_host_selection(root,home)
    if _present(home/".local"/route.FRESH_SELECTION):
        from resource_package import strict_json
        _need(selected is not None and selected[1]==home)
        raw=selected[0]
        route.verify_fresh_selection(root,home,Path(__file__).resolve().parent,raw,strict_json(raw))
    else:
        _need(selected is None or selected[1]!=home)
    return root


def preselect(transport):
    """Denial-only exact path selection before any invocation record/custody.

    A matching independent host selector is always checked even if all
    manager-local mode files vanished. An unrelated host selector is read
    only enough to compare its manager identity; no unrelated queue access.
    """
    import resource_migration_route as route
    from resource_package import private_file,strict_json
    t=transport;required=RuntimeHistory.expected(t);local=RuntimeHistory.present(t)
    fresh=fresh_activation(t)
    if not fresh:_need(not _present(t.rt.H/".local"/route.FRESH_SELECTION))
    _need(_present(t.rt.S/FRESH_INTENT)==fresh and
          (required is None or (required["data"].get("kind")=="fresh-private")==fresh))
    if fresh:_need(required is not None and local and _CLOSED_OBSERVATION is None)
    closed=_CLOSED_OBSERVATION
    if closed is not None:
        root,manager,generation,selected,expect_history,stable=closed
        _need(manager==t.rt.H and generation==Path(t.rt.__file__).resolve().parent)
        stable()
        # A borrowed observer may see the verified old selector during a
        # CLOSED transition. Only that old schema permits proven absence;
        # a schema2 adoption or an explicitly expected shadow never does.
        if not local:
            _need(selected["schema"]==1 and selected["state"]=="CLOSED" and expect_history is not True)
            return False
        _need(expect_history is not False and (selected["schema"]==2 or selected["state"]=="CLOSED"))
    else:
        root=Path(required["data"]["host_root"]) if required and not fresh else route.login_home()/".local"/route.ROOT_NAME
        selected=None
        selector=root/"selector.json"
        found=None if fresh else _host_selection(root,t.rt.H)
        if fresh:
            fresh_host_exclusion(t.rt.H)
        elif found is not None and found[1]==t.rt.H:
            raw,_=found
            _need(not fresh and not _present(root/"compatible-upgrade-pending.json"))
            login=root.parent.parent
            with route.select_lock(login) as (actual,lock,stable,fd):
                _need(actual==root)
                active_raw,selected,manager,generation=route.read_active(root,lock,login)
                _need(active_raw==raw and manager==t.rt.H and generation==Path(t.rt.__file__).resolve().parent)
                stable()
        if selected is None and not fresh:
            _need(not local);return False
        if fresh:
            _need(selected is None and local)
        elif selected.get("schema")==1:
            _need(not local);return False
        else:_need(selected.get("schema")==2 and local)
    return _local_selection(t,required,fresh,root,selected)


def fresh_invocation_path(t):
    """Pin only the local denial marker path. Never grants access to the queue."""
    required=RuntimeHistory.expected(t)
    _need(fresh_activation(t) and required is not None and required["data"].get("kind")=="fresh-private"
          and _present(t.rt.S/FRESH_INTENT) and _CLOSED_OBSERVATION is None)
    return _local_selection(t,required,True,None,None)


def _local_selection(t,required,fresh,root,selected):
    from resource_package import private_file
    _need(required is not None and (fresh or required["data"]["host_root"]==str(root)))
    marker=t.rt.S/MARKER;mode_raw=private_file(marker,MODE_LIMIT,0o600);mode=hi._parse(mode_raw)
    adoption=required["data"]
    _need(hi._shape(mode,("data","tag")) and hi._hex(mode["tag"],hi._HEX64)
          and mode["data"]["epoch"]==adoption["epoch"] and mode["data"]["manifest"]==adoption["manifest"]
          and hi._sha(mode_raw)==adoption["marker_sha256"])
    if fresh:
        activation=t.endpoint.activation
        _need(activation["history"]=={k:adoption[k] for k in ("epoch","manifest","marker_sha256")}
              and hi._sha(t.endpoint.activation_raw)==adoption["activation_sha256"])
    elif selected.get("schema")==2:
        _need(selected.get("history")=={k:adoption[k] for k in ("epoch","manifest","marker_sha256")})
    shadow=t.endpoint.root/SHADOW
    for name,path in (("shadow",shadow),("envelopes",shadow/"hot-envelopes"),
                      ("diagnostics",shadow/"hot-diagnostics"),("manager",shadow/"hot-manager")):
        st=path.lstat()
        _need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode)
              and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
              and list(hi._dir_pin(st))==mode["data"]["dirs"][name])
    return True


class RuntimeHistory:
    def __init__(self, transport, lane):
        self.transport = transport
        self.root = transport.endpoint.root / SHADOW
        self.anchor = transport.rt.S / ANCHOR_ROOT
        self.marker = transport.rt.S / MARKER
        self.required = transport.rt.H / ".local" / REQUIRED
        self.envelopes = self.root / "hot-envelopes"
        self.diagnostics = self.root / "hot-diagnostics"
        self.manager = self.root / "hot-manager"
        self.registry = self.root / "hot-registry"
        self.registration_index = self.root / "hot-registration-index.json"
        self.archive = self.root / "archive"
        self.keys = {name:lane._derive(lane._identity_pin, b"history-"+name.encode()+b"-v1")
                     for name in ("index","anchor","aggregate","archive","mode","gate","tail")}
        self.keys["cold"] = lane._derive(lane._identity_pin, b"history-cold-native-row-v1")
        _need(len(set(self.keys.values())) == len(self.keys))
        self.index = hi.HistoryIndex(self.root/"index", self.anchor, transport.scope.record(),
                                      lane._identity_ref.record(), self.keys["index"], self.keys["anchor"])

    @staticmethod
    def expected(transport):
        """Independent manager-local adoption witness; absence is not enough
        to fall back when the shadow or host selector expects active history."""
        from resource_package import private_file
        path=transport.rt.H/".local"/REQUIRED
        if not _present(path):return None
        value=hi._parse(private_file(path,MODE_LIMIT,0o600))
        _need(hi._shape(value,("data","tag")) and hi._hex(value["tag"],hi._HEX64))
        data=value["data"]
        _need(type(data) is dict and hi._hex(data.get("epoch"),hi._HEX32)
              and all(hi._hex(data.get(k),hi._HEX64) for k in ("manifest","marker_sha256")))
        if data.get("kind")=="fresh-private":
            _need(hi._shape(data,("kind","epoch","manifest","marker_sha256","activation_sha256"))
                  and hi._hex(data["activation_sha256"],hi._HEX64))
        else:
            _need(hi._shape(data,("epoch","manifest","marker_sha256","host_root"))
                  and type(data["host_root"]) is str and Path(data["host_root"]).is_absolute()
                  and Path(data["host_root"]).name=="pueue-admission-route"
                  and Path(data["host_root"]).parent.name==".local")
        return value

    @staticmethod
    def present(transport):
        return any(_present(p) for p in (transport.endpoint.root/SHADOW,
            transport.rt.S/ANCHOR_ROOT, transport.rt.S/MARKER, transport.rt.S/FRESH_INTENT,transport.rt.H/".local"/REQUIRED))

    def _mode_tag(self, mode):
        return hmac.new(self.keys["mode"], b"history-active-mode-v1\0"+hi._canonical(mode),hashlib.sha256).hexdigest()

    def _mode(self, root):
        dirs={}
        paths=(("shadow",self.root),("anchor",self.anchor),("envelopes",self.envelopes),
                          ("diagnostics",self.diagnostics),("manager",self.manager),("registry",self.registry),
                          ("archive",self.archive),("index",self.root/"index"))
        if hi._c_enabled(root["runtime"]):paths+=(("projection",self.root/"projection"),)
        for name,path in paths:
            st=path.lstat()
            _need(path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode)
                  and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700)
            dirs[name]=list(hi._dir_pin(st))
        _need(len({tuple(pin[:2]) for pin in dirs.values()})==len(dirs))
        mode={"schema":1,"scope":self.index.scope,"identity_ref":self.index.identity_ref,"epoch":root["epoch"],
                "manifest":root["manifest_sha256"],"manager_config":root["config_digest"],
                "policy":root["runtime"]["policy"],"endpoint_config":root["runtime"]["endpoint_config"],"dirs":dirs}
        if fresh_activation(self.transport):
            _need(hi._c_enabled(root["runtime"]) and "projection" in dirs)
            mode["origin"]={"kind":"fresh-private","closed_sha256":self.transport.endpoint.activation["closed_sha256"]}
        return mode

    def _verify_active_root(self,witness,root,before,check_root):
        """Authenticate mode/custody against one scoped index witness.
        Internal retirement callers must supply the exact pending-plan scope;
        normal read_root retains its ordinary denial behavior.
        """
        t=self.transport
        t.endpoint.verify()
        mode=hi._parse(before)
        provider=t._dispatch_custody or t.provider
        lane=ManagedLane(self.envelopes,t.scope,provider,t.authority)
        current=provider.current_encrypt_key(t.scope);ref=KeyRef(current.key_id,current.version)
        proof=lane._commitment(ref,current.key)
        _need(lane._identity_ref.record()==self.index.identity_ref
              and hmac.compare_digest(self.keys["mode"],lane._derive(lane._identity_pin,b"history-mode-v1"))
              and root["generation"]=={"key_ref":ref.record(),"key_proof":proof}
              and hmac.compare_digest(proof,lane._commitment(ref,provider.decrypt_key(t.scope,ref))))
        expected=self._mode(root)
        required=self.expected(t)
        _need(required is not None)
        adoption={"epoch":root["epoch"],"manifest":root["manifest_sha256"],"marker_sha256":hi._sha(before)}
        if fresh_activation(t):
            _need(t.endpoint.activation["history"]==adoption)
            adoption.update(kind="fresh-private",activation_sha256=hi._sha(t.endpoint.activation_raw))
        else:adoption["host_root"]=required["data"]["host_root"]
        _need(required=={"data":adoption,"tag":self._mode_tag(["adoption",adoption])})
        _need(mode == {"data":expected,"tag":self._mode_tag(expected)}
              and root["config_digest"]==t.rt.CONFIG.identity_digest
              and root["runtime"]["policy"]==t.policy_digest()
              and root["runtime"]["endpoint_config"]==t.endpoint.config_digest)
        # Archive path identity is pinned by the marker without opening
        # its directory or files on an ordinary read.
        _need(t.endpoint.private(self.marker,MODE_LIMIT)==before and self.expected(t)==required
              and check_root() is True)
        return witness,root

    def read_root(self):
        self.transport.endpoint.verify()
        before=self.transport.endpoint.private(self.marker,MODE_LIMIT)
        witness,root=self.index.runtime_root()
        return self._verify_active_root(witness,root,before,lambda:self.index.current()==witness)

    @contextlib.contextmanager
    def _retirement_active_scope(self,plan,phase):
        self.transport.endpoint.verify()
        before=self.transport.endpoint.private(self.marker,MODE_LIMIT)
        with self.index._retirement_read_scope(plan,phase) as (witness,root,check_root):
            self._verify_active_root(witness,root,before,check_root)
            yield witness,root
            self._verify_active_root(witness,root,before,check_root)

    def activate(self):
        self.read_root()
        t=self.transport
        t.history=self.envelopes;t.diagnostic_root=self.diagnostics;t.manager_root=self.manager
        import resource_park as park
        # Keep existing journal/START/controller paths. Only bounded hot
        # registry/index selection changes inside this exact process.
        park.ROOT=self.registry;park.INDEX=self.registration_index

    def hot_pairs(self, lane, *, migration=False, verify_generation=False):
        """Read only bounded HOT envelopes; old manager+generation checks remain."""
        if verify_generation:
            entries=lane.current_projection()
            _need(len(entries)<=hi.HOT_LIMIT)
            return [(token,_record(lane,ctx,native)) for token,ctx,native in entries]
        with lane.store._directory() as fd:
            names=os.listdir(fd)
        intents=[n for n in names if re.fullmatch(r"[0-9a-f]{64}\.intent",n)]
        name_set=frozenset(names)
        _need(len(intents)<=(hi.BUCKETS*hi.SHARD_ENTRIES//2 if migration else hi.HOT_LIMIT))
        result=[]
        for name in intents:
            saved=lane._read_record(name);ctx=lane.decode_context(saved["context"]);token=saved["token"]
            _need(name==ctx.request_alias+".intent" and hi._hex(token,hi._HEX32))
            native=None
            if token+".bound" in name_set:
                bound=lane._read_record(token+".bound")
                native=ManagedBinding(**bound["native"]);native.aad()
                _need(lane.bound_attempt(native).context==ctx)
            result.append((token,_record(lane,ctx,native)))
        return result

    def verify_hot(self,lane,*,allow_pending=False,allow_raw_pending=False):
        witness,root=self.read_root();pairs=self.hot_pairs(lane,verify_generation=True)
        _need(root["runtime"]["hot"]==hi.runtime_projection(pairs))
        pending=[t for t,r in pairs if r["binding"] is None]
        _need(pending==([] if root["runtime"]["pending_token"] is None else [root["runtime"]["pending_token"]])
              and (allow_pending or not pending)
              and (allow_raw_pending or root["runtime"]["raw_pending"] is None))
        _need(self.index.current()==witness)
        return witness,root,pairs

    def partition(self,raw,lane,*,native_pending=None):
        """Keep all HOT/legacy rows; deny any changed retained complement."""
        pin=self.transport._snapshot_metadata_pin()
        verified=self.verify_hot(lane,allow_pending=native_pending is not None)
        result=self._partition(raw,verified,native_pending=native_pending)
        _need(self.transport._snapshot_metadata_pin()==pin)
        return result

    def _partition(self,raw,verified,*,native_pending=None):
        witness,root,pairs=verified
        t=self.transport;tasks=raw["tasks"]
        _need(type(tasks) is dict)
        ids={r["binding"]["task_id"]:(token,r["binding"]) for token,r in pairs if r["binding"] is not None}
        _need(len(ids)==sum(r["binding"] is not None for _,r in pairs))
        if native_pending is not None:
            _need(root["runtime"]["pending_token"]==native_pending.token
                  and native_pending.task_id not in ids
                  and (root["native_tail"] is None or int(native_pending.task_id)>int(root["native_tail"]["task_id"])))
            ids[native_pending.task_id]=(native_pending.token,dict(queue=native_pending.queue,token=native_pending.token,
                task_id=native_pending.task_id,created_at=native_pending.created_at,config_digest=native_pending.config_digest))
        kept={};cold={};native_raw={}
        t.endpoint.verify()
        for ident,row in tasks.items():
            _need(hi._hex(ident,hi._NATIVE_ID) and type(row.get("id")) is int and str(row["id"])==ident)
            if ident in ids:
                native,_=t._binding_fields(ident,row);token,binding=ids[ident]
                _need(native==ManagedBinding(**binding) and native.token==token)
                kept[ident]=row
            elif t.candidate(row):
                cold[ident]=row
            else:
                # Preserve legacy/raw behavior and permanent protected-token
                # collision denial without reading archived manager evidence.
                token=t.raw_token(row)
                _need(token is None or self.index.lookup_token(token) is None)
                kept[ident]=row;native_raw[ident]=row
        t.endpoint.verify()
        _need(set(ids)<=set(kept)
              and raw_descriptor(native_raw,aggregate_context(self.index,root),self.keys["aggregate"])==root["runtime"]["raw"]
              and len(tasks)==root["runtime"]["native_count"]+int(native_pending is not None)
              and retained_descriptor(cold,aggregate_context(self.index,root),self.keys["aggregate"])==root["runtime"]["cold"])
        if native_pending is None:
            _need(native_tail(raw,t,self.keys["tail"])==root["native_tail"])
        else:
            _need(native_tail(raw,t,self.keys["tail"])["identity"]==native_pending.token)
        # Fresh exact bounded root binds the aggregate and hot projection.
        _need(self.index.current()==witness)
        return {**raw,"tasks":kept},cold,witness,root


    @contextlib.contextmanager
    def authority_scope(self,gate):
        """Actual current host selector and existing START descriptor."""
        import resource_migration_route as route
        t=self.transport
        witness,descriptor=self.read_root()
        required=self.expected(t)
        if fresh_activation(t):
            fresh_host_exclusion(t.rt.H)
            owner=(os.getpid(),threading.get_ident())
            st=os.fstat(gate.fd);pin=hi._pin(st)
            _need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600
                  and st.st_uid==os.geteuid() and st.st_nlink==1 and pin==hi._pin(t.rt.START.lstat()))
            raw=t.endpoint.activation_raw
            gate_hash=hmac.new(self.keys["gate"],hi._canonical([list(owner),id(gate),gate.fd,list(pin)]),hashlib.sha256).hexdigest()
            def observe_local():
                fresh_host_exclusion(t.rt.H)
                _need(owner==(os.getpid(),threading.get_ident()) and gate.fd is not None
                      and hi._pin(os.fstat(gate.fd))==pin==hi._pin(t.rt.START.lstat())
                      and t.endpoint.activation_raw==raw)
                witness,descriptor=self.read_root();g=descriptor["generation"]
                return hl.Authority(hl.HistoryMode.EXPECTED_ACTIVE,hl.Evidence.CURRENT,
                    _scope_tuple(self.index.scope),_ref_tuple(self.index.identity_ref),
                    (*_ref_tuple(g["key_ref"]),g["key_proof"]),hi._sha(raw),descriptor["config_digest"],
                    gate_hash,True,True,witness)
            yield observe_local
            observe_local()
            return
        login=Path(required["data"]["host_root"]).parent.parent
        with route.select_lock(login) as (root,lock,stable,_):
            raw,selected,manager,generation=route.read_active(root,lock,login)
            _need(manager==t.rt.H and selected.get("schema")==2
                  and Path(t.rt.__file__).resolve()==generation/"resource_runtime.py")
            owner=(os.getpid(),threading.get_ident())
            st=os.fstat(gate.fd);pin=hi._pin(st)
            _need(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode)==0o600
                  and st.st_uid==os.geteuid() and st.st_nlink==1 and pin==hi._pin(t.rt.START.lstat()))
            gate_hash=hmac.new(self.keys["gate"],hi._canonical([list(owner),id(gate),gate.fd,list(pin)]),hashlib.sha256).hexdigest()
            def observe():
                stable()
                _need(owner==(os.getpid(),threading.get_ident()) and gate.fd is not None
                      and hi._pin(os.fstat(gate.fd))==pin==hi._pin(t.rt.START.lstat())
                      and route.package.private_file(root/"selector.json",16384,0o600)==raw
                      and not os.path.lexists(root/"compatible-upgrade-pending.json"))
                route.verify_manager(manager,generation,selected)
                witness,descriptor=self.read_root()
                g=descriptor["generation"]
                return hl.Authority(hl.HistoryMode.EXPECTED_ACTIVE,hl.Evidence.CURRENT,
                    _scope_tuple(self.index.scope),_ref_tuple(self.index.identity_ref),
                    (*_ref_tuple(g["key_ref"]),g["key_proof"]),hi._sha(raw),descriptor["config_digest"],
                    gate_hash,True,True,witness)
            yield observe
            stable()

    def decide_request(self,gate,lane,ctx):
        """Actual B1 typed same-ID decision, no admission/release permission."""
        import resource_park as park
        t=self.transport
        chosen=[ctx]
        with self.authority_scope(gate) as observe:
            expected=observe()
            initial=self.verify_hot(lane)
            _need(initial[0]==expected.root)
            def historic_contract(record):
                ref=record["key_ref"]
                # Authenticated record's old identity and commitment, not a
                # secret decryption or a caller-provided identity.
                chosen[0]=replace(ctx,key_id=ref["key_id"],key_version=ref["version"],key_proof=record["key_proof"])
                return lane.request_digest(chosen[0])
            def read_hot(alias,contract,authority):
                fresh=t.lane()
                pin=t._snapshot_metadata_pin()
                verified=self.verify_hot(fresh)
                witness,_,pairs=verified
                _need(witness==expected.root)
                matches=[(token,r) for token,r in pairs if r["alias"]==alias]
                records=park.read()
                rm=[(i,r) for i,r in records.items() if r.get("request_id")==alias]
                if not matches:
                    _need(not rm and t._snapshot_metadata_pin()==pin)
                    return hl.HotWitness(hl.HotState.ABSENT,authority,alias,contract,None,None)
                _need(len(matches)==1 and len(rm)==1)
                token,pair=matches[0];i,r=rm[0];binding=hl.Binding(**pair["binding"])
                _need(pair["contract"]==contract and i==binding.task_id and r["token"]==token
                      and r["request_hash"]==contract and r["task_created_at"]==binding.created_at)
                # Keep the initial pre-resolution verification independent.
                # This callback is one pure, metadata-pinned observation;
                # its exact pair and native complement use the same witness.
                filtered,_,_,_=self._partition(t.raw(),verified)
                row=filtered["tasks"][i];bound,payload=t._inspect_row(i,row,fresh)
                projected={**row,"command":shlex.join(t.virtual(token,bound.context,payload)),"path":os.fsdecode(payload.cwd)}
                fingerprint=fresh.fingerprint(projected)
                _need(bound.context.request_alias==alias and fresh.request_digest(bound.context)==contract
                      and bound.native==ManagedBinding(**binding.fields()) and r["fingerprint"]==fingerprint
                      and t._snapshot_metadata_pin()==pin and self.index.current()==witness)
                return hl.HotWitness(hl.HotState.EXACT,authority,alias,contract,
                    hl.RegistryWitness(alias,contract,token,i,binding.created_at,fingerprint,r["phase"],r["version"],r["authorized"]),
                    hl.NativeWitness(alias,contract,binding,fingerprint,next(iter(row["status"]))))
            result=hl.resolve_keyed_history("park",ctx.request_alias,lane.request_digest(ctx),expected,observe,
                          self.index,read_hot,contract_for_record=historic_contract)
            _need(self.index.current()==expected.root)
            return result,chosen[0]

    def cold_receipts(self,gate,raw,requested,observation):
        """Actual B2 receipt for explicit IDs only; no old payload/decrypt."""
        import resource_park as park
        t=self.transport;cold,witness,root=observation
        receipts={}
        selected=[i for i in requested if i in cold]
        if not selected:return receipts
        with self.authority_scope(gate) as observe:
            expected=observe()
            _need(expected.root==witness)
            inbound=set()
            for row in raw["tasks"].values():
                deps=row.get("dependencies")
                _need(type(deps) is list and all(type(x) is int and x>=0 for x in deps))
                inbound.update(deps)
            _need(retained_descriptor(cold,aggregate_context(self.index,root),self.keys["aggregate"])==root["runtime"]["cold"])
            for ident in selected:
                row=cold[ident];native,_=t.binding(ident,row);token=native.token
                def read_source(found,alias,contract,authority,record):
                    binding=hl.Binding(**record["binding"])
                    _need(found==token and native==ManagedBinding(**binding.fields())
                          and binding.task_id==ident and int(ident) not in inbound
                          and record["alias"]==alias and record["contract"]==contract
                          and record["state"]=="ARCHIVED" and record["native_presence"]=="RETAINED")
                    # Exact old issuance is authenticated by the imported
                    # index pair and original raw HMAC; no caller echo.
                    issuance=hc.ColdIssuance(_scope_tuple(self.index.scope),_ref_tuple(self.index.identity_ref),
                        witness.epoch,alias,contract,binding,_ref_tuple(record["key_ref"]),record["key_proof"],
                        record["manager_config"],record["policy"],record["projected_fingerprint"],
                        record["terminal"],record["archive"],True,record["native_row_proof"])
                    facts=record.get("terminal_facts",{})
                    slot="extra" if facts.get("kind")=="parallel" else "v2-"+token
                    if facts.get("proof_kind")=="VERIFIED_NO_START":
                        # The C receipt was issued only after exact absence
                        # of worker execution evidence. A later target
                        # artifact is contradictory, never a launch permit.
                        paths=[self.envelopes/(token+suffix) for suffix in
                               (".invoked",".attempt-observed",".entered",".claimed")]
                        paths.extend(self.diagnostics/(token+".diagnostic-"+channel) for channel in ("stdout","stderr","index"))
                        from resource_waiting import OUTCOME_SUFFIXES
                        paths.append(t.rt.S/"resource-waiting"/(token+".json"))
                        paths.extend(t.rt.S/"resource-outcomes"/(token+s) for s in OUTCOME_SUFFIXES)
                        _need(not any(t.rt.exists_strict(path) for path in paths))
                    fences=(t.rt.lease_path(slot),t.rt.emergency_path(slot),t.rt.cleanup_path(slot),
                            t.rt.emergency_path(slot+"-recovery"))
                    _need(not any(t.rt.exists_strict(p) for p in fences)
                          and not park.journal_exists() and not t.rt.exists_strict(park.REGISTRATION))
                    t.rt.check_emergency()
                    return hc.ColdSourceWitness(authority,binding,row,issuance,
                        True,True,True,True,True,True,True,True,"NO_FENCE_OBSERVED")
                def cold_authority():
                    return hc.ColdAuthority(observe(),root["runtime"]["policy"],root["runtime"]["endpoint_config"])
                a=hc.ColdAuthority(expected,root["runtime"]["policy"],root["runtime"]["endpoint_config"])
                result=hc.verify_cold_terminal(token,a,cold_authority,self.index,read_source,self.keys["cold"],record_source=True)
                _need(result.kind is hc.ColdKind.RETAINED_TERMINAL)
                h=result.historical
                receipts[ident]={"task_id":ident,"pueue_state":"Done",
                    "wrapper_result":{"Failed":h.wrapper_code} if h.wrapper_result=="Failed" else h.wrapper_result,
                    "payload_state":h.payload_state,"payload_exit_code":h.payload_exit_code,"cleanup_fence":h.cleanup_fence}
            _need(observe()==expected and self.index.current()==witness)
        return receipts

    @contextlib.contextmanager
    def _maintenance_read(self,gate):
        # Existing manager Gate, independent provider/metadata/lineage
        # proof per read phase. No snapshot view survives an index/native
        # mutation or is reused for the postcommit reconfirmation.
        t=self.transport
        with t.intake_observation_scope(gate):
            with t._intake_read_lane() as lane:
                with lane.snapshot_generation():
                    yield lane

    def begin_maintenance(self,maintenance,gate,token,before_raw):
        """Persist root reservation after exact existing maintenance token."""
        _need(maintenance.transport is self.transport and maintenance.stages()==1 and maintenance.reserved()==token)
        t=self.transport
        with self._maintenance_read(gate) as lane:
            _,_,witness,root=self.partition(before_raw,lane)
            _need(t.raw()==before_raw)
        pending=self.index.begin_raw(witness,token)
        return pending,root,before_raw

    def finish_maintenance(self,maintenance,gate,token,ident,prior):
        pending,old,before_raw=prior;t=self.transport
        _need(maintenance.transport is t and maintenance.stages()==2 and maintenance.reserved()==token)
        with self._maintenance_read(gate) as lane:
            witness,root,pairs=self.verify_hot(lane,allow_raw_pending=True)
            _need(witness==pending and root["runtime"]["raw_pending"]==token)
            fresh=t.raw();_need(set(fresh["tasks"])==set(before_raw["tasks"])|{ident} and ident not in before_raw["tasks"])
            row=maintenance.row(fresh["tasks"],token,ident)
            _need(maintenance.bound(token)==(ident,row["created_at"]) and row["status"]=={"Stashed":{"enqueue_at":None}})
            peers={**fresh,"tasks":{i:r for i,r in fresh["tasks"].items() if i!=ident}}
            _need(peers==before_raw)
            self._partition(peers,(witness,root,pairs))
            tail=native_tail(fresh,t,self.keys["tail"])
            _need(tail["task_id"]==ident and tail["kind"]=="raw")
            raw={i:r for i,r in fresh["tasks"].items() if not t.candidate(r)}
            descriptor=raw_descriptor(raw,aggregate_context(self.index,root),self.keys["aggregate"])
        committed=self.index.finish_raw(witness,token,tail,descriptor)
        with self._maintenance_read(gate) as lane:
            self.partition(t.raw(),lane)
            _need(self.index.current()==committed)

    @staticmethod
    def order_after_cold(maximum,records,prospective=None):
        import math
        def valid(value):return type(value) in (int,float) and 0<value<=1e20 and math.isfinite(value)
        _need(maximum is None or valid(maximum))
        values=[r["created"] for r in records.values() if r["phase"] in ("parked","dispatching")]
        if prospective is not None:values.append(prospective)
        _need(all(valid(value) and (maximum is None or value>maximum) for value in values))

    def check_pending_order(self,records,prospective=None):
        _,root=self.read_root()
        # C roots persist latest-eight exact dispatched order. Pending may
        # precede retired records; scheduler includes their saturated count.
        runtime=root["runtime"]
        self.order_after_cold(None if hi._c_enabled(runtime) else runtime["cold_registry_max_created"],records,prospective)

    def check_capacity(self,lane,token,ctx):
        witness,root,pairs=self.verify_hot(lane)
        from resource_history_maintenance import check_new_admission
        check_new_admission(self,root)
        return self.index.check_insert_pair(witness,token,_record(lane,ctx),root["generation"],hot_pairs=pairs)

    def check_pending_capacity(self,lane,claims):
        from resource_history_maintenance import check_new_admission
        witness,root,pairs=self.verify_hot(lane)
        import resource_runtime as rt
        try:check_new_admission(self,root,count=len(claims))
        except rt.Deferred:
            self.transport.intake_stage("reserved-pressure")
            raise
        self.index.check_reservations(witness,pairs,[(c.token,_record(lane,c.context)) for c in claims])

    def check_telemetry_cutoff(self,cold,now):
        import math
        _need(type(now) in (int,float) and math.isfinite(now) and now>0)
        for row in cold.values():
            _need(datetime.fromisoformat(row["status"]["Done"]["end"]).timestamp()<now-14*86400)

    def reserve(self,lane,token,ctx):
        witness,root,pairs=self.verify_hot(lane)
        from resource_history_maintenance import check_new_admission
        check_new_admission(self,root)
        record=_record(lane,ctx)
        _need(self.index.lookup_token(token) is None)
        return self.index.insert_pair(witness,token,record,root["generation"],hot_pairs=pairs)

    def stashed_partition(self,raw,lane,token,ctx):
        """Verify the pending binding or bound HOT rows in one pinned read."""
        pin=self.transport._snapshot_metadata_pin()
        verified=self.verify_hot(lane,allow_pending=True)
        _,root,pairs=verified
        native=None
        if root["runtime"]["pending_token"] is not None:
            record=_record(lane,ctx)
            _need(root["runtime"]["pending_token"]==token
                  and [(t,r) for t,r in pairs if r["binding"] is None]==[(token,record)]
                  and self.index.resolve_alias(record["alias"],record["contract"]).record==record)
            ident=max(raw["tasks"],key=int);row=raw["tasks"][ident]
            native,words=self.transport.binding(ident,row)
            _need(native.token==token and words==self.transport.wire(token,ctx)
                  and row["status"]=={"Stashed":{"enqueue_at":None}})
        # Check the complete native complement and the same root again. The
        # proof is local to this read, never shared across release or enqueue.
        filtered,_,_,_=self._partition(raw,verified,native_pending=native)
        _need(self.transport._snapshot_metadata_pin()==pin)
        return native,filtered

    def finish_bind(self,prior,native,ctx,payload):
        """Fresh old sealed/bound proof before the one-way index publication."""
        from resource_payload import ManagedAttempt
        witness,root,pairs=prior;t=self.transport;lane=t.lane()
        record=_record(lane,ctx);binding=_record(lane,ctx,native)["binding"]
        _need(root["runtime"]["pending_token"]==native.token
              and [(token,r) for token,r in pairs if r["binding"] is None]==[(native.token,record)]
              and hi.runtime_projection(self.hot_pairs(lane))==hi.runtime_projection(
                  (token,{**r,"binding":binding} if token==native.token else r) for token,r in pairs)
              and lane.inspect(ManagedAttempt(native,ctx))==payload and self.index.current()==witness)
        raw=t.raw()
        self._partition(raw,prior,native_pending=native)
        _need(raw["tasks"][native.task_id]["status"]=={"Stashed":{"enqueue_at":None}})
        new=self.index.bind_pair(witness,native.token,record,binding,pairs)
        self.partition(t.raw(),t.lane())
        _need(self.index.current()==new)


def _sync_dir(path):
    with PrivateRecords(path)._directory() as fd:os.fsync(fd)


def _migration_raw(transport):
    # The old generic observer retains its parser. The new migration
    # authority requires a duplicate/nonfinite-free native capture to match
    # that old full-auth projection exactly, before issuing any cold proof.
    raw=_strict_json(transport.endpoint.call(["status","--json"]))
    _need(type(raw) is dict and type(raw.get("tasks")) is dict and type(raw.get("groups")) is dict)
    return raw


def initialize_fresh(t,gate,controller,revision,closed_sha,activation_base,verify_closed):
    """One-time empty installed manager bootstrap; never imports old history."""
    import resource_park as park
    from resource_package import private_file
    _need(hi._hex(revision,hi._REV) and hi._hex(closed_sha,hi._HEX64))
    lock=park.dispatch_lock_pin(gate,controller)
    def stable():
        _need(verify_closed() is True and park.dispatch_lock_pin(gate,controller)==lock
              and _migration_raw(t)["tasks"]=={} and not t.rt.lease_names()
              and not t.rt.exists_strict(park.REGISTRATION) and not park.journal_exists())
        t.rt.check_emergency();t.endpoint.verify();_need(park.read()=={})
    stable()
    root=t.endpoint.root/SHADOW
    anchor=t.rt.S/ANCHOR_ROOT
    required=t.rt.H/".local"/REQUIRED;marker=t.rt.S/MARKER
    _need(not any(_present(p) for p in (root,anchor,required,marker)))
    # Each directory is an exclusive creation beneath the already pinned
    # private manager; later mode HMAC binds its exact identity.
    parent_pins={p:hi._dir_pin(p.lstat()) for p in (root.parent,anchor.parent,required.parent)}
    created={};created_names=set()
    def parents():
        _need(all(p.resolve(strict=True)==p and hi._dir_pin(p.lstat())==pin
                  and stat.S_IMODE(p.lstat().st_mode)==0o700 for p,pin in {**parent_pins,**created}.items()))
        if root in created:_need(set(os.listdir(root))<=created_names|{"hot-registration-index.json"})
        stable()
    for p in (root,anchor):
        parents();p.mkdir(mode=0o700);created[p]=hi._dir_pin(p.lstat());_sync_dir(p.parent)
    for name in ("hot-envelopes","hot-diagnostics","hot-manager","hot-registry","archive","index","projection"):
        parents();p=root/name;p.mkdir(mode=0o700);created[p]=hi._dir_pin(p.lstat());created_names.add(name)
    _sync_dir(root);parents()
    t.history=root/"hot-envelopes";t.diagnostic_root=root/"hot-diagnostics";t.manager_root=root/"hot-manager"
    _write(root,"hot-registration-index.json",_json({}))
    lane=t.lane(initialize=True)
    current=lane._current();ref=KeyRef(current.key_id,current.version)
    generation={"key_ref":ref.record(),"key_proof":lane._commitment(ref,current.key)}
    history=RuntimeHistory(t,lane);epoch=secrets.token_hex(16)
    # Bind the mode to the final marker's immutable CLOSED commitment,
    # while the independent required proof binds the final ACTIVE bytes.
    t.endpoint.activation={**activation_base,"schema":3,"state":"PROTECTED_ACTIVE","mode":"fresh-private","closed_sha256":closed_sha}
    config=t.rt.CONFIG.identity_digest;policy=t.policy_digest();endpoint=t.endpoint.config_digest
    context=[history.index.scope,history.index.identity_ref,epoch,config,generation,policy,endpoint]
    runtime={"pair_count":0,"native_count":0,"cold":retained_descriptor({},context,history.keys["aggregate"]),
             "hot":hi.runtime_projection([]),"raw":raw_descriptor({},context,history.keys["aggregate"]),
             "policy":policy,"endpoint_config":endpoint,"pending_token":None,"raw_pending":None,"cold_registry_max_created":None,
             "retirement":None,"projection":{"latest":[],"days":[],"watermark":time.time(),"omitted_max":None},
             "removed_count":0,"aborted_count":0}
    inventory={}
    for name,value in (("native",{}),("registry",{}),("manager",[]),("lineage",generation)):
        digest=hmac.new(history.keys["mode"],b"history-fresh-inventory-v1\0"+name.encode()+b"\0"+hi._canonical(value),hashlib.sha256).hexdigest()
        inventory[name]={"digest":digest,"count":1 if name=="lineage" else 0}
    manifest={"schema":2,"kind":"fresh","source_schema":4,"source_version":"0.1.9","source_revision":revision,
        "deployment":t.endpoint.queue,"config_digest":config,"pairs":0,"projection_sha256":hi.projection_digest([]),
        "inventory":inventory,"generation":generation,"native_tail":None}
    parents()
    witness=history.index.initialize([],manifest,generation,None,epoch,runtime=runtime)
    _need(history.index.audit()==0 and history.index.current()==witness)
    witness2,body=history.index.runtime_root();_need(witness2==witness)
    mode=history._mode(body);raw_mode=hi._canonical({"data":mode,"tag":history._mode_tag(mode)})
    adoption={"epoch":witness.epoch,"manifest":body["manifest_sha256"],"marker_sha256":hi._sha(raw_mode)}
    activation={**t.endpoint.activation,"history":adoption}
    activation_raw=hi._canonical(activation)
    t.endpoint.activation=activation;t.endpoint.activation_raw=activation_raw
    required_data={**adoption,"kind":"fresh-private","activation_sha256":hi._sha(activation_raw)}
    parents();_write(required.parent,required.name,hi._canonical({"data":required_data,"tag":history._mode_tag(["adoption",required_data])}))
    parents();_write(marker.parent,marker.name,raw_mode)
    parents()
    _need(history.read_root()[0]==witness and history.verify_hot(t.lane())[2]==[] and history.index.audit()==0
          and not os.listdir(history.registry) and private_file(history.registration_index,4096,0o600)==_json({}))
    return activation_raw
