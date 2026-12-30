"""B3 runtime custody and exact retained-native complement.

The retained set is fixed by the authenticated migration. Ordinary runtime
has no archive/prune authority. All operations use the existing START gate;
no cached read scope crosses a write or a native mutation.
"""
import base64
import contextlib
import copy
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
from types import MappingProxyType, SimpleNamespace

# resource_payload authenticates the installed generation and its pinned
# dependencies before any direct cryptography import (also when this is
# the first module imported by the isolated compatible-upgrade child).
from resource_payload import ManagedLane, ManagedBinding, PrivateRecords, KeyRef, _json, _strict_json
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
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
    _need(type(schema) is int and schema in (1,2)
          and set(data)==(route.FIXED|({"history"} if schema==2 else set()))
          and data["state"] in ("PROTECTED_ACTIVE","CLOSED") and data["legacy_fenced"] is True
          and type(data["manager_home"]) is str and Path(data["manager_home"]).is_absolute()
          and hi._hex(data["generation"],hi._HEX32) and hi._hex(data["revision"],hi._REV)
          and all(hi._hex(data[k],hi._HEX64) for k in ("artifact_sha256","manager_config","activation_digest","legacy_digest"))
          and (data["quarantine_digest"] is None or hi._hex(data["quarantine_digest"],hi._HEX64)))
    if schema==2:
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
        found=_host_selection(root,t.rt.H)
        if found is not None and found[1]==t.rt.H:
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

    def hot_pairs(self, lane, *, migration=False):
        """Read only bounded HOT envelopes; old manager+generation checks remain."""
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
        witness,root=self.read_root();lane._current();pairs=self.hot_pairs(lane)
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
                witness,root,pairs=self.verify_hot(fresh)
                _need(witness==expected.root)
                matches=[(token,r) for token,r in pairs if r["alias"]==alias]
                records=park.read()
                rm=[(i,r) for i,r in records.items() if r.get("request_id")==alias]
                if not matches:
                    _need(not rm)
                    return hl.HotWitness(hl.HotState.ABSENT,authority,alias,contract,None,None)
                _need(len(matches)==1 and len(rm)==1)
                token,pair=matches[0];i,r=rm[0];binding=hl.Binding(**pair["binding"])
                _need(pair["contract"]==contract and i==binding.task_id and r["token"]==token
                      and r["request_hash"]==contract and r["task_created_at"]==binding.created_at)
                filtered,_,_,_=self.partition(t.raw(),fresh)
                row=filtered["tasks"][i];bound,payload=t._inspect_row(i,row,fresh)
                projected={**row,"command":shlex.join(t.virtual(token,bound.context,payload)),"path":os.fsdecode(payload.cwd)}
                fingerprint=fresh.fingerprint(projected)
                _need(bound.context.request_alias==alias and fresh.request_digest(bound.context)==contract
                      and bound.native==ManagedBinding(**binding.fields()) and r["fingerprint"]==fingerprint)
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

    def pending_binding(self,raw,lane,token,ctx):
        witness,root,pairs=self.verify_hot(lane,allow_pending=True)
        if root["runtime"]["pending_token"] is None:return None
        record=_record(lane,ctx)
        _need(root["runtime"]["pending_token"]==token
              and [(t,r) for t,r in pairs if r["binding"] is None]==[(token,record)]
              and self.index.resolve_alias(record["alias"],record["contract"]).record==record)
        ident=max(raw["tasks"],key=int);row=raw["tasks"][ident]
        native,words=self.transport.binding(ident,row)
        _need(native.token==token and words==self.transport.wire(token,ctx)
              and row["status"]=={"Stashed":{"enqueue_at":None}})
        self._partition(raw,(witness,root,pairs),native_pending=native)
        return native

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



def _sync_dir(path):
    with PrivateRecords(path)._directory() as fd:os.fsync(fd)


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
    manifest={"schema":2,"kind":"fresh","source_schema":4,"source_version":"0.1.6","source_revision":revision,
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
