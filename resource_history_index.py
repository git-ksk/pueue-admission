"""Phase A private index experiment; deliberately not a runtime dependency.

Callers must own the existing manager exclusion across each operation. This
module has no provider, native, registry, scheduler, or migration authority.
"""
import contextlib
import copy
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

ROOT_LIMIT = 64 * 1024
ANCHOR_LIMIT = 4096
INTENT_LIMIT = 8192
MANIFEST_LIMIT = 64 * 1024
SHARD_LIMIT = 2 * 1024 * 1024
SHARD_ENTRIES = 2048
BUCKETS = 256
HOT_LIMIT = 256
# Conservative absolute encoded terminal-record bound. Each HOT token in a
# C-enabled shard reserves this entire future record capacity before intake.
TERMINAL_RECORD_LIMIT = 4096
TERMINAL_FACT_LIMIT = 1536
PROJECTION_DAYS = 15
PROJECTION_DAY_ROWS = 1024
PROJECTION_DAY_BYTES = 512 * 1024
PROJECTION_RETENTION = 14 * 86400
MAX_SEQ = 2**63 - 1
ROOT = "root.json"
ANCHOR = "current-anchor.json"
INTENT = "history-index-intent.json"
RETIREMENT_PLAN = "history-retirement-plan.json"
RETIREMENT_PLAN_LIMIT = 32 * 1024
MANIFEST = "migration.json"
_HEX32 = re.compile("[0-9a-f]{32}", re.ASCII)
_HEX64 = re.compile("[0-9a-f]{64}", re.ASCII)
_REV = re.compile("[0-9a-f]{40}", re.ASCII)
_NATIVE_ID = re.compile("(?:0|[1-9][0-9]{0,19})", re.ASCII)
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})", re.ASCII)


class HistoryHeld(RuntimeError):
    """No trustworthy history answer; never infer absence or retry."""


def _need(condition):
    if not condition:
        raise HistoryHeld("history index unavailable; hold")


def _shape(value, fields):
    return type(value) is dict and set(value) == set(fields)


def _hex(value, pattern):
    return type(value) is str and pattern.fullmatch(value) is not None


def _integer(value, low=0, high=MAX_SEQ):
    return type(value) is int and low <= value <= high


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _parse(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            _need(key not in result)
            result[key] = value
        return result
    def nonfinite(_):
        raise HistoryHeld("history index unavailable; hold")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)
    _need(_canonical(value) == raw)
    return value


def _scope(value):
    _need(_shape(value, ("owner", "application", "deployment"))
          and type(value["owner"]) is int and value["owner"] == os.geteuid()
          and type(value["application"]) is str and value["application"] == "pueue-admission" and _hex(value["deployment"], _HEX32))


def _keyref(value):
    _need(_shape(value, ("key_id", "version")) and _hex(value["key_id"], _HEX32)
          and _integer(value["version"], 1, 2**31-1))


def _generation(value):
    _need(_shape(value, ("key_ref", "key_proof")) and _hex(value["key_proof"], _HEX64))
    _keyref(value["key_ref"])


def _stamp(value):
    _need(_hex(value, _STAMP) and datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset() is not None)


def _binding(value, token, deployment):
    _need(_shape(value, ("queue", "token", "task_id", "created_at", "config_digest"))
          and value["queue"] == deployment and value["token"] == token
          and _hex(value["task_id"], _NATIVE_ID) and _hex(value["config_digest"], _HEX64))
    _stamp(value["created_at"])


def _tail(value, deployment):
    if value is None:
        return
    _need(_shape(value, ("task_id", "created_at", "queue", "config_digest", "kind", "identity"))
          and value["queue"] == deployment and _hex(value["task_id"], _NATIVE_ID)
          and _hex(value["config_digest"], _HEX64) and value["kind"] in ("protected", "raw")
          and _hex(value["identity"], _HEX32 if value["kind"] == "protected" else _HEX64))
    _stamp(value["created_at"])


def _terminal(value, binding):
    _need(_shape(value, ("epoch", "task_id", "native_state", "wrapper_result", "wrapper_code",
                         "payload_state", "payload_exit_code", "cleanup_fence"))
          and value["epoch"] == "protected" and value["task_id"] == binding["task_id"]
          and value["native_state"] == "Done" and value["cleanup_fence"] == "NO_FENCE_OBSERVED")
    result, code = value["wrapper_result"], value["wrapper_code"]
    _need(result in ("Success", "Failed", "Killed", "Errored", "DependencyFailed", "FailedToSpawn")
          and ((_integer(code, -(2**31), 2**31-1) and code != 0) if result == "Failed" else code is None))
    state, payload = value["payload_state"], value["payload_exit_code"]
    if result in ("DependencyFailed", "FailedToSpawn"):
        # Known native non-start results cannot carry an observed payload
        # exit. Archive still requires independent no-execution evidence.
        _need(state == "UNKNOWN" and payload is None)
    else:
        _need(state == "EXIT_OBSERVED" and _integer(payload, -(2**31), 2**31-1))
    if result == "Success":
        _need(state == "EXIT_OBSERVED" and type(payload) is int and payload == 0)


def _archive(value, token, state):
    _need(_shape(value, ("kind", "ref", "manifest_sha256", "bytes", "proof_sha256"))
          and value["kind"] == ("terminal" if state == "ARCHIVED" else "abort") and value["ref"] == token
          and _hex(value["manifest_sha256"], _HEX64) and _integer(value["bytes"], 1)
          and _hex(value["proof_sha256"], _HEX64))


def _finite_time(value):
    return type(value) in (int,float) and 0 < value < 253402300800 and math.isfinite(value)


def _terminal_facts(value, binding, terminal, state):
    """Typed sanitized C fact, independent of payload/argv/native authority."""
    groups={"review":("cloud-review",),"unit":("unit",),"build":("heavy","build"),
            "heavy":("heavy",),"emulator":("heavy",),"simulator":("heavy",),
            "deploy":("heavy",),"parallel":("opportunistic",)}
    _need(_shape(value, ("schema", "proof_kind", "kind", "group", "telemetry"))
          and type(value["schema"]) is int and value["schema"] == 1
          and type(value["kind"]) is str and value["kind"] in groups and value["group"] in groups[value["kind"]])
    kind=value["proof_kind"];fact=value["telemetry"]
    if state=="ABORTED":
        _need(kind=="ABORTED" and terminal is None and fact is None)
    else:
        _need(state=="ARCHIVED" and kind in ("STARTED_EXIT", "VERIFIED_NO_START"))
        _terminal(terminal,binding)
        fields=("task_id","key","created","kind","repo_hash","command_hash",
                "enqueued","started","ended","result","exit_code","registry_created")
        if kind=="VERIFIED_NO_START":fields+=("reported_start",)
        _need(_shape(fact,fields)
              and fact["task_id"]==binding["task_id"]
              and fact["key"]==_sha((binding["task_id"]+"|"+binding["created_at"]).encode())
              and _finite_time(fact["created"]) and _finite_time(fact["ended"])
              and datetime.fromisoformat(binding["created_at"].replace("Z","+00:00")).timestamp()==fact["created"]
              and fact["kind"]==value["kind"]
              and all(_hex(fact[k],_HEX64) for k in ("repo_hash","command_hash"))
              and all(fact[k] is None or _finite_time(fact[k]) for k in ("enqueued","started","registry_created"))
              and fact["ended"]>=fact["created"])
        for prior,later in ((fact["created"],fact["enqueued"]),(fact["enqueued"],fact["started"]),
                            (fact["enqueued"],fact["ended"]),(fact["started"],fact["ended"])):
            _need(prior is None or later is None or prior<=later)
        wrapper=terminal["wrapper_result"]
        expected=wrapper if wrapper in ("Success","Failed","Killed","DependencyFailed") else "Other"
        _need(fact["result"]==expected and fact["exit_code"]==terminal["wrapper_code"]
              and (_integer(fact["exit_code"],-(2**31),2**31-1) if wrapper=="Failed" else fact["exit_code"] is None))
        if kind=="STARTED_EXIT":
            _need(terminal["payload_state"]=="EXIT_OBSERVED" and fact["enqueued"] is not None and fact["started"] is not None
                  and fact["started"]>=fact["created"])
        else:
            # Native Done always contains an artificial start on known
            # no-spawn outcomes. Preserve the exact reported timestamp for
            # old telemetry, distinguish it from any actual payload start.
            _need(wrapper in ("DependencyFailed","FailedToSpawn") and terminal["payload_state"]=="UNKNOWN"
                  and fact["started"] is None and _finite_time(fact["reported_start"])
                  and fact["created"]<=fact["reported_start"]<=fact["ended"]
                  and (fact["enqueued"] is None or fact["enqueued"]<=fact["reported_start"]))
    _need(len(_canonical(value))<=TERMINAL_FACT_LIMIT)


def _token_entry(value, token, scope, identity_ref):
    fields = ("alias", "contract", "key_ref", "key_proof", "state", "binding", "terminal", "archive")
    _need(type(value) is dict)
    if value.get("state") == "ARCHIVED":
        fields += ("native_presence", "native_row_proof", "projected_fingerprint", "manager_config", "policy")
    if "terminal_facts" in value:
        _need(value.get("state") in ("ARCHIVED","ABORTED"))
        fields += ("terminal_facts",)
    _need(_shape(value, fields)
          and _hex(token, _HEX32) and _hex(value["alias"], _HEX64) and _hex(value["contract"], _HEX64)
          and _hex(value["key_proof"], _HEX64) and value["state"] in ("HOT", "ARCHIVED", "ABORTED"))
    _keyref(value["key_ref"])
    _need(value["key_ref"]["key_id"] != identity_ref["key_id"])
    binding = value["binding"]
    if binding is not None:
        _binding(binding, token, scope["deployment"])
    if value["state"] == "HOT":
        _need(value["terminal"] is None and value["archive"] is None)
        return
    _need(binding is not None)
    _archive(value["archive"], token, value["state"])
    if value["state"] == "ARCHIVED":
        _need(type(value["native_presence"]) is str and value["native_presence"] in ("RETAINED", "REMOVED")
              and all(_hex(value[name], _HEX64) for name in ("native_row_proof", "projected_fingerprint", "manager_config", "policy")))
        _terminal(value["terminal"], binding)
    else:
        _need(value["terminal"] is None)
    if "terminal_facts" in value:
        _terminal_facts(value["terminal_facts"],binding,value["terminal"],value["state"])
        _need(len(_canonical(value))<=TERMINAL_RECORD_LIMIT)


def _alias_entry(value):
    _need(_shape(value, ("token", "contract")) and _hex(value["token"], _HEX32) and _hex(value["contract"], _HEX64))


def _typed_key(key):
    _need(type(key) is str and ":" in key)
    kind, value = key.split(":", 1)
    _need(kind in ("alias", "token") and _hex(value, _HEX64 if kind == "alias" else _HEX32))
    return kind, value, int(value[:2], 16)


def _descriptor(value):
    _need(_shape(value, ("digest", "count")) and _hex(value["digest"], _HEX64)
          and _integer(value["count"], 0, SHARD_ENTRIES))


def _inventory_entry(value):
    _need(_shape(value, ("digest", "count")) and _hex(value["digest"], _HEX64) and _integer(value["count"]))


def projection_digest(pairs):
    """Canonical synthetic migration projection; not an old-state proof."""
    return _sha(_canonical(sorted([[token, value] for token, value in pairs], key=lambda item: item[0])))


def runtime_projection(pairs):
    """Bound exact hot metadata; archive contents are never opened here."""
    pairs = list(pairs)
    _need(len(pairs) <= HOT_LIMIT and len({t for t, _ in pairs}) == len(pairs)
          and all(r["state"] == "HOT" for _, r in pairs))
    return {"count": len(pairs), "digest": projection_digest(pairs)}


_RUNTIME_BASE=("pair_count","native_count","cold","hot","policy","endpoint_config","pending_token","raw","raw_pending","cold_registry_max_created")
_RUNTIME_C=("retirement","projection","removed_count","aborted_count")


def _c_enabled(value):
    return type(value) is dict and set(value)==set(_RUNTIME_BASE+_RUNTIME_C)


def _projection(value):
    # Serialized C2 compact root. Real bucket custody remains a separate
    # gate-held proof, not implied by these bounded descriptors.
    _need(_shape(value,("latest","days","watermark","omitted_max")) and _finite_time(value["watermark"]))
    latest=value["latest"];days=value["days"];maximum=value["omitted_max"]
    _need(type(latest) is list and len(latest)<=8 and type(days) is list and len(days)<=PROJECTION_DAYS
          and (maximum is None or _finite_time(maximum) and maximum<value["watermark"]-PROJECTION_RETENTION))
    for v in latest:
        _need(type(v) is list and len(v)==2 and _finite_time(v[0]) and _integer(v[1],0,10**20-1))
    _need(latest==sorted(latest) and len({v[1] for v in latest})==len(latest))
    for d in days:
        _need(_shape(d,("day","count","size","digest","max_end")) and _integer(d["day"])
              and _integer(d["count"],1,PROJECTION_DAY_ROWS) and _integer(d["size"],1,PROJECTION_DAY_BYTES)
              and _hex(d["digest"],_HEX64) and _finite_time(d["max_end"])
              and int(d["max_end"]//86400)==d["day"]
              and value["watermark"]-PROJECTION_RETENTION<=d["max_end"]<=value["watermark"])
    _need([d["day"] for d in days]==sorted({d["day"] for d in days}))


def _projection_advance(old,new,fact):
    _projection(old);_projection(new)
    now=new["watermark"];cutoff=now-PROJECTION_RETENTION
    _need(now>=old["watermark"] and fact["ended"]<=now)
    latest=copy.deepcopy(old["latest"]);created=fact["registry_created"]
    if created is not None:
        ident=int(fact["task_id"]);_need(all(x[1]!=ident for x in latest))
        latest=sorted(latest+[[created,ident]])[-8:]
    _need(_canonical(new["latest"])==_canonical(latest))
    previous={d["day"]:d for d in old["days"] if d["max_end"]>=cutoff}
    omitted=[d["max_end"] for d in old["days"] if d["max_end"]<cutoff]
    if old["omitted_max"] is not None:omitted.append(old["omitted_max"])
    observed={d["day"]:d for d in new["days"]}
    if fact["ended"]<cutoff:
        omitted.append(fact["ended"])
        _need(_canonical(new["days"])==_canonical(list(previous.values())))
    else:
        day=int(fact["ended"]//86400);prior=previous.get(day);current=observed.get(day)
        _need(current is not None and current["count"]==(1 if prior is None else prior["count"]+1)
              and _canonical(current["max_end"])==_canonical(fact["ended"] if prior is None else max(prior["max_end"],fact["ended"]))
              and (prior is None or (current["digest"]!=prior["digest"] and current["size"]>prior["size"])))
        _need(_canonical([v for k,v in observed.items() if k!=day])==_canonical([v for k,v in previous.items() if k!=day]))
    _need(_canonical(new["omitted_max"])==_canonical(max(omitted) if omitted else None))


def _retirement_marker(value):
    if value is None:return
    _need(_shape(value,("schema","kind","phase","token","plan_sha256","prior_seq"))
          and type(value["schema"]) is int and value["schema"]==1
          and value["kind"] in ("archive","remove")
          and value["phase"] in ("prepared","archive_committed","verified")
          and (value["kind"]=="archive" or value["phase"]!="archive_committed")
          and _hex(value["token"],_HEX32) and _hex(value["plan_sha256"],_HEX64)
          and _integer(value["prior_seq"],0,MAX_SEQ-1))


def _runtime_fields(value):
    _need((_shape(value,_RUNTIME_BASE) or _c_enabled(value))
          and _integer(value["pair_count"]) and _integer(value["native_count"])
          and _hex(value["policy"], _HEX64) and _hex(value["endpoint_config"], _HEX64)
          and (value["pending_token"] is None or _hex(value["pending_token"], _HEX32))
          and (value["raw_pending"] is None or _hex(value["raw_pending"], _HEX32))
          and not (value["pending_token"] is not None and value["raw_pending"] is not None))
    maximum=value["cold_registry_max_created"]
    _need(maximum is None or (type(maximum) in (int,float) and 0<maximum<=1e20 and math.isfinite(maximum)))
    for name in ("hot", "cold", "raw"):
        _inventory_entry(value[name])
    if _c_enabled(value):
        _retirement_marker(value["retirement"]);_projection(value["projection"])
        _need(_integer(value["removed_count"]) and _integer(value["aborted_count"])
              and value["pair_count"]==value["hot"]["count"]+value["cold"]["count"]+value["removed_count"]+value["aborted_count"]
              and (value["retirement"] is None or (value["pending_token"] is None and value["raw_pending"] is None))
              and (maximum is None or value["cold"]["count"]+value["removed_count"]>0))
    else:
        _need(maximum is None or value["cold"]["count"]>0)
    _need(value["hot"]["count"] <= HOT_LIMIT
          and value["hot"]["count"] + value["cold"]["count"] <= value["pair_count"]
          and value["hot"]["count"] - int(value["pending_token"] is not None) + value["cold"]["count"]
              + value["raw"]["count"] == value["native_count"])


def _manifest(value, scope, generation, tail, pair_count, projection=None):
    fields=("schema","source_schema","source_version","source_revision","deployment","config_digest","pairs",
            "projection_sha256","inventory","generation","native_tail")
    fresh=type(value) is dict and type(value.get("schema")) is int and value["schema"]==2
    _need(_shape(value,fields+("kind",) if fresh else fields)
          and type(value["schema"]) is int and value["schema"]==(2 if fresh else 1)
          and (not fresh or value["kind"]=="fresh")
          and type(value["source_schema"]) is int and value["source_schema"]==4
          and value["source_version"]==("0.1.9" if fresh else "0.1.5") and _hex(value["source_revision"], _REV)
          and value["deployment"] == scope["deployment"] and _hex(value["config_digest"], _HEX64)
          and _integer(value["pairs"]) and value["pairs"] == pair_count and _hex(value["projection_sha256"], _HEX64)
          and _shape(value["inventory"], ("native", "registry", "manager", "lineage")))
    _generation(value["generation"]); _tail(value["native_tail"], scope["deployment"])
    _need(value["generation"] == generation and value["native_tail"] == tail)
    for witness in value["inventory"].values():
        _inventory_entry(witness)
    _need(value["inventory"]["manager"]["count"] == pair_count
          and (value["inventory"]["native"]["count"] == 0) == (tail is None)
          and value["inventory"]["lineage"]["count"] >= 1)
    if fresh:
        _need(pair_count==0 and tail is None and all(value["inventory"][k]["count"]==0 for k in ("native","registry","manager")))
    if projection is not None:
        _need(value["projection_sha256"] == projection)


@dataclass(frozen=True)
class RootWitness:
    epoch: str
    seq: int
    root_sha256: str


@dataclass(frozen=True)
class AliasResolution:
    state: str
    record: dict | None


def _pin(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _dir_pin(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode)


def _file_safe(st, limit):
    return (stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600 and 0 < st.st_size <= limit)


def _absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _read(fd, name, limit):
    before = os.stat(name, dir_fd=fd, follow_symlinks=False)
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(handle, "rb") as stream:
        opened = os.fstat(stream.fileno())
        _need(_file_safe(opened, limit) and _pin(before) == _pin(opened))
        data = stream.read(limit + 1)
        _need(len(data) == opened.st_size and _pin(os.fstat(stream.fileno())) == _pin(opened)
              and _pin(os.stat(name, dir_fd=fd, follow_symlinks=False)) == _pin(opened))
        return data, _pin(opened)


def _same_file(fd, name, pin):
    _need(_pin(os.stat(name, dir_fd=fd, follow_symlinks=False)) == pin)


def _publish_new(fd, name, raw):
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    with os.fdopen(handle, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        _need(stream.write(raw) == len(raw))
        stream.flush(); os.fsync(stream.fileno())
    os.fsync(fd)


def _replace(fd, name, raw, previous_pin):
    # No overwriting an unexpected file. Temp is durable before replacement.
    temp = ".pending-" + secrets.token_hex(16)
    _publish_new(fd, temp, raw)
    _same_file(fd, name, previous_pin)
    os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def _shard_name(bucket):
    return f"shard-{bucket:02x}.json"


class HistoryIndex:
    """Offline experiment; storage I/O never opens a cold archive or native client."""
    def __init__(self, index_root, anchor_root, scope, identity_ref, index_key, anchor_key):
        try:
            _scope(scope); _keyref(identity_ref)
            _need(type(index_key) is bytes and len(index_key) == 32 and type(anchor_key) is bytes
                  and len(anchor_key) == 32 and not hmac.compare_digest(index_key, anchor_key))
            self.index_root, self.anchor_root = Path(index_root), Path(anchor_root)
            self.scope, self.identity_ref = copy.deepcopy(scope), copy.deepcopy(identity_ref)
            self._index_key, self._anchor_key = index_key, anchor_key
        except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
            raise HistoryHeld("history index unavailable; hold") from None

    @contextlib.contextmanager
    def _dirs(self):
        try:
            i, a = self.index_root, self.anchor_root
            _need(i.is_absolute() and a.is_absolute() and i.resolve(strict=True) == i and a.resolve(strict=True) == a
                  and i != a and i not in a.parents and a not in i.parents)
            with contextlib.ExitStack() as stack:
                fds, pins = [], []
                for path in (i, a):
                    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK)
                    stack.callback(os.close, fd)
                    st = os.fstat(fd)
                    _need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and stat.S_IMODE(st.st_mode) == 0o700
                          and _dir_pin(st) == _dir_pin(path.lstat()))
                    fds.append(fd); pins.append(_dir_pin(st))
                _need(pins[0][:2] != pins[1][:2])
                yield tuple(fds)
                for path, fd, pin in zip((i, a), fds, pins):
                    _need(_dir_pin(os.fstat(fd)) == pin == _dir_pin(path.lstat()))
        except (OSError, ValueError, TypeError, KeyError, RuntimeError, OverflowError, AttributeError):
            raise HistoryHeld("history index unavailable; hold") from None

    def _tag(self, kind, epoch, data, anchor=False):
        key = self._anchor_key if anchor else self._index_key
        message = _canonical(["pueue-history-index-v1", kind, self.scope, self.identity_ref, epoch, data])
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def _encode(self, kind, epoch, data, limit, anchor=False):
        raw = _canonical({"data": data, "tag": self._tag(kind, epoch, data, anchor)})
        _need(0 < len(raw) <= limit)
        return raw

    def _decode(self, kind, epoch, raw, anchor=False):
        value = _parse(raw)
        _need(_shape(value, ("data", "tag")) and _hex(value["tag"], _HEX64)
              and hmac.compare_digest(value["tag"], self._tag(kind, epoch, value["data"], anchor)))
        return value["data"]

    def _root_schema(self, root):
        fields = ("schema", "scope", "identity_ref", "epoch", "seq", "manifest_sha256", "migration_pairs",
                  "config_digest", "generation", "native_tail", "shards")
        _need(type(root) is dict and type(root.get("schema")) is int and root["schema"] in (1, 2))
        runtime = root.get("runtime") if root["schema"] == 2 else None
        if root["schema"] == 2:
            fields += ("runtime",)
            _runtime_fields(runtime)
        _need(_shape(root, fields)
              and root["scope"] == self.scope and root["identity_ref"] == self.identity_ref
              and _hex(root["epoch"], _HEX32) and _integer(root["seq"])
              and _hex(root["manifest_sha256"], _HEX64) and _integer(root["migration_pairs"])
              and _hex(root["config_digest"], _HEX64) and type(root["shards"]) is list and len(root["shards"]) == BUCKETS)
        _scope(root["scope"]); _keyref(root["identity_ref"]); _generation(root["generation"])
        _need(root["generation"]["key_ref"]["key_id"] != self.identity_ref["key_id"])
        _tail(root["native_tail"], self.scope["deployment"])
        for descriptor in root["shards"]:
            _descriptor(descriptor)
        count = root["migration_pairs"] + root["seq"] if runtime is None else runtime["pair_count"]
        _need(sum(x["count"] for x in root["shards"]) == 2 * count)
        if runtime is not None:
            _need(root["migration_pairs"] <= count <= root["migration_pairs"] + root["seq"]
                  and (runtime["native_count"] == 0) == (root["native_tail"] is None))
            if _c_enabled(runtime) and runtime["retirement"] is not None:
                marker=runtime["retirement"]
                offset=1 if marker["phase"]=="prepared" else 2 if marker["phase"]=="archive_committed" or marker["kind"]=="remove" else 3
                _need(root["seq"]==marker["prior_seq"]+offset)

    def _anchor_value(self, root, raw):
        return {"schema": 1, "scope": self.scope, "epoch": root["epoch"], "seq": root["seq"], "root_sha256": _sha(raw)}

    def _load(self, fd, afd, *, allow_intent=False, allow_retirement=False):
        if not allow_intent:
            _need(_absent(afd, INTENT))
        if not allow_retirement:_need(_absent(afd,RETIREMENT_PLAN))
        raw_a, pin_a = _read(afd, ANCHOR, ANCHOR_LIMIT)
        maybe = _parse(raw_a)
        _need(_shape(maybe, ("data", "tag")) and type(maybe["data"]) is dict and _hex(maybe["data"].get("epoch"), _HEX32))
        epoch = maybe["data"]["epoch"]
        anchor = self._decode(ANCHOR, epoch, raw_a, True)
        _need(_shape(anchor, ("schema", "scope", "epoch", "seq", "root_sha256"))
              and type(anchor["schema"]) is int and anchor["schema"] == 1 and anchor["scope"] == self.scope
              and _integer(anchor["seq"]) and _hex(anchor["root_sha256"], _HEX64))
        _scope(anchor["scope"])
        raw, pin = _read(fd, ROOT, ROOT_LIMIT)
        root = self._decode(ROOT, epoch, raw)
        self._root_schema(root)
        runtime=root.get("runtime")
        if _c_enabled(runtime) and not allow_retirement:
            _need(runtime["retirement"] is None)
        _need(anchor == self._anchor_value(root, raw))
        _same_file(fd, ROOT, pin); _same_file(afd, ANCHOR, pin_a)
        if not allow_intent:
            _need(_absent(afd, INTENT))
        if not allow_retirement:_need(_absent(afd,RETIREMENT_PLAN))
        return root, (raw, pin), (raw_a, pin_a)

    def _witness(self, root, root_read):
        return RootWitness(root["epoch"], root["seq"], _sha(root_read[0]))

    def _recheck(self, fd, afd, snapshot, pins=(), *, allow_intent=False, allow_retirement=False, retirement_plan=None, retirement_absent=False):
        _need(self._load(fd, afd, allow_intent=allow_intent, allow_retirement=allow_retirement) == snapshot)
        if retirement_plan is not None:
            _need(allow_retirement and not retirement_absent and _read(afd,RETIREMENT_PLAN,RETIREMENT_PLAN_LIMIT)==retirement_plan)
        if retirement_absent:_need(allow_retirement and _absent(afd,RETIREMENT_PLAN))
        for bucket, pin in pins:
            _same_file(fd, _shard_name(bucket), pin)
        _same_file(fd, ROOT, snapshot[1][1]); _same_file(afd, ANCHOR, snapshot[2][1])
        if not allow_intent:
            _need(_absent(afd, INTENT))

    def _validate_shard(self, data, bucket, generation, *, c_enabled=False):
        _need(type(data) is dict and len(data) <= SHARD_ENTRIES)
        for key, value in data.items():
            kind, token, actual = _typed_key(key)
            _need(actual == bucket)
            if kind == "alias":
                _alias_entry(value)
            else:
                _token_entry(value, token, self.scope, self.identity_ref)
                _need(("terminal_facts" in value)==(c_enabled and value["state"]!="HOT"))
                self._check_generation(value, generation)

    def _terminal_reserve(self, size, data):
        # Reserve the maximum eventual terminal entry for EVERY HOT token in
        # this shard, not merely the newly inserted one. Reuse the verified
        # encoded byte length when reading or committing; no duplicate MAC.
        reserve=sum(TERMINAL_RECORD_LIMIT-len(_canonical(v))
                    for k,v in data.items() if k.startswith("token:") and v["state"]=="HOT")
        _need(reserve>=0 and all(len(_canonical(v))<=TERMINAL_RECORD_LIMIT for k,v in data.items() if k.startswith("token:"))
              and size+reserve<=SHARD_LIMIT)

    def _terminal_capacity(self, name, epoch, data):
        self._terminal_reserve(len(self._encode(name,epoch,data,SHARD_LIMIT)),data)

    def _shard(self, fd, root, bucket):
        name = _shard_name(bucket)
        raw, pin = _read(fd, name, SHARD_LIMIT)
        descriptor = root["shards"][bucket]
        _need(_sha(raw) == descriptor["digest"])
        values = self._decode(name, root["epoch"], raw)
        c_enabled=_c_enabled(root.get("runtime"))
        self._validate_shard(values, bucket, root["generation"], c_enabled=c_enabled)
        if c_enabled:self._terminal_reserve(len(raw),values)
        _need(len(values) == descriptor["count"])
        return values, pin

    @staticmethod
    def _check_generation(value, generation):
        ref, current = value["key_ref"], generation["key_ref"]
        _need(ref["version"] <= current["version"]
              and (ref["version"] != current["version"] or
                   (ref == current and value["key_proof"] == generation["key_proof"]))
              and (ref["version"] == current["version"] or ref["key_id"] != current["key_id"]))

    def _all_pairs(self, shards, generation, *, c_enabled=False):
        aliases, tokens, lineage, key_ids = {}, {}, {}, {}
        for bucket, data in enumerate(shards):
            self._validate_shard(data, bucket, generation, c_enabled=c_enabled)
            for key, value in data.items():
                kind, identity, _ = _typed_key(key)
                destination = aliases if kind == "alias" else tokens
                _need(identity not in destination); destination[identity] = value
        _need(len(aliases) == len(tokens))
        for token, value in tokens.items():
            _need(aliases.get(value["alias"]) == {"token": token, "contract": value["contract"]})
            ref = value["key_ref"]; version, key_id = ref["version"], ref["key_id"]
            _need(lineage.setdefault(version, (key_id, value["key_proof"])) == (key_id, value["key_proof"])
                  and key_ids.setdefault(key_id, version) == version)
        return list(tokens.items())

    def _validate_tail_projection(self, pairs, tail, native_count):
        # A models one strictly monotonic protected history epoch. An old
        # migration with authenticated historical ID reuse must establish an
        # explicit epoch-aware representation in B or HOLD, not erase it.
        # All past bound IDs are retained in the identity index, not just HOT.
        bound, hot, retained = {}, {}, 0
        for token, value in pairs:
            binding = value["binding"]
            if binding is None:
                continue
            ident = binding["task_id"]
            _need(ident not in bound and tail is not None and int(ident) <= int(tail["task_id"]))
            bound[ident] = (token, binding)
            if value["state"] == "HOT":
                hot[ident] = (token, binding)
            else:
                # Never classify the actual retained tail as archived or
                # aborted, even if a terminal receipt otherwise qualifies.
                _need(int(ident) < int(tail["task_id"]))
                if value["state"] == "ARCHIVED" and value["native_presence"] == "RETAINED":
                    retained += 1
        raw_tail_count = 1 if tail is not None and tail["kind"] == "raw" else 0
        _need(len(hot) + retained + raw_tail_count <= native_count)
        if tail is not None:
            actual = hot.get(tail["task_id"])
            if tail["kind"] == "protected":
                _need(actual is not None and actual[0] == tail["identity"]
                      and actual[1]["created_at"] == tail["created_at"] and actual[1]["queue"] == tail["queue"]
                      and actual[1]["config_digest"] == tail["config_digest"])
            else:
                _need(tail["task_id"] not in bound)

    def initialize(self, pairs, migration_manifest, generation, native_tail, epoch, *, runtime=None):
        """One-time empty offline namespace only; no recovery or native action."""
        with self._dirs() as (fd, afd):
            _need(not os.listdir(fd) and not os.listdir(afd) and _hex(epoch, _HEX32))
            _generation(generation); _tail(native_tail, self.scope["deployment"])
            _need(generation["key_ref"]["key_id"] != self.identity_ref["key_id"])
            shards = [{} for _ in range(BUCKETS)]
            for token, value in pairs:
                _token_entry(value, token, self.scope, self.identity_ref)
                self._check_generation(value, generation)
                for key, entry in (("alias:" + value["alias"], {"token": token, "contract": value["contract"]}),
                                   ("token:" + token, value)):
                    _, _, bucket = _typed_key(key)
                    _need(key not in shards[bucket])
                    shards[bucket][key] = copy.deepcopy(entry)
                    _need(len(shards[bucket]) <= SHARD_ENTRIES)
            pairs = self._all_pairs(shards, generation, c_enabled=_c_enabled(runtime))
            _manifest(migration_manifest, self.scope, generation, native_tail, len(pairs), projection_digest(pairs))
            self._validate_tail_projection(pairs, native_tail, migration_manifest["inventory"]["native"]["count"])
            raw_manifest = self._encode(MANIFEST, epoch, migration_manifest, MANIFEST_LIMIT)
            raw_shards = [self._encode(_shard_name(i), epoch, data, SHARD_LIMIT) for i, data in enumerate(shards)]
            root = {"schema": 1, "scope": self.scope, "identity_ref": self.identity_ref, "epoch": epoch, "seq": 0,
                    "manifest_sha256": _sha(raw_manifest), "migration_pairs": len(pairs),
                    "config_digest": migration_manifest["config_digest"], "generation": generation, "native_tail": native_tail,
                    "shards": [{"digest": _sha(raw), "count": len(data)} for raw, data in zip(raw_shards, shards)]}
            if migration_manifest["schema"]==2:
                _need(_c_enabled(runtime) and runtime["projection"]["latest"]==[] and runtime["projection"]["days"]==[]
                      and runtime["projection"]["omitted_max"] is None)
            if runtime is not None:
                runtime = copy.deepcopy(runtime)
                _runtime_fields(runtime)
                if _c_enabled(runtime):
                    _need(runtime["retirement"] is None
                          and runtime["removed_count"]==sum(r["state"]=="ARCHIVED" and r["native_presence"]=="REMOVED" for _,r in pairs)
                          and runtime["aborted_count"]==sum(r["state"]=="ABORTED" for _,r in pairs)
                          and all(r["state"]=="HOT" or "terminal_facts" in r for _,r in pairs))
                    for bucket,data in enumerate(shards):self._terminal_capacity(_shard_name(bucket),epoch,data)
                _need(runtime["pair_count"] == len(pairs)
                      and runtime["native_count"] == migration_manifest["inventory"]["native"]["count"]
                      and runtime["pending_token"] is None and runtime["raw_pending"] is None
                      and runtime["hot"] == runtime_projection((t, r) for t, r in pairs if r["state"] == "HOT")
                      and runtime["cold"]["count"] == sum(r["state"] == "ARCHIVED" and r["native_presence"] == "RETAINED" for _, r in pairs)
                      and all(r["binding"] is not None for _, r in pairs if r["state"] == "HOT"))
                root.update(schema=2, runtime=runtime)
            self._root_schema(root)
            raw_root = self._encode(ROOT, epoch, root, ROOT_LIMIT)
            raw_anchor = self._encode(ANCHOR, epoch, self._anchor_value(root, raw_root), ANCHOR_LIMIT, True)
            intent = self._encode(INTENT, epoch, {"operation": "initialize", "prior": None, "seq": 0,
                                                  "new_root_sha256": _sha(raw_root)}, INTENT_LIMIT, True)
            _publish_new(afd, INTENT, intent)
            marker, marker_pin = _read(afd, INTENT, INTENT_LIMIT); _need(marker == intent)
            _publish_new(fd, MANIFEST, raw_manifest)
            for i, raw in enumerate(raw_shards):
                _publish_new(fd, _shard_name(i), raw)
            _publish_new(fd, ROOT, raw_root)
            _publish_new(afd, ANCHOR, raw_anchor)
            snap = self._load(fd, afd, allow_intent=True)
            _need(snap[0] == root and snap[1][0] == raw_root and snap[2][0] == raw_anchor)
            # One-time complete audit before making initialization readable.
            self._audit(fd, afd, snap, allow_intent=True)
            self._retire_intent(afd, intent, marker_pin)
            return self._witness(root, snap[1])

    def _retire_intent(self, afd, raw, pin):
        _need(_read(afd, INTENT, INTENT_LIMIT) == (raw, pin))
        os.unlink(INTENT, dir_fd=afd)
        os.fsync(afd)

    def current(self):
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd)
            self._recheck(fd, afd, snap)
            return self._witness(snap[0], snap[1])

    def _lookup(self, fd, root, key, loaded):
        _, _, bucket = _typed_key(key)
        if bucket not in loaded:
            loaded[bucket] = self._shard(fd, root, bucket)
        return loaded[bucket][0].get(key)

    def _lookup_one(self, key):
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd); loaded = {}
            result = self._lookup(fd, snap[0], key, loaded)
            self._recheck(fd, afd, snap, [(b, v[1]) for b, v in loaded.items()])
            return copy.deepcopy(result)

    def lookup_alias(self, alias):
        _need(_hex(alias, _HEX64))
        return self._lookup_one("alias:" + alias)

    def lookup_token(self, token):
        _need(_hex(token, _HEX32))
        return self._lookup_one("token:" + token)

    @contextlib.contextmanager
    def _resolve_alias_scope(self, alias, contract, *, contract_for_record=None):
        """Hold exact selected shard pins until a combined read completes."""
        _need(_hex(alias, _HEX64) and _hex(contract, _HEX64))
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd); root = snap[0]; loaded = {}
            entry = self._lookup(fd, root, "alias:" + alias, loaded)
            if entry is None:
                result = AliasResolution("ABSENT", None)
            else:
                record = self._lookup(fd, root, "token:" + entry["token"], loaded)
                _need(record is not None and record["alias"] == alias and record["contract"] == entry["contract"])
                # B3 may derive the old contract using only the authenticated
                # historic key identity/commitment. Caller still must prove
                # exact complete context; no old key or payload is decrypted.
                actual = contract if contract_for_record is None else contract_for_record(copy.deepcopy(record))
                _need(_hex(actual,_HEX64) and actual == entry["contract"])
                result = AliasResolution(record["state"], copy.deepcopy(record))
            # Expose only the typed result and authenticated root witness;
            # never export mutable shard data or file descriptors. On normal
            # exit recheck initial root/anchor and every selected shard pin.
            yield result, self._witness(root, snap[1])
            self._recheck(fd, afd, snap, [(b, v[1]) for b, v in loaded.items()])

    def resolve_alias(self, alias, contract):
        with self._resolve_alias_scope(alias, contract) as (result, _):
            return result

    @contextlib.contextmanager
    def _resolve_token_scope(self, token):
        """Crosslinked protected token observation; no bare token authority."""
        _need(_hex(token, _HEX32))
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd); root = snap[0]; loaded = {}
            record = self._lookup(fd, root, "token:" + token, loaded)
            if record is None:
                result = AliasResolution("ABSENT", None)
            else:
                entry = self._lookup(fd, root, "alias:" + record["alias"], loaded)
                _need(entry == {"token": token, "contract": record["contract"]})
                result = AliasResolution(record["state"], copy.deepcopy(record))
            yield result, self._witness(root, snap[1])
            self._recheck(fd, afd, snap, [(b, v[1]) for b, v in loaded.items()])

    def _audit(self, fd, afd, snap, *, allow_intent=False, return_pairs=False):
        root = snap[0]; shards, pins = [], []
        expected = {ROOT, MANIFEST, *(_shard_name(bucket) for bucket in range(BUCKETS))}
        _need(set(os.listdir(fd)) == expected and set(os.listdir(afd)) == ({ANCHOR, INTENT} if allow_intent else {ANCHOR}))
        for bucket in range(BUCKETS):
            data, pin = self._shard(fd, root, bucket)
            shards.append(data); pins.append((bucket, pin))
        pairs = self._all_pairs(shards, root["generation"], c_enabled=_c_enabled(root.get("runtime")))
        raw, pin = _read(fd, MANIFEST, MANIFEST_LIMIT)
        _need(_sha(raw) == root["manifest_sha256"])
        manifest = self._decode(MANIFEST, root["epoch"], raw)
        # The initial projection is immutable. Later append-only sequence is
        # independently anchored; it cannot equal the original projection.
        _manifest(manifest, self.scope, manifest["generation"], manifest["native_tail"],
                  root["migration_pairs"], projection_digest(pairs) if root["seq"] == 0 else None)
        _need(manifest["config_digest"] == root["config_digest"])
        runtime = root.get("runtime")
        if runtime is None:
            _need(manifest["native_tail"] == root["native_tail"] and len(pairs) == root["migration_pairs"] + root["seq"])
            native_count = manifest["inventory"]["native"]["count"]
        else:
            hot = [(t, r) for t, r in pairs if r["state"] == "HOT"]
            pending = [t for t, r in hot if r["binding"] is None]
            if _c_enabled(runtime):
                _need(runtime["retirement"] is None
                      and runtime["removed_count"]==sum(r["state"]=="ARCHIVED" and r["native_presence"]=="REMOVED" for _,r in pairs)
                      and runtime["aborted_count"]==sum(r["state"]=="ABORTED" for _,r in pairs)
                      and all(r["state"]=="HOT" or "terminal_facts" in r for _,r in pairs))
            _need(len(pairs) == runtime["pair_count"] and runtime["hot"] == runtime_projection(hot)
                  and pending == ([] if runtime["pending_token"] is None else [runtime["pending_token"]])
                  and runtime["cold"]["count"] == sum(r["state"] == "ARCHIVED" and r["native_presence"] == "RETAINED" for _, r in pairs))
            initial_tail = manifest["native_tail"]
            _need(initial_tail is None or (root["native_tail"] is not None
                  and int(root["native_tail"]["task_id"]) >= int(initial_tail["task_id"])))
            native_count = runtime["native_count"]
        initial, current = manifest["generation"], root["generation"]
        # Phase A imports old lineage exactly once. It has no complete
        # bounded authorization for a new generation and never advances it.
        _need(initial == current)
        self._validate_tail_projection(pairs, root["native_tail"], native_count)
        _same_file(fd, MANIFEST, pin)
        self._recheck(fd, afd, snap, pins, allow_intent=allow_intent)
        _need(set(os.listdir(fd)) == expected and set(os.listdir(afd)) == ({ANCHOR, INTENT} if allow_intent else {ANCHOR}))
        return copy.deepcopy(pairs) if return_pairs else len(pairs)

    def audit_pairs(self):
        """Explicit offline migration parity pass; never used by intake."""
        with self._dirs() as (fd, afd):
            snap=self._load(fd,afd)
            return self._witness(snap[0],snap[1]),self._audit(fd,afd,snap,return_pairs=True)

    def audit(self):
        with self._dirs() as (fd, afd):
            return self._audit(fd, afd, self._load(fd, afd))

    def check_reservations(self,witness,hot_pairs,proposed):
        """Account for all unbound debits together, including shared shards."""
        with self._dirs() as (fd,afd):
            snap=self._load(fd,afd)
            root=snap[0]
            runtime=root["runtime"]
            _need(_c_enabled(runtime) and self._witness(root,snap[1])==witness
                  and runtime["hot"]==runtime_projection(hot_pairs)
                  and runtime["pending_token"] is None and runtime["raw_pending"] is None
                  and runtime["retirement"] is None and 0<len(proposed)<=HOT_LIMIT-len(hot_pairs)
                  and root["seq"]+2*len(proposed)<=MAX_SEQ)
            loaded={}
            for token,record in proposed:
                _token_entry(record,token,self.scope,self.identity_ref)
                self._check_generation(record,root["generation"])
                _need(record["state"]=="HOT" and record["binding"] is None)
                for key,value in (("alias:"+record["alias"],{"token":token,"contract":record["contract"]}),
                                  ("token:"+token,record)):
                    _need(self._lookup(fd,root,key,loaded) is None)
                    bucket=_typed_key(key)[2]
                    loaded[bucket][0][key]=value
            for bucket,(data,_) in loaded.items():
                _need(len(data)<=SHARD_ENTRIES)
                self._terminal_capacity(_shard_name(bucket),root["epoch"],data)
            self._recheck(fd,afd,snap,[(b,v[1]) for b,v in loaded.items()])

    def check_insert_pair(self, expected_root, token, record, generation, *, hot_pairs=None):
        """Pure prospective capacity/identity check; not admission permission."""
        return self._insert_pair(expected_root,token,record,generation,hot_pairs=hot_pairs,check_only=True)

    def insert_pair(self, expected_root, token, record, generation, *, hot_pairs=None):
        """Append only, with exact prior root and no replay."""
        return self._insert_pair(expected_root,token,record,generation,hot_pairs=hot_pairs)

    def _insert_pair(self, expected_root, token, record, generation, *, hot_pairs=None, check_only=False):
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd); root = snap[0]
            _need(type(expected_root) is RootWitness and self._witness(root, snap[1]) == expected_root
                  and _hex(expected_root.epoch, _HEX32) and _integer(expected_root.seq)
                  and _hex(expected_root.root_sha256, _HEX64) and root["seq"] < MAX_SEQ)
            record, generation = copy.deepcopy(record), copy.deepcopy(generation)
            _token_entry(record, token, self.scope, self.identity_ref); _generation(generation)
            _need(record["state"] == "HOT" and record["binding"] is None and record["key_ref"] == generation["key_ref"]
                  and record["key_proof"] == generation["key_proof"])
            # A target shard cannot prove that a purported new key ID has
            # never appeared in unrelated historical lineage. Phase A is
            # append-only within the exact initialized generation.
            _need(root["generation"] == generation)
            loaded = {}
            for key in ("alias:" + record["alias"], "token:" + token):
                _need(self._lookup(fd, root, key, loaded) is None)
            records = {"alias:" + record["alias"]: {"token": token, "contract": record["contract"]}, "token:" + token: record}
            new_root = copy.deepcopy(root); new_root["seq"] += 1
            runtime = root.get("runtime")
            if runtime is not None:
                _need(hot_pairs is not None and root["seq"] < MAX_SEQ-1)
                hot_pairs = list(hot_pairs)
                _need(runtime["pending_token"] is None and runtime["raw_pending"] is None
                      and runtime_projection(hot_pairs) == runtime["hot"]
                      and all(r["binding"] is not None for _, r in hot_pairs))
                new_root["runtime"].update(pair_count=runtime["pair_count"]+1,
                    hot=runtime_projection(hot_pairs + [(token, record)]), pending_token=token)
            else:
                _need(hot_pairs is None)
            # Reserve enough byte capacity for the later one-way binding,
            # before committing a pending reservation or calling native add.
            for key, entry in records.items():
                _, _, bucket = _typed_key(key)
                data, _ = loaded[bucket]
                data[key] = copy.deepcopy(entry)
                _need(len(data) <= SHARD_ENTRIES)
            if runtime is not None:
                bucket = int(token[:2], 16)
                hypothetical = copy.deepcopy(loaded[bucket][0])
                hypothetical["token:" + token]["binding"] = {
                    "queue": self.scope["deployment"], "token": token,
                    "task_id": "9"*20, "created_at": "9999-12-31T23:59:59.999999999+23:59",
                    "config_digest": runtime["endpoint_config"]}
                self._encode(_shard_name(bucket), root["epoch"], hypothetical, SHARD_LIMIT)
                if _c_enabled(runtime):
                    for changed_bucket,(data,_) in loaded.items():
                        self._terminal_capacity(_shard_name(changed_bucket),root["epoch"],data)
            return self._commit_changes(fd, afd, snap, new_root, loaded, "insert_pair",check_only=check_only)

    def bind_pair(self, expected_root, token, record, binding, hot_pairs):
        """Exactly one HOT reservation becomes bound; never replace/replay."""
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd); root = snap[0]; runtime = root.get("runtime")
            _need(runtime is not None and type(expected_root) is RootWitness
                  and self._witness(root, snap[1]) == expected_root and root["seq"] < MAX_SEQ
                  and _hex(expected_root.epoch, _HEX32) and _integer(expected_root.seq)
                  and _hex(expected_root.root_sha256, _HEX64) and hot_pairs is not None
                  and runtime["pending_token"] == token)
            record, binding, hot_pairs = copy.deepcopy(record), copy.deepcopy(binding), copy.deepcopy(list(hot_pairs))
            _token_entry(record, token, self.scope, self.identity_ref); _binding(binding, token, self.scope["deployment"])
            _need(record["state"] == "HOT" and record["binding"] is None
                  and binding["config_digest"] == runtime["endpoint_config"]
                  and runtime_projection(hot_pairs) == runtime["hot"]
                  and [(t, r) for t, r in hot_pairs if r["binding"] is None] == [(token, record)]
                  and (root["native_tail"] is None or int(binding["task_id"]) > int(root["native_tail"]["task_id"])))
            loaded = {}
            _need(self._lookup(fd, root, "alias:" + record["alias"], loaded)
                  == {"token": token, "contract": record["contract"]}
                  and self._lookup(fd, root, "token:" + token, loaded) == record)
            bound = {**record, "binding": binding}
            _token_entry(bound, token, self.scope, self.identity_ref)
            bucket = int(token[:2], 16); loaded[bucket][0]["token:" + token] = bound
            if _c_enabled(runtime):self._terminal_capacity(_shard_name(bucket),root["epoch"],loaded[bucket][0])
            new_root = copy.deepcopy(root); new_root["seq"] += 1
            new_root["native_tail"] = {**{k: binding[k] for k in ("task_id", "created_at", "queue", "config_digest")},
                                       "kind": "protected", "identity": token}
            new_root["runtime"].update(native_count=runtime["native_count"]+1, pending_token=None,
                hot=runtime_projection((t, bound if t == token else r) for t, r in hot_pairs))
            # Alias stays immutable; its selected shard is still pinned and
            # rechecked, even when no replacement is necessary.
            return self._commit_changes(fd, afd, snap, new_root, loaded, "bind_pair", change_buckets={bucket})

    def begin_raw(self, expected_root, token):
        """Existing fixed maintenance reservation only; no alias invented."""
        with self._dirs() as (fd,afd):
            snap=self._load(fd,afd);root=snap[0];runtime=root.get("runtime")
            _need(runtime is not None and type(expected_root) is RootWitness and _integer(expected_root.seq)
                  and self._witness(root,snap[1])==expected_root and root["seq"]<MAX_SEQ-1
                  and _hex(token,_HEX32) and runtime["pending_token"] is None and runtime["raw_pending"] is None)
            loaded={}
            _need(self._lookup(fd,root,"token:"+token,loaded) is None)
            new=copy.deepcopy(root);new["seq"]+=1;new["runtime"]["raw_pending"]=token
            return self._commit_changes(fd,afd,snap,new,loaded,"begin_raw",change_buckets=set())

    def finish_raw(self, expected_root, token, tail, raw_descriptor):
        with self._dirs() as (fd,afd):
            snap=self._load(fd,afd);root=snap[0];runtime=root.get("runtime")
            _need(runtime is not None and type(expected_root) is RootWitness and _integer(expected_root.seq)
                  and self._witness(root,snap[1])==expected_root and root["seq"]<MAX_SEQ
                  and _hex(token,_HEX32) and runtime["raw_pending"]==token)
            _tail(tail,self.scope["deployment"]);_inventory_entry(raw_descriptor)
            _need(tail is not None and tail["kind"]=="raw" and tail["config_digest"]==runtime["endpoint_config"]
                  and (root["native_tail"] is None or int(tail["task_id"])>int(root["native_tail"]["task_id"]))
                  and raw_descriptor["count"]==runtime["raw"]["count"]+1)
            new=copy.deepcopy(root);new["seq"]+=1;new["native_tail"]=copy.deepcopy(tail)
            new["runtime"].update(raw_pending=None,raw=copy.deepcopy(raw_descriptor),native_count=runtime["native_count"]+1)
            return self._commit_changes(fd,afd,snap,new,{},"finish_raw")

    def _retirement_pair(self, fd, root, token, loaded):
        record=self._lookup(fd,root,"token:"+token,loaded)
        _need(record is not None and self._lookup(fd,root,"alias:"+record["alias"],loaded)
              =={"token":token,"contract":record["contract"]})
        return record

    def _validate_retirement(self, plan):
        _need(_shape(plan,("schema","kind","prior","prior_runtime","tail","token","old_record","new_record",
                           "hot_after","cold_after","projection_after","source_before","source_after"))
              and type(plan["schema"]) is int and plan["schema"]==1
              and plan["kind"] in ("archive","remove") and _hex(plan["token"],_HEX32)
              and all(_hex(plan[k],_HEX64) for k in ("source_before","source_after")))
        prior=plan["prior"];runtime=plan["prior_runtime"];token=plan["token"]
        _need(_shape(prior,("epoch","seq","root_sha256")) and _hex(prior["epoch"],_HEX32)
              and _integer(prior["seq"],0,MAX_SEQ-4) and _hex(prior["root_sha256"],_HEX64))
        _runtime_fields(runtime)
        _need(_c_enabled(runtime) and runtime["retirement"] is None and runtime["pending_token"] is None
              and runtime["raw_pending"] is None)
        old,new=plan["old_record"],plan["new_record"]
        _token_entry(old,token,self.scope,self.identity_ref);_token_entry(new,token,self.scope,self.identity_ref)
        _tail(plan["tail"],self.scope["deployment"])
        _need(old["binding"] is not None and plan["tail"] is not None
              and int(old["binding"]["task_id"])<int(plan["tail"]["task_id"])
              and old["binding"]["config_digest"]==runtime["endpoint_config"]
              and new["policy"]==runtime["policy"]
              and all(_canonical(old[k])==_canonical(new[k]) for k in ("alias","contract","key_ref","key_proof","binding")))
        _inventory_entry(plan["hot_after"]);_inventory_entry(plan["cold_after"]);_projection(plan["projection_after"])
        _need(plan["cold_after"]["digest"]!=runtime["cold"]["digest"])
        if plan["kind"]=="archive":
            _need(old["state"]=="HOT" and new["state"]=="ARCHIVED" and new["native_presence"]=="RETAINED"
                  and "terminal_facts" in new and new["policy"]==runtime["policy"]
                  and plan["hot_after"]["count"]==runtime["hot"]["count"]-1
                  and plan["cold_after"]["count"]==runtime["cold"]["count"]+1
                  and plan["hot_after"]["digest"]!=runtime["hot"]["digest"])
            _projection_advance(runtime["projection"],plan["projection_after"],new["terminal_facts"]["telemetry"])
        else:
            _need(old["state"]=="ARCHIVED" and old["native_presence"]=="RETAINED"
                  and _canonical(new)==_canonical({**old,"native_presence":"REMOVED"}) and "terminal_facts" in old
                  and _canonical(plan["hot_after"])==_canonical(runtime["hot"])
                  and _canonical(plan["projection_after"])==_canonical(runtime["projection"])
                  and plan["cold_after"]["count"]==runtime["cold"]["count"]-1)
        _need(len(_canonical(plan))<=RETIREMENT_PLAN_LIMIT-1024)

    @staticmethod
    def _retirement_runtime(plan, applied):
        value=copy.deepcopy(plan["prior_runtime"])
        if applied:
            value["cold"]=copy.deepcopy(plan["cold_after"])
            if plan["kind"]=="archive":
                value["hot"]=copy.deepcopy(plan["hot_after"]);value["projection"]=copy.deepcopy(plan["projection_after"])
                created=plan["new_record"]["terminal_facts"]["telemetry"]["registry_created"]
                if created is not None:
                    old=value["cold_registry_max_created"]
                    value["cold_registry_max_created"]=created if old is None else max(old,created)
            else:
                value["native_count"]-=1;value["removed_count"]+=1
        _runtime_fields(value)
        return value

    @staticmethod
    def _retirement_mark(plan, phase):
        return {"schema":1,"kind":plan["kind"],"phase":phase,"token":plan["token"],
                "plan_sha256":_sha(_canonical(plan)),"prior_seq":plan["prior"]["seq"]}

    def _retirement_hot(self, plan, pairs, applied=False):
        runtime=self._retirement_runtime(plan,applied)
        pairs=list(pairs)
        _need(runtime_projection(pairs)==runtime["hot"])
        records=[r for token,r in pairs if token==plan["token"]]
        if plan["kind"]=="archive" and not applied:
            _need(_canonical(records)==_canonical([plan["old_record"]]))
            _need(runtime_projection((t,r) for t,r in pairs if t!=plan["token"])==plan["hot_after"])
        else:_need(not records)

    def plan_retirement(self, expected_root, token, new_record, hot_pairs, cold_after,
                        projection_after, source_before, source_after):
        """Pure bounded plan. External native/custody/eligibility truth is a
        separate existing-Gate runtime proof, not supplied by this index."""
        with self._dirs() as (fd,afd):
            snap=self._load(fd,afd);root=snap[0];runtime=root.get("runtime")
            _need(_c_enabled(runtime) and type(expected_root) is RootWitness
                  and self._witness(root,snap[1])==expected_root)
            loaded={};old=self._retirement_pair(fd,root,token,loaded)
            kind="archive" if old["state"]=="HOT" else "remove"
            pairs=list(hot_pairs)
            hot_after=runtime_projection((t,r) for t,r in pairs if t!=token) if kind=="archive" else runtime_projection(pairs)
            plan={"schema":1,"kind":kind,"prior":{"epoch":expected_root.epoch,"seq":expected_root.seq,
                  "root_sha256":expected_root.root_sha256},"prior_runtime":copy.deepcopy(runtime),
                  "tail":copy.deepcopy(root["native_tail"]),"token":token,"old_record":copy.deepcopy(old),
                  "new_record":copy.deepcopy(new_record),"hot_after":hot_after,"cold_after":copy.deepcopy(cold_after),
                  "projection_after":copy.deepcopy(projection_after),"source_before":source_before,"source_after":source_after}
            self._validate_retirement(plan);_need(plan["new_record"]["manager_config"]==root["config_digest"])
            self._retirement_hot(plan,pairs)
            self._retirement_preflight(root,plan,loaded)
            self._recheck(fd,afd,snap,[(b,v[1]) for b,v in loaded.items()])
            return copy.deepcopy(plan)

    def _retirement_preflight(self, root, plan, loaded):
        token=plan["token"];bucket=int(token[:2],16)
        values=copy.deepcopy(loaded[bucket][0]);values["token:"+token]=plan["new_record"]
        self._validate_shard(values,bucket,root["generation"],c_enabled=True)
        self._terminal_capacity(_shard_name(bucket),root["epoch"],values)
        # Both prepared and applied root sizes are checked BEFORE any plan
        # file is published, including their exact bounded C2 projection.
        phases=(("prepared",False,1),("archive_committed",True,2),("verified",True,3),(None,True,4)) if plan["kind"]=="archive" else (("prepared",False,1),("verified",True,2),(None,True,3))
        for phase,applied,offset in phases:
            candidate=copy.deepcopy(root);candidate["seq"]=plan["prior"]["seq"]+offset
            candidate["runtime"]=self._retirement_runtime(plan,applied)
            if phase is not None:candidate["runtime"]["retirement"]=self._retirement_mark(plan,phase)
            self._root_schema(candidate);self._encode(ROOT,root["epoch"],candidate,ROOT_LIMIT)
        self._encode(RETIREMENT_PLAN,root["epoch"],plan,RETIREMENT_PLAN_LIMIT,True)

    def begin_retirement(self, expected_root, plan, hot_pairs):
        """Durable denial fence only. No archive or native operation here."""
        with self._dirs() as (fd,afd):
            snap=self._load(fd,afd);root=snap[0]
            _need(type(expected_root) is RootWitness and self._witness(root,snap[1])==expected_root)
            plan=copy.deepcopy(plan);self._validate_retirement(plan)
            _need(plan["prior"]=={"epoch":expected_root.epoch,"seq":expected_root.seq,"root_sha256":expected_root.root_sha256}
                  and _canonical(plan["prior_runtime"])==_canonical(root.get("runtime")) and _canonical(plan["tail"])==_canonical(root["native_tail"])
                  and plan["new_record"]["manager_config"]==root["config_digest"])
            loaded={};_need(_canonical(self._retirement_pair(fd,root,plan["token"],loaded))==_canonical(plan["old_record"]))
            self._retirement_hot(plan,hot_pairs);self._retirement_preflight(root,plan,loaded)
            self._recheck(fd,afd,snap,[(b,v[1]) for b,v in loaded.items()])
            raw=self._encode(RETIREMENT_PLAN,root["epoch"],plan,RETIREMENT_PLAN_LIMIT,True)
            _publish_new(afd,RETIREMENT_PLAN,raw)
            journal=_read(afd,RETIREMENT_PLAN,RETIREMENT_PLAN_LIMIT);_need(journal[0]==raw)
            new=copy.deepcopy(root);new["seq"]+=1;new["runtime"]["retirement"]=self._retirement_mark(plan,"prepared")
            return self._commit_changes(fd,afd,snap,new,loaded,"begin_retirement",change_buckets=set(),retirement_plan=journal)

    def _retirement_context(self,fd,afd,expected_root,plan_sha,kind,phase):
        snap=self._load(fd,afd,allow_retirement=True);root=snap[0];runtime=root.get("runtime")
        _need(_c_enabled(runtime) and type(expected_root) is RootWitness and self._witness(root,snap[1])==expected_root
              and _hex(plan_sha,_HEX64))
        journal=_read(afd,RETIREMENT_PLAN,RETIREMENT_PLAN_LIMIT);plan=self._decode(RETIREMENT_PLAN,root["epoch"],journal[0],True)
        self._validate_retirement(plan)
        _need(plan["kind"]==kind and plan["prior"]["epoch"]==root["epoch"] and _canonical(plan["tail"])==_canonical(root["native_tail"])
              and plan["new_record"]["manager_config"]==root["config_digest"]
              and _sha(_canonical(plan))==plan_sha and runtime["retirement"]==self._retirement_mark(plan,phase))
        applied=phase in ("archive_committed","verified");expected=self._retirement_runtime(plan,applied)
        _need(_canonical({**runtime,"retirement":None})==_canonical(expected))
        loaded={};record=self._retirement_pair(fd,root,plan["token"],loaded)
        _need(_canonical(record)==_canonical(plan["new_record"] if applied else plan["old_record"]))
        self._recheck(fd,afd,snap,[(b,v[1]) for b,v in loaded.items()],allow_retirement=True,retirement_plan=journal)
        return snap,plan,journal,loaded

    @contextlib.contextmanager
    def _retirement_read_scope(self, expected_plan, phase):
        """Operation-local PENDING observation, never an ordinary read.

        Requires the complete exact authenticated plan, expected phase and
        root sequence; a plan-only/old journal or partial commit cannot
        authorize this read. The actual runtime must independently keep
        the existing host/START/controller/worker locks throughout.
        """
        self._validate_retirement(expected_plan)
        kind=expected_plan["kind"]
        offsets={"archive":{"prepared":1,"archive_committed":2,"verified":3},
                 "remove":{"prepared":1,"verified":2}}
        _need(phase in offsets[kind])
        sha=_sha(_canonical(expected_plan))
        with self._dirs() as (fd,afd):
            initial=self._load(fd,afd,allow_retirement=True)
            expected=self._witness(initial[0],initial[1])
            _need(expected.epoch==expected_plan["prior"]["epoch"]
                  and expected.seq==expected_plan["prior"]["seq"]+offsets[kind][phase])
            snap,plan,journal,loaded=self._retirement_context(fd,afd,expected,sha,kind,phase)
            _need(snap==initial and _canonical(plan)==_canonical(expected_plan))
            pins=[(bucket,value[1]) for bucket,value in loaded.items()]
            def recheck():
                self._recheck(fd,afd,snap,pins,allow_retirement=True,retirement_plan=journal)
                return True
            yield expected,copy.deepcopy(snap[0]),recheck
            recheck()

    @staticmethod
    def _retirement_proof(plan,verify,stage):
        # Trusted runtime callback must perform fresh read-only native,
        # encrypted archive/bucket, registry/custody/peer checks under the
        # existing Gate. Index has no native or payload authority of its own.
        _need(callable(verify))
        source=plan["source_before"] if stage=="archive_durable" else plan["source_after"]
        expected={"plan_sha256":_sha(_canonical(plan)),"stage":stage,"archive":plan["new_record"]["archive"],
                  "projection":plan["projection_after"],"source_proof":source}
        actual=verify(copy.deepcopy(plan),stage)
        _need(type(actual) is dict and _canonical(actual)==_canonical(expected))

    def commit_archive(self, expected_root, plan_sha, hot_pairs, verify):
        """Only after independently verified durable archive/bucket. Original
        HOT artifacts are not retired here; the authenticated fence persists."""
        with self._dirs() as (fd,afd):
            snap,plan,journal,loaded=self._retirement_context(fd,afd,expected_root,plan_sha,"archive","prepared")
            self._retirement_hot(plan,hot_pairs)
            self._retirement_proof(plan,verify,"archive_durable")
            token=plan["token"];bucket=int(token[:2],16)
            loaded[bucket][0]["token:"+token]=copy.deepcopy(plan["new_record"])
            new=copy.deepcopy(snap[0]);new["seq"]+=1;new["runtime"]=self._retirement_runtime(plan,True)
            new["runtime"]["retirement"]=self._retirement_mark(plan,"archive_committed")
            return self._commit_changes(fd,afd,snap,new,loaded,"commit_archive",change_buckets={bucket},retirement_plan=journal)

    def _finish_retirement(self,expected_root,plan_sha,hot_pairs,verify,kind):
        with self._dirs() as (fd,afd):
            phase="archive_committed" if kind=="archive" else "prepared"
            stage="archive_retired" if kind=="archive" else "native_removed"
            snap,plan,journal,loaded=self._retirement_context(fd,afd,expected_root,plan_sha,kind,phase)
            self._retirement_hot(plan,hot_pairs,applied=kind=="archive")
            self._retirement_proof(plan,verify,stage)
            token=plan["token"];bucket=int(token[:2],16)
            if kind=="remove":loaded[bucket][0]["token:"+token]=copy.deepcopy(plan["new_record"])
            new=copy.deepcopy(snap[0]);new["seq"]+=1;new["runtime"]=self._retirement_runtime(plan,True)
            new["runtime"]["retirement"]=self._retirement_mark(plan,"verified")
            result=self._commit_changes(fd,afd,snap,new,loaded,"verify_"+kind,
                change_buckets={bucket} if kind=="remove" else set(),retirement_plan=journal)
            # Keep the authenticated root marker until exact final proof and
            # durable plan retirement. An unlink/fsync failure still denies
            # ordinary reads even if the plan file itself became absent.
            final=self._load(fd,afd,allow_retirement=True);pins={}
            _need(self._witness(final[0],final[1])==result
                  and _canonical(self._retirement_pair(fd,final[0],token,pins))==_canonical(plan["new_record"]))
            self._retirement_proof(plan,verify,stage)
            self._recheck(fd,afd,final,[(b,v[1]) for b,v in pins.items()],allow_retirement=True,retirement_plan=journal)
            _need(_read(afd,RETIREMENT_PLAN,RETIREMENT_PLAN_LIMIT)==journal)
            os.unlink(RETIREMENT_PLAN,dir_fd=afd);os.fsync(afd)
            clear=copy.deepcopy(final[0]);clear["seq"]+=1;clear["runtime"]["retirement"]=None
            return self._commit_changes(fd,afd,final,clear,pins,"finish_"+kind,
                change_buckets=set(),retirement_absent=True)

    def finish_archive(self,expected_root,plan_sha,hot_pairs,verify):
        return self._finish_retirement(expected_root,plan_sha,hot_pairs,verify,"archive")

    def finish_remove(self,expected_root,plan_sha,hot_pairs,verify):
        """C4 must independently prove native absence and persisted peer
        equality after the single authorized remove; this never removes it."""
        return self._finish_retirement(expected_root,plan_sha,hot_pairs,verify,"remove")

    def runtime_root(self):
        """Authenticated bounded descriptor, no shard access."""
        with self._dirs() as (fd, afd):
            snap = self._load(fd, afd)
            _need(snap[0]["schema"] == 2)
            self._recheck(fd, afd, snap)
            return self._witness(snap[0], snap[1]), copy.deepcopy(snap[0])

    def _commit_changes(self, fd, afd, snap, new_root, loaded, operation, *, change_buckets=None,check_only=False,retirement_plan=None,retirement_absent=False):
        root = snap[0]; generation = root["generation"]; changed = {}
        for bucket, (data, pin) in sorted(loaded.items()):
            if change_buckets is not None and bucket not in change_buckets:
                continue
            c_enabled=_c_enabled(new_root.get("runtime"))
            self._validate_shard(data, bucket, generation, c_enabled=c_enabled)
            raw = self._encode(_shard_name(bucket), root["epoch"], data, SHARD_LIMIT)
            if c_enabled:self._terminal_reserve(len(raw),data)
            descriptor = {"digest": _sha(raw), "count": len(data)}
            new_root["shards"][bucket] = descriptor
            changed[bucket] = (raw, pin, descriptor)
        self._root_schema(new_root)
        raw_root = self._encode(ROOT, root["epoch"], new_root, ROOT_LIMIT)
        raw_anchor = self._encode(ANCHOR, root["epoch"], self._anchor_value(new_root, raw_root), ANCHOR_LIMIT, True)
        intent_data = {"operation": operation, "prior": {"seq": root["seq"], "root_sha256": _sha(snap[1][0])},
                       "seq": new_root["seq"], "new_root_sha256": _sha(raw_root),
                       "shards": [{"bucket": bucket, "prior": root["shards"][bucket], "new": value[2]}
                                  for bucket, value in sorted(changed.items())]}
        intent = self._encode(INTENT, root["epoch"], intent_data, INTENT_LIMIT, True)
        self._recheck(fd, afd, snap, [(b, v[1]) for b, v in loaded.items()],allow_retirement=retirement_plan is not None or retirement_absent,retirement_plan=retirement_plan,retirement_absent=retirement_absent)
        if check_only:return self._witness(root,snap[1])
        _publish_new(afd, INTENT, intent)
        marker, marker_pin = _read(afd, INTENT, INTENT_LIMIT); _need(marker == intent)
        for bucket, (raw, pin, _) in sorted(changed.items()):
            _replace(fd, _shard_name(bucket), raw, pin)
        _replace(fd, ROOT, raw_root, snap[1][1])
        _replace(afd, ANCHOR, raw_anchor, snap[2][1])
        result = self._load(fd, afd, allow_intent=True,allow_retirement=retirement_plan is not None or retirement_absent)
        _need(result[0] == new_root and result[1][0] == raw_root and result[2][0] == raw_anchor)
        verified = [(b, v[1]) for b, v in loaded.items() if b not in changed]
        for bucket in sorted(changed):
            data, pin = self._shard(fd, new_root, bucket)
            _need(data == loaded[bucket][0])
            verified.append((bucket, pin))
        self._recheck(fd, afd, result, verified, allow_intent=True,allow_retirement=retirement_plan is not None or retirement_absent,retirement_plan=retirement_plan,retirement_absent=retirement_absent)
        self._retire_intent(afd, intent, marker_pin)
        return self._witness(new_root, result[1])
