"""Observational pre-launch receipts. Never an authorization to restart/replay."""
import os, pathlib, time, re, stat, json, uuid, datetime, math
import resource_runtime as rt
GEN='20261217-hardening1'
OUTCOME_SUFFIXES=("-launch.json","-pending.json","-exit.json","-helper-intent.json",
                  "-helper-start.json","-helper-done.json","-helper-armed.json")
def identity(k,t,kind,token):
    if not re.fullmatch('[0-9a-f]{32}',token) or not str(k).isdigit() or not rt.identity(t):raise rt.Deferred('invalid wait identity')
    rec={'task':str(k),'created_at':rt.identity(t),'kind':kind,'token':token,'generation':GEN,'first_wait':time.time(),'owner_pid':os.getpid()}
    attempt=native_attempt(t.get('status'))
    if attempt is not None:rec.update(native_enqueued_at=attempt[0],native_start=attempt[1])
    return rec
def mark(rec,phase,reason,result=None):
    # No command, path, environment or credential data. Reason strings come from policy, not payload.
    root=rt.S/'resource-waiting';root.mkdir(mode=0o700,exist_ok=True);st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt directory')
    if phase not in ('waiting','launch-boundary','terminal'):raise ValueError('invalid wait phase')
    p=root/(rec['token']+'.json')
    if rt.exists_strict(p):
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt')
        old=_checked_wait_record(p)
        if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind','owner_pid')) or any(old.get(k)!=rec.get(k) for k in ('native_enqueued_at','native_start')):raise rt.Deferred('waiting receipt identity mismatch')
        if old.get('phase') not in (('waiting',) if phase!='terminal' else ('launch-boundary',)):raise rt.Deferred('previous launch boundary requires reconciliation')
        rec['first_wait']=old['first_wait']
    if phase=='terminal' and not rt.exists_strict(p):raise rt.Deferred('missing launch boundary')
    rt.write_lease(p,{**rec,'phase':phase,'reason':reason,'updated':time.time(),'result':result,'auto_replay':False})
    fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)

def previous(rec):
    root=rt.S/'resource-waiting'
    if not rt.exists_strict(root):return False
    st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt directory')
    p=root/(rec['token']+'.json')
    if not rt.exists_strict(p):return False
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise rt.Deferred('unsafe previous wait receipt')
    old=_checked_wait_record(p)
    if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind')) or any(old.get(k)!=rec.get(k) for k in ('native_enqueued_at','native_start')) or old.get('phase')!='waiting' or old.get('owner_pid')!=os.getpid():raise rt.Deferred('previous attempt requires reconciliation')
    rec['first_wait']=old['first_wait'];return True


# Payload exit evidence, separate from the waiting receipt and never replay authority.
TOKEN = re.compile(r"[0-9a-f]{32}")
TASK = re.compile(r"(?:0|[1-9][0-9]{0,19})")
LIMIT = 16 * 1024
LEASE_LIMIT = 1024 * 1024
FIELDS = {"schema", "task", "created_at", "token", "kind", "generation",
          "owner_pid", "supervisor_birth", "launch_id", "native_enqueued_at", "native_start"}


NATIVE_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})")


def _timestamp(value):
    if type(value) is not str or not NATIVE_TIMESTAMP.fullmatch(value):
        return False
    try:
        datetime.datetime.fromisoformat(value)
        return True
    except ValueError:
        return False


def native_attempt(status):
    # Native restart --in-place may keep ID, created_at, argv and token.
    # Running/Paused/Done must prove the same enqueue and start evidence.
    if not isinstance(status, dict) or len(status) != 1:
        return None
    phase, data = next(iter(status.items()))
    if phase not in ("Running", "Paused", "Done") or not isinstance(data, dict):
        return None
    pair = (data.get("enqueued_at"), data.get("start"))
    return pair if all(_timestamp(value) for value in pair) else None


def _sync_dir(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _root(state, create=False):
    st=state.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o022:
        raise ValueError("unsafe state directory")
    root = state / "resource-outcomes"
    if create:
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            pass
        # Even if a previous creator died before this fsync, retry it.
        _sync_dir(state)
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("unsafe outcome directory")
    return root


def _valid_identity(rec):
    return (isinstance(rec, dict) and set(rec) == FIELDS
            and type(rec["schema"]) is int and rec["schema"] == 1
            and type(rec["task"]) is str and TASK.fullmatch(rec["task"]) is not None
            and type(rec["token"]) is str and TOKEN.fullmatch(rec["token"]) is not None
            and type(rec["launch_id"]) is str and TOKEN.fullmatch(rec["launch_id"]) is not None
            and all(type(rec[k]) is str and 0 < len(rec[k]) <= 256
                    for k in ("created_at", "kind", "generation", "supervisor_birth"))
            and all(_timestamp(rec[k]) for k in ("created_at", "native_enqueued_at", "native_start"))
            and type(rec["owner_pid"]) is int and rec["owner_pid"] > 1)


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _strict_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise ValueError("duplicate outcome field")
            result[key] = value
        return result
    def constant(_):
        raise ValueError("non-finite outcome field")
    def finite(value):
        number = float(value)
        if not math.isfinite(number):raise ValueError("non-finite outcome field")
        return number
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant, parse_float=finite)


def _directory_id(st):
    return st.st_dev, st.st_ino, st.st_uid, st.st_mode


def _read(path, limit=LIMIT):
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        identity = _directory_id(os.fstat(parent))
        if identity != _directory_id(path.parent.lstat()):
            raise ValueError("outcome directory changed")
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            st = os.fstat(stream.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                    or st.st_nlink != 1 or stat.S_IMODE(st.st_mode) not in (0o400, 0o600)
                    or st.st_size > limit):
                raise ValueError("unsafe outcome record")
            raw = stream.read(limit + 1)
            if (len(raw) > limit or _identity(st) != _identity(os.fstat(stream.fileno()))
                    or _identity(st) != _identity(os.stat(path.name, dir_fd=parent, follow_symlinks=False))
                    or identity != _directory_id(path.parent.lstat())):
                raise ValueError("outcome record changed during observation")
            return _strict_json(raw)
    finally:
        os.close(parent)

def _checked_wait_record(path):
    try:
        value=_read(path)
        if not isinstance(value,dict):raise ValueError("invalid waiting record")
        return value
    except (OSError,ValueError,RecursionError) as exc:
        raise rt.Deferred("waiting receipt observation unavailable") from exc


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _publish_new(path, record):
    # The v2 worker owns the task lock. O_EXCL + link also refuse a
    # conflicting immutable record instead of replacing it.
    parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp = "." + uuid.uuid4().hex + ".tmp"
    try:
        before = _directory_id(os.fstat(parent))
        if before != _directory_id(path.parent.lstat()) or before[2] != os.getuid() or before[3] & 0o077:
            raise ValueError("unsafe outcome parent")
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(record, stream, sort_keys=True, separators=(",", ":"), allow_nan=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temp, path.name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=parent)
        _sync_dir(path.parent)
        if before != _directory_id(path.parent.lstat()):
            raise ValueError("outcome parent changed")
    finally:
        os.close(parent)

def begin_outcome(state, receipt, supervisor_birth, *, slot, task, created, protected_parallel=False):
    if not isinstance(receipt,dict) or any(k not in receipt for k in ("native_enqueued_at","native_start")):
        raise rt.Deferred("native launch attempt evidence unavailable")
    attempt = {k: receipt[k] for k in ("task", "created_at", "token", "kind", "generation", "owner_pid", "native_enqueued_at", "native_start")}
    attempt.update(schema=1, supervisor_birth=supervisor_birth, launch_id=uuid.uuid4().hex)
    if (not _valid_identity(attempt) or attempt["owner_pid"] != os.getpid()
            or attempt["task"] != task or attempt["created_at"] != created
            or type(protected_parallel) is not bool
            or (protected_parallel and (slot!="extra" or attempt["kind"]!="parallel"))
            or (not protected_parallel and (slot!="v2-"+attempt["token"] or attempt["kind"]=="parallel"))):
        raise ValueError("invalid launch identity")
    root = _root(state, create=True)
    token = attempt["token"]
    if any(_exists(root / (token + suffix)) for suffix in OUTCOME_SUFFIXES):
        raise ValueError("outcome attempt already exists")
    _publish_new(root / (token + "-launch.json"), attempt)
    return attempt


def _valid_exit(record, attempt):
    return (isinstance(record, dict) and set(record) == FIELDS | {"child_pid", "exit_code"}
            and all(record[k] == v and type(record[k]) is type(v) for k, v in attempt.items())
            and type(record["child_pid"]) is int and record["child_pid"] > 1
            and type(record["exit_code"]) is int and -(2**31) <= record["exit_code"] < 2**31)


def record_payload_exit(state, attempt, child_pid, code):
    if not _valid_identity(attempt) or attempt["owner_pid"] != os.getpid():
        raise ValueError("invalid launch identity")
    root = _root(state)
    token = attempt["token"]
    launch = root / (token + "-launch.json")
    pending = root / (token + "-pending.json")
    final = root / (token + "-exit.json")
    observed = _read(launch)
    if not _valid_identity(observed) or observed != attempt:
        raise ValueError("launch evidence mismatch")
    value = {**attempt, "child_pid": child_pid, "exit_code": code}
    if not _valid_exit(value, attempt):
        raise ValueError("invalid child evidence")
    # A pending fence survives any failure before exit file durability.
    # A failed or interrupted publication is not retried to establish success.
    if _exists(pending):
        raise ValueError("outcome publication uncertain")
    if _exists(final):
        previous = _read(final)
        if not _valid_exit(previous, attempt) or previous != value:
            raise ValueError("conflicting child outcome")
        return
    _publish_new(pending, attempt)
    _publish_new(final, value)
    # The exit record is already durable. Failure to sync marker removal can
    # at worst re-establish uncertainty after restart.
    pending.unlink()
    _sync_dir(root)


def read_waiting_for_outcome(state, token):
    if not isinstance(token, str) or TOKEN.fullmatch(token) is None:
        raise ValueError("invalid outcome identity")
    root = state / "resource-waiting"
    st = root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise ValueError("unsafe waiting receipt directory")
    return _read(root / (token + ".json"))


def extra_fence_relation(live,task,created,native_tasks=None):
    """Only a complete, distinct native lease identity is unrelated.

    Unreadable, missing or malformed records are not clearance. The
    exit receipt remains an independent observation from cleanup status.
    """
    if (type(live) is not dict or type(live.get("task")) is not str or not TASK.fullmatch(live["task"])
            or not _timestamp(live.get("created_at")) or live.get("phase") not in ("starting","running","stopping","unresolved")
            or type(live.get("supervisor")) is not int or live["supervisor"]<=1
            or type(live.get("supervisor_birth")) is not str or not live["supervisor_birth"].strip()
            or type(live.get("health_protocol")) is not int or live["health_protocol"]!=1
            or type(live.get("time")) not in (int,float) or not 0<live["time"]<=10**12 or not math.isfinite(live["time"])
            or ("launch_id" in live and (type(live["launch_id"]) is not str or not TOKEN.fullmatch(live["launch_id"])))):
        return "unknown"
    if live["phase"]!="starting" or "pgid" in live:
        if (type(live.get("pgid")) is not int or live["pgid"]<=1 or live["pgid"]==live["supervisor"]
                or type(live.get("leader_birth")) is not str or not live["leader_birth"].strip()):
            return "unknown"
    if (live["task"],live["created_at"])==(task,created):return "same"
    row=native_tasks.get(live["task"]) if type(native_tasks) is dict else None
    if (type(row) is not dict or type(row.get("id")) is not int or str(row["id"])!=live["task"]
            or type(row.get("created_at")) is not str or row["created_at"]!=live["created_at"]
            or row.get("group")!="opportunistic" or type(row.get("status")) is not dict
            or len(row["status"])!=1 or not set(row["status"])<={"Running","Paused","Done"}
            or rt.route(row)!="opportunistic"):
        return "unknown"
    return "other"


def verified_launch(state, receipt, *, task, created, token, kind, native):
    """Bind the native attempt to both receipts, even if the supervisor died before reap."""
    if not isinstance(token, str) or TOKEN.fullmatch(token) is None:
        raise ValueError("invalid outcome identity")
    root = _root(state)
    if _exists(root / (token + "-pending.json")):
        raise ValueError("outcome publication uncertain")
    launch = _read(root / (token + "-launch.json"))
    if not _valid_identity(launch):
        raise ValueError("invalid launch evidence")
    # The independent waiting receipt is established before launch and
    # remains after completion and recovery. Match the generation/owner.
    if (not isinstance(receipt, dict) or receipt.get("phase") not in ("launch-boundary", "terminal")
            or receipt.get("auto_replay") is not False
            or any(receipt.get(k) != launch[k] or type(receipt.get(k)) is not type(launch[k])
                   for k in ("task", "created_at", "token", "kind", "generation", "owner_pid", "native_enqueued_at", "native_start"))
            or (launch["task"], launch["created_at"], launch["token"], launch["kind"]) != (task, created, token, kind)
            or native != (launch["native_enqueued_at"],launch["native_start"])):
        raise ValueError("outcome identity mismatch")
    return launch


def recovery_exit(state, launch, pgid):
    """An interrupted supervisor can leave no exit, but never a conflicting one."""
    root = _root(state)
    path = root / (launch["token"] + "-exit.json")
    if not _exists(path):
        return None
    final = _read(path)
    if not _valid_exit(final, launch) or final["child_pid"] != pgid:
        raise ValueError("conflicting recovery outcome")
    return final["exit_code"]


def valid_legacy_wait(receipt, *, task, created, token, kind, supervisor):
    expected = dict(task=task, created_at=created, token=token, kind=kind,
                    owner_pid=supervisor, generation=GEN)
    return (isinstance(receipt, dict)
            and set(receipt) == set(expected) | {"first_wait", "updated", "phase", "reason", "result", "auto_replay"}
            and all(type(receipt[k]) is type(v) and receipt[k] == v for k, v in expected.items())
            and all(type(receipt[k]) in (int, float) and 0 < receipt[k] <= 10**12
                    for k in ("first_wait", "updated"))
            and receipt["auto_replay"] is False and receipt["reason"] is None
            and ((receipt["phase"] == "launch-boundary" and receipt["result"] is None)
                 or (receipt["phase"] == "terminal" and type(receipt["result"]) is int
                     and -(2**31) <= receipt["result"] < 2**31)))


def observe_payload_exit(state, receipt, *, task, created, token, kind, native, native_tasks=None):
    """Return only an exit code bound to the native task, never raw receipts."""
    launch = verified_launch(state, receipt, task=task, created=created, token=token, kind=kind, native=native)
    root = _root(state)
    final = _read(root / (token + "-exit.json"))
    if not _valid_exit(final, launch):raise ValueError("outcome evidence uncertain")
    lease = state / ("resource-extra-lease.json" if kind=="parallel" else "resource-v2-" + token + "-lease.json")
    if _exists(lease):
        live = _read(lease, LEASE_LIMIT)
        # The extra slot can contain another independently bound task;
        # never attribute that new lease to a historical protected child.
        if kind=="parallel":
            relation=extra_fence_relation(live,task,created,native_tasks)
            if relation=="unknown":raise ValueError("extra lease identity unavailable")
            if relation=="other":live=None
        if live is not None and (not isinstance(live, dict) or live.get("task") != task
                or live.get("created_at") != created or live.get("launch_id") != launch["launch_id"]
                or live.get("supervisor") != launch["owner_pid"]
                or live.get("supervisor_birth") != launch["supervisor_birth"]
                or live.get("phase") not in ("starting", "running", "stopping", "unresolved")
                or (live.get("phase") != "starting" and (type(live.get("pgid")) is not int or live["pgid"] != final["child_pid"]))):
            raise ValueError("lease launch identity mismatch")
    if _exists(root / (token + "-pending.json")):
        raise ValueError("outcome evidence uncertain")
    return final["exit_code"]
