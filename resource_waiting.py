"""Observational pre-launch receipts. Never an authorization to restart/replay."""
import os, pathlib, time, re, stat, json, uuid
import resource_runtime as rt
GEN='20261217-hardening1'
def identity(k,t,kind,token):
    if not re.fullmatch('[0-9a-f]{32}',token) or not str(k).isdigit() or not rt.identity(t):raise rt.Deferred('invalid wait identity')
    return {'task':str(k),'created_at':rt.identity(t),'kind':kind,'token':token,'generation':GEN,'first_wait':time.time(),'owner_pid':os.getpid()}
def mark(rec,phase,reason,result=None):
    # No command, path, environment or credential data. Reason strings come from policy, not payload.
    root=rt.S/'resource-waiting';root.mkdir(mode=0o700,exist_ok=True);st=root.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt directory')
    if phase not in ('waiting','launch-boundary','terminal'):raise ValueError('invalid wait phase')
    p=root/(rec['token']+'.json')
    if rt.exists_strict(p):
        st=p.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_nlink!=1 or st.st_mode&0o077:raise rt.Deferred('unsafe waiting receipt')
        old=json.loads(p.read_text())
        if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind','owner_pid')):raise rt.Deferred('waiting receipt identity mismatch')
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
    old=json.loads(p.read_text())
    if any(old.get(k)!=rec[k] for k in ('task','created_at','token','generation','kind')) or old.get('phase')!='waiting' or old.get('owner_pid')!=os.getpid():raise rt.Deferred('previous attempt requires reconciliation')
    rec['first_wait']=old['first_wait'];return True


# Payload exit evidence, separate from the waiting receipt and never replay authority.
TOKEN = re.compile(r"[0-9a-f]{32}")
TASK = re.compile(r"(?:0|[1-9][0-9]{0,19})")
LIMIT = 16 * 1024
FIELDS = {"schema", "task", "created_at", "token", "kind", "generation",
          "owner_pid", "supervisor_birth", "launch_id"}


def _sync_dir(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _root(state, create=False):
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
            and type(rec["owner_pid"]) is int and rec["owner_pid"] > 1)


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_uid, st.st_mode, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(stream.fileno())
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_nlink != 1 or st.st_mode & 0o077 or st.st_size > LIMIT):
            raise ValueError("unsafe outcome record")
        raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT or _identity(st) != _identity(os.fstat(stream.fileno())) or _identity(st) != _identity(path.lstat()):
            raise ValueError("outcome record changed during observation")
        return json.loads(raw.decode("utf-8"))


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _publish_new(path, record):
    # The v2 worker owns the task lock. O_EXCL + link also refuse a
    # conflicting immutable record instead of replacing it.
    temp = path.parent / ("." + uuid.uuid4().hex + ".tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temp, path, follow_symlinks=False)
    finally:
        temp.unlink()
    _sync_dir(path.parent)


def begin_outcome(state, receipt, supervisor_birth, *, slot, task, created):
    attempt = {k: receipt[k] for k in ("task", "created_at", "token", "kind", "generation", "owner_pid")}
    attempt.update(schema=1, supervisor_birth=supervisor_birth, launch_id=uuid.uuid4().hex)
    if (not _valid_identity(attempt) or attempt["owner_pid"] != os.getpid()
            or attempt["task"] != task or attempt["created_at"] != created
            or slot != "v2-" + attempt["token"]):
        raise ValueError("invalid launch identity")
    root = _root(state, create=True)
    token = attempt["token"]
    if any(_exists(root / (token + suffix)) for suffix in ("-launch.json", "-pending.json", "-exit.json")):
        raise ValueError("outcome attempt already exists")
    _publish_new(root / (token + "-launch.json"), attempt)
    return attempt


def _valid_exit(record, attempt):
    return (isinstance(record, dict) and set(record) == FIELDS | {"child_pid", "exit_code"}
            and all(record[k] == v and type(record[k]) is type(v) for k, v in attempt.items())
            and type(record["child_pid"]) is int and record["child_pid"] > 1
            and type(record["exit_code"]) is int and -(2**31) <= record["exit_code"] < 2**31)


def record_payload_exit(state, attempt, child_pid, code):
    if not _valid_identity(attempt):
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


def observe_payload_exit(state, receipt, *, task, created, token, kind):
    """Return only an exit code bound to the native task, never raw receipts."""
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
                   for k in ("task", "created_at", "token", "kind", "generation", "owner_pid"))
            or (launch["task"], launch["created_at"], launch["token"], launch["kind"]) != (task, created, token, kind)):
        raise ValueError("outcome identity mismatch")
    lease = state / ("resource-v2-" + token + "-lease.json")
    if _exists(lease):
        live = _read(lease)
        if (not isinstance(live, dict) or live.get("task") != task
                or live.get("created_at") != created or live.get("launch_id") != launch["launch_id"]
                or live.get("supervisor") != launch["owner_pid"]
                or live.get("supervisor_birth") != launch["supervisor_birth"]):
            raise ValueError("lease launch identity mismatch")
    final = _read(root / (token + "-exit.json"))
    if not _valid_exit(final, launch) or _exists(root / (token + "-pending.json")):
        raise ValueError("outcome evidence uncertain")
    return final["exit_code"]
