"""Explicit protected-v2 owned sidecar protocol. Never signal an observed PID."""
import base64
import json
import os
import re
from pathlib import Path
import select
import signal
import stat
import struct
import subprocess
import sys
import time

PROTOCOL = 1
LIMIT = 512 * 1024
START_WAIT = 5
TERM_WAIT = 2
KILL_WAIT = 2
FAIL_STAGES = {80:"packet",81:"configuration",82:"intent",83:"parent",84:"spawn",85:"start-proof",86:"early-exit",87:"control",88:"terminal-proof"}


def split(cmd, marker):
    """Recognize only the exact configured marker, not aliases or PATH guesses."""
    if not cmd or os.fsencode(cmd[0]) != os.fsencode(marker):
        return None
    st = marker.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022 or not os.access(marker, os.X_OK):
        raise ValueError("owned helper marker unavailable")
    if len(cmd) < 5 or os.fsencode(cmd[1]) != b"--helper":
        raise ValueError("owned helper requires --helper and -- payload")
    args = [os.fsencode(a) for a in cmd]
    try:
        at = args.index(b"--", 2)
    except ValueError:
        raise ValueError("owned helper requires -- payload") from None
    if at <= 2 or at == len(cmd) - 1 or not args[2] or not args[at+1]:
        raise ValueError("owned helper and payload commands are required")
    return cmd[2:at], cmd[at+1:]


def _files(state, attempt):
    import resource_waiting as waiting
    if not waiting._valid_identity(attempt):
        raise ValueError("owned helper attempt unavailable")
    root = waiting._root(state)
    return tuple(root / (attempt["token"] + "-helper-" + n + ".json") for n in ("intent", "start", "done"))


def _scope(state):
    st = state.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
        raise ValueError("owned helper state unavailable")
    return {"dev": st.st_dev, "ino": st.st_ino, "uid": st.st_uid}


def _equal(a,b):
    return json.dumps(a,sort_keys=True,separators=(",",":"),allow_nan=False)==json.dumps(b,sort_keys=True,separators=(",",":"),allow_nan=False)


def _intent(state, attempt):
    return {"protocol": PROTOCOL, "attempt": attempt, "deployment": _scope(state)}


def prepare(state, attempt):
    """Persist the exact launch intent before guardian or actual payload spawn."""
    import resource_waiting as waiting
    intent, start, done = _files(state, attempt)
    if any(waiting._exists(p) for p in (intent, start, done)):
        raise ValueError("owned helper attempt already exists")
    waiting._publish_new(intent, _intent(state, attempt))


def has_evidence(state, token):
    import resource_waiting as waiting
    root = state / "resource-outcomes"
    return any(waiting._exists(root / (token + "-helper-" + name + ".json"))
               for name in ("intent", "start", "done"))


def _is_pid(value):
    return type(value) is int and value > 1


def _birth(value):
    return type(value) is str and 0 < len(value) <= 99


def started(state, attempt):
    import resource_waiting as waiting
    intent, start, _ = _files(state, attempt)
    expected = _intent(state, attempt)
    if not _equal(waiting._read(intent),expected):
        raise ValueError("owned helper intent mismatch")
    record = waiting._read(start)
    keys = {"guardian_pid", "guardian_birth", "child_pid", "child_birth", "child_pgid"}
    if (type(record) is not dict or set(record) != set(expected) | keys
            or any(not _equal(record[k],v) for k, v in expected.items())
            or not all(_is_pid(record[k]) for k in ("guardian_pid", "child_pid", "child_pgid"))
            or len({record["guardian_pid"],record["child_pid"],attempt["owner_pid"]}) != 3
            or record["child_pgid"] != record["child_pid"]
            or not all(_birth(record[k]) for k in ("guardian_birth", "child_birth"))):
        raise ValueError("owned helper start mismatch")
    return record


def terminal(state, attempt):
    import resource_waiting as waiting
    start = started(state, attempt)
    _, _, done = _files(state, attempt)
    record = waiting._read(done)
    if (type(record) is not dict or set(record) != set(start) | {"exit_code", "stop_reason"}
            or any(not _equal(record[k],v) for k, v in start.items())
            or type(record["exit_code"]) is not int or not -(2**31) <= record["exit_code"] < 2**31
            or record["stop_reason"] not in ("natural", "eof", "signal")):
        raise ValueError("owned helper terminal mismatch")
    return record


def _encode(data):
    return base64.b64encode(os.fsencode(data)).decode("ascii")


def _decode(data):
    if type(data) is not str:
        raise ValueError("owned helper control invalid")
    value = base64.b64decode(data, validate=True)
    if b"\0" in value:
        raise ValueError("owned helper control invalid")
    return value


def _packet(state, attempt, helper, env, config_digest, admitted_leases):
    raw = json.dumps({"state": str(state), "attempt": attempt,
                      "config": config_digest, "admitted": sorted(admitted_leases),
                      "argv": [_encode(a) for a in helper],
                      "env": [[_encode(k), _encode(v)] for k,v in env.items()]},
                     ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if not 0 < len(raw) <= LIMIT:
        raise ValueError("owned helper control too large")
    return struct.pack(">I",len(raw)) + raw


def _send(fd, data):
    os.set_blocking(fd,False)
    deadline = time.monotonic()+START_WAIT
    view = memoryview(data)
    while view:
        remaining=deadline-time.monotonic()
        if remaining<=0 or not select.select([], [fd], [], remaining)[1]:
            raise ValueError("owned helper control timeout")
        try: count=os.write(fd,view)
        except BlockingIOError: continue
        if count<=0:raise ValueError("owned helper control unavailable")
        view=view[count:]


def _read_exact(fd, count):
    end=time.monotonic()+START_WAIT
    data=bytearray()
    while len(data)<count:
        remaining=end-time.monotonic()
        if remaining<=0 or not select.select([fd], [], [], remaining)[0]:
            raise ValueError("owned helper control timeout")
        raw=os.read(fd,count-len(data))
        if not raw:raise ValueError("owned helper control closed")
        data.extend(raw)
    return bytes(data)


def _read_packet(fd):
    import resource_waiting as waiting
    count=struct.unpack(">I",_read_exact(fd,4))[0]
    if not 0<count<=LIMIT:raise ValueError("owned helper control invalid")
    data=waiting._strict_json(_read_exact(fd,count))
    if type(data) is not dict or set(data)!={"state","attempt","argv","env","config","admitted"}:
        raise ValueError("owned helper control invalid")
    state=Path(data["state"])
    argv=list(map(_decode,data["argv"]))
    env={}
    for pair in data["env"]:
        if type(pair) is not list or len(pair)!=2:raise ValueError("owned helper control invalid")
        key,value=map(_decode,pair)
        if not key or b"=" in key or key in env:raise ValueError("owned helper control invalid")
        env[key]=value
    if not argv or not argv[0] or not state.is_absolute():
        raise ValueError("owned helper control invalid")
    names=data["admitted"];config=data["config"]
    if (type(config) is not str or not re.fullmatch(r"[0-9a-f]{64}",config)
            or type(names) is not list or any(type(n) is not str or not re.fullmatch(
                r"resource-(?:heavy|extra|v2-[0-9a-f]{32})-lease\.json",n) for n in names)
            or names!=sorted(set(names))):
        raise ValueError("owned helper control invalid")
    return state,data["attempt"],argv,env,config,set(names)


class Guardian:
    def __init__(self,state,attempt):
        self.state=state
        self.attempt=attempt
        self.writer=None
        self.process=None

    def launch(self,helper,env,config_digest,admitted_leases,before_enable):
        # Only the guardian gets the control reader and ready writer. The
        # readiness acknowledgement follows the durable, single-link proof;
        # observing a link created before fsync is not sufficient.
        packet=_packet(self.state,self.attempt,helper,env,config_digest,admitted_leases)
        reader,writer=os.pipe();ready_reader,ready_writer=os.pipe()
        self.writer=writer
        try:
            try:
                self.process=subprocess.Popen([sys.executable,"-I","-B",str(Path(__file__).resolve()),str(reader),str(ready_writer)],
                    pass_fds=(reader,ready_writer),start_new_session=True,stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    env={k:v for k,v in os.environ.items() if k in ("HOME","USER","LOGNAME","PATH","TMPDIR","LANG","LC_ALL","LC_CTYPE")})
            finally:
                os.close(reader);os.close(ready_writer)
            # No packet authorizing helper spawn until the exact already
            # claimed native attempt has passed a fresh read-only check.
            before_enable()
            _send(writer,packet)
            if _read_exact(ready_reader,1)!=b"R":raise ValueError("owned helper ready proof unavailable")
            record=started(self.state,self.attempt)
            if record["guardian_pid"]!=self.process.pid:
                raise ValueError("owned helper guardian identity mismatch")
            return record
        except BaseException:
            self.close()
            raise
        finally:
            os.close(ready_reader)

    def alive(self,record,rows):
        if self.process is None or self.process.poll() is not None:return False
        guardian=rows.get(record["guardian_pid"]);child=rows.get(record["child_pid"])
        return bool(guardian and child and guardian[2]==record["guardian_birth"]
                    and guardian[1]==record["guardian_pid"] and not guardian[3].startswith("Z")
                    and child[0]==record["guardian_pid"] and child[1]==record["child_pgid"]
                    and child[2]==record["child_birth"] and not child[3].startswith("Z"))

    def failure_stage(self):
        code=None if self.process is None else self.process.poll()
        return FAIL_STAGES.get(code,"main-release-or-unconfirmed")

    def close(self):
        if self.writer is not None:
            os.close(self.writer)
            self.writer=None

    def poll(self):
        if self.process is not None:
            self.process.poll()

    def wait_closed(self):
        if self.process is not None:
            try:self.process.wait(timeout=TERM_WAIT+KILL_WAIT+1)
            except subprocess.TimeoutExpired:pass

    def completed(self):
        if self.process is None or self.process.poll()!=0:
            return None
        try:
            record=terminal(self.state,self.attempt)
            if record["guardian_pid"]==self.process.pid:return record
        except (OSError,ValueError,TypeError,KeyError,RecursionError):
            pass
        return None


def _terminate(child):
    # Only a direct unreaped Popen handle carries signal authority. No
    # signal is sent based on a sampled numeric PID or process group.
    for method,wait in ((child.terminate,TERM_WAIT),(child.kill,KILL_WAIT)):
        if child.poll() is not None:return child.returncode
        try:method()
        except ProcessLookupError:pass
        try:return child.wait(timeout=wait)
        except subprocess.TimeoutExpired:continue
    raise ValueError("owned helper termination uncertain")


def guardian_main(fd,ready):
    import resource_waiting as waiting
    import resource_runtime as rt
    interrupted=[False]
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        signal.signal(sig,lambda *_:interrupted.__setitem__(0,True))
    child=None;stage=80
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode) or not stat.S_ISFIFO(os.fstat(ready).st_mode):
            raise ValueError("owned helper control invalid")
        state,attempt,argv,env,config,admitted=_read_packet(fd)
        stage=81
        if state!=rt.S or config!=rt.CONFIG.identity_digest:raise ValueError("owned helper configuration changed")
        stage=82
        intent,start,done=_files(state,attempt)
        record=_intent(state,attempt)
        if not _equal(waiting._read(intent),record):raise ValueError("owned helper intent mismatch")
        slot="v2-"+attempt["token"];lease=rt.lease_path(slot)
        # Gate belongs solely to the supervisor. Only the shared short
        # launch serial is acquired here, immediately around direct spawn.
        # Readiness/persistence and stopping never hold this lock.
        with rt.launch_serial():
            stage=81;rt.ensure_current_config()
            stage=82
            lr=waiting._read(lease,waiting.LEASE_LIMIT)
            if (type(lr) is not dict or lr.get("phase")!="starting"
                    or lr.get("launch_id")!=attempt["launch_id"] or lr.get("task")!=attempt["task"]
                    or lr.get("created_at")!=attempt["created_at"] or lr.get("supervisor")!=attempt["owner_pid"]
                    or lr.get("supervisor_birth")!=attempt["supervisor_birth"]
                    or type(lr.get("owned_helper_protocol")) is not int or lr["owned_helper_protocol"]!=PROTOCOL
                    or lr.get("health_protocol")!=1 or not rt.health_live(slot)
                    or waiting._exists(start) or waiting._exists(done)):
                raise ValueError("owned helper lease unavailable")
            stage=83;rows=rt.final_admission(lease,admitted)
            own=rows.get(os.getpid());parent=rows.get(attempt["owner_pid"])
            if (os.getppid()!=attempt["owner_pid"] or not own or not parent
                    or parent[2]!=attempt["supervisor_birth"] or parent[3].startswith("Z")
                    or own[1]!=os.getpid() or interrupted[0] or select.select([fd],[],[],0)[0]):
                raise ValueError("owned helper guardian unavailable")
            stage=84
            child=subprocess.Popen(argv,env=env,start_new_session=True,stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        stage=85
        observed=rt.proc_table().get(child.pid)
        if not observed or observed[0]!=os.getpid() or observed[1]!=child.pid:
            raise ValueError("owned helper child identity unavailable")
        if child.poll() is not None:stage=86;raise ValueError("owned helper exited before readiness")
        record.update(guardian_pid=os.getpid(),guardian_birth=own[2],child_pid=child.pid,
                      child_birth=observed[2],child_pgid=child.pid)
        waiting._publish_new(start,record)
        if child.poll() is not None:stage=86;raise ValueError("owned helper exited before readiness")
        if os.write(ready,b"R")!=1:raise ValueError("owned helper readiness unavailable")
        os.close(ready);ready=None
        stage=87
        while True:
            code=child.poll()
            if code is not None:
                reason="natural";break
            if interrupted[0]:
                code=_terminate(child);reason="signal";break
            if select.select([fd],[],[],.1)[0]:
                if os.read(fd,1)!=b"":raise ValueError("owned helper control invalid")
                code=_terminate(child);reason="eof";break
        stage=88
        waiting._publish_new(done,{**record,"exit_code":code,"stop_reason":reason})
        return 0
    except BaseException:
        # Preserve uncertainty: never manufacture a terminal receipt if
        # ready/stop identity or persistence failed. Only a static phase
        # code can reach the parent; no exception text or secret metadata.
        if child is not None:
            try:_terminate(child)
            except BaseException:pass
        return stage
    finally:
        os.close(fd)
        if ready is not None:os.close(ready)


if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    try:
        sys.exit(guardian_main(int(sys.argv[1]),int(sys.argv[2])))
    except (OSError,ValueError,IndexError):
        sys.exit(75)
