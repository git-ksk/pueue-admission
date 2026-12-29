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
COOPERATIVE_PROTOCOL = 2
COOPERATIVE_FDS = (b"RESOURCE_COOPERATIVE_STOP_FD", b"RESOURCE_COOPERATIVE_READY_FD", b"RESOURCE_COOPERATIVE_ACK_FD")
COOPERATIVE_GRACE = 2
LIMIT = 512 * 1024
START_WAIT = 5
# Protocol 2 never borrows time from a preceding phase. Both processes share
# the host's monotonic clock; no wall-clock or durable schema changes.
COOPERATIVE_PHASE_NS = START_WAIT * 1_000_000_000
COOPERATIVE_TOTAL_NS = 4 * COOPERATIVE_PHASE_NS
COOPERATIVE_PHASES = (
    "control-transfer-timeout", "guardian-preflight-timeout",
    "worker-readiness-timeout", "durable-proof-timeout",
)
_COOPERATIVE_STATUS = {89+i: reason for i,reason in enumerate(COOPERATIVE_PHASES)}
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
    if len(cmd) < 5 or os.fsencode(cmd[1]) not in (b"--helper",b"--cooperative-helper"):
        raise ValueError("owned helper requires --helper and -- payload")
    args = [os.fsencode(a) for a in cmd]
    try:
        at = args.index(b"--", 2)
    except ValueError:
        raise ValueError("owned helper requires -- payload") from None
    if at <= 2 or at == len(cmd) - 1 or not args[2] or not args[at+1]:
        raise ValueError("owned helper and payload commands are required")
    return cmd[2:at], cmd[at+1:], COOPERATIVE_PROTOCOL if args[1]==b"--cooperative-helper" else PROTOCOL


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


def _intent(state, attempt, protocol=PROTOCOL):
    if protocol not in (PROTOCOL,COOPERATIVE_PROTOCOL) or type(protocol) is not int:raise ValueError("unknown helper protocol")
    return {"protocol": protocol, "attempt": attempt, "deployment": _scope(state)}


def _armed_file(state,attempt):
    return _files(state,attempt)[0].with_name(attempt["token"]+"-helper-armed.json")

def prepare(state, attempt, protocol=PROTOCOL):
    """Persist the exact launch intent before guardian or actual payload spawn."""
    import resource_waiting as waiting
    intent, start, done = _files(state, attempt)
    if any(waiting._exists(p) for p in (intent, start, done, _armed_file(state,attempt))):
        raise ValueError("owned helper attempt already exists")
    waiting._publish_new(intent, _intent(state, attempt,protocol))


def has_evidence(state, token):
    import resource_waiting as waiting
    root = state / "resource-outcomes"
    return any(waiting._exists(root / (token + "-helper-" + name + ".json"))
               for name in ("intent", "start", "done", "armed"))


def _is_pid(value):
    return type(value) is int and value > 1


def _birth(value):
    return type(value) is str and 0 < len(value) <= 99


def started(state, attempt, protocol=PROTOCOL, *, require_armed=True):
    import resource_waiting as waiting
    intent, start, _ = _files(state, attempt)
    expected = _intent(state, attempt, protocol)
    if not _equal(waiting._read(intent),expected):
        raise ValueError("owned helper intent mismatch")
    record = waiting._read(start)
    keys = {"guardian_pid", "guardian_birth", "child_pid", "child_birth", "child_pgid"}
    if protocol==COOPERATIVE_PROTOCOL:keys|={"worker_pid","worker_birth","worker_pgid"}
    if (type(record) is not dict or set(record) != set(expected) | keys
            or any(not _equal(record[k],v) for k, v in expected.items())
            or not all(_is_pid(record[k]) for k in ("guardian_pid", "child_pid", "child_pgid"))
            or len({record["guardian_pid"],record["child_pid"],attempt["owner_pid"]}) != 3
            or record["child_pgid"] != record["child_pid"]
            or not all(_birth(record[k]) for k in ("guardian_birth", "child_birth"))):
        raise ValueError("owned helper start mismatch")
    if protocol==PROTOCOL and waiting._exists(_armed_file(state,attempt)):
        raise ValueError("conflicting cooperative arm proof")
    if protocol==COOPERATIVE_PROTOCOL:
        if (not _is_pid(record["worker_pid"]) or type(record["worker_pgid"]) is not int
                or record["worker_pgid"]!=record["worker_pid"] or not _birth(record["worker_birth"])
                or record["worker_pid"] in (record["guardian_pid"],record["child_pid"],attempt["owner_pid"])):
            raise ValueError("cooperative worker start mismatch")
        if require_armed and not _equal(waiting._read(_armed_file(state,attempt)),record):
            raise ValueError("cooperative worker arm proof unavailable")
    return record


def terminal(state, attempt, protocol=PROTOCOL):
    import resource_waiting as waiting
    start = started(state, attempt,protocol)
    _, _, done = _files(state, attempt)
    record = waiting._read(done)
    if (type(record) is not dict or set(record) != set(start) | {"exit_code", "stop_reason"}
            or any(not _equal(record[k],v) for k, v in start.items())
            or type(record["exit_code"]) is not int or not -(2**31) <= record["exit_code"] < 2**31
            or record["stop_reason"] not in ("natural", "eof", "signal")):
        raise ValueError("owned helper terminal mismatch")
    return record


def recovery_evidence(state,attempt,protocol):
    """No synthetic exit receipt. Protocol 2 alone can recover on proved absence."""
    try:return terminal(state,attempt,protocol)
    except FileNotFoundError:
        if protocol!=COOPERATIVE_PROTOCOL:raise
        # If a malformed/conflicting done record exists, do not fall back.
        import resource_waiting as waiting
        if waiting._exists(_files(state,attempt)[2]):raise
        return {**started(state,attempt,protocol),"recovery_kind":"cooperative_eof_absence"}


def _encode(data):
    return base64.b64encode(os.fsencode(data)).decode("ascii")


def _decode(data):
    if type(data) is not str:
        raise ValueError("owned helper control invalid")
    value = base64.b64decode(data, validate=True)
    if b"\0" in value:
        raise ValueError("owned helper control invalid")
    return value


def _packet(state, attempt, helper, env, config_digest, admitted_leases, *, startup=None):
    raw = json.dumps({"state": str(state), "attempt": attempt,
                      "config": config_digest, "admitted": sorted(admitted_leases),
                      "argv": [_encode(a) for a in helper],
                      "env": [[_encode(k), _encode(v)] for k,v in env.items()],
                      **({"startup_ns":startup} if startup is not None else {})},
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


def _read_exact(fd, count, *, end=None):
    if end is None:end=time.monotonic()+START_WAIT
    data=bytearray()
    while len(data)<count:
        remaining=end-time.monotonic()
        if remaining<=0 or not select.select([fd], [], [], remaining)[0]:
            raise ValueError("owned helper control timeout")
        raw=os.read(fd,count-len(data))
        if not raw:raise ValueError("owned helper control closed")
        data.extend(raw)
    return bytes(data)


class StartupDeadline(ValueError):
    """A fixed public phase reason, never derived from a helper response."""

    def __init__(self, phase):
        self.phase=phase
        super().__init__(COOPERATIVE_PHASES[phase])


def _remaining(deadline,phase):
    remaining=deadline-time.monotonic_ns()
    if remaining<=0:raise StartupDeadline(phase)
    return remaining / 1_000_000_000


def _next_phase(total):
    return min(time.monotonic_ns()+COOPERATIVE_PHASE_NS,total)


def _preflight_upper(startup,total):
    # The sender may finish writing before the guardian finishes decoding.
    # Until W arrives the parent knows only the shared transfer+preflight
    # upper bound, not the guardian's exact post-transfer phase start.
    return min(startup+2*COOPERATIVE_PHASE_NS,total)


def _stage_select(fd,deadline,phase,*,write=False,cancel_fd=None):
    readers=[] if write else [fd]
    if cancel_fd is not None:readers.append(cancel_fd)
    readers,writers,_=select.select(readers,[fd] if write else [],[],_remaining(deadline,phase))
    _remaining(deadline,phase)
    if cancel_fd is not None and cancel_fd in readers:
        raise ValueError("cooperative control closed before readiness")
    if fd not in (writers if write else readers):raise StartupDeadline(phase)


def _stage_read(fd,count,deadline,phase,*,eof=False,cancel_fd=None):
    os.set_blocking(fd,False)
    data=bytearray()
    while len(data)<count:
        _stage_select(fd,deadline,phase,cancel_fd=cancel_fd)
        try:raw=os.read(fd,count-len(data))
        except BlockingIOError:continue
        _remaining(deadline,phase)
        if not raw:
            if eof and not data:return b""
            raise ValueError("owned helper startup channel closed")
        data.extend(raw)
    return bytes(data)


def _stage_write(fd,data,deadline,phase,*,cancel_fd=None):
    os.set_blocking(fd,False)
    view=memoryview(data)
    while view:
        _stage_select(fd,deadline,phase,write=True,cancel_fd=cancel_fd)
        try:count=os.write(fd,view)
        except BlockingIOError:continue
        _remaining(deadline,phase)
        if count<=0:raise ValueError("owned helper startup channel unavailable")
        view=view[count:]


def _receive_phase(fd,marker,deadline,phase,total):
    # W and P carry the guardian's next absolute deadline so the supervisor
    # cannot extend the proof window by reading its notification late.
    wire=_stage_read(fd,9,deadline,phase)
    status,next_deadline=struct.unpack(">cQ",wire)
    if status!=marker or next_deadline>_next_phase(total):
        raise ValueError("cooperative startup phase unavailable")
    _remaining(next_deadline,phase+1)
    return next_deadline


def _await_cooperative(fd,preflight,total,readback):
    worker=_receive_phase(fd,b"W",preflight,1,total)
    proof=_receive_phase(fd,b"P",worker,2,total)
    if _stage_read(fd,1,proof,3)!=b"R" or _stage_read(fd,1,proof,3,eof=True)!=b"":
        raise ValueError("owned helper ready proof unavailable")
    record=readback()
    _remaining(proof,3)
    return record


def _read_packet(fd,protocol=PROTOCOL):
    import resource_waiting as waiting
    if protocol==COOPERATIVE_PROTOCOL:
        # The fresh authorization check in the parent is separate from the
        # transfer budget. Before seeing its timestamp, bound each read as in
        # protocol 1, then require the exact sender's transfer deadline.
        read=lambda n:_stage_read(fd,n,time.monotonic_ns()+COOPERATIVE_PHASE_NS,0)
    else:
        read=lambda n:_read_exact(fd,n)
    count=struct.unpack(">I",read(4))[0]
    if not 0<count<=LIMIT:raise ValueError("owned helper control invalid")
    data=waiting._strict_json(read(count))
    keys={"state","attempt","argv","env","config","admitted"}
    if protocol==COOPERATIVE_PROTOCOL:keys.add("startup_ns")
    if type(data) is not dict or set(data)!=keys:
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
    startup=data.get("startup_ns")
    if protocol==COOPERATIVE_PROTOCOL:
        if type(startup) is not int or not 0<startup<=time.monotonic_ns():
            raise ValueError("owned helper startup budget unavailable")
        _remaining(startup+COOPERATIVE_PHASE_NS,0)
    return state,data["attempt"],argv,env,config,set(names),startup


class Guardian:
    def __init__(self,state,attempt,protocol=PROTOCOL):
        self.protocol=protocol
        self.state=state
        self.attempt=attempt
        self.writer=None
        self.process=None
        self.startup_failure=None

    def launch(self,helper,env,config_digest,admitted_leases,before_enable):
        # Only the guardian gets the control reader and ready writer. The
        # readiness acknowledgement follows the durable, single-link proof;
        # observing a link created before fsync is not sufficient.
        cooperative=self.protocol==COOPERATIVE_PROTOCOL
        if not cooperative:
            packet=_packet(self.state,self.attempt,helper,env,config_digest,admitted_leases)
        reader,writer=os.pipe();ready_reader,ready_writer=os.pipe()
        self.writer=writer
        try:
            try:
                # Protocol 2 starts its guardian only after the separate
                # native-attempt check, not while the transfer pipe is idle.
                if cooperative:before_enable()
                self.process=subprocess.Popen([sys.executable,"-I","-B",str(Path(__file__).resolve()),str(reader),str(ready_writer),str(self.protocol)],
                    pass_fds=(reader,ready_writer),start_new_session=True,stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                    env={k:v for k,v in os.environ.items() if k in ("HOME","USER","LOGNAME","PATH","TMPDIR","LANG","LC_ALL","LC_CTYPE")})
            finally:
                os.close(reader);os.close(ready_writer)
            # No packet authorizing helper spawn until the exact already
            # claimed native attempt has passed a fresh read-only check.
            if not cooperative:before_enable()
            if cooperative:
                startup=time.monotonic_ns()
                total=startup+COOPERATIVE_TOTAL_NS
                packet=_packet(self.state,self.attempt,helper,env,config_digest,admitted_leases,startup=startup)
                _stage_write(writer,packet,startup+COOPERATIVE_PHASE_NS,0)
                record=_await_cooperative(ready_reader,_preflight_upper(startup,total),total,
                                          lambda:started(self.state,self.attempt,self.protocol))
            else:
                _send(writer,packet)
                if _read_exact(ready_reader,1)!=b"R":raise ValueError("owned helper ready proof unavailable")
                record=started(self.state,self.attempt,self.protocol)
            if record["guardian_pid"]!=self.process.pid:
                raise ValueError("owned helper guardian identity mismatch")
            return record
        except StartupDeadline as exc:
            self.startup_failure=COOPERATIVE_PHASES[exc.phase]
            self.close()
            raise
        except BaseException:
            self.close()
            raise
        finally:
            os.close(ready_reader)

    def alive(self,record,rows):
        if self.process is None or self.process.poll() is not None:return False
        guardian=rows.get(record["guardian_pid"]);child=rows.get(record["child_pid"])
        valid=bool(guardian and child and guardian[2]==record["guardian_birth"]
                    and guardian[1]==record["guardian_pid"] and not guardian[3].startswith("Z")
                    and child[0]==record["guardian_pid"] and child[1]==record["child_pgid"]
                    and child[2]==record["child_birth"] and not child[3].startswith("Z"))
        if valid and self.protocol==COOPERATIVE_PROTOCOL:
            worker=rows.get(record["worker_pid"])
            valid=bool(worker and worker[0]==record["child_pid"] and worker[1]==record["worker_pgid"]
                       and worker[2]==record["worker_birth"] and not worker[3].startswith("Z")
                       and not unexpected_scope(record,rows))
        return valid

    def failure_stage(self):
        code=None if self.process is None else self.process.poll()
        return self.startup_failure or _COOPERATIVE_STATUS.get(code) or FAIL_STAGES.get(code,"main-release-or-unconfirmed")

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
            record=terminal(self.state,self.attempt,self.protocol)
            if self.protocol==COOPERATIVE_PROTOCOL and record["exit_code"]!=0:
                # Direct launcher noncooperation/failure is not normal worker
                # shutdown. The independent idle recovery may prove absence later.
                return None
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


def _worker_record(launcher,ready,rows,supervisor_pid,guardian_pid,launcher_birth):
    """The readiness FD belongs only to the explicitly selected launcher/worker."""
    pid=struct.unpack(">I",ready)[0]
    row=rows.get(pid); parent=rows.get(launcher.pid)
    if (launcher.poll() is not None or pid in (supervisor_pid,guardian_pid,launcher.pid)
            or not _is_pid(pid) or not parent or parent[0]!=guardian_pid or parent[2]!=launcher_birth
            or not row or row[0]!=launcher.pid or row[1]!=pid or row[3].startswith("Z")):
        raise ValueError("cooperative worker identity unavailable")
    # At readiness the supported launcher owns exactly one worker; no nested
    # children (including zombies) or unexpected members of its new group.
    if {p for p,v in rows.items() if v[0]==launcher.pid}!={pid} or any(
            p!=pid and (v[0]==pid or v[1]==pid) for p,v in rows.items()):
        raise ValueError("cooperative worker scope unavailable")
    return {"worker_pid":pid,"worker_birth":row[2],"worker_pgid":pid}


def unexpected_scope(record,rows):
    """Run only on the supervisor's snapshots, never the guardian's own probe child."""
    ids={record["guardian_pid"],record["child_pid"],record["worker_pid"]}
    return any(pid not in ids and (row[0] in ids or row[1] in ids) for pid,row in rows.items())


def _cooperative_report(fd,deadline,control):
    report=_stage_read(fd,4,deadline,2,cancel_fd=control)
    if _stage_read(fd,1,deadline,2,eof=True,cancel_fd=control)!=b"":
        raise ValueError("conflicting cooperative readiness")
    return report


def _cooperative_guard(fd,interrupted,deadline,phase):
    _remaining(deadline,phase)
    if interrupted[0] or select.select([fd],[],[],0)[0]:
        raise ValueError("cooperative control closed before readiness")
    _remaining(deadline,phase)


def guardian_main(fd,ready,protocol=PROTOCOL):
    import resource_waiting as waiting
    import resource_runtime as rt
    interrupted=[False]
    for sig in (signal.SIGTERM,signal.SIGINT,signal.SIGHUP):
        signal.signal(sig,lambda *_:interrupted.__setitem__(0,True))
    child=None;stage=80;worker_fds=[];stop_writer=None;worker_ready=None;ack_writer=None
    cooperative=protocol==COOPERATIVE_PROTOCOL
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode) or not stat.S_ISFIFO(os.fstat(ready).st_mode):
            raise ValueError("owned helper control invalid")
        state,attempt,argv,env,config,admitted,startup=_read_packet(fd,protocol)
        if cooperative:
            total=startup+COOPERATIVE_TOTAL_NS
            preflight=_next_phase(_preflight_upper(startup,total))
            _cooperative_guard(fd,interrupted,preflight,1)
        stage=81
        if state!=rt.S or config!=rt.CONFIG.identity_digest:raise ValueError("owned helper configuration changed")
        stage=82
        intent,start,done=_files(state,attempt)
        record=_intent(state,attempt,protocol)
        if not _equal(waiting._read(intent),record):raise ValueError("owned helper intent mismatch")
        slot="v2-"+attempt["token"];lease=rt.lease_path(slot)
        # Gate belongs solely to the supervisor. Only the shared short
        # launch serial is acquired here, immediately around direct spawn.
        # Readiness/persistence and stopping never hold this lock.
        serial=rt.launch_serial(wait=min(2,_remaining(preflight,1))) if cooperative else rt.launch_serial()
        with serial:
            if cooperative:_cooperative_guard(fd,interrupted,preflight,1)
            stage=81;rt.ensure_current_config()
            stage=82
            lr=waiting._read(lease,waiting.LEASE_LIMIT)
            if (type(lr) is not dict or lr.get("phase")!="starting"
                    or lr.get("launch_id")!=attempt["launch_id"] or lr.get("task")!=attempt["task"]
                    or lr.get("created_at")!=attempt["created_at"] or lr.get("supervisor")!=attempt["owner_pid"]
                    or lr.get("supervisor_birth")!=attempt["supervisor_birth"]
                    or type(lr.get("owned_helper_protocol")) is not int or lr["owned_helper_protocol"]!=protocol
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
            options={}
            if protocol==COOPERATIVE_PROTOCOL:
                if any(key in env for key in COOPERATIVE_FDS):
                    raise ValueError("reserved cooperative helper environment")
                stop_reader,stop_writer=os.pipe();worker_fds.append(stop_reader)
                worker_ready,report_writer=os.pipe();worker_fds.append(report_writer)
                ack_reader,ack_writer=os.pipe();worker_fds.append(ack_reader)
                # No writer of the shutdown pipe or guardian-facing endpoints
                # are inherited by the helper, payload, or other processes.
                env={**env,**{k:os.fsencode(str(v)) for k,v in zip(COOPERATIVE_FDS,worker_fds)}}
                options["pass_fds"]=tuple(worker_fds)
            if cooperative:_cooperative_guard(fd,interrupted,preflight,1)
            child=subprocess.Popen(argv,env=env,start_new_session=True,stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**options)
            for w in worker_fds:os.close(w)
            worker_fds.clear()
        stage=85
        if cooperative:_cooperative_guard(fd,interrupted,preflight,1)
        observed=rt.proc_table().get(child.pid)
        if not observed or observed[0]!=os.getpid() or observed[1]!=child.pid:
            raise ValueError("owned helper child identity unavailable")
        if child.poll() is not None:stage=86;raise ValueError("owned helper exited before readiness")
        record.update(guardian_pid=os.getpid(),guardian_birth=own[2],child_pid=child.pid,
                      child_birth=observed[2],child_pgid=child.pid)
        if cooperative:
            _cooperative_guard(fd,interrupted,preflight,1)
            worker=_next_phase(total)
            _stage_write(ready,struct.pack(">cQ",b"W",worker),preflight,1,cancel_fd=fd)
            report=_cooperative_report(worker_ready,worker,fd)
            os.close(worker_ready);worker_ready=None
            _cooperative_guard(fd,interrupted,worker,2)
            proof=_next_phase(total)
            _stage_write(ready,struct.pack(">cQ",b"P",proof),worker,2,cancel_fd=fd)
            record.update(_worker_record(child,report,rt.proc_table(),attempt["owner_pid"],os.getpid(),observed[2]))
            _cooperative_guard(fd,interrupted,proof,3)
        waiting._publish_new(start,record)
        if cooperative:_cooperative_guard(fd,interrupted,proof,3)
        if child.poll() is not None:stage=86;raise ValueError("owned helper exited before readiness")
        if cooperative:
            # Proof is durable before ACK; absent arm proof never permits recovery.
            _stage_write(ack_writer,b"A",proof,3,cancel_fd=fd)
            os.close(ack_writer);ack_writer=None
            _cooperative_guard(fd,interrupted,proof,3)
            waiting._publish_new(_armed_file(state,attempt),record)
            _cooperative_guard(fd,interrupted,proof,3)
            if child.poll() is not None:stage=86;raise ValueError("owned helper exited before readiness")
            _stage_write(ready,b"R",proof,3,cancel_fd=fd)
        elif os.write(ready,b"R")!=1:raise ValueError("owned helper readiness unavailable")
        os.close(ready);ready=None
        stage=87
        while True:
            code=child.poll()
            if code is not None:
                reason="natural";break
            reason="signal" if interrupted[0] else None
            if not reason and select.select([fd],[],[],.1)[0]:
                if os.read(fd,1)!=b"":raise ValueError("owned helper control invalid")
                reason="eof"
            if reason:
                if stop_writer is not None:
                    os.close(stop_writer);stop_writer=None
                    try:code=child.wait(timeout=COOPERATIVE_GRACE)
                    except subprocess.TimeoutExpired:code=_terminate(child)
                else:code=_terminate(child)
                break
        stage=88
        if stop_writer is not None:os.close(stop_writer);stop_writer=None
        # Only a direct launcher wait result is recorded. The supervisor and
        # recovery, not this guardian, independently establish worker absence.
        waiting._publish_new(done,{**record,"exit_code":code,"stop_reason":reason})
        return 0
    except BaseException as exc:
        if isinstance(exc,StartupDeadline):stage=89+exc.phase
        # Preserve uncertainty: never manufacture a terminal receipt if
        # ready/stop identity or persistence failed. Only a static phase
        # code can reach the parent; no exception text or secret metadata.
        if stop_writer is not None:
            os.close(stop_writer);stop_writer=None
        if child is not None:
            try:_terminate(child)
            except BaseException:pass
        return stage
    finally:
        for w in worker_fds:os.close(w)
        for w in (stop_writer,worker_ready,ack_writer):
            if w is not None:os.close(w)
        os.close(fd)
        if ready is not None:os.close(ready)


if __name__=="__main__":
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    try:
        sys.exit(guardian_main(int(sys.argv[1]),int(sys.argv[2]),int(sys.argv[3]) if len(sys.argv)==4 else PROTOCOL))
    except (OSError,ValueError,IndexError):
        sys.exit(75)
