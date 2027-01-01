"""Fixed, owner-approved disk recovery in a selected protected queue.

This is not general native add or a resource-floor override. The local cleanup
policy is separately owner-approved, digest pinned, and not distributed here.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import sys
import time

from resource_payload import PrivateRecords, _strict_json, reject
from resource_waiting import native_attempt


LABEL = "local-disk-maintenance"
TOKEN = re.compile(r"[0-9a-f]{32}", re.ASCII)
TASK = re.compile(r"0|[1-9][0-9]{0,9}", re.ASCII)
STEPS = ("reserved", "bound", "returned", "claimed", "result")
READ_OBSERVATION_SECONDS = 4


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"))+"\n").encode("ascii")


@contextlib.contextmanager
def quiet_policy():
    # The policy's local owner-managed logs remain its responsibility.
    # Never relay policy stdout/stderr (including subprocess output) into
    # native Pueue history or command replies.
    sys.stdout.flush(); sys.stderr.flush()
    originals = (os.dup(1), os.dup(2))
    try:
        with open(os.devnull, "wb", buffering=0) as sink:
            os.dup2(sink.fileno(), 1); os.dup2(sink.fileno(), 2)
            try: yield
            finally: sys.stdout.flush(); sys.stderr.flush()
    finally:
        for fd, original in zip((1,2), originals):
            os.dup2(original, fd); os.close(original)


def encoding(value):
    match = re.fullmatch(r"0x([0-9A-Fa-f]{1,8}):0x[0-9A-Fa-f]{1,8}:0x[0-9A-Fa-f]{1,8}", value or "")
    return bool(match and int(match[1], 16) == os.geteuid())


def unscheduled(row):
    return row.get("status") == {"Stashed": {"enqueue_at": None}} or set(row.get("status",{})) == {"Done"}


def sync(path):
    with PrivateRecords(path)._directory() as fd:
        os.fsync(fd)


class FixedMaintenance:
    def __init__(self, rt, transport):
        if not rt.INSTALLED or rt.SOURCE_DELIVERY is not transport:
            raise reject()
        self.rt = rt
        self.transport = transport
        self.endpoint = transport.endpoint
        self.root = rt.S / "resource-maintenance-v1"
        self.current = self.root / "current"
        self.pin, self.program = self.policy()
        self.argv = [str(rt.B / "disk-maintenance"), "clean"]
        self.submitted = False
        self.submitted_id = None

    def policy(self):
        self.endpoint.verify()
        with PrivateRecords(self.root)._directory(): pass
        meta = _strict_json(self.endpoint.private(self.root / "policy.json", 4096))
        code = self.endpoint.private(self.root / "policy.py", 256*1024)
        expected = {"schema": 1, "deployment": self.endpoint.queue,
                    "queue_config": self.endpoint.config_digest,
                    "manager_config": self.rt.CONFIG.identity_digest,
                    "policy_sha256": hashlib.sha256(code).hexdigest()}
        if type(meta) is not dict or canonical(meta) != canonical(expected): raise reject()
        return expected, code

    def verify(self):
        if self.policy() != (self.pin, self.program): raise reject()

    def read(self, step):
        return _strict_json(self.endpoint.private(self.current / step, 4096))

    def write(self, step, value):
        with PrivateRecords(self.current)._directory() as fd:
            PrivateRecords(self.current)._publish_record(fd, step, canonical(value))

    def stages(self):
        with PrivateRecords(self.current)._directory() as fd:
            names = set(os.listdir(fd))
        if names != set(STEPS[:len(names)]) or not names: raise reject()
        return len(names)

    def row(self, tasks, token, ident, created=None):
        if type(ident) is not str or not TASK.fullmatch(ident): raise reject()
        row = tasks.get(ident)
        expected = [*self.argv, token]
        if (type(row) is not dict or type(row.get("id")) is not int or str(row["id"]) != ident
                or row.get("group") != "heavy" or row.get("label") != LABEL
                or type(row.get("command")) is not str or shlex.split(row["command"]) != expected
                or row.get("original_command") != row["command"]
                or row.get("path") != str(self.endpoint.cwd) or type(row.get("created_at")) is not str
                or (created is not None and row["created_at"] != created)):
            raise reject()
        env = row.get("envs")
        native = self.endpoint.native_env()
        if type(env) is not dict or any(env.get(k) != v for k, v in native.items()):
            raise reject()
        # macOS adds its account text encoding to spawned subprocesses.
        # Accept only that numeric UID-bound OS metadata, not arbitrary
        # additional native task variables.
        if set(env) - set(native) - {"PUEUE_WORKER_ID", "PUEUE_GROUP", "__CF_USER_TEXT_ENCODING"}: raise reject()
        if "__CF_USER_TEXT_ENCODING" in env and not encoding(env["__CF_USER_TEXT_ENCODING"]): raise reject()
        return row

    def invocation(self, row):
        if Path.cwd() != self.endpoint.cwd: raise reject()
        native = self.endpoint.native_env()
        if any(os.environ.get(k) != v for k,v in native.items()): raise reject()
        for k in ("PUEUE_GROUP","PUEUE_WORKER_ID"):
            if row["envs"].get(k) != os.environ.get(k): raise reject()
        value = os.environ.get("__CF_USER_TEXT_ENCODING")
        if value is not None and (not encoding(value)
                or row["envs"].get("__CF_USER_TEXT_ENCODING", value) != value):
            raise reject()

    def no_children(self):
        rows = self.rt.HOST.process_rows_without_probe()
        if os.getpid() not in rows: raise reject()
        owned = {os.getpid()}
        while True:
            expanded = owned | {p for p, row in rows.items() if row[0] in owned}
            if expanded == owned: break
            owned = expanded
        if any(not rows[p][3].startswith("Z") for p in owned - {os.getpid()}): raise reject()

    def reserve(self, tasks):
        # A completed receipt may be archived only after independently
        # observing the same terminal native job. Partial receipts HOLD.
        if os.path.lexists(self.current):
            if self.stages() != len(STEPS): raise reject()
            token = self.reserved()
            ident, created = self.bound(token)
            row = self.row(tasks, token, ident, created)
            claim, result = self.read("claimed"), self.read("result")
            code = result.get("code")
            if (self.read("returned") != {"queued": True}
                    or type(claim) is not dict or set(claim) != {"attempt"}
                    or result != {**claim, "code": code} or type(code) is not int or not 0 <= code <= 255
                    or tuple(claim["attempt"]) != native_attempt(row["status"])
                    or set(row["status"]) != {"Done"}
                    or row["status"]["Done"]["result"] != ("Success" if code == 0 else {"Failed": code})):
                raise reject()
            archive = self.root / ("completed-" + token)
            if os.path.lexists(archive): raise reject()
            os.rename(self.current, archive); sync(self.root)
        token = secrets.token_hex(16)
        self.current.mkdir(mode=0o700); sync(self.root)
        self.write("reserved", {"token": token, "pin": self.pin})
        return token

    def reserved(self):
        data = self.read("reserved")
        if (type(data) is not dict or set(data) != {"token", "pin"}
                or type(data["token"]) is not str or not TOKEN.fullmatch(data["token"])
                or data["pin"] != self.pin): raise reject()
        return data["token"]

    def bound(self, token):
        data = self.read("bound")
        if (type(data) is not dict or set(data) != {"id", "created", "token"}
                or data["token"] != token or type(data["created"]) is not str):
            raise reject()
        return data["id"], data["created"]

    def snapshot_locked(self, gate):
        # Exactly one freshly authenticated projected snapshot. This scope
        # ends before any policy callback, registry/index write, or native
        # add/enqueue. A caller already holding START does not reacquire it.
        self.verify()
        if gate is None or getattr(gate,"fd",None) is None: raise reject()
        s = self.rt.state_locked(gate)
        self.verify()
        if not self.rt.valid(s): raise reject()
        return s

    def shared_observation(self, read):
        # Reuse the existing 4s read-only budget. Count the bounded SH wait
        # in it, arm only after ownership, disarm before gate teardown.
        # Never arm across owner policy or any writer/EX phase.
        deadline=time.monotonic()+READ_OBSERVATION_SECONDS
        self.rt.observation_alarm_owner()
        try:
            with self.rt.observation_gate() as gate:
                with self.rt.observation_budget(deadline):
                    result=read(gate)
            if time.monotonic()>=deadline:raise reject()
            return result
        except self.rt.ObservationExpired:
            raise reject() from None

    def snapshot(self):
        # Poll/plan callbacks use a fresh bounded pure read each time.
        return self.shared_observation(self.snapshot_locked)

    def no_leases(self, own_fence=None):
        if own_fence is None:
            self.rt.check_emergency()
        else:
            name, proof = own_fence
            fences = {n for n in self.rt.state_names() if n.startswith("resource-") and n.endswith("-emergency.json")}
            if fences != {name} or self.endpoint.private(self.rt.S/name,4096) != canonical(proof): raise reject()
        if self.rt.lease_names(): raise reject()
        for slot in ("heavy", "extra"): self.rt.check_lease(slot)

    def submit(self):
        # The only raw exception: one exact fixed worker, selected queue,
        # no arbitrary argv, cwd, env, or minimum-floor override.
        if self.submitted: raise reject()
        self.submitted = True
        with self.rt.Gate(wait=30) as gate:
            s = self.snapshot_locked(gate)
            self.no_leases()
            if any(not unscheduled(row) for row in s["tasks"].values()): raise reject()
            free = self.rt.HOST.disk_free_bytes() / 2**30
            if free >= 25: return None
            history=getattr(self.transport,"history_runtime",None)
            if history is not None:
                # Never spend a promised native slot on a fixed raw worker.
                import resource_intake
                if resource_intake.read(self.transport) is not None:raise reject()
            before_raw=self.transport.raw() if history is not None else None
            token = self.reserve(s["tasks"])
            prior=history.begin_maintenance(self,gate,token,before_raw) if history is not None else None
            ident = self.endpoint.call(["add", "--stashed", "--group", "heavy",
                        "--priority="+("10" if free < 15 else "-10"), "--label", LABEL,
                        "--print-task-id", "--escape", "--", *self.argv, token]).strip().decode("ascii")
            raw = self.transport.raw()["tasks"]
            previous=s["tasks"] if before_raw is None else before_raw["tasks"]
            if set(raw) != set(previous) | {ident} or ident in previous: raise reject()
            row = self.row(raw, token, ident)
            if row["status"] != {"Stashed": {"enqueue_at": None}}: raise reject()
            self.write("bound", {"id": ident, "created": row["created_at"], "token": token})
            if history is not None:history.finish_maintenance(self,gate,token,ident,prior)
            self.verify()
            self.endpoint.call(["enqueue", ident])
            self.write("returned", {"queued": True})
            self.submitted_id = ident
            return ident

    def running(self, token, ident, created, *, gate, own_fence=None):
        s = self.snapshot_locked(gate)
        owned, row = self.rt.own(s, "heavy", maintenance=True)
        if (owned != ident or self.rt.other(s, ident)
                or any(not unscheduled(t) for i,t in s["tasks"].items() if i!=ident)): raise reject()
        row = self.row(s["tasks"], token, ident, created)
        if (set(row["status"]) != {"Running"} or row["envs"].get("PUEUE_GROUP") != "heavy"
                or not TASK.fullmatch(str(row["envs"].get("PUEUE_WORKER_ID","")))
                or row["envs"]["PUEUE_WORKER_ID"] != os.environ.get("PUEUE_WORKER_ID")):
            raise reject()
        attempt = native_attempt(row["status"])
        if attempt is None: raise reject()
        self.invocation(row)
        self.no_leases(own_fence)
        return list(attempt), s

    def clean(self, token, policy):
        # Retain existing two-slot exclusivity for the entire cleanup.
        with self.rt.lock(self.rt.HEAVY), self.rt.lock(self.rt.EXTRA):
            with self.rt.Gate(wait=30) as gate:
                self.verify()
                if self.stages() != 3 or self.reserved() != token or self.read("returned") != {"queued": True}:
                    raise reject()
                ident, created = self.bound(token)
                attempt, _ = self.running(token, ident, created, gate=gate)
                proof = {"attempt": attempt}
                self.no_children()
                self.write("claimed", proof)
                # A worker death/unknown cleanup must prevent ordinary
                # admission, not merely the next maintenance poll.
                fence = ("resource-fixed-maintenance-"+token+"-emergency.json",
                         {"token":token,"task":ident,"created":created,"attempt":attempt,"pin":self.pin})
                with PrivateRecords(self.rt.S)._directory() as fd:
                    PrivateRecords(self.rt.S)._publish_record(fd, fence[0], canonical(fence[1]))
            def view_locked(gate):
                # Policy must recheck at every destructive boundary; this
                # callback is pinned to the claimed generation/attempt.
                current, s = self.running(token, ident, created, gate=gate, own_fence=fence)
                if current != attempt or self.read("claimed") != proof: raise reject()
                return s
            def view():
                # No START gate is held through owner policy code; each
                # policy view observes again under the same bounded SH gate.
                return self.shared_observation(view_locked)
            view()
            with quiet_policy():
                code, reconciled = policy(ident, view)
            if type(code) is not int or not 0 <= code <= 255 or reconciled is not True: raise reject()
            with self.rt.Gate(wait=30) as gate:
                view_locked(gate)
                self.no_children()
                self.write("result", {**proof, "code": code})
                with PrivateRecords(self.rt.S)._directory() as fd:
                    if self.endpoint.private(self.rt.S/fence[0],4096)!=canonical(fence[1]): raise reject()
                    os.unlink(fence[0],dir_fd=fd);os.fsync(fd)
            return code

    def hooks(self):
        # Owner-selected local code, not a sandbox. Its exact bytes and
        # API are explicit; no old-policy fallback or arbitrary file path.
        self.verify()
        ns = {"__name__": "_local_maintenance_policy"}
        exec(compile(self.program, "<owner-maintenance-policy>", "exec"), ns)
        if ns.get("MAINTENANCE_API") != 1 or any(not callable(ns.get(n)) for n in ("poll","plan","clean","reconciled")):
            raise reject()
        return ns


def main(argv=None):
    import resource_runtime as rt
    argv = sys.argv[1:] if argv is None else argv
    try:
        if not rt.INSTALLED: raise reject()
        rt.activate_protected_fixture_observer()
        transport = rt.SOURCE_DELIVERY
        if transport is None: raise reject()
        from resource_protected import InstalledTransport
        if type(transport) is not InstalledTransport: raise reject()
        lane = FixedMaintenance(rt, transport)
        if argv in (["tick"], ["poll"], ["plan"]):
            with quiet_policy():
                hooks = lane.hooks()
                if argv == ["plan"]: result = hooks["plan"](lane.snapshot)
                else: result = hooks["poll"](argv == ["tick"], lane.snapshot, lane.submit)
            if type(result) is not int or not 0 <= result <= 255: raise reject()
            if lane.submitted_id is not None: print(lane.submitted_id,flush=True)
            else: print("FIXED MAINTENANCE NO ADD",flush=True)
            return result
        if len(argv) == 2 and argv[0] == "clean" and TOKEN.fullmatch(argv[1]):
            # Do not even load the policy code before authenticated native
            # admission. clean() calls this hook only after its claim.
            def policy(ident, view):
                hooks=lane.hooks()
                code=hooks["clean"](ident, view)
                return code,hooks["reconciled"](ident, view)
            return lane.clean(argv[1],policy)
        raise reject()
    except Exception:
        print("BLOCK: fixed disk maintenance held", file=sys.stderr)
        return 75
