#!/usr/bin/env python3
"""Test-only connection between the M1 ledger and an isolated native queue."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import runpy
import select
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from resource_ledger import Ledger, canonical, digest, sync_dir, unique_object
from resource_m1_dispatch import dispatch_once, reconcile_terminal

ROOT = Path("/tmp").resolve()
BRIDGE = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, require, executable = (BRIDGE[key] for key in ("NativeQueue", "require", "executable"))
RECOVERY_HARNESS = runpy.run_path(str(HERE.with_name("native-pueue-cancel-recovery.py")))


def uuid4():
    return str(uuid.uuid4())


def now():
    return datetime.now(timezone.utc)


def projection(ledger, rid):
    # The prototype exposes no projection reader. This fixture reads the
    # verified event behind the projection in the same SQLite transaction.
    with ledger.connection() as conn:
        conn.execute("BEGIN")
        ledger.verify(conn)
        row = conn.execute(
            "SELECT e.generation,e.kind,e.payload "
            "FROM projection p JOIN events e ON p.id=e.id AND p.op=e.op "
            "WHERE p.id=?", (rid,)).fetchone()
        require(row is not None, "fixture request projection is absent")
        return row[0], row[1], json.loads(row[2], object_pairs_hook=unique_object)


def native_match(snapshot, intent):
    """Observe pinned 4.0.5 status --json; incomplete or uncertain is HOLD."""
    try:
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("tasks"), dict):
            raise ValueError
        if type(snapshot["groups"]["default"]["parallel_tasks"]) is not int:
            raise ValueError
        if snapshot["groups"]["default"]["parallel_tasks"] != 1:
            raise ValueError
        lower = datetime.fromisoformat(intent["started_at"])
        upper = now()
        candidates = []
        for identifier, row in snapshot["tasks"].items():
            if not isinstance(identifier, str) or not identifier.isascii() or not identifier.isdecimal():
                raise ValueError
            if type(row["id"]) is not int or identifier != str(row["id"]):
                raise ValueError
            if not all(isinstance(row[key], str) for key in
                       ("command", "original_command", "path", "group", "created_at")):
                raise ValueError
            if row["label"] is not None and not isinstance(row["label"], str):
                raise ValueError
            entered = datetime.fromisoformat(row["created_at"])
            if entered.utcoffset() is None:
                raise ValueError
            status = row["status"]
            if not isinstance(status, dict) or len(status) != 1:
                raise ValueError
            words = shlex.split(row["command"])
            if row["label"] == intent["label"] or intent["token"] in words:
                matching = (
                    words == intent["argv"] and row["original_command"] == row["command"]
                    and row["path"] == intent["cwd"] and row["group"] == intent["group"]
                    and row["label"] == intent["label"] and lower <= entered <= upper
                    and status == {"Stashed": {"enqueue_at": None}}
                )
                # An inconsistent correlation is not safe absence.
                candidates.append((identifier, row["created_at"]) if matching else None)
        if len(candidates) == 1 and candidates[0] is not None:
            identifier, creation = candidates[0]
            return {"native_id": identifier, "created_at": creation}
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    return None


def check_fixture_root(root):
    entry = root.lstat()
    require(root.parent == ROOT and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(entry.st_mode) and entry.st_uid == os.getuid()
            and stat.S_IMODE(entry.st_mode) == 0o700 and Path.cwd() == root,
            "not an owned private fixture root")


def controller(root, namespace, rid):
    """Reconciliation subprocess: no native client, mutation or fallback."""
    check_fixture_root(root)
    ledger = Ledger(root / "ledger", namespace)
    generation, kind, intent = projection(ledger, rid)
    if (generation, kind) != (1, "registration_intent"):
        return {"outcome": "hold", "reason": "not_registration_intent"}
    try:
        snapshot = json.load(sys.stdin, object_pairs_hook=unique_object)
    except ValueError:
        return {"outcome": "hold", "reason": "registration_uncertain"}
    native = native_match(snapshot, intent)
    if native is None:
        return {"outcome": "hold", "reason": "registration_uncertain"}
    evidence = {**intent, **native}
    ledger.transition(rid, uuid4(), generation, "stashed", evidence)
    return {"outcome": "recovered", **native}


def reopen_controller(q, namespace, rid, snapshot):
    result = subprocess.run(
        [sys.executable, "-B", str(HERE), "--controller", namespace, rid],
        cwd=q.root, env=q.env, input=snapshot, capture_output=True, text=True, timeout=12,
        check=True)
    return json.loads(result.stdout, object_pairs_hook=unique_object)


def registration_intent(ledger, root, marker, *, payload=None, group="default", command=None):
    rid, token = uuid4(), uuid4()
    argv = [str(Path(sys.executable).resolve()), "-B", "-c",
            payload or "import pathlib,sys; pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n')",
            str(marker), token] if command is None else command(token)
    intent = {
        "token": token, "label": "fixture-m1-" + token, "cwd": str(root),
        "group": group, "argv": argv,
        "started_at": now().isoformat(),
    }
    require(ledger.accept(rid, digest([intent[k] for k in ("cwd", "argv", "group", "label")]),
                          uuid4()) == "accepted", "fixture request not accepted")
    op = uuid4()
    require(ledger.transition(rid, op, 0, "registration_intent", intent) == "committed",
            "intent not durable before registration")
    return rid, intent


def add_with_lost_ack(q, intent):
    # Use the same config/endpoint guard as NativeQueue.cli. Discard the
    # CLI response at the fixture-controller boundary: no native ID is
    # exposed to the registering process or entered into the ledger.
    q.check_config()
    require(q.owns_endpoint(), "isolated native endpoint is not ready")
    subprocess.run(
        [q.client, "--config", str(q.config), "--color", "never", "add", "--stashed",
         "--print-task-id", "--escape", "--group", intent["group"], "--label", intent["label"],
         "--", *intent["argv"]],
        cwd=q.root, env=q.env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        timeout=BRIDGE["CLI_TIMEOUT"], check=False,
    )


def exercise(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")
    namespace = uuid4()
    ledger = Ledger.initialize(q.root / "ledger", namespace)
    hold = {"outcome": "hold", "reason": "registration_uncertain"}

    missing, missing_intent = registration_intent(ledger, q.root, q.root / "missing.txt")
    require(reopen_controller(q, namespace, missing, q.cli("status", "--json")) == hold
            and projection(ledger, missing) == (1, "registration_intent", missing_intent)
            and q.tasks() == {}, "missing native outcome was not held without a mutation")

    marker = q.root / "execution-count.txt"
    rid, intent = registration_intent(ledger, q.root, marker)
    add_with_lost_ack(q, intent)
    before = q.tasks()
    require(len(before) == 1 and not marker.exists()
            and projection(ledger, rid) == (1, "registration_intent", intent),
            "lost reply did not leave one unacknowledged, unstarted task")
    # A separate job completing on the only slot gives affirmative
    # evidence that the unacknowledged stash did not consume it.
    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(not marker.exists(), "registration launched before explicit release")

    # The new controller sees only disk plus a snapshot, never the add output.
    # A structurally incomplete snapshot is not treated as an authoritative zero/one.
    snapshot = json.loads(q.cli("status", "--json"), object_pairs_hook=unique_object)
    untrusted_id = next(iter(before))  # observed for fixture assertions only
    for key, value in (("created_at", None), ("path", str(q.root / "different-cwd")),
                       ("group", "different-group"), ("command", "/usr/bin/true")):
        rejected = json.loads(json.dumps(snapshot))
        if value is None:
            del rejected["tasks"][untrusted_id][key]
        else:
            rejected["tasks"][untrusted_id][key] = value
        require(reopen_controller(q, namespace, rid, json.dumps(rejected)) == hold
                and projection(ledger, rid) == (1, "registration_intent", intent),
                f"incomplete or inconsistent native {key} was not held")
    recovered = reopen_controller(q, namespace, rid, json.dumps(snapshot))
    require(recovered.get("outcome") == "recovered", "new controller did not recover the stash")
    jid = recovered["native_id"]
    native = {"native_id": jid, "created_at": recovered["created_at"]}
    require(list(before) == [jid]
            and native["created_at"] == before[jid]["created_at"]
            and projection(ledger, rid) == (2, "stashed", {**intent, **native})
            and q.status(jid, "Stashed") == before[jid] and not marker.exists(),
            "reopened controller did not persist the exact native receipt")

    # This is explicit test authorization, not a production admission or
    # a model of compare-and-act. No actor outside the fixture can mutate
    # the private namespace. Make one ordinary enqueue of the proven ID.
    seen = json.loads(q.cli("status", "--json"), object_pairs_hook=unique_object)
    require(native_match(seen, intent) == native,
            "stash identity changed before explicit dispatch")
    ledger.transition(rid, uuid4(), 2, "dispatch_intent", native)
    q.cli("enqueue", jid)
    done = q.status(jid, "Done", "Success")
    require(done["created_at"] == native["created_at"] and marker.read_bytes() == b"run\n",
            "explicit same-ID dispatch did not launch exactly once")
    # Leave the projection at dispatch intent to model an unavailable
    # terminal receipt. Reopening still cannot re-register or replay.
    q.stop()
    q.start()
    require(q.status(jid, "Done", "Success") == done, "terminal state changed after restart")
    require(reopen_controller(q, namespace, rid, q.cli("status", "--json")) ==
            {"outcome": "hold", "reason": "not_registration_intent"},
            "recovery treated a dispatch intent as registration authority")
    require(marker.read_bytes() == b"run\n", "fixture executed again")

    # Construct two correlated stashes deliberately in this private queue.
    # Neither becomes authoritative; the controller only reads and holds.
    duplicate, dup_intent = registration_intent(ledger, q.root, q.root / "duplicates.txt")
    for _ in range(2):
        q.add(*dup_intent["argv"], options=("--stashed", "--group", dup_intent["group"],
                                           "--label", dup_intent["label"]))
    dup_before = q.tasks()
    require(sum(row["label"] == dup_intent["label"] for row in dup_before.values()) == 2
            and reopen_controller(q, namespace, duplicate, q.cli("status", "--json")) == hold
            and projection(ledger, duplicate) == (1, "registration_intent", dup_intent)
            and q.tasks() == dup_before and not (q.root / "duplicates.txt").exists(),
            "ambiguous native outcomes were not held without a mutation")
    q.stop()


def registrar(root, namespace, client, daemon_pid):
    """Owned controller child used only by the process-death fixture."""
    check_fixture_root(root)
    require(Path(os.environ["HOME"]) == root / "home", "not a private fixture HOME")
    client = executable(client)
    expected_pid = int(daemon_pid)
    config = root / "queue.yml"

    def cli(*args):
        BRIDGE["check_private_config"](config, BRIDGE["config_payload"](root))
        require(BRIDGE["endpoint_owned"](root / "p.sock", root / "p.pid", expected_pid),
                "registrar lost its isolated endpoint")
        return subprocess.run(
            [client, "--config", str(config), "--color", "never", *args],
            cwd=root, env=os.environ, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, timeout=BRIDGE["CLI_TIMEOUT"], check=True).stdout

    ledger = Ledger(root / "ledger", namespace)
    rid, intent = registration_intent(ledger, root, root / "crash-execution-count.txt")
    jid = cli("add", "--stashed", "--print-task-id", "--escape", "--group", intent["group"],
              "--label", intent["label"], "--", *intent["argv"]).strip()
    require(jid.isascii() and jid.isdecimal(), "registrar did not receive a valid native ID")

    # There is no outstanding native mutation at this boundary: add
    # returned a valid ID, which stays in this child's memory. The
    # rendezvous exposes only the logical ID, never the native receipt.
    ready = root / "registration-ready"
    staged = root / "registration-ready.tmp"
    with staged.open("x", encoding="ascii") as stream:
        stream.write(rid + "\n")
    staged.rename(ready)

    # This pipe is owned by the harness. If it dies or the rendezvous
    # times out, do not write a receipt or launch anything.
    readable, _, _ = select.select([sys.stdin], [], [], 12)
    if not readable or sys.stdin.buffer.read(1) != b"C":
        return
    observed = native_match(json.loads(cli("status", "--json"), object_pairs_hook=unique_object),
                            intent)
    require(observed is not None and observed["native_id"] == jid,
            "registrar's receipt does not match the isolated native stash")
    require(ledger.transition(rid, uuid4(), 1, "stashed", {**intent, **observed}) == "committed",
            "registrar did not persist the native receipt")


class FixtureDispatchAuthority:
    """Explicit authority for one harmless, exclusively owned fixture queue."""
    def __init__(self, q, *, lose_enqueue_reply=False):
        check_fixture_root(q.root)
        self.queue = q
        self.lose_enqueue_reply = lose_enqueue_reply
        self.enqueue_count = 0
        self.depth = 0

    @contextmanager
    def locked(self):
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(self.queue.root / "fixture-dispatch.lock", flags, 0o600)
        try:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == os.getuid()
                    and stat.S_IMODE(st.st_mode) == 0o600 and st.st_nlink == 1,
                    "invalid fixture dispatch lock")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.depth = 1
            yield
        finally:
            self.depth = 0
            os.close(fd)

    def incarnation(self):
        q = self.queue
        require(self.depth == 1, "fixture native observation outside lock")
        q.check_config()
        require(q.owns_endpoint(), "fixture native endpoint not ready")
        st = q.socket.lstat()
        return q.child.pid, q.starts, st.st_dev, st.st_ino

    def observe(self):
        inc = self.incarnation()
        snapshot = json.loads(self.queue.cli("status", "--json"), object_pairs_hook=unique_object)
        require(inc == self.incarnation(), "fixture daemon changed during observation")
        return inc, snapshot

    def enqueue(self, task_id, incarnation):
        require(self.incarnation() == incarnation, "fixture daemon changed before enqueue")
        self.enqueue_count += 1
        self.queue.cli("enqueue", task_id)
        if self.lose_enqueue_reply:
            raise subprocess.TimeoutExpired("discarded fixture enqueue acknowledgement", 1)
        require(self.incarnation() == incarnation, "fixture daemon changed during enqueue")
        return True


class ControllerQueue(NativeQueue):
    """Borrow only the explicit fixture endpoint, never its lifecycle."""
    def __init__(self, root, client, daemon_pid, starts):
        check_fixture_root(root)
        require(Path(os.environ["HOME"]) == root / "home", "not a private fixture HOME")
        self.root, self.client = root, executable(client)
        self.socket, self.pid_file = root / "p.sock", root / "p.pid"
        self.config = root / "queue.yml"
        self.payload = BRIDGE["config_payload"](root)
        self.expected_pid, self.starts = int(daemon_pid), int(starts)
        require(self.expected_pid > 1 and self.starts >= 1, "invalid fixture endpoint identity")
        self.env = dict(os.environ)

    def owns_endpoint(self):
        return BRIDGE["endpoint_owned"](self.socket, self.pid_file, self.expected_pid)


def read_fixture_receipt(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
                "invalid fixture receipt")
        data = stream.read(2049)
    require(0 < len(data) <= 2048, "invalid fixture receipt size")
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
    require(type(doc) is dict and set(doc) == {"pid", "token"} and
            type(doc["pid"]) is int and doc["pid"] > 1,
            "invalid fixture receipt body")
    return doc


class ReservationAuthority(FixtureDispatchAuthority):
    def incarnation(self):
        q = self.queue
        require(self.depth == 1, "fixture native observation outside lock")
        q.check_config()
        require(q.owns_endpoint(), "fixture native endpoint not ready")
        st = q.socket.lstat()
        return q.expected_pid, q.starts, st.st_dev, st.st_ino

    def terminal_cleanup(self, stash, incarnation):
        q = self.queue
        require(self.incarnation() == incarnation, "fixture daemon changed during cleanup check")
        # This fixture's payload owns no children, and creates this receipt
        # exclusively with its own PID and exact registration token.
        live = read_fixture_receipt(q.root / ("receipt-" + stash.token))
        archive = read_fixture_receipt(q.root / ("archive-" + stash.token))
        require(live == archive and live["token"] == stash.token,
                "wrong fixture cleanup or archive")
        query = q.run(["/bin/ps", "-p", str(live["pid"]), "-o", "pid="])
        require(query.returncode == 1 and not query.stdout.strip() and not query.stderr.strip(),
                "fixture PID still present or process status unreadable")
        return {"lease_digest": digest(live), "archive_digest": digest(archive)}


def observed_file(path):
    """Read and fsync one owner-only regular fixture receipt."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600,
                "invalid supervised fixture evidence file")
        raw = stream.read(64 * 1024 + 1)
        require(0 < len(raw) <= 64 * 1024, "supervised fixture evidence exceeds bounds")
        os.fsync(stream.fileno())
        final = path.lstat()
        require((info.st_dev, info.st_ino) == (final.st_dev, final.st_ino),
                "fixture evidence replaced on read")
    return raw


def write_observation(path, payload):
    """Persist observed fixture evidence; never synthesize a recovery record."""
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(canonical(payload).encode("utf-8"))
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(path.parent)


class SupervisedReservationAuthority(ReservationAuthority):
    def terminal_cleanup(self, stash, incarnation):
        q = self.queue
        require(self.incarnation() == incarnation and stash.group == "unit",
                "wrong supervised fixture incarnation or group")
        RECOVERY_HARNESS["private_runtime"](q)
        rt, recovery = (RECOVERY_HARNESS[k] for k in ("rt", "recovery"))
        runtime_token = uuid.UUID(stash.token).hex
        slot = "v2-" + runtime_token
        live = rt.lease_path(slot)
        # Locks and process probes are the actual runtime ones, scoped to the
        # private supervisor directory and the explicit Pueue endpoint.
        try:
            with rt.Gate(wait=2), rt.lock(rt.S / ("resource-" + slot + ".lock")):
                require(not rt.exists_strict(live), "live supervisor lease still present")
                archives = sorted(rt.S.glob(
                    f"resource-v2-lease-recovered-{stash.native_id}-{runtime_token}-*.json"))
                original = [p for p in archives if not p.name.endswith("-evidence.json")]
                require(len(original) == 1 and len(archives) == 2,
                        "no unique preserved supervisor archive and recovery audit")
                archive = original[0]
                evidence = archive.with_name(archive.stem + "-evidence.json")
                require(evidence in archives, "native archive/audit pair does not match")
                original_raw = observed_file(archive)
                check_digest = hashlib.sha256(original_raw).hexdigest()
                expected = json.loads(observed_file(q.root / ("supervised-observed-" + stash.token)),
                                      object_pairs_hook=unique_object)
                require(expected == {"id": stash.native_id, "created_at": stash.created_at,
                                     "token": runtime_token, "lease_digest": check_digest},
                        "archive differs from the recorded original supervisor lease")
                sync_dir(rt.S)
                audit = json.loads(observed_file(evidence), object_pairs_hook=unique_object)
                sample = recovery.check(live, original_raw, rt.state(), recovery.snapshot())
                require(sample is not None and sample["task"] == stash.native_id
                        and sample["token"] == runtime_token and sample["result"] == "Killed"
                        and sample["created_at"] == stash.created_at
                        and audit.get("archive") == str(archive)
                        and canonical(audit.get("checks")) == canonical([sample, sample])
                        and observed_file(archive) == original_raw
                        and not rt.exists_strict(live),
                        "current native terminal/absence check does not match durable recovery audit")
                return {"lease_digest": expected["lease_digest"], "archive_digest": check_digest}
        except rt.Deferred as exc:
            raise RuntimeError("runtime cleanup still fenced") from exc


def exercise_supervised_reservation(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")
    q.cli("group", "add", "unit", "--parallel", "1")
    before = Path.cwd()
    os.chdir(q.root)
    try:
        RECOVERY_HARNESS["private_runtime"](q)
        wrapper = RECOVERY_HARNESS["configure_fixture"](q)
        rt, recovery, ad = (RECOVERY_HARNESS[k] for k in ("rt", "recovery", "ad"))
        ns = uuid4()
        ledger = Ledger.initialize(q.root / "ledger", ns)

        def register(seconds):
            def command(token):
                return [str(wrapper), "v2-run", "--class", "unit", "--token", uuid.UUID(token).hex,
                        "--disk-mib", "32", "--min-free-gib", "10", "--", token]
            req, row, token = register_owned_stash(
                q, ledger, None, group="unit", command=command)
            native_token, jid = uuid.UUID(token).hex, str(row["id"])
            require(ad.task_info(row) == ("unit", native_token, 32, 10),
                    "managed fixture is not recognized by runtime recovery")
            (q.root / (native_token + "-native-task.json")).write_text(json.dumps({
                "id": jid, "token": native_token, "seconds": seconds,
                "created_at": row["created_at"],
                # The shared fixture worker checks its exact native attempt
                # using this owned endpoint, never the default client/socket.
                "client": q.client, "daemon_pid": q.child.pid,
            }), encoding="utf-8")
            return req, row, token, native_token, jid

        req_a, row_a, token_a, native_a, jid_a = register(10)
        req_b, row_b, _, native_b, jid_b = register(0)
        observed = q.root / ("supervised-observed-" + token_a)
        slot_a = "v2-" + native_a
        lease_a = rt.lease_path(slot_a)
        ran_a = q.root / (native_a + "-launch-marker")
        ran_b = q.root / (native_b + "-launch-marker")
        manual = q.add("/usr/bin/true", options=("--stashed", "--group", "unit"))
        manual_row = q.status(manual, "Stashed")

        def b_held():
            return (run_dispatcher(q, ns, req_b, "supervised-dispatch") ==
                    ["hold", "dispatch_unproven", 0]
                    and q.status(jid_b, "Stashed") == row_b
                    and not ran_b.exists())

        require(run_dispatcher(q, ns, req_a, "supervised-lose_ack") ==
                ["hold", "dispatch_uncertain", 1], "A dispatch did not retain its durable intent")
        q.status(jid_a, "Running")

        def running_lease():
            try:
                doc = json.loads(lease_a.read_bytes())
            except FileNotFoundError:
                return None
            return doc if doc["phase"] == "running" and doc.get("leader_birth") and ran_a.exists() else None

        original_live = BRIDGE["wait_for"](running_lease, "actual runtime lease not observed")
        require(original_live["task"] == jid_a and original_live["created_at"] == row_a["created_at"]
                and rt.health_live(slot_a) and b_held(),
                "A lease ownership or B native stash not established")
        q.cli("kill", jid_a)
        terminal_a = q.status(jid_a, "Done", "Killed")
        require(run_dispatcher(q, ns, req_a, "supervised-reconcile") ==
                ["hold", "terminal_unproven", 0] and b_held(),
                "native cancellation alone released A reservation")

        # Preserve the exact actual orphan (already recorded as running before
        # the kill). Check eligibility under the original runtime gate and slot.
        with rt.Gate(wait=2):
            deadline = time.monotonic() + 12
            while True:
                try:
                    with rt.lock(rt.S / ("resource-" + slot_a + ".lock")):
                        raw = observed_file(lease_a)
                        verified = recovery.check(lease_a, raw, rt.state(), recovery.snapshot())
                        if verified:
                            owned = json.loads(raw, object_pairs_hook=unique_object)
                            require(verified["task"] == jid_a and verified["created_at"] == row_a["created_at"]
                                    and all(owned[k] == original_live[k] for k in (
                                        "pgid", "supervisor", "supervisor_birth", "leader_birth")),
                                    "post-cancel orphan did not match observed worker ownership")
                            write_observation(observed, {"id": jid_a, "created_at": row_a["created_at"],
                                                         "token": native_a,
                                                         "lease_digest": hashlib.sha256(raw).hexdigest()})
                            break
                except rt.LockBusy:
                    pass
                require(time.monotonic() < deadline, "actual supervised orphan never became recoverable")
                time.sleep(0.15)
            require(recovery.recover_locked() == [jid_a], "runtime did not archive the exact orphan")

        leaves = sorted(rt.S.glob(f"resource-v2-lease-recovered-{jid_a}-{native_a}-*.json"))
        require(len(leaves) == 2, "runtime archive and audit incomplete")
        archive, audit = (next(p for p in leaves if p.name.endswith(("-evidence.json" if evidence else ".json"))
                               and (evidence or not p.name.endswith("-evidence.json")))
                          for evidence in (False, True))

        # Negative neighbors are deliberate fixture-only removals/corruptions,
        # restored without rewriting the real evidence from recovery.
        def reject_without(path, wrong=None):
            backup = path.with_name(path.name + ".fixture-backup")
            path.rename(backup)
            try:
                if wrong is not None:
                    write_observation(path, wrong)
                require(run_dispatcher(q, ns, req_a, "supervised-reconcile") ==
                        ["hold", "terminal_unproven", 0] and b_held(),
                        "missing or mismatched runtime evidence released A")
            finally:
                if wrong is not None:
                    path.unlink()
                backup.rename(path)
                sync_dir(path.parent)

        reject_without(audit)
        bad = json.loads(raw, object_pairs_hook=unique_object)
        # Keep valid runtime-shaped fields, but change one instance identity.
        # The real archive's raw digest and audit cannot authorize this copy.
        bad["created_at"] = row_b["created_at"]
        if bad["created_at"] == row_a["created_at"]:
            bad["created_at"] = "2026-01-01T00:00:00+00:00"
        # The true runtime lease includes a floating wall clock, not accepted
        # by the M1 canonical value schema; encode only this deliberately bad
        # test copy with ordinary JSON.
        bad.pop("time", None)
        reject_without(archive, bad)
        require(run_dispatcher(q, ns, req_a, "supervised-reconcile") ==
                ["released", "terminal_verified", 0], "exact actual supervisor archive did not authorize release")
        require(run_dispatcher(q, ns, req_b, "supervised-dispatch") ==
                ["observed", "reservation_retained", 1], "B did not start its original owned stash")
        terminal_b = q.status(jid_b, "Done", "Success")
        require(terminal_b["created_at"] == row_b["created_at"]
                and ran_a.read_bytes() == b"run\n" and ran_b.read_bytes() == b"run\n"
                and not rt.lease_path("v2-" + native_b).exists()
                and q.status(manual, "Stashed") == manual_row,
                "supervised B, A, or unrelated manual stash changed identity")
        evidence = projection(ledger, req_a)[2]["archive"]
        require(evidence["archive_digest"] == evidence["lease_digest"] ==
                hashlib.sha256(raw).hexdigest(),
                "reservation release did not persist the real archived lease digest")
        q.stop()
        q.start()
        require(run_dispatcher(q, ns, req_a, "supervised-dispatch")[0] == "hold"
                and run_dispatcher(q, ns, req_b, "supervised-reconcile")[0] == "hold"
                and q.tasks() == {jid_a: terminal_a, jid_b: terminal_b, manual: manual_row}
                and ran_a.read_bytes() == b"run\n" and ran_b.read_bytes() == b"run\n",
                "private reboot replayed an owned task or changed the manual stash")
        q.stop()
    finally:
        os.chdir(before)


def dispatch_controller(root, namespace, rid, client, daemon_pid, starts, action):
    q = ControllerQueue(root, client, daemon_pid, starts)
    supervised = action.startswith("supervised-")
    if supervised:
        action = action.removeprefix("supervised-")
    cls = SupervisedReservationAuthority if supervised else ReservationAuthority
    authority = cls(q, lose_enqueue_reply=action == "lose_ack")
    ledger = Ledger(root / "ledger", namespace)
    if action == "reconcile":
        result = reconcile_terminal(ledger, rid, authority=authority)
    else:
        require(action in {"dispatch", "lose_ack"}, "unknown fixture controller operation")
        result = dispatch_once(ledger, rid, authority=authority)
    return [*result, authority.enqueue_count]


def run_dispatcher(q, namespace, rid, action="dispatch"):
    child = subprocess.run(
        [sys.executable, "-B", str(HERE), "--dispatch-controller", namespace, rid,
         q.client, str(q.child.pid), str(q.starts), action],
        cwd=q.root, env=q.env, capture_output=True, text=True, timeout=14, check=False)
    require(child.returncode == 0, "private dispatcher exited: " + child.stderr.strip()[-1500:])
    return json.loads(child.stdout, object_pairs_hook=unique_object)


def register_owned_stash(q, ledger, marker, *, payload=None, group="default", command=None):
    rid, intent = registration_intent(
        ledger, q.root, marker, payload=payload, group=group, command=command)
    jid = q.add(*intent["argv"], options=("--stashed", "--group", intent["group"],
                                         "--label", intent["label"]))
    row = q.status(jid, "Stashed")
    proof = {"native_id": jid, "created_at": row["created_at"]}
    require(ledger.transition(rid, uuid4(), 1, "stashed", {**intent, **proof}) == "committed",
            "fixture registration receipt was not recorded")
    return rid, row, intent["token"]


RUN_UNTIL_KILLED = r"""
import json
import os
import pathlib
import sys
import time
marker, token = pathlib.Path(sys.argv[1]), sys.argv[2]
path = marker.parent / ("receipt-" + token)
with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as stream:
    json.dump({"pid": os.getpid(), "token": token}, stream)
    stream.flush()
    os.fsync(stream.fileno())
with marker.open("ab") as stream:
    stream.write(b"run\n")
# No descendants; finite even if the isolated harness is interrupted.
time.sleep(30)
"""


def exercise_durable_capacity(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")
    ns = uuid4()
    ledger = Ledger.initialize(q.root / "ledger", ns)
    ran_a, ran_b = q.root / "capacity-a.txt", q.root / "capacity-b.txt"
    rid_a, row_a, token_a = register_owned_stash(q, ledger, ran_a, payload=RUN_UNTIL_KILLED)
    rid_b, row_b, _ = register_owned_stash(q, ledger, ran_b)
    jid_a, jid_b = str(row_a["id"]), str(row_b["id"])

    # All calls below run as independent subprocesses reopening SQLite.
    # Discard A's acknowledgement after the synchronous CLI completed.
    require(run_dispatcher(q, ns, rid_a, "lose_ack") == ["hold", "dispatch_uncertain", 1],
            "uncertain A did not retain its reservation")
    q.status(jid_a, "Running")
    BRIDGE["wait_for"](lambda: True if ran_a.exists() else None,
                       "fixture A did not reach its owned launch receipt")
    require(run_dispatcher(q, ns, rid_b) == ["hold", "dispatch_unproven", 0]
            and q.status(jid_b, "Stashed") == row_b and not ran_b.exists(),
            "fixture B lost its stash while A owned the only slot")

    # Only this exact fixture's native request may be cancelled, never
    # signal PID(s) read from storage. Await native terminal and persist the
    # matching archived receipt; absent or mismatched archive must hold.
    q.cli("kill", jid_a)
    terminal_a = q.status(jid_a, "Done", "Killed")
    require(terminal_a["created_at"] == row_a["created_at"] and ran_a.read_bytes() == b"run\n"
            and run_dispatcher(q, ns, rid_a, "reconcile") == ["hold", "terminal_unproven", 0]
            and run_dispatcher(q, ns, rid_b) == ["hold", "dispatch_unproven", 0]
            and q.status(jid_b, "Stashed") == row_b and not ran_b.exists(),
            "bare native Killed released the exact reservation")
    receipt = q.root / ("receipt-" + token_a)
    archive = q.root / ("archive-" + token_a)
    with os.fdopen(os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        stream.write(receipt.read_bytes())
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(q.root)
    require(run_dispatcher(q, ns, rid_b, "reconcile") == ["hold", "terminal_unproven", 0]
            and run_dispatcher(q, ns, rid_a, "reconcile") == ["released", "terminal_verified", 0],
            "only the archived matching terminal reservation should release")
    require(run_dispatcher(q, ns, rid_b) == ["observed", "reservation_retained", 1],
            "fresh controller did not start existing B once")
    terminal_b = q.status(jid_b, "Done", "Success")
    require(terminal_b["created_at"] == row_b["created_at"] and ran_b.read_bytes() == b"run\n"
            and projection(ledger, rid_a)[:2] == (4, "terminal_observed")
            and projection(ledger, rid_b)[:2] == (3, "dispatch_intent")
            and set(q.tasks()) == {jid_a, jid_b}, "fixture native identity or evidence was lost")
    q.stop()
    q.start()
    require(run_dispatcher(q, ns, rid_a)[0] == "hold"
            and run_dispatcher(q, ns, rid_b)[0] == "hold"
            and run_dispatcher(q, ns, rid_b, "reconcile") == ["hold", "terminal_unproven", 0]
            and q.tasks() == {jid_a: terminal_a, jid_b: terminal_b}
            and ran_a.read_bytes() == b"run\n" and ran_b.read_bytes() == b"run\n",
            "new private daemon incarnation reopened native execution or released the old slot")
    q.stop()


def exercise_enqueue_uncertainty(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")
    namespace = uuid4()
    ledger = Ledger.initialize(q.root / "ledger", namespace)
    marker = q.root / "uncertain-enqueue-count.txt"
    rid, intent = registration_intent(ledger, q.root, marker)
    jid = q.add(*intent["argv"], options=("--stashed", "--group", intent["group"],
                                        "--label", intent["label"]))
    created = q.status(jid, "Stashed")["created_at"]
    native = {"native_id": jid, "created_at": created}
    require(ledger.transition(rid, uuid4(), 1, "stashed", {**intent, **native}) == "committed",
            "fixture registration receipt was not recorded")
    cwd = Path.cwd()
    try:
        os.chdir(q.root)
        authority = FixtureDispatchAuthority(q, lose_enqueue_reply=True)
        result = dispatch_once(ledger, rid, authority=authority)
        require(result == ("hold", "dispatch_uncertain") and authority.enqueue_count == 1,
                "unacknowledged fixture dispatch was not held")
        terminal = q.status(jid, "Done", "Success")
        require(terminal["created_at"] == created and marker.read_bytes() == b"run\n",
                "fixture enqueue did not execute its original ID once")
        q.stop()
        q.start()
        fresh = Ledger(q.root / "ledger", namespace)
        fresh_authority = FixtureDispatchAuthority(q)
        generation, kind, evidence = projection(fresh, rid)
        require((generation, kind) == (3, "dispatch_intent") and
                evidence["native_id"] == jid and evidence["reservation"]["request"] == rid and
                dispatch_once(fresh, rid, authority=fresh_authority).outcome == "hold" and
                fresh_authority.enqueue_count == 0 and q.tasks() == {jid: terminal} and
                marker.read_bytes() == b"run\n",
                "uncertain fixture dispatch retried or its reservation was lost")
    finally:
        os.chdir(cwd)
    q.stop()


def exercise_controller_death(q):
    q.verify_versions()
    q.start()
    require(q.tasks() == {}, "new isolated queue was not empty")
    q.cli("parallel", "1")
    namespace = uuid4()
    ledger = Ledger.initialize(q.root / "ledger", namespace)
    marker = q.root / "crash-execution-count.txt"
    ready = q.root / "registration-ready"
    log_path = q.root / "registrar.log"

    q.check_config()
    require(q.owns_endpoint(), "isolated native endpoint is not ready")
    with log_path.open("xb") as log:
        child = subprocess.Popen(
            [sys.executable, "-B", str(HERE), "--registrar", namespace, q.client,
             str(q.child.pid)], cwd=q.root, env=q.env, stdin=subprocess.PIPE,
            stdout=log, stderr=subprocess.STDOUT)
    try:
        def boundary():
            if child.poll() is not None:
                raise RuntimeError("owned registrar exited before the handshake: "
                                   + log_path.read_text(encoding="utf-8", errors="replace")[-600:])
            return ready.read_text(encoding="ascii").strip() if ready.exists() else None

        rid = BRIDGE["wait_for"](boundary, "owned registrar did not reach the receipt boundary")
        require(child.poll() is None, "owned registrar was no longer waiting before receipt")
        generation, kind, intent = projection(ledger, rid)
        require((generation, kind) == (1, "registration_intent") and not marker.exists(),
                "receipt was already written or payload ran before crash")
        # Only signal the actual Popen child. Do not signal the daemon,
        # native job, process group, or any PID read from fixture storage.
        child.kill()
        require(child.wait(timeout=BRIDGE["CLEANUP_TIMEOUT"]) == -signal.SIGKILL,
                "owned registrar did not die from the fixture's SIGKILL")
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=BRIDGE["CLEANUP_TIMEOUT"])
        if child.stdin is not None:
            child.stdin.close()

    require(projection(ledger, rid) == (1, "registration_intent", intent),
            "killed registrar left an unexpected SQLite receipt")
    snapshot = q.cli("status", "--json")
    before = json.loads(snapshot, object_pairs_hook=unique_object)["tasks"]
    require(len(before) == 1 and not marker.exists(),
            "process death should leave one unstarted native stash")
    witness = q.add("/usr/bin/true")
    q.status(witness, "Done", "Success")
    require(not marker.exists(), "the unacknowledged stash was dispatched")
    recovered = reopen_controller(q, namespace, rid, q.cli("status", "--json"))
    jid = next(iter(before))
    native = {"native_id": jid, "created_at": before[jid]["created_at"]}
    require(recovered == {"outcome": "recovered", **native}
            and projection(ledger, rid) == (2, "stashed", {**intent, **native})
            and q.status(jid, "Stashed") == before[jid]
            and set(q.tasks()) == {jid, witness},
            "restart did not recover the same stash, or added a duplicate")

    # The checked-in adapter (not the reconciliation subprocess) makes
    # the one dispatch mutation after recording/verifying durable intent.
    cwd = Path.cwd()
    try:
        os.chdir(q.root)
        authority = FixtureDispatchAuthority(q)
        require(dispatch_once(ledger, rid, authority=authority) ==
                ("observed", "reservation_retained") and authority.enqueue_count == 1,
                "fixture dispatch was not durably verified and exclusively acknowledged")
    finally:
        os.chdir(cwd)
    intent_after = projection(ledger, rid)
    require(intent_after[:2] == (3, "dispatch_intent") and
            intent_after[2]["native_id"] == jid and
            intent_after[2]["reservation"]["request"] == rid,
            "fixture dispatch reservation was not retained")
    terminal = q.status(jid, "Done", "Success")
    require(terminal["created_at"] == native["created_at"] and marker.read_bytes() == b"run\n",
            "same-ID fixture did not execute once after controller death")
    q.stop()
    q.start()
    held = reopen_controller(q, namespace, rid, q.cli("status", "--json"))
    q.cli("enqueue", jid, want=1)
    later = q.add("/usr/bin/true")
    q.status(later, "Done", "Success")
    require(held == {"outcome": "hold", "reason": "not_registration_intent"}
            and projection(ledger, rid) == intent_after
            and q.status(jid, "Done", "Success") == terminal
            and set(q.tasks()) == {jid, witness, later} and marker.read_bytes() == b"run\n",
            "terminal fixture replayed or was re-registered after daemon restart")
    q.stop()


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--controller":
        print(json.dumps(controller(Path.cwd(), *sys.argv[2:])))
        return
    if len(sys.argv) == 5 and sys.argv[1] == "--registrar":
        registrar(Path.cwd(), *sys.argv[2:])
        return
    if len(sys.argv) == 8 and sys.argv[1] == "--dispatch-controller":
        print(json.dumps(dispatch_controller(Path.cwd(), *sys.argv[2:])))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    require(os.name == "posix", "this test requires Unix domain sockets")
    client, daemon = executable(args.pueue), executable(args.pueued)
    for scenario, summary in (
        (exercise, "lost acknowledgement recovered exactly one durable stash; "
         "same-ID explicit dispatch ran once; missing, incomplete, ambiguous and "
         "post-dispatch evidence held without replay."),
        (exercise_controller_death, "owned registrar SIGKILL after completed add and before "
         "receipt; fresh reconciliation recovered the same ID, and explicit dispatch "
         "ran once without replay after daemon restart."),
        (exercise_enqueue_uncertainty, "durable dispatch reservation fenced a discarded "
         "enqueue acknowledgement across restart; no further native mutation."),
        (exercise_durable_capacity, "two fixture requests, fresh controllers, lost dispatch reply, "
         "native cancellation and archived fixture cleanup released only the original reservation; "
         "the next stash then executed once, with no replay after daemon restart."),
        (exercise_supervised_reservation, "real supervisor cancellation held the next managed "
         "stash until its exact fsynced lease archive and recovery audit were verified; "
         "the next supervised task ran once and the unrelated manual stash was unchanged."),
    ):
        with tempfile.TemporaryDirectory(prefix="pueue-native-", dir=ROOT) as root:
            q = NativeQueue(Path(root).resolve(strict=True), client, daemon)
            try:
                scenario(q)
            finally:
                q.cleanup()
        print(f"M1 native PASS: {summary}", flush=True)


if __name__ == "__main__":
    main()
