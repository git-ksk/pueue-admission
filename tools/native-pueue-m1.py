#!/usr/bin/env python3
"""Test-only connection between the M1 ledger and an isolated native queue."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import runpy
import shlex
import stat
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))
from resource_ledger import Ledger, digest, unique_object

ROOT = Path("/tmp").resolve()
BRIDGE = runpy.run_path(str(HERE.with_name("native-pueue-restart.py")))
NativeQueue, require, executable = (BRIDGE[key] for key in ("NativeQueue", "require", "executable"))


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


def controller(root, namespace, rid):
    """Reconciliation subprocess: no native client, mutation or fallback."""
    entry = root.lstat()
    require(root.parent == ROOT and root.name.startswith("pueue-native-")
            and stat.S_ISDIR(entry.st_mode) and entry.st_uid == os.getuid()
            and stat.S_IMODE(entry.st_mode) == 0o700 and Path.cwd() == root,
            "not an owned private fixture root")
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


def registration_intent(ledger, q, marker):
    rid, token = uuid4(), uuid4()
    intent = {
        "token": token, "label": "fixture-m1-" + token, "cwd": str(q.root), "group": "default",
        "argv": [str(Path(sys.executable).resolve()), "-B", "-c",
                 "import pathlib,sys; pathlib.Path(sys.argv[1]).open('ab').write(b'run\\n')",
                 str(marker), token],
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

    missing, missing_intent = registration_intent(ledger, q, q.root / "missing.txt")
    require(reopen_controller(q, namespace, missing, q.cli("status", "--json")) == hold
            and projection(ledger, missing) == (1, "registration_intent", missing_intent)
            and q.tasks() == {}, "missing native outcome was not held without a mutation")

    marker = q.root / "execution-count.txt"
    rid, intent = registration_intent(ledger, q, marker)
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
    duplicate, dup_intent = registration_intent(ledger, q, q.root / "duplicates.txt")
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


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--controller":
        print(json.dumps(controller(Path.cwd(), *sys.argv[2:])))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pueue", required=True)
    parser.add_argument("--pueued", required=True)
    args = parser.parse_args()
    require(os.name == "posix", "this test requires Unix domain sockets")
    client, daemon = executable(args.pueue), executable(args.pueued)
    with tempfile.TemporaryDirectory(prefix="pueue-native-", dir=ROOT) as root:
        q = NativeQueue(Path(root).resolve(strict=True), client, daemon)
        try:
            exercise(q)
        finally:
            q.cleanup()
    print("M1 native PASS: lost acknowledgement recovered exactly one durable stash; "
          "same-ID explicit dispatch ran once; missing, incomplete, ambiguous and post-dispatch "
          "evidence held without replay.", flush=True)


if __name__ == "__main__":
    main()
