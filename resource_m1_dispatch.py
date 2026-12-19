"""Single-slot M1 dispatch experiment. No live entry point or native fallback."""
from dataclasses import dataclass
from datetime import datetime
import json
import re
import shlex
import subprocess
from typing import NamedTuple
import uuid

from resource_ledger import Held, canonical, digest, event_evidence, unique_object, valid_fingerprint, valid_uuid

_STASH = {"Stashed": {"enqueue_at": None}}
_PLAN_FIELDS = {"argv", "cwd", "group", "label", "token", "started_at", "native_id", "created_at"}
_ID = re.compile(r"0|[1-9][0-9]*", re.ASCII)
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})")
_TERMINAL_RESULTS = {"Success", "Killed", "Errored", "DependencyFailed"}
_STATUS_FIELDS = {
    "Queued": {"enqueued_at"},
    "Running": {"enqueued_at", "start"},
    "Paused": {"enqueued_at", "start"},
    "Done": {"enqueued_at", "start", "end", "result"},
}


def timestamp(value):
    if type(value) is not str or not _STAMP.fullmatch(value):
        raise ValueError("invalid Pueue timestamp")
    return datetime.fromisoformat(value)


def native_status(status):
    """Validate pinned 4.0.5 status, with no timed or unknown stash allowed."""
    if type(status) is not dict or len(status) != 1:
        raise ValueError("invalid Pueue status")
    name, payload = next(iter(status.items()))
    if status == _STASH:
        return name
    if name not in _STATUS_FIELDS or type(payload) is not dict or set(payload) != _STATUS_FIELDS[name]:
        raise ValueError("unsafe or incomplete Pueue status")
    for key in _STATUS_FIELDS[name] - {"result"}:
        timestamp(payload[key])
    if name == "Done":
        result = payload["result"]
        if type(result) is str and result in _TERMINAL_RESULTS:
            return name
        if type(result) is dict and set(result) == {"Failed"}:
            code = result["Failed"]
            if type(code) is int and -(2**31) <= code < 2**31 and code != 0:
                return name
        if type(result) is dict and set(result) == {"FailedToSpawn"} and type(result["FailedToSpawn"]) is str:
            return name
        raise ValueError("invalid Pueue terminal result")
    return name


class DispatchResult(NamedTuple):
    outcome: str
    reason: str


@dataclass(frozen=True)
class Stash:
    argv: tuple[str, ...]
    cwd: str
    group: str
    label: str
    token: str
    native_id: str
    created_at: str

    @classmethod
    def read(cls, raw: dict):
        if type(raw) is not dict or set(raw) != _PLAN_FIELDS:
            raise Held("invalid stash event")
        if any(type(raw[k]) is not str or not raw[k] for k in _PLAN_FIELDS - {"argv"}):
            raise Held("invalid stash fields")
        argv = raw["argv"]
        if (type(argv) is not list or not argv or
                any(type(arg) is not str for arg in argv) or
                argv.count(raw["token"]) != 1 or raw["group"] not in {"default", "unit"} or
                not _ID.fullmatch(raw["native_id"])):
            raise Held("invalid stash identity")
        valid_uuid(raw["token"])
        start, created = (timestamp(raw[k]) for k in ("started_at", "created_at"))
        if start > created:
            raise Held("invalid stash creation evidence")
        return cls(tuple(argv), raw["cwd"], raw["group"], raw["label"], raw["token"],
                   raw["native_id"], raw["created_at"])

    def match(self, snapshot, *, before):
        return self.find(snapshot, mode="before" if before else "after") is not None

    def find(self, snapshot, *, mode):
        """Require complete fixture queue data and return uniquely owned status."""
        if mode not in {"before", "after", "terminal"}:
            raise ValueError("invalid native observation purpose")
        groups = {"default", self.group}
        if (type(snapshot) is not dict or type(snapshot["tasks"]) is not dict or
                type(snapshot["groups"]) is not dict or set(snapshot["groups"]) != groups):
            return None
        for group in groups:
            capacity = snapshot["groups"][group]["parallel_tasks"]
            if type(capacity) is not int or capacity != 1:
                return None
        candidates = []
        for ident, row in snapshot["tasks"].items():
            if (type(ident) is not str or not _ID.fullmatch(ident) or
                    type(row) is not dict or type(row["id"]) is not int or str(row["id"]) != ident or
                    any(type(row[key]) is not str for key in
                        ("command", "original_command", "path", "group", "created_at")) or
                    row["label"] is not None and type(row["label"]) is not str):
                return None
            if row["group"] not in groups:
                return None
            timestamp(row["created_at"])
            status = row["status"]
            name = native_status(status)
            if mode in {"before", "terminal"} and name not in {"Done", "Stashed"}:
                return None
            argv = shlex.split(row["command"])
            if ident == self.native_id or row["label"] == self.label or self.token in argv:
                exact = (ident == self.native_id and tuple(argv) == self.argv and
                         row["command"] == row["original_command"] and row["path"] == self.cwd and
                         row["group"] == self.group and row["label"] == self.label and
                         row["created_at"] == self.created_at)
                valid_state = {
                    "before": name == "Stashed",
                    "after": name in {"Queued", "Running", "Done"},
                    "terminal": name == "Done",
                }[mode]
                candidates.append(status if exact and valid_state else None)
        return candidates[0] if len(candidates) == 1 else None



def _decoded(value):
    return json.loads(value, object_pairs_hook=unique_object)


def _incarnation(value):
    if type(value) is not tuple or not value or any(
            type(part) is not int or part < 0 for part in value):
        raise Held("invalid authority evidence")
    return value


def _dispatch_proof(ledger, rid, stash, incarnation):
    return {
        "native_id": stash.native_id, "created_at": stash.created_at,
        "incarnation": list(_incarnation(incarnation)),
        "reservation": {"namespace": ledger.namespace, "request": rid,
                        "token": stash.token, "generation": 3, "fixture_slots": 1},
    }


def _archive(value):
    if type(value) is not dict or set(value) != {"lease_digest", "archive_digest"}:
        raise Held("invalid fixture cleanup evidence")
    if valid_fingerprint(value["lease_digest"]) != valid_fingerprint(value["archive_digest"]):
        raise Held("fixture archive does not match observed lease")
    return value


def _terminal_proof(stash, status, dispatch_op, incarnation, archive):
    if native_status(status) != "Done":
        raise Held("native terminal not proven")
    record = status["Done"]
    if type(record["result"]) is not str or record["result"] not in {"Success", "Killed"}:
        raise Held("native terminal is not eligible for fixture recovery")
    stamps = [timestamp(stash.created_at)]
    stamps.extend(timestamp(record[k]) for k in ("enqueued_at", "start", "end"))
    if stamps != sorted(stamps):
        raise Held("inconsistent native terminal chronology")
    return {"dispatch_op": valid_uuid(dispatch_op), "native_id": stash.native_id,
            "created_at": stash.created_at, "incarnation": list(_incarnation(incarnation)),
            "status": status, "archive": _archive(archive)}


def _projection(conn, ledger):
    """Validate all historical stashes and hold if ownership is ambiguous.

    Only generation 3 occupies the single fixture reservation; generation 4
    is an immutable release bound to that exact dispatch and terminal proof.
    """
    stashes, active = {}, None
    claimed_ids, claimed_tokens, claimed_labels = set(), set(), set()
    rows = conn.execute(
        "SELECT p.id,p.generation,a.fingerprint,i.kind,i.payload,s.kind,s.payload,"
        "d.op,d.kind,d.payload,t.kind,t.payload "
        "FROM projection p JOIN accepted a ON a.id=p.id "
        "LEFT JOIN events i ON i.id=p.id AND i.generation=1 "
        "LEFT JOIN events s ON s.id=p.id AND s.generation=2 "
        "LEFT JOIN events d ON d.id=p.id AND d.generation=3 "
        "LEFT JOIN events t ON t.id=p.id AND t.generation=4"
    )
    for (rid, generation, fingerprint, intent_kind, intent, stash_kind, raw,
         dispatch_op, dispatch_kind, dispatch, terminal_kind, terminal) in rows:
        if generation == 0:
            continue
        if (generation not in {2, 3, 4} or intent_kind != "registration_intent"
                or stash_kind != "stashed"):
            raise Held("unresolved namespace operation")
        raw = _decoded(raw)
        stash = Stash.read(raw)
        if _decoded(intent) != {k: v for k, v in raw.items() if k not in {"native_id", "created_at"}}:
            raise Held("stash and registration intent do not match")
        # Only the fixture fingerprint, not production options/authorization.
        if fingerprint != digest([stash.cwd, list(stash.argv), stash.group, stash.label]):
            raise Held("stash and accepted request do not match")
        if (stash.native_id in claimed_ids or stash.token in claimed_tokens
                or stash.label in claimed_labels):
            raise Held("ambiguous ledger ownership")
        claimed_ids.add(stash.native_id)
        claimed_tokens.add(stash.token)
        claimed_labels.add(stash.label)
        if generation == 2:
            stashes[rid] = stash
            continue
        if dispatch_kind != "dispatch_intent":
            raise Held("invalid reservation event")
        proof = _decoded(dispatch)
        if type(proof["incarnation"]) is not list:
            raise Held("invalid persisted incarnation")
        inc = _incarnation(tuple(proof["incarnation"]))
        if canonical(proof) != canonical(_dispatch_proof(ledger, rid, stash, inc)):
            raise Held("reservation does not match its verified request")
        if generation == 3:
            if active is not None:
                raise Held("multiple active reservations")
            active = (rid, stash, dispatch_op, inc)
        else:
            if terminal_kind != "terminal_observed":
                raise Held("unknown reservation outcome")
            observed = _decoded(terminal)
            if observed != _terminal_proof(stash, observed["status"], dispatch_op, inc,
                                           observed["archive"]):
                raise Held("terminal does not match its verified reservation")
    return stashes, active


def _read_projection(ledger):
    with ledger.connection() as conn:
        conn.execute("BEGIN")
        ledger.verify(conn)
        return _projection(conn, ledger)


def _reserve(ledger, rid, op, stash, evidence):
    expected = event_evidence(rid, op, 2, "dispatch_intent", evidence)
    with ledger.connection() as conn:
        # SQLite serializes competing controllers even when their separate
        # native observations both saw the queue idle. Revalidate all owners
        # under the same write transaction that appends the reservation.
        conn.execute("BEGIN IMMEDIATE")
        ledger.verify(conn)
        stashes, active = _projection(conn, ledger)
        if active is not None or stashes.get(rid) != stash:
            raise Held("capacity or ownership changed")
        return ledger._append_verified(conn, op, 2, expected)


def _release(ledger, reservation, evidence):
    rid, _, _, _ = reservation
    op = str(uuid.uuid4())
    expected = event_evidence(rid, op, 3, "terminal_observed", evidence)
    with ledger.connection() as conn:
        conn.execute("BEGIN IMMEDIATE")
        ledger.verify(conn)
        _, active = _projection(conn, ledger)
        if active != reservation:
            raise Held("reservation changed before terminal commit")
        ledger._append_verified(conn, op, 3, expected)
    if ledger.resolve(rid, op, 3, "terminal_observed", evidence) != "committed":
        raise Held("terminal release not verified")


def reconcile_terminal(ledger, rid, *, authority):
    """Release only the matching fixture slot after proven terminal cleanup.

    Requires a cooperative external lock shared with dispatch and any other
    mutation and exact, fresh snapshots on each side of corroboration. The
    authority's terminal_cleanup hook must independently establish that the
    owned fixture payload cannot still be running and that an exact fixture
    lease archive is durable. Its digest is persisted with the release.
    Native Done alone is insufficient; a daemon-incarnation change holds.
    """
    try:
        valid_uuid(rid)
        with authority.locked():
            _, reservation = _read_projection(ledger)
            if reservation is None or reservation[0] != rid:
                raise Held("no exact pending reservation")
            _, stash, dispatch_op, incarnation = reservation
            inc, observed = authority.observe()
            status = stash.find(observed, mode="terminal")
            if _incarnation(inc) != incarnation or status is None:
                raise Held("terminal identity or original daemon not confirmed")
            # Freeze the first sample before an authority callback can alter it.
            first = canonical(status)
            archive = canonical(_archive(authority.terminal_cleanup(stash, incarnation)))
            inc, observed = authority.observe()
            status = stash.find(observed, mode="terminal")
            if (_incarnation(inc) != incarnation or status is None
                    or canonical(status) != first):
                raise Held("terminal evidence changed")
            current_archive = _archive(authority.terminal_cleanup(stash, incarnation))
            if canonical(current_archive) != archive:
                raise Held("fixture archive evidence changed")
            _release(ledger, reservation, _terminal_proof(
                stash, status, dispatch_op, incarnation, current_archive))
            return DispatchResult("released", "terminal_verified")
    except (AttributeError, KeyError, TypeError, ValueError, OSError, RuntimeError,
            subprocess.SubprocessError):
        return DispatchResult("hold", "terminal_unproven")


def dispatch_once(ledger, rid, *, authority):
    """Dispatch at most once in a cooperative, single-slot test namespace.

    Authority is an explicitly provided private fixture adapter, never inferred
    from the user's environment. locked() must exclude all native/ledger
    mutators and maintenance in the dedicated namespace. observe() returns a
    fresh authenticated (daemon incarnation, complete native snapshot) pair.
    enqueue(id, incarnation) must verify the same endpoint and return literal
    True only for an acknowledged mutation. Do not connect this to live code.
    """
    armed = False
    try:
        valid_uuid(rid)
        with authority.locked():
            stashes, active = _read_projection(ledger)
            if active is not None:
                raise Held("fixture reservation already occupied")
            stash = stashes.get(rid)
            if stash is None:
                raise Held("no proven stash")
            incarnation, observed = authority.observe()
            _incarnation(incarnation)
            if not stash.match(observed, before=True):
                raise Held("native identity not confirmed")

            op = str(uuid.uuid4())
            evidence = _dispatch_proof(ledger, rid, stash, incarnation)
            # A post-commit fault keeps the slot; never retry enqueue.
            armed = True
            if _reserve(ledger, rid, op, stash, evidence) != "committed":
                raise Held("dispatch intent not committed")
            if ledger.resolve(rid, op, 2, "dispatch_intent", evidence) != "committed":
                raise Held("exact dispatch intent not verified")
            confirmed, observed = authority.observe()
            if _incarnation(confirmed) != incarnation or not stash.match(observed, before=True):
                raise Held("native identity no longer confirmed")
            if authority.enqueue(stash.native_id, incarnation) is not True:
                raise Held("native enqueue not acknowledged")
            after, observed = authority.observe()
            if _incarnation(after) != incarnation or not stash.match(observed, before=False):
                raise Held("native dispatch uncertain")
            # Keep the slot until a separate terminal reconciliation proves cleanup.
            return DispatchResult("observed", "reservation_retained")
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        # Never echo untrusted native/stored data or try add/enqueue again.
        return DispatchResult("hold", "dispatch_uncertain" if armed else "dispatch_unproven")
