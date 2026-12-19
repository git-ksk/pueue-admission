"""Single-slot M1 dispatch experiment. No live entry point or native fallback."""
from dataclasses import dataclass
from datetime import datetime
import json
import re
import shlex
import subprocess
from typing import NamedTuple
import uuid

from resource_ledger import Held, digest, unique_object, valid_uuid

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
                argv.count(raw["token"]) != 1 or raw["group"] != "default" or
                not _ID.fullmatch(raw["native_id"])):
            raise Held("invalid stash identity")
        valid_uuid(raw["token"])
        start, created = (timestamp(raw[k]) for k in ("started_at", "created_at"))
        if start > created:
            raise Held("invalid stash creation evidence")
        return cls(tuple(argv), raw["cwd"], raw["group"], raw["label"], raw["token"],
                   raw["native_id"], raw["created_at"])

    def match(self, snapshot, *, before):
        """Require complete fixture queue data and uniquely owned target."""
        if (type(snapshot) is not dict or type(snapshot["tasks"]) is not dict or
                type(snapshot["groups"]) is not dict or set(snapshot["groups"]) != {"default"}):
            return False
        capacity = snapshot["groups"]["default"]["parallel_tasks"]
        if type(capacity) is not int or capacity != 1:
            return False
        candidates = []
        for ident, row in snapshot["tasks"].items():
            if (type(ident) is not str or not _ID.fullmatch(ident) or
                    type(row) is not dict or type(row["id"]) is not int or str(row["id"]) != ident or
                    any(type(row[key]) is not str for key in
                        ("command", "original_command", "path", "group", "created_at")) or
                    row["label"] is not None and type(row["label"]) is not str):
                return False
            timestamp(row["created_at"])
            status = row["status"]
            name = native_status(status)
            if before and name not in {"Done", "Stashed"}:
                return False
            argv = shlex.split(row["command"])
            if ident == self.native_id or row["label"] == self.label or self.token in argv:
                exact = (ident == self.native_id and tuple(argv) == self.argv and
                         row["command"] == row["original_command"] and row["path"] == self.cwd and
                         row["group"] == self.group and row["label"] == self.label and
                         row["created_at"] == self.created_at)
                valid_state = status == _STASH if before else name in {"Queued", "Running", "Done"}
                candidates.append(exact and valid_state)
        return candidates == [True]


def _ready_projection(ledger, request_id):
    """Scan the verified projection before authorizing a private mutation."""
    selected = None
    claimed_ids, claimed_tokens, claimed_labels = set(), set(), set()
    with ledger.connection() as conn:
        conn.execute("BEGIN")
        ledger.verify(conn)
        rows = conn.execute(
            "SELECT p.id,e.generation,e.kind,e.payload,a.fingerprint,r.kind,r.payload "
            "FROM projection p JOIN events e ON e.op=p.op AND e.id=p.id "
            "JOIN accepted a ON a.id=p.id LEFT JOIN events r ON r.id=p.id AND r.generation=1"
        ).fetchall()
        for rid, generation, kind, payload, fingerprint, prior_kind, prior_payload in rows:
            if (generation, kind) == (0, "accepted"):
                continue
            if (generation, kind, prior_kind) != (2, "stashed", "registration_intent"):
                raise Held("unresolved namespace operation")
            raw = json.loads(payload, object_pairs_hook=unique_object)
            stash = Stash.read(raw)
            # The stashed receipt must bind exactly the preceding intent.
            # A legitimate digest on a mismatched event is not ownership.
            intent = json.loads(prior_payload, object_pairs_hook=unique_object)
            if intent != {k: v for k, v in raw.items() if k not in {"native_id", "created_at"}}:
                raise Held("stash and registration intent do not match")
            # The development adapter uses only the fixture fingerprint,
            # not the production M1 request/options/authorization format.
            if fingerprint != digest([stash.cwd, list(stash.argv), stash.group, stash.label]):
                raise Held("stash and accepted request do not match")
            if (stash.native_id in claimed_ids or stash.token in claimed_tokens or
                    stash.label in claimed_labels):
                raise Held("ambiguous ledger ownership")
            claimed_ids.add(stash.native_id)
            claimed_tokens.add(stash.token)
            claimed_labels.add(stash.label)
            if rid == request_id:
                selected = stash
    if selected is None:
        raise Held("no proven stash")
    return selected


def dispatch_once(ledger, rid, *, authority):
    """Dispatch at most once in a cooperative, single-controller test namespace.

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
            stash = _ready_projection(ledger, rid)
            incarnation, observed = authority.observe()
            if type(incarnation) is not tuple or not incarnation or any(
                    type(value) is not int or value < 0 for value in incarnation):
                raise Held("invalid authority evidence")
            if not stash.match(observed, before=True):
                raise Held("native identity not confirmed")

            op = str(uuid.uuid4())
            evidence = {
                "native_id": stash.native_id, "created_at": stash.created_at,
                "incarnation": list(incarnation),
                "reservation": {"namespace": ledger.namespace, "request": rid,
                                "token": stash.token, "generation": 3, "fixture_slots": 1},
            }
            # The lock serializes all cooperating fixture writers; the CAS
            # still binds this event to exactly the verified prior generation.
            # A post-commit failure leaves this reservation in place.
            armed = True
            if ledger.transition(rid, op, 2, "dispatch_intent", evidence) != "committed":
                raise Held("dispatch intent not committed")
            if ledger.resolve(rid, op, 2, "dispatch_intent", evidence) != "committed":
                raise Held("exact dispatch intent not verified")
            confirmed, observed = authority.observe()
            if confirmed != incarnation or not stash.match(observed, before=True):
                raise Held("native identity no longer confirmed")
            if authority.enqueue(stash.native_id, incarnation) is not True:
                raise Held("native enqueue not acknowledged")
            after, observed = authority.observe()
            if after != incarnation or not stash.match(observed, before=False):
                raise Held("native dispatch uncertain")
            # No automatic release or terminal reconciliation in this experiment.
            return DispatchResult("observed", "reservation_retained")
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        # Never echo untrusted native/stored data or try add/enqueue again.
        return DispatchResult("hold", "dispatch_uncertain" if armed else "dispatch_unproven")
