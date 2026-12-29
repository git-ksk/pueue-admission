"""Read-only, source-only migration decision; never launches or switches a queue.

A future owner-controlled bridge must capture native status under its global
freeze/drain gate, pin the sanitized view and prove the old daemon is stopped.
This module does none of those operations. A protected candidate is only a
routing observation, not admission, replay or cutover authorization.
"""
from dataclasses import dataclass, replace
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import stat

from resource_package import canonical, strict_json, valid_stamp

ID = re.compile(r"(?:0|[1-9][0-9]{0,19})", re.ASCII)
TOKEN = re.compile(r"[0-9a-f]{32}", re.ASCII)
HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
REQUEST = re.compile(r"[A-Za-z0-9._-]{1,128}", re.ASCII)
PHASES = frozenset(("parked", "dispatching", "dispatched", "held", "revoked"))
MAX_RECORDS = 10000
MAX_NATIVE = 25000
MAX_BYTES = 64 * 1024 * 1024
REQUIRED = {"id", "version", "phase", "authorized", "fingerprint", "token", "created", "task_created_at"}


class LegacyUnavailable(ValueError):
    """Fixed denial: no path, command, request ID or exception detail."""


def unavailable():
    return LegacyUnavailable("legacy routing evidence unavailable")


def need(condition):
    if not condition:
        raise unavailable()


def matches(regex, value):
    return type(value) is str and regex.fullmatch(value) is not None


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _dir_identity(st):
    return st.st_dev, st.st_ino, st.st_uid, st.st_mode


def _identity(st):
    return (*_dir_identity(st), st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _read(directory, name, limit):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_uid == os.getuid()
             and before.st_nlink == 1 and before.st_mode & 0o077 == 0
             and 0 < before.st_size <= limit)
        raw = stream.read(before.st_size + 1)
        need(len(raw) == before.st_size and _identity(os.fstat(stream.fileno())) == _identity(before)
             and _identity(os.stat(name, dir_fd=directory, follow_symlinks=False)) == _identity(before))
        return raw, _identity(before)


@dataclass(frozen=True, repr=False)
class Registration:
    task_id: str
    phase: str
    token: str
    fingerprint: str
    created_at: str | None
    request_id: str | None
    request_hash: str | None
    record_digest: str
    historical: str | None = None
    revocation_history: bool = False


@dataclass(frozen=True, repr=False)
class LegacyRegistry:
    records: tuple[Registration, ...]
    digest: str
    frozen: bool
    unresolved: bool


def _registration(ident, rec):
    need(type(rec) is dict and rec.get("id") == ident and rec.get("phase") in PHASES
         and type(rec.get("authorized")) is bool and matches(TOKEN, rec.get("token"))
         and matches(HEX, rec.get("fingerprint")) and type(rec.get("created")) in (int, float)
         and math.isfinite(rec["created"]) and rec["created"] > 0)
    phase = rec["phase"]; historical = None
    fields = REQUIRED | ({"reason"} if phase == "held" else set())
    if set(rec) == REQUIRED - {"version", "task_created_at"} | {"legacy_fingerprint"}:
        need(phase == "dispatched" and rec["authorized"] is True and matches(HEX, rec["legacy_fingerprint"]))
        historical = "UNKEYED_V1_NO_CREATION"
    elif set(rec) == REQUIRED - {"task_created_at"}:
        need(phase == "dispatched" and rec["authorized"] is True and type(rec.get("version")) is int and rec["version"] == 2)
        historical = "UNKEYED_V2_NO_CREATION"
    else:
        need(set(rec) in (fields, fields | {"request_id", "request_hash"})
             and type(rec.get("version")) is int and rec["version"] == 2 and valid_stamp(rec.get("task_created_at")))
        if phase == "held":
            need(rec["reason"] in ("identity or stash changed", "previous execution evidence"))
        else:
            need(rec["authorized"] == (phase != "revoked"))
        if "request_id" in rec:
            need(matches(REQUEST, rec["request_id"]) and matches(HEX, rec["request_hash"]))
    return Registration(ident, phase, rec["token"], rec["fingerprint"], rec.get("task_created_at"),
                        rec.get("request_id"), rec.get("request_hash"), _sha(canonical(rec)), historical)


def _revoked_evidence(parent, names, records):
    """Presence-only revoked-token receipt check; never read receipt contents."""
    evidence = set(); pins={}
    revoked = {r.token for r in records if r.phase == "revoked"}
    # A recovered lease archive is also prior execution/cleanup evidence.
    # Inspect token-bound names only, never open archived command material.
    for name in names:
        archived=re.fullmatch(r"resource-v2-lease-recovered-(?:0|[1-9][0-9]{0,19})-([0-9a-f]{32})-.+\.json",name)
        if archived and archived[1] in revoked:evidence.add(archived[1])
    for directory, suffixes in (("resource-waiting", (".json",)),
                                ("resource-outcomes", ("-launch.json", "-pending.json", "-exit.json",
                                                        "-helper-intent.json", "-helper-start.json", "-helper-done.json", "-helper-armed.json"))):
        if directory not in names:continue
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            before = os.fstat(fd)
            need(stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid() and not before.st_mode & 0o077)
            entries=set(os.listdir(fd));need(len(entries)<=MAX_NATIVE*4)
            for token in revoked:
                if any(token+s in entries for s in suffixes):evidence.add(token)
            need(entries==set(os.listdir(fd)) and _identity(os.fstat(fd))==_identity(before)
                 and _identity(os.stat(directory,dir_fd=parent,follow_symlinks=False))==_identity(before))
            pins[directory]=_identity(before)
        finally:
            os.close(fd)
    return tuple(replace(r,revocation_history=r.token in evidence) for r in records),pins


def read_registry(state):
    """Read original v0.1.0 registry/index only; no mkdir/repair or copy."""
    try:
        state = Path(state)
        need(state.is_absolute() and state.resolve(strict=True) == state)
        parent = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            before = os.fstat(parent)
            need(stat.S_ISDIR(before.st_mode) and before.st_uid == os.getuid() and not before.st_mode & 0o022)
            names = set(os.listdir(parent))
            frozen = "resource-park-dispatch-frozen" in names
            marker = None
            if frozen:
                info = os.stat("resource-park-dispatch-frozen", dir_fd=parent, follow_symlinks=False)
                need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
                     and stat.S_IMODE(info.st_mode) in (0o400, 0o600))
                marker = _identity(info)
            unresolved = any(n in ("resource-park-registration.json", "resource-park-reconcile.json",
                                    "resource-protected-delivery-v1.json", "resource-protected-v1")
                             or n.startswith(("resource-payload", "resource-envelope", "resource-diagnostics"))
                             or n.startswith("resource-") and n.endswith(("-lease.json", "-emergency.json"))
                             for n in names)
            root = os.open("resource-parked", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                root_before = os.fstat(root)
                need(stat.S_ISDIR(root_before.st_mode) and root_before.st_uid == os.getuid()
                     and root_before.st_mode & 0o077 == 0)
                entries = sorted(os.listdir(root)); need(len(entries) <= MAX_RECORDS)
                records = {}; result = []; total = 0; pins = {}
                for name in entries:
                    need(name.endswith(".json") and matches(ID, name[:-5]))
                    raw, pins[name] = _read(root, name, 64 * 1024); total += len(raw); need(total <= MAX_BYTES)
                    ident = name[:-5]; rec = strict_json(raw)
                    result.append(_registration(ident, rec)); records[ident] = rec
                index_raw, index_pin = _read(parent, "resource-registration-index.json", 4 * 1024 * 1024)
                index = strict_json(index_raw)
                expected = {ident: [r.get(k) for k in ("token", "fingerprint", "request_id", "request_hash", "created")]
                            for ident, r in records.items()}
                need(canonical(index) == canonical(expected))
                result, receipt_pins = _revoked_evidence(parent,names,result)
                tokens = [r.token for r in result]; requests = [r.request_id for r in result if r.request_id is not None]
                need(len(tokens) == len(set(tokens)) and len(requests) == len(set(requests)))
                need(all(_identity(os.stat(name, dir_fd=root, follow_symlinks=False)) == pin for name,pin in pins.items())
                     and _identity(os.stat("resource-registration-index.json",dir_fd=parent,follow_symlinks=False))==index_pin
                     and all(_identity(os.stat(name,dir_fd=parent,follow_symlinks=False))==pin for name,pin in receipt_pins.items()))
                need(entries == sorted(os.listdir(root)) and _identity(os.fstat(root)) == _identity(root_before)
                     and _identity(os.stat("resource-parked", dir_fd=parent, follow_symlinks=False)) == _identity(root_before))
                need(names == set(os.listdir(parent)) and _identity(os.fstat(parent)) == _identity(before)
                     and _identity(state.lstat()) == _identity(before))
                if frozen:
                    need(marker == _identity(os.stat("resource-park-dispatch-frozen", dir_fd=parent, follow_symlinks=False)))
                # Only a private integrity digest leaves the original registry.
                # Do not write or expose request strings, labels or hashes.
                digest = _sha(canonical([_dir_identity(before), _dir_identity(root_before), records, index, pins, index_pin,
                                         marker, unresolved, receipt_pins, [r.token for r in result if r.revocation_history]]))
                return LegacyRegistry(tuple(result), digest, frozen, unresolved)
            finally:
                os.close(root)
        finally:
            os.close(parent)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise unavailable() from None


def legacy_request_hash(kind, label, disk, floor, command, cwd):
    """Exact old request formula, computed in memory with no input output."""
    try:
        need(type(kind) is str and type(label) is str and type(disk) is int and disk >= 0
             and type(floor) in (int, float) and math.isfinite(floor)
             and isinstance(command, (list, tuple)) and all(type(v) is str for v in command)
             and type(cwd) is str)
        return _sha(json.dumps([kind, label, int(disk), float(floor), list(command), str(cwd)],
                               separators=(",", ":"), allow_nan=False).encode())
    except (ValueError, TypeError, OverflowError, RecursionError):
        raise unavailable() from None


@dataclass(frozen=True, repr=False)
class NativeRow:
    task_id: str
    created_at: str
    fingerprint: str
    worker_token: str | None
    parked_token: str | None
    state: str
    result: str | None
    native_code: int | None
    unscheduled: bool
    native_enqueued_at: str | None
    native_start: str | None
    native_end: str | None


def _native_status(status):
    need(type(status) is dict and len(status) == 1)
    state, body = next(iter(status.items()))
    if state == "Stashed":
        need(type(body) is dict and set(body) == {"enqueue_at"}
             and (body["enqueue_at"] is None or valid_stamp(body["enqueue_at"])))
        return state, None, None, body["enqueue_at"] is None, body["enqueue_at"], None, None
    if state == "Done":
        need(type(body) is dict and set(body) == {"enqueued_at", "start", "end", "result"}
             and all(valid_stamp(body[k]) for k in ("enqueued_at", "start", "end")))
        result = body["result"]
        if type(result) is str and result in ("Success", "Killed", "Errored", "DependencyFailed"):
            return state, result, None, False, body["enqueued_at"], body["start"], body["end"]
        if type(result) is dict and set(result) == {"Failed"}:
            code = result["Failed"]
            need(type(code) is int and -(2**31) <= code < 2**31 and code != 0)
            return state, "Failed", code, False, body["enqueued_at"], body["start"], body["end"]
        if type(result) is dict and set(result) == {"FailedToSpawn"}:
            need(type(result["FailedToSpawn"]) is str and len(result["FailedToSpawn"]) <= 65536)
            # Suppress native diagnostic text; do not mistake it for payload exit.
            return state, "FailedToSpawn", None, False, body["enqueued_at"], body["start"], body["end"]
        raise unavailable()
    need(state in ("Queued", "Running", "Paused") and type(body) is dict)
    return state, None, None, False, None, None, None


def project_native(raw):
    """Sanitize caller-owned native status JSON, retaining no raw argv/env."""
    try:
        need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES)
        status=strict_json(raw)
        need(type(status) is dict and type(status.get("tasks")) is dict and len(status["tasks"]) <= MAX_NATIVE)
        result = []; total = 0
        for ident, row in sorted(status["tasks"].items()):
            need(matches(ID, ident) and type(row) is dict and type(row.get("id")) is int and str(row["id"]) == ident
                 and valid_stamp(row.get("created_at")))
            command = row.get("command"); path = row.get("path"); group = row.get("group")
            need(all(type(x) is str and 0 < len(x) <= 1024*1024 for x in (command, path, group)))
            total += sum(len(x.encode("utf-8")) for x in (command, path, group)); need(total <= MAX_BYTES)
            fingerprint = _sha(json.dumps([row["created_at"], group, path, command], separators=(",", ":")).encode())
            worker = parked = None
            if "resource-submit" in command and "v2-run" in command:
                words = shlex.split(command)
                if len(words) >= 2 and words[0].endswith("/resource-submit") and words[1] == "v2-run":
                    need("--" in words)
                    opts = words[2:words.index("--")]
                    need(len(opts)%2 == 0 and opts.count("--token") == 1 and opts.index("--token")%2 == 0
                         and matches(TOKEN, opts[opts.index("--token")+1]))
                    worker=opts[opts.index("--token")+1]
                    if "--parked" in opts:
                        need(opts.count("--parked") == 1 and opts.index("--parked")%2 == 0
                             and opts[opts.index("--parked")+1:opts.index("--parked")+2] == ["v2"])
                        parked=worker
            result.append(NativeRow(ident, row["created_at"], fingerprint, worker, parked, *_native_status(row.get("status"))))
        return tuple(result)
    except (ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError, UnicodeError):
        raise unavailable() from None


@dataclass(frozen=True)
class ReviewItem:
    classification: str
    record_digest: str
    native_digest: str


@dataclass(frozen=True)
class QuarantineReview:
    snapshot_digest: str
    items: tuple[ReviewItem, ...]
    review_digest: str


@dataclass(frozen=True, repr=False)
class LegacyView:
    registry: LegacyRegistry
    native: tuple[NativeRow, ...]
    digest: str
    drained: bool
    reviewed_drain_possible: bool
    review_items: tuple[ReviewItem, ...]
    review_digest: str


def _native_fields(row):
    return [row.task_id, row.created_at, row.fingerprint, row.worker_token, row.parked_token, row.state,
            row.result, row.native_code, row.unscheduled, row.native_enqueued_at, row.native_start, row.native_end]


def _registration_fields(rec):
    need(type(rec) is Registration and matches(ID, rec.task_id) and rec.phase in PHASES
         and matches(TOKEN, rec.token) and matches(HEX, rec.fingerprint) and matches(HEX, rec.record_digest)
         and type(rec.revocation_history) is bool and (rec.phase=="revoked" or not rec.revocation_history)
         and (rec.request_id is None and rec.request_hash is None
              or matches(REQUEST, rec.request_id) and matches(HEX, rec.request_hash)))
    if rec.historical is None:need(valid_stamp(rec.created_at))
    else:
        need(rec.historical in ("UNKEYED_V1_NO_CREATION", "UNKEYED_V2_NO_CREATION") and rec.created_at is None
             and rec.phase=="dispatched" and rec.request_id is None)
    return [rec.task_id, rec.phase, rec.token, rec.fingerprint, rec.created_at, rec.request_id, rec.request_hash,
            rec.record_digest, rec.historical, rec.revocation_history]


def _validate_projection(row):
    need(type(row) is NativeRow and matches(ID, row.task_id) and valid_stamp(row.created_at)
         and matches(HEX, row.fingerprint) and (row.worker_token is None or matches(TOKEN,row.worker_token))
         and (row.parked_token is None or matches(TOKEN, row.parked_token) and row.parked_token==row.worker_token)
         and row.state in ("Stashed", "Done", "Queued", "Running", "Paused") and type(row.unscheduled) is bool)
    if row.state == "Done":
        need(not row.unscheduled and all(valid_stamp(x) for x in (row.native_enqueued_at,row.native_start,row.native_end))
             and row.result in ("Success", "Killed", "Errored", "DependencyFailed", "FailedToSpawn", "Failed")
             and (row.result == "Failed" and type(row.native_code) is int and -(2**31)<=row.native_code<2**31 and row.native_code!=0
                  or row.result != "Failed" and row.native_code is None))
    else:
        need(row.result is None and row.native_code is None and row.native_start is None and row.native_end is None)
        if row.state=="Stashed":
            need(row.unscheduled==(row.native_enqueued_at is None)
                 and (row.native_enqueued_at is None or valid_stamp(row.native_enqueued_at)))
        else:need(not row.unscheduled and row.native_enqueued_at is None)


def build_view(registry, projection):
    """Compare the complete registry with sanitized native identities; no launch."""
    try:
        need(type(registry) is LegacyRegistry and type(registry.records) is tuple and len(registry.records)<=MAX_RECORDS
             and type(projection) is tuple and len(projection) <= MAX_NATIVE)
        registrations=[_registration_fields(r) for r in registry.records]
        for row in projection:_validate_projection(row)
        tokens=[r.token for r in registry.records]; requests=[r.request_id for r in registry.records if r.request_id is not None]
        need(len(tokens)==len(set(tokens)) and len(requests)==len(set(requests)))
        rows = {r.task_id: r for r in projection}; regs = {r.task_id: r for r in registry.records}
        worker_groups={}
        for row in projection:
            if row.worker_token is not None:worker_groups.setdefault(row.worker_token,[]).append(row)
        duplicate_groups=[(token,group) for token,group in worker_groups.items() if len(group)>1]
        need(len(duplicate_groups)<=1)
        worker_rows={token:group[0].task_id for token,group in worker_groups.items() if len(group)==1}
        need(len(rows) == len(projection) and len(regs) == len(registry.records)
             and matches(HEX, registry.digest) and type(registry.frozen) is bool and type(registry.unresolved) is bool)
        drained = reviewable = registry.frozen and not registry.unresolved
        items=[]; historical_exact=set()
        if duplicate_groups:
            token,pair=duplicate_groups[0]
            # One exact historical direct/unkeyed terminal pair can enter
            # deny-only review. A registered, parked, active or larger/new
            # duplicate group remains hard HOLD. Never adopt either old row.
            need(len(pair)==2 and token not in tokens
                 and all(row.task_id not in regs and row.state=="Done" and row.parked_token is None for row in pair))
            drained=False
            items.append(ReviewItem("UNREGISTERED_DIRECT_TERMINAL_PAIR",
                                    _sha(canonical(["unregistered-worker-token",token])),
                                    _sha(canonical([_native_fields(row) for row in sorted(pair,key=lambda r:r.task_id)]))))
        def exact(rec, row):
            return row is not None and (row.created_at, row.fingerprint, row.parked_token) == (rec.created_at, rec.fingerprint, rec.token)
        def item(rec,row,classification):
            native_digest=_sha(canonical(_native_fields(row) if row is not None else ["missing-native",rec.task_id]))
            return ReviewItem(classification,rec.record_digest,native_digest)
        for rec in registry.records:
            row=rows.get(rec.task_id)
            # An old token seen under another numeric identity cannot be
            # explained away as a missing revoked row or reviewed history.
            if rec.token in worker_rows and worker_rows[rec.token]!=rec.task_id:
                drained=reviewable=False;continue
            if exact(rec,row) and rec.phase=="dispatched" and row.state=="Done":continue
            if (exact(rec,row) and rec.phase=="revoked" and row.state=="Stashed" and row.unscheduled
                    and not rec.revocation_history):
                items.append(item(rec,row,"REVOKED_STASH_PRESERVED"));continue
            drained=False
            # These are the only two explicitly reviewable exclusion shapes.
            # A known key is never replayed or promoted to a new queue ID.
            if (rec.historical is not None and row is not None and row.state=="Done"
                    and (row.fingerprint,row.worker_token)==(rec.fingerprint,rec.token)
                    and row.parked_token==(rec.token if rec.historical=="UNKEYED_V2_NO_CREATION" else None)):
                historical_exact.add(rec.task_id)
                items.append(item(rec,row,rec.historical+"_TERMINAL"))
            elif (row is None and rec.phase=="revoked" and rec.historical is None and rec.request_id is not None
                  and not rec.revocation_history):
                items.append(item(rec,None,"REVOKED_NATIVE_MISSING"))
            else:reviewable=False
        for row in projection:
            if row.parked_token is not None:
                matched=row.task_id in regs and exact(regs[row.task_id],row)
                drained &= matched
                reviewable &= matched or row.task_id in historical_exact
            inactive=row.state=="Done" or row.state=="Stashed" and row.unscheduled
            drained &= inactive;reviewable &= inactive
        # Bind the actual immutable request entries as well as their original
        # file evidence digest; a changed in-memory registry cannot reuse a pin.
        digest = _sha(canonical([registry.digest, registry.frozen, registry.unresolved,
                                 sorted(registrations,key=lambda r:r[0]),
                                 [_native_fields(rows[k]) for k in sorted(rows)]]))
        items=tuple(sorted(items,key=lambda i:(i.record_digest,i.native_digest,i.classification)))
        review_digest=_sha(canonical([digest,[[i.classification,i.record_digest,i.native_digest] for i in items]]))
        return LegacyView(registry, projection, digest, bool(drained), bool(reviewable), items, review_digest)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise unavailable() from None


@dataclass(frozen=True)
class LegacyTask:
    epoch: str
    task_id: str
    registry_phase: str
    native_state: str
    wrapper_result: str | None
    wrapper_code: int | None


@dataclass(frozen=True)
class Decision:
    action: str
    reason: str
    legacy_task: LegacyTask | None = None


def decide(view, *, epoch, pinned_digest, request_id, request_hash, reviewed_quarantine=None):
    """Known legacy keys always HOLD; unknown keys are candidates only after pin.

    This never returns a bare old numeric ID, never calls the native client and
    never authorizes a launch. The new manager separately verifies admission.
    """
    try:
        need(type(view) is LegacyView and epoch in ("legacy", "transition", "protected")
             and matches(REQUEST, request_id) and matches(HEX, request_hash))
        # Reconstruct from the immutable snapshots before using their pin.
        need(build_view(view.registry, view.native) == view)
        if epoch == "protected" and (not matches(HEX, pinned_digest) or pinned_digest != view.digest):
            return Decision("HOLD", "LEGACY_EPOCH_UNCONFIRMED")
        matches_key = [rec for rec in view.registry.records if rec.request_id == request_id]
        if matches_key:
            need(len(matches_key) == 1)
            rec = matches_key[0]
            if rec.request_hash != request_hash:
                return Decision("HOLD", "LEGACY_REQUEST_MISMATCH")
            row = next((r for r in view.native if r.task_id == rec.task_id), None)
            if row is None or (row.created_at, row.fingerprint, row.parked_token) != (rec.created_at, rec.fingerprint, rec.token):
                return Decision("HOLD", "LEGACY_NATIVE_UNCONFIRMED")
            return Decision("HOLD", "LEGACY_REQUEST_EXISTS", LegacyTask("legacy", row.task_id, rec.phase, row.state,
                                                                              row.result, row.native_code))
        if epoch!="protected":return Decision("HOLD","LEGACY_CUTOVER_UNCONFIRMED")
        if reviewed_quarantine is not None:
            # The caller separately proves owner approval and old daemon
            # fencing. Accept only its exact immutable, fully pinned set.
            if (type(reviewed_quarantine) is not QuarantineReview or type(reviewed_quarantine.items) is not tuple
                    or not all(type(x) is ReviewItem for x in reviewed_quarantine.items)
                    or reviewed_quarantine.snapshot_digest!=view.digest
                    or reviewed_quarantine.items!=view.review_items or reviewed_quarantine.review_digest!=view.review_digest):
                return Decision("HOLD","LEGACY_QUARANTINE_UNCONFIRMED")
        if not view.drained:
            if reviewed_quarantine is None or not view.reviewed_drain_possible:
                return Decision("HOLD","LEGACY_CUTOVER_UNCONFIRMED")
        return Decision("PROTECTED_CANDIDATE", "LEGACY_KEY_ABSENT")
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return Decision("HOLD", "LEGACY_EVIDENCE_UNAVAILABLE")
