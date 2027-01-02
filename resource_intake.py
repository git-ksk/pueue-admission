"""Bounded encrypted pending requests for fresh protected installations.

All mutations require the start gate. A dispatcher also holds the controller.
Only the process publishing ATTEMPTED may call the existing native writer.
"""
from dataclasses import dataclass, field, replace
import hashlib
import hmac
import os
from pathlib import Path
import re
import time

import resource_package as pkg
from resource_payload import (_encode_managed_payload, _decode_managed_payload,
                              decode_managed_context, reject, MAX_RECORD)

NAME = "resource-intake-v2.bin"
MAX_PENDING = 4
LIMIT = MAX_PENDING * (MAX_RECORD + 16384)
MAX_CANCELLED = 128
DOMAIN = b"pueue-admission/intake/v2\0"
PENDING = object()


@dataclass(frozen=True, repr=False)
class Claim:
    phase: str
    token: str
    context: object
    payload: object
    accepted_at: int = field(default_factory=lambda: int(time.time()))

    def encode(self):
        if (type(self.accepted_at) is not int or not 0 < self.accepted_at < 2**63
                or self.phase not in ("ACCEPTED", "ATTEMPTED")
                or not re.fullmatch("[0-9a-f]{32}", self.token)
                or self.context.route != "park" or self.context.kind != "unit"
                or self.payload.route_options):
            raise reject()
        return pkg.canonical([self.phase, self.token, self.accepted_at, self.context.record(),
                              _encode_managed_payload(self.payload).decode("ascii")])


def _key(transport, activation):
    material = transport.provider.current_encrypt_key(transport.scope)
    return hmac.digest(material.key, DOMAIN + hashlib.sha256(activation).digest(), "sha256")


def validate(claims, cancelled):
    aliases=[c.context.request_alias for c in claims]
    if (len(claims)>MAX_PENDING or len(claims)+len(cancelled)>MAX_CANCELLED
            or len(set(aliases))!=len(claims) or set(aliases).intersection(cancelled)
            or len({c.token for c in claims})!=len(claims)
            or sum(c.phase=="ATTEMPTED" for c in claims)>1):
        raise reject()


def seal(transport, activation, claim, cancelled=()):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    claims=claim if isinstance(claim,tuple) else (() if claim is None else (claim,))
    validate(claims,cancelled)
    body=b"\0".join([pkg.canonical(cancelled),*(c.encode() for c in claims)])
    raw = nonce + AESGCM(_key(transport, activation)).encrypt(nonce, body, DOMAIN)
    # One attempt at a time. Its phase name grows by one byte.
    reserve = int(bool(claims) and all(c.phase=="ACCEPTED" for c in claims))
    if len(raw) + reserve > LIMIT:
        raise reject()
    return raw


def unseal(transport, activation, raw):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        plain = AESGCM(_key(transport, activation)).decrypt(raw[:12], raw[12:], DOMAIN)
    except InvalidTag:
        raise reject() from None
    history,*bodies = plain.split(b"\0",MAX_PENDING+1)
    if len(bodies)>MAX_PENDING:raise reject()
    aliases = pkg.strict_json(history)
    if (type(aliases) is not list or len(aliases)>MAX_CANCELLED
            or not all(type(v) is str and re.fullmatch("[0-9a-f]{64}",v) for v in aliases)
            or len(set(aliases)) != len(aliases)):
        raise reject()
    claims=tuple(decode_claim(body) for body in bodies)
    validate(claims,aliases)
    return claims,tuple(aliases)


def decode_claim(body):
    phase, token, accepted_at, ctx, encoded = pkg.strict_json(body)
    claim = Claim(phase, token, decode_managed_context(ctx),
                  _decode_managed_payload(encoded.encode("ascii")),accepted_at)
    if claim.encode()!=body:raise reject()
    return claim


def enabled(t):
    return getattr(getattr(t, "endpoint", None), "fresh_intent", None) is not None


def inventory(t):
    if not enabled(t):
        return (), ()
    raw = pkg.private_file(t.rt.S / NAME, LIMIT, 0o600)
    return unseal(t, t.endpoint.activation_raw, raw)


def select(claims,alias=None):
    if alias is not None:
        return next((c for c in claims if c.context.request_alias==alias),None)
    return next((c for c in claims if c.phase=="ATTEMPTED"),claims[0] if claims else None)


def snapshot(t):
    claims,aliases=inventory(t)
    return select(claims),aliases


def read(t):
    return snapshot(t)[0]


def standalone_wake(t):
    from resource_migration_route import FRESH_SELECTION
    from resource_history_runtime import fresh_host_exclusion
    if not t.rt.INSTALLED or not enabled(t) or t.history_runtime is None:
        raise reject()
    fresh_host_exclusion(t.rt.H)
    if t.rt.exists_strict(t.rt.H/".local"/FRESH_SELECTION):
        raise reject()


def wake_declaration(t):
    """Generate an inert per-installation LaunchAgent, never load it."""
    standalone_wake(t)
    import plistlib
    from resource_migration_route import fixed_python
    generation=Path(t.rt.__file__).resolve().parent
    if (not t.rt.INSTALLED or not enabled(t) or t.history_runtime is None
            or not pkg.strict_json(t.endpoint.fresh_intent[0])["enable_dispatch"]
            or t.rt.B.resolve(strict=True)!=generation
            or not re.fullmatch("[0-9a-f]{32}",t.endpoint.queue)
            or pkg.verify_generation(generation)["version"]!=pkg.VERSION):
        raise reject()
    t.endpoint.verify()
    inventory(t)
    return plistlib.dumps({
        "Label":"com.pueue-admission.dispatch."+t.endpoint.queue,
        "ProgramArguments":[str(fixed_python()),"-B",str(generation/"resource_park.py"),"wake-tick"],
        "EnvironmentVariables":{"HOME":str(t.rt.H),"PATH":"/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin","LC_ALL":"C"},
        "WatchPaths":[str(t.rt.S/NAME)],"StartInterval":30,"ThrottleInterval":3,
        "RunAtLoad":True,"ProcessType":"Background",
        "StandardOutPath":"/dev/null","StandardErrorPath":"/dev/null"})


def backlog(t,gate):
    """Aggregate diagnostics only. A zero count grants no cutover authority."""
    if not enabled(t) or gate.fd is None:raise reject()
    claims,cancelled=inventory(t)
    pkg.sync_dir(t.rt.S)
    if inventory(t)!=(claims,cancelled):raise reject()
    current=select(claims)
    now=int(time.time())
    age=now-current.accepted_at if current and now>=current.accepted_at else None
    oldest=now-claims[0].accepted_at if claims and now>=claims[0].accepted_at else None
    if current and current.phase=="ATTEMPTED":
        reason,impact,action="VERIFY_ATTEMPT","REGISTRATION","INSPECT_RECEIPT"
    elif len(cancelled)+len(claims)>=MAX_CANCELLED:
        reason,impact,action="IDENTITY_LIMIT","DURABLE_INTAKE","CHECK_RETENTION"
    elif len(claims)>=MAX_PENDING:
        reason,impact,action="BACKLOG_FULL","INTAKE","CHECK_DISPATCHER"
    elif current:
        reason,impact,action="PENDING","NUMERIC_INTAKE","CHECK_DISPATCHER"
    else:
        reason,impact,action="EMPTY","NONE","CHECK_QUEUE"
    return {"schema":1,"pending":len(claims),"limit":MAX_PENDING,
            "phase":current.phase if current else "EMPTY","age_seconds":age,"oldest_age_seconds":oldest,
            "reason":reason,"scope":impact,"next_check":action,
            "attempted":sum(c.phase=="ATTEMPTED" for c in claims),
            "cancelled":len(cancelled),"identity_limit":MAX_CANCELLED}


def confirm(t, gate, claim):
    # A previous producer may have died after rename but before directory sync.
    expected=inventory(t)
    if gate.fd is None or claim not in expected[0]:
        raise reject()
    pkg.sync_dir(t.rt.S)
    if inventory(t) != expected:
        raise reject()


def observation_pin(t):
    if not enabled(t):
        return None
    from resource_runtime import observation_identity
    path=t.rt.S / NAME
    before=observation_identity(path.lstat())
    digest=hashlib.sha256(pkg.private_file(path,LIMIT,0o600)).digest()
    if before!=observation_identity(path.lstat()):
        raise reject()
    return before,digest


def observed(t, gate, alias=None):
    """Do not report a cancellation or absence after an unsynced rename."""
    expected=inventory(t)
    if enabled(t):
        pkg.sync_dir(t.rt.S)
        if gate.fd is None or inventory(t)!=expected:
            raise reject()
    return select(expected[0],alias),expected[1]


def begin_reservation(t,token,ctx):
    owner=getattr(t,"_deferred_registration",None)
    if owner is None:
        return
    claim,gate,deadline=owner
    if (ctx!=claim.context or token!=claim.token or claim.phase!="ACCEPTED"
            or deadline-time.monotonic()<3):
        raise reject()
    transition(t,gate,claim,replace(claim,phase="ATTEMPTED"))


def transition(t, gate, prior, after, *, cancel=False):
    """Compare under the shared gate, fsync before returning authority."""
    if gate.fd is None or not enabled(t):
        raise reject()
    t.endpoint.verify()
    t.rt.ensure_current_config()
    t.rt.check_emergency()
    path = t.rt.S / NAME
    pkg.private_dir(path.parent)
    expected = inventory(t)
    claims, aliases = expected
    if prior is not None and prior not in claims:
        raise reject()
    if any(c.phase=="ATTEMPTED" and c!=prior for c in claims):
        raise reject()
    if cancel:
        if not prior or prior.phase!="ACCEPTED" or after is not None:
            raise reject()
        aliases += (prior.context.request_alias,)
    elif prior is None:
        if (after is None or after.phase!="ACCEPTED" or len(aliases)>=MAX_CANCELLED
                or after.context.request_alias in aliases):
            raise reject()
    elif prior.phase=="ACCEPTED":
        if after != replace(prior,phase="ATTEMPTED"):
            raise reject()
    elif prior.phase!="ATTEMPTED" or after is not None:
        raise reject()
    if prior is None:
        updated=claims+(after,)
    else:
        updated=tuple(after if c==prior else c for c in claims if c!=prior or after is not None)
    raw = seal(t, t.endpoint.activation_raw, updated, aliases)
    tmp = path.with_name(NAME + "." + os.urandom(16).hex())
    owned=pkg.write_file(tmp, raw, 0o600,staging=True)
    try:
        if inventory(t) != expected or gate.fd is None or not os.path.samestat(owned,tmp.lstat()):
            raise reject()
        os.replace(tmp, path)
    except BaseException:
        try:
            if os.path.samestat(owned,tmp.lstat()):tmp.unlink()
        except FileNotFoundError:
            pass
        raise
    pkg.sync_dir(path.parent)
    if inventory(t) != (updated, aliases):
        raise reject()


def accept(t, gate, token):
    import resource_park as park
    if not enabled(t) or t.history_runtime is None:
        raise reject()
    if not pkg.strict_json(t.endpoint.fresh_intent[0])["enable_dispatch"]:
        raise reject()
    claims,aliases=inventory(t)
    claim=Claim("ACCEPTED", token, t.ctx, t.payload)
    reserved=claims+(claim,)
    if len(reserved)>MAX_PENDING or len(aliases)+len(reserved)>MAX_CANCELLED:
        t.intake_stage("pending-capacity")
        raise reject()
    validate(reserved,aliases)
    if claims:
        records=park.read()
        if len(park._reserved_stashes(records))+len(reserved)>park.MAX_PARKED:raise reject()
        park._check_index_capacity(records,t.ctx.request_alias,count=len(reserved))
        with t._intake_read_lane() as lane:
            t.history_runtime.check_pending_capacity(lane,reserved)
    else:
        t.history_preflight_capacity(token)
    free = os.statvfs(t.rt.S)
    floor=max(c.context.floor_gib for c in reserved)
    if free.f_bavail * free.f_frsize < floor * 2**30 + 16 * LIMIT:
        raise reject()
    t.require_commit_budget()
    transition(t, gate, None, claim)


def cancel(t, gate, request):
    import resource_park as park
    from resource_history_lookup import DecisionKind
    lane = t.lane()
    claim = select(inventory(t)[0],lane.request_alias(request.encode("ascii")))
    if (claim is None or claim.phase != "ACCEPTED" or park.journal_exists()
            or t.rt.exists_strict(park.REGISTRATION)):
        raise reject()
    # The controller and start gate exclude publishers. Use the same
    # per-read custody and lineage scopes as intake, dropping all views
    # before writing the cancellation. Keep the original tick alarm.
    with t.intake_observation_scope(gate):
        t.snapshot()
        t.unfinished_direct(scoped=True)
        with t._intake_read_lane() as current:
            t.preflight_token(claim.token,lane=current)
            decision,_ = t.history_runtime.decide_request(gate,current,claim.context)
        if decision.kind is not DecisionKind.VERIFIED_MISS:
            raise reject()
    if park.journal_exists() or t.rt.exists_strict(park.REGISTRATION):
        raise reject()
    transition(t,gate,claim,None,cancel=True)


def recover_prepared(t, gate, claim):
    """Only an exact intent preceding ATTEMPTED can be rolled back."""
    import resource_park as park
    if claim.phase!="ACCEPTED" or park.journal_exists():
        raise reject()
    intent,raw,pin = park._registration_witness()
    ctx=claim.context
    if (intent["token"]!=claim.token or intent["request_id"]!=ctx.request_alias
            or intent["class"]!=ctx.kind or intent["payload_hash"]!=t.lane().request_digest(ctx)):
        raise reject()
    t.ctx,t.payload=ctx,claim.payload
    try:
        t.preflight_token(claim.token,own_registration=True)
        confirm(t,gate,claim)
        owned=park.registration_identity(park.REGISTRATION.lstat())
        if (intent,raw,pin)!=park._registration_witness():
            raise reject()
        park.rollback_unattempted_registration(intent,owned)
    finally:
        t.ctx=t.payload=None


def reconcile(t, gate, deadline):
    """Do not retry a native add, even if its reply or its row is absent."""
    import resource_park as park
    from resource_history_lookup import DecisionKind
    claims,_=inventory(t)
    claim=select(claims)
    if claim is None:
        return
    if claim.phase=="ACCEPTED":
        for candidate in claims:
            cwd=Path(os.fsdecode(candidate.payload.cwd))
            if cwd.is_dir() and cwd.resolve()==cwd:
                claim=candidate
                break
        else:
            return "pending-cwd"
    if not park.intake_enabled() or t.history_runtime is None:
        raise reject()
    ctx, payload = claim.context, claim.payload
    t.rt.check_emergency()
    t.ctx, t.payload = ctx, payload
    try:
        with t.intake_observation_scope(gate,deadline=deadline):
            snap = t.snapshot()
            t.unfinished_direct(scoped=True)
            with t._intake_read_lane() as lane:
                t.validate_context(ctx, {"group": t.ad.GROUP["unit"]}, lane)
                if lane._proof(payload) != ctx.payload_proof:
                    raise reject()
                decision, selected = t.history_runtime.decide_request(gate, lane, ctx)
            if selected != ctx:
                raise reject()
            attempted = replace(claim, phase="ATTEMPTED")
            if claim.phase == "ATTEMPTED":
                if (decision.kind is not DecisionKind.HOT_EXISTING
                        or decision.existing.binding.token != claim.token):
                    raise reject()
            else:
                if decision.kind is not DecisionKind.VERIFIED_MISS:
                    raise reject()
                cwd = Path(os.fsdecode(payload.cwd))
                if not cwd.is_dir() or cwd.resolve()!=cwd:
                    return "pending-cwd"
                t.validate_payload(payload, ctx)
                if deadline - time.monotonic() < 3:
                    raise reject()
                t._deferred_registration=(claim,gate,deadline)
                park.register_locked(ctx.kind, os.fsdecode(payload.label), ctx.disk_mib,
                                     ctx.floor_gib, list(map(os.fsdecode, payload.argv)),
                                     Path(os.fsdecode(payload.cwd)), snap, park.read(),
                                     request_id=ctx.request_alias, claim=claim, gate=gate, deadline=deadline)
            # register_locked already verified the exact committed projection.
            transition(t, gate, attempted, None)
    finally:
        t._deferred_registration=None
        t.ctx = t.payload = None
