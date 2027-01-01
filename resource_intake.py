"""One encrypted pre-registration slot for fresh protected installations.

All mutations require the start gate. A dispatcher also holds the controller.
Only the process publishing ATTEMPTED may call the existing native writer.
"""
from dataclasses import dataclass, replace
import hashlib
import hmac
import os
from pathlib import Path
import re
import time

import resource_package as pkg
from resource_payload import (_encode_managed_payload, _decode_managed_payload,
                              decode_managed_context, reject, MAX_RECORD)

NAME = "resource-intake-v1.bin"
LIMIT = MAX_RECORD + 16384
MAX_CANCELLED = 128
DOMAIN = b"pueue-admission/intake/v1\0"
PENDING = object()


@dataclass(frozen=True, repr=False)
class Claim:
    phase: str
    token: str
    context: object
    payload: object

    def encode(self):
        if (self.phase not in ("ACCEPTED", "ATTEMPTED")
                or not re.fullmatch("[0-9a-f]{32}", self.token)
                or self.context.route != "park" or self.context.kind != "unit"
                or self.payload.route_options):
            raise reject()
        return pkg.canonical([self.phase, self.token, self.context.record(),
                              _encode_managed_payload(self.payload).decode("ascii")])


def _key(transport, activation):
    material = transport.provider.current_encrypt_key(transport.scope)
    return hmac.digest(material.key, DOMAIN + hashlib.sha256(activation).digest(), "sha256")


def seal(transport, activation, claim, cancelled=()):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    body = pkg.canonical(cancelled) + b"\0" + (b"null" if claim is None else claim.encode())
    raw = nonce + AESGCM(_key(transport, activation)).encrypt(nonce, body, DOMAIN)
    if len(raw) > LIMIT:
        raise reject()
    return raw


def unseal(transport, activation, raw):
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        plain = AESGCM(_key(transport, activation)).decrypt(raw[:12], raw[12:], DOMAIN)
    except InvalidTag:
        raise reject() from None
    history,body = plain.split(b"\0",1)
    aliases = pkg.strict_json(history)
    if (type(aliases) is not list or len(aliases)>MAX_CANCELLED
            or not all(type(v) is str and re.fullmatch("[0-9a-f]{64}",v) for v in aliases)
            or len(set(aliases)) != len(aliases)):
        raise reject()
    if body == b"null":
        return None, tuple(aliases)
    phase, token, ctx, encoded = pkg.strict_json(body)
    claim = Claim(phase, token, decode_managed_context(ctx),
                  _decode_managed_payload(encoded.encode("ascii")))
    if claim.encode() != body or claim.context.request_alias in aliases or len(aliases)==MAX_CANCELLED:
        raise reject()
    return claim, tuple(aliases)


def enabled(t):
    return getattr(getattr(t, "endpoint", None), "fresh_intent", None) is not None


def snapshot(t):
    if not enabled(t):
        return None, ()
    raw = pkg.private_file(t.rt.S / NAME, LIMIT, 0o600)
    return unseal(t, t.endpoint.activation_raw, raw)


def read(t):
    return snapshot(t)[0]


def confirm(t, gate, claim):
    # A previous producer may have died after rename but before directory sync.
    expected=snapshot(t)
    if gate.fd is None or expected[0] != claim:
        raise reject()
    pkg.sync_dir(t.rt.S)
    if snapshot(t) != expected:
        raise reject()


def observed(t, gate):
    """Do not report a cancellation or absence after an unsynced rename."""
    expected=snapshot(t)
    if enabled(t):
        pkg.sync_dir(t.rt.S)
        if gate.fd is None or snapshot(t)!=expected:
            raise reject()
    return expected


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
    expected = snapshot(t)
    current, aliases = expected
    if current != prior:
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
    raw = seal(t, t.endpoint.activation_raw, after, aliases)
    tmp = path.with_name(NAME + "." + os.urandom(16).hex())
    pkg.write_file(tmp, raw, 0o600)
    try:
        if snapshot(t) != expected or gate.fd is None:
            raise reject()
        os.replace(tmp, path)
        pkg.sync_dir(path.parent)
        if snapshot(t) != (after, aliases):
            raise reject()
    finally:
        tmp.unlink(missing_ok=True)


def accept(t, gate, token):
    # Every producer checks this slot under the same gate. While occupied,
    # new writes cannot consume the preflighted registry or history capacity.
    if not enabled(t) or t.history_runtime is None:
        raise reject()
    if not pkg.strict_json(t.endpoint.fresh_intent[0])["enable_dispatch"]:
        raise reject()
    free = os.statvfs(t.rt.S)
    if free.f_bavail * free.f_frsize < max(16 * LIMIT, t.ctx.floor_gib * 2**30):
        raise reject()
    transition(t, gate, None, Claim("ACCEPTED", token, t.ctx, t.payload))


def cancel(t, gate, request):
    import resource_park as park
    from resource_history_lookup import DecisionKind
    claim = read(t)
    if (claim is None or claim.phase != "ACCEPTED" or park.journal_exists()
            or t.rt.exists_strict(park.REGISTRATION)):
        raise reject()
    lane = t.lane()
    if lane.request_alias(request.encode("ascii")) != claim.context.request_alias:
        raise reject()
    t.snapshot()
    t.unfinished_direct()
    t.preflight_token(claim.token)
    decision,_ = t.history_runtime.decide_request(gate,lane,claim.context)
    if decision.kind is not DecisionKind.VERIFIED_MISS:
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
    claim = read(t)
    if claim is None:
        return
    if not park.intake_enabled() or t.history_runtime is None:
        raise reject()
    ctx, payload = claim.context, claim.payload
    t.rt.check_emergency()
    t.ctx, t.payload = ctx, payload
    try:
        with t.intake_observation_scope(gate):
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
