"""Shared read-only exact protected registration proof.

No runtime activation, repair, release, dispatch or mutation here. The
compatible upgrader may verify an old generation using its existing API.
"""
import hashlib,hmac,os,shlex,time
from datetime import datetime
from resource_payload import PrivateRecords,reject

def registration_recovery_proof(transport,intent,request_id,records):
    """Read-only witness for exactly one interrupted keyed park registration."""
    import resource_dispatch as dispatch
    token=intent["token"];lane=transport.lane()
    alias=hmac.new(lane._alias_key,request_id.encode("ascii"),hashlib.sha256).hexdigest()
    if not hmac.compare_digest(alias,intent["request_id"]):raise reject()
    raw=transport.raw()
    inventory=transport.token_inventory(raw)
    matches=inventory.get(token,[])
    if len(matches)!=1 or matches[0][2] is not True or not transport.ad.group_ok(raw):raise reject()
    ident=matches[0][0];row=raw["tasks"][ident]
    native,words=transport.binding(ident,row)
    bound=lane.bound_attempt(native);ctx=bound.context
    transport.validate_context(ctx,row,lane)
    if (ctx.route!="park" or ctx.kind!=intent["class"] or ctx.native_group!=intent["group"]
            or ctx.request_alias!=alias or lane.request_digest(ctx)!=intent["payload_hash"]
            or words!=transport.wire(token,ctx) or row["status"]!={"Stashed":{"enqueue_at":None}}
            or datetime.fromisoformat(native.created_at).timestamp()<intent["created"]
            or datetime.fromisoformat(native.created_at).timestamp()>time.time()):
        raise reject()
    if any(key!=ident and (r.get("token")==token or r.get("request_id")==alias)
           for key,r in records.items()):raise reject()
    # Do not retire a fence while another unregistered parked row exists.
    # Retained cold rows are not absent registry records: only the exact
    # authenticated migration complement may be excluded, never mere Done.
    history=getattr(transport,"history_runtime",None)
    inventory_raw=raw if history is None else history.partition(raw,lane)[0]
    for key,other in inventory_raw["tasks"].items():
        if key==ident or key in records:continue
        opts=transport.rt.words(other)
        if transport.candidate(other):
            if "--protected-route" not in opts:raise reject()
            if opts[opts.index("--protected-route")+1:opts.index("--protected-route")+2]==["park"]:raise reject()
        elif "--" in opts and "--parked" in opts[:opts.index("--")]:raise reject()
    payload=lane.inspect(bound);transport.validate_payload(payload,ctx)
    assert_unreleased_registration(transport,token)
    # Reuse the normal virtual identity and dispatcher eligibility check.
    projected=transport.virtual(token,ctx,payload)
    value={**row,"command":shlex.join(projected),"original_command":shlex.join(projected),
           "path":os.fsdecode(payload.cwd),"_protected_delivery":token,
           "_protected_route":ctx.route,"_protected_info":(ctx.kind,token,ctx.disk_mib,ctx.floor_gib),
           "_source_opaque":token}
    rec={"id":ident,"version":2,"phase":"parked","authorized":True,"fingerprint":lane.fingerprint(value),
         "token":token,"created":intent["created"],"task_created_at":native.created_at,
         "request_id":alias,"request_hash":lane.request_digest(ctx)}
    if not dispatch.eligible_record(rec,value):raise reject()
    return ident,rec,row

def assert_unreleased_registration(transport,token):
    # Denial-only filename evidence; no cleanup or repair of any artifact,
    # and never infer absence from an unreadable directory.
    def names(root,optional=False):
        if optional:
            try:root.lstat()
            except FileNotFoundError:return []
        with PrivateRecords(root)._directory() as fd:return os.listdir(fd)
    for root in (transport.history,transport.diagnostic_root):
        permitted={token+x for x in (".reserved",".bound",".sealed")} if root==transport.history else set()
        if any(n.startswith(token+".") and n not in permitted for n in names(root)):raise reject()
    for root in (transport.rt.S/"resource-waiting",transport.rt.S/"resource-outcomes"):
        if any(n.startswith(token+".") or n.startswith(token+"-") for n in names(root,optional=True)):raise reject()
    if any(n.startswith("resource-v2-"+token+"-") or
           (n.startswith("resource-v2-lease-recovered-") and "-"+token+"-" in n)
           for n in names(transport.rt.S)):raise reject()
