"""Source-only macOS activation contract and fixture validation.

This can describe and compare an observed installation; it cannot attest,
activate, enroll, issue a keychain query, or write an install/queue record.
Fixture outputs are expressly not consumed by the runtime.
"""
import hashlib
import json
import posixpath
import re

HOLD=75
_FIXTURE_MATCH="fixture-contract-match-only"
_MAX=16*1024
_SHA256=r"[0-9a-f]{64}"
_GIT=r"[0-9a-f]{40}"
_NONCE=r"[0-9a-f]{32}"
_TEAM=r"[A-Z0-9]{10}"
_APP=r"[a-z0-9]+(?:[.-][a-z0-9]+){2,}"
_STORAGE=("accepted","claims","history","leases","ledger","queue","receipts","unresolved")


class ContractHold(RuntimeError):
    """No activation authority; not a reason to mutate or retry."""


def _hold():
    return ContractHold("installed custody unavailable; hold")


def _shape(obj,names):
    if type(obj) is not dict or set(obj)!=set(names.split()):
        raise _hold()
    return obj


def _uint(value,low=1,high=2**63-1):
    if type(value) is not int or not low<=value<=high:
        raise _hold()
    return value


def _hex(value,pattern):
    if type(value) is not str or not re.fullmatch(pattern,value,re.ASCII) or not any(c!="0" for c in value):
        raise _hold()
    return value


def _path(value):
    if (type(value) is not str or not 2<=len(value)<=1024 or not value.startswith("/")
            or value.startswith("//") or posixpath.normpath(value)!=value
            or any(ord(c)<32 or 127<=ord(c)<160 or 0xD800<=ord(c)<=0xDFFF for c in value)):
        raise _hold()
    return value


def _pairs(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise _hold()
        result[k]=v
    return result


def _canonical(value):
    try:
        return json.dumps(value,ensure_ascii=True,sort_keys=True,allow_nan=False,separators=(",",":")).encode("ascii")
    except (ValueError,TypeError,RecursionError):
        raise _hold() from None


def _parse(raw):
    if type(raw) is not bytes or not 0<len(raw)<=_MAX:
        raise _hold()
    try:
        obj=json.loads(raw.decode("ascii"),object_pairs_hook=_pairs)
        if raw!=_canonical(obj):
            raise _hold()
        return obj
    except (ValueError,TypeError,RecursionError):
        raise _hold() from None


def _file(value,kind,owner):
    entry=_shape(value,"path device inode uid mode sha256")
    _path(entry["path"])
    _uint(entry["device"]);_uint(entry["inode"]);_uint(entry["uid"],0,2**32-2)
    mode=_uint(entry["mode"],0,0o777)
    if kind=="binary":
        if entry["uid"] not in (0,owner) or mode&0o022 or not mode&0o100:
            raise _hold()
        _hex(entry["sha256"],_SHA256)
    elif kind=="config":
        if entry["uid"]!=owner or mode!=0o600:
            raise _hold()
        _hex(entry["sha256"],_SHA256)
    elif kind in ("directory","socket"):
        if entry["uid"]!=owner or mode!=0o700 or entry["sha256"] is not None:
            raise _hold()
    else:
        raise _hold()
    return entry


def _authority(value,owner):
    pin=_shape(value,"uid launch_context team bundle host_identifier app_id access_group "
                     "requirement_sha256 profile_sha256 host_cdhash helper_cdhash")
    if _uint(pin["uid"],1,2**32-2)!=owner or pin["launch_context"]!="user-session":
        raise _hold()
    team=_hex(pin["team"],_TEAM)
    bundle=_hex(pin["bundle"],_APP)
    if not _hex(pin["host_identifier"],_APP).startswith(bundle+"."):
        raise _hold()
    if pin["app_id"]!=team+"."+bundle or pin["access_group"]!=pin["app_id"]+".custody":
        raise _hold()
    for part in ("requirement_sha256","profile_sha256"):
        _hex(pin[part],_SHA256)
    for part in ("host_cdhash","helper_cdhash"):
        _hex(pin[part],_GIT)
    if pin["host_cdhash"]==pin["helper_cdhash"]:
        raise _hold()
    return pin


def _endpoint(value,owner):
    data=_shape(value,"client executable socket state config queue daemon")
    _file(data["client"],"binary",owner);_file(data["executable"],"binary",owner)
    _file(data["socket"],"socket",owner);_file(data["state"],"directory",owner);_file(data["config"],"config",owner)
    nodes=[(entry["device"],entry["inode"]) for entry in
           (data[k] for k in ("client","executable","socket","state","config"))]
    if len(set(nodes))!=len(nodes):
        raise _hold()
    if posixpath.basename(data["client"]["path"])!="pueue" or posixpath.basename(data["executable"]["path"])!="pueued":
        raise _hold()
    _hex(data["queue"],_NONCE)
    daemon=_shape(data["daemon"],"pid birth_us boot_instance incarnation")
    _uint(daemon["pid"],2,2**31-1);_uint(daemon["birth_us"])
    _hex(daemon["boot_instance"],_NONCE);_hex(daemon["incarnation"],_NONCE)
    if len({daemon["boot_instance"],daemon["incarnation"],data["queue"]})!=3:
        raise _hold()
    return data


def _history(value):
    storage=_shape(value," ".join(_STORAGE))
    for v in storage.values():
        _hex(v,_SHA256)
    return storage


def _mode(value):
    if type(value) is not str or value!="raw-default":
        raise _hold()
    return value


def _build(value):
    release=_shape(value,"revision artifact_sha256 generation")
    _hex(release["revision"],_GIT);_hex(release["artifact_sha256"],_SHA256);_hex(release["generation"],_NONCE)
    return release


def _manifest(raw,expected_digest):
    # A digest alone does not attest a manifest. In live use its source would
    # need independent verification; this module has only a synthetic adapter.
    if type(raw) is not bytes or len(raw)>_MAX:
        raise _hold()
    if hashlib.sha256(raw).hexdigest()!=_hex(expected_digest,_SHA256):
        raise _hold()
    m=_shape(_parse(raw),"schema purpose owner deployment from_build to_build identity endpoint "
                         "history default epoch_floor")
    if _uint(m["schema"],1,1)!=1 or m["purpose"] not in ("activation-fixture","rollback-fixture"):
        raise _hold()
    owner=_uint(m["owner"],1,2**32-2)
    deployment=_hex(m["deployment"],_NONCE)
    _build(m["from_build"]);_build(m["to_build"])
    if any(m["from_build"][k]==m["to_build"][k] for k in ("revision","artifact_sha256","generation")):
        raise _hold()
    _authority(m["identity"],owner);endpoint=_endpoint(m["endpoint"],owner);_history(m["history"]);_mode(m["default"])
    if deployment in (endpoint["queue"],endpoint["daemon"]["boot_instance"],endpoint["daemon"]["incarnation"]):
        raise _hold()
    _uint(m["epoch_floor"],1,128)
    return m


def _role(pin,seen):
    proof=_shape(seen,"identity signed ad_hoc profile_authorizes_app profile_authorizes_group debug_allowed "
                       "hardened_runtime groups host_class pid parent_pid audit_pid audit_uid pid_incarnation audit_pid_incarnation")
    _authority(proof["identity"],pin["uid"])
    if (proof["identity"]!=pin or proof["host_class"]!="dedicated-native"
            or type(proof["groups"]) is not list or proof["groups"]!=[pin["access_group"]]
            or not all(proof[k] is True for k in ("signed","profile_authorizes_app",
                                                  "profile_authorizes_group","hardened_runtime"))
            or not all(proof[k] is False for k in ("ad_hoc","debug_allowed"))):
        raise _hold()
    pid=_uint(proof["pid"],2,2**31-1)
    if (_uint(proof["audit_pid"],2,2**31-1)!=pid or _uint(proof["parent_pid"],2,2**31-1)!=pid
            or _uint(proof["audit_uid"],1,2**32-2)!=pin["uid"]):
        raise _hold()
    if (_uint(proof["pid_incarnation"],1,2**32-1)
            !=_uint(proof["audit_pid_incarnation"],1,2**32-1)):
        raise _hold()


def _observed(value,manifest,build):
    seen=_shape(value,"build endpoint history default active_unknown protected_attempts")
    _build(seen["build"]);_endpoint(seen["endpoint"],manifest["owner"]);_history(seen["history"]);_mode(seen["default"])
    if (seen["build"]!=build or seen["endpoint"]!=manifest["endpoint"]
            or seen["history"]!=manifest["history"]
            or _uint(seen["active_unknown"],0,2**31-1)!=0
            or _uint(seen["protected_attempts"],0,2**31-1)!=0):
        raise _hold()


def verify_transition_fixture(raw,expected_digest,*,role,external_floor,before,after):
    """Compare two explicit synthetic snapshots; never authorize a switch."""
    manifest=_manifest(raw,expected_digest)
    _role(manifest["identity"],role)
    floor=_shape(external_floor,"deployment generation epoch independent")
    if (floor["independent"] is not True or floor["deployment"]!=manifest["deployment"]
            or floor["generation"]!=manifest["from_build"]["generation"]
            or _uint(floor["epoch"],1,128)!=manifest["epoch_floor"]):
        raise _hold()
    _observed(before,manifest,manifest["from_build"])
    _observed(after,manifest,manifest["to_build"])
    return _FIXTURE_MATCH


def installed_activation_status():
    """There is no installation or attestation adapter in this slice."""
    return HOLD
