"""Phase B2 synthetic retained cold terminal witness. No runtime/native I/O."""
import hashlib
import hmac
import math
import shlex
from dataclasses import dataclass, field, replace
from enum import Enum

import resource_history_index as hi
import resource_history_lookup as hl

_RAW_LIMIT = 256 * 1024
_RAW_DEPTH = 12
_RAW_NODES = 8192
_STRING_LIMIT = 64 * 1024
_NATIVE_LABEL = "protected-resource-task-v4"
_PROOF_DOMAIN = b"history-cold-native-row-v1\0"
_NO_START_DOMAIN = b"history-cold-no-start-native-row-v1\0"


@dataclass(frozen=True)
class ColdIssuance:
    scope: tuple
    identity_ref: tuple
    epoch: str
    alias: str
    contract: str
    binding: hl.Binding
    key_ref: tuple
    key_proof: str
    manager_config: str
    policy: str
    projected_fingerprint: str
    terminal: dict
    archive: dict
    full_authenticated: bool
    native_row_proof: str | None = None


@dataclass(frozen=True)
class ColdAuthority:
    history: hl.Authority
    policy_sha256: str
    endpoint_config_sha256: str


@dataclass(frozen=True)
class ColdSourceWitness:
    authority: ColdAuthority
    binding: hl.Binding
    raw_row: dict = field(repr=False)
    issuance: ColdIssuance
    protected_binding_verified: bool
    issuance_verified: bool
    lineage_verified: bool
    no_active_lease: bool
    no_recovery: bool
    no_emergency: bool
    no_unknown_or_foreign: bool
    no_inbound_dependents: bool
    cleanup_fence: str


class ColdKind(Enum):
    RETAINED_TERMINAL = "RETAINED_TERMINAL"
    FULL_AUTH_REQUIRED = "FULL_AUTH_REQUIRED"


@dataclass(frozen=True)
class ColdDecision:
    kind: ColdKind
    historical: hl.HistoricalSummary | None = None
    projected_fingerprint: str | None = None


def _bounded_json(row):
    """Strict complete parsed JSON, including opaque future metadata."""
    nodes = 0
    characters = 0

    def visit(value, depth):
        nonlocal nodes, characters
        nodes += 1
        hi._need(nodes <= _RAW_NODES and depth <= _RAW_DEPTH)
        if type(value) is dict:
            for key, item in value.items():
                hi._need(type(key) is str and 0 < len(key) <= 256 and "\x00" not in key)
                characters += len(key)
                hi._need(characters <= _RAW_LIMIT)
                visit(item, depth + 1)
        elif type(value) is list:
            for item in value:
                visit(item, depth + 1)
        elif type(value) is str:
            hi._need(len(value) <= _STRING_LIMIT and "\x00" not in value)
            characters += len(value)
            hi._need(characters <= _RAW_LIMIT)
        elif type(value) is int:
            hi._need(-(2**63) <= value <= 2**64 - 1)
        elif type(value) is float:
            hi._need(math.isfinite(value))
        else:
            hi._need(value is None or type(value) is bool)

    hi._need(type(row) is dict)
    visit(row, 0)
    raw = hi._canonical(row)
    hi._need(len(raw) <= _RAW_LIMIT)
    return hi._parse(raw), raw


def _common_issuance(w):
    hi._need(type(w) is ColdIssuance and w.full_authenticated is True
             and type(w.scope) is tuple and len(w.scope) == 3
             and type(w.identity_ref) is tuple and len(w.identity_ref) == 2
             and type(w.key_ref) is tuple and len(w.key_ref) == 2
             and hi._hex(w.epoch, hi._HEX32) and type(w.binding) is hl.Binding
             and all(hi._hex(x, hi._HEX64) for x in (w.alias, w.contract, w.key_proof, w.manager_config,
                                                      w.policy, w.projected_fingerprint)))
    scope = dict(zip(("owner", "application", "deployment"), w.scope))
    identity = dict(zip(("key_id", "version"), w.identity_ref))
    key_ref = dict(zip(("key_id", "version"), w.key_ref))
    hi._scope(scope); hi._keyref(identity); hi._keyref(key_ref)
    hi._need(identity["key_id"] != key_ref["key_id"] and hi._hex(w.binding.token, hi._HEX32))
    binding = w.binding.fields()
    hi._binding(binding, w.binding.token, scope["deployment"])
    hi._terminal(w.terminal, binding)
    hi._archive(w.archive, w.binding.token, "ARCHIVED")
    return scope, identity, key_ref, binding


def _issuance(w):
    value=_common_issuance(w)
    hi._need(w.terminal["payload_state"]=="EXIT_OBSERVED"
             and w.terminal["wrapper_result"] in ("Success","Killed","Errored","Failed"))
    return value


def _native_base(row, issuance):
    """Exact native identity and opaque wrapper, common to typed C receipts."""
    b = issuance.binding
    hi._need({"id", "created_at", "command", "original_command", "path", "label",
              "group", "status", "envs", "dependencies"} <= set(row)
             and not any(k.startswith(("_source_", "_protected_")) for k in row)
             and type(row["id"]) is int and str(row["id"]) == b.task_id and row["created_at"] == b.created_at
             and all(type(row[k]) is str and row[k] for k in ("command", "original_command", "path", "label", "group"))
             and row["command"] == row["original_command"] and row["label"] == _NATIVE_LABEL
             and type(row["envs"]) is dict and all(type(v) is str for v in row["envs"].values())
             and type(row["dependencies"]) is list
             and all(type(v) is int and 0 <= v <= 2**64 - 1 for v in row["dependencies"]))
    hi._need(len(set(row["dependencies"])) == len(row["dependencies"]) and row["id"] not in row["dependencies"])
    words = shlex.split(row["command"])
    hi._need(words.count("--token") == 1 and words.count("--protected-worker") == 1)
    token_position = words.index("--token") + 1
    hi._need(token_position < len(words) and words[token_position] == b.token)
    hi._need(type(row["status"]) is dict and set(row["status"]) == {"Done"})
    done = row["status"]["Done"]
    hi._need(hi._shape(done, ("enqueued_at", "start", "end", "result")))
    for field in ("enqueued_at", "start", "end"):
        hi._stamp(done[field])
    return done


def _validate_native(row, issuance):
    """Mirror the old started-terminal contract, not an invented projection."""
    done=_native_base(row,issuance)
    result = done["result"]
    if type(result) is str:
        hi._need(result in ("Success", "Killed", "Errored"))
        wrapper, code = result, None
    else:
        hi._need(hi._shape(result, ("Failed",)) and hi._integer(result["Failed"], -(2**31), 2**31-1)
                 and result["Failed"] != 0)
        wrapper, code = "Failed", result["Failed"]
    hi._need(issuance.terminal["wrapper_result"] == wrapper and issuance.terminal["wrapper_code"] == code)


def _raw_proof(raw_row, issuance, cold_key):
    hi._need(type(cold_key) is bytes and len(cold_key) == 32)
    scope, identity, key_ref, binding = _issuance(issuance)
    snapshot, raw = _bounded_json(raw_row)
    _validate_native(snapshot, issuance)
    # Two separately length-delimited canonical data regions; no raw row
    # or unkeyed digest of raw or projected command is returned/persisted.
    context = hi._canonical([scope, identity, issuance.epoch, binding, issuance.alias, issuance.contract,
                             key_ref, issuance.key_proof, issuance.manager_config, issuance.policy,
                             issuance.projected_fingerprint, issuance.terminal, issuance.archive])
    message = _PROOF_DOMAIN + len(context).to_bytes(4, "big") + context + raw
    return hmac.new(cold_key, message, hashlib.sha256).hexdigest()


def pin_full_auth_source(raw_row, issuance, cold_key):
    """Synthetic old-proof adapter: pin the exact originally verified raw row.

    Future B3 must call only from the same actual full-auth read under Gate.
    Never re-pin an existing witness from changed raw data.
    """
    try:
        hi._need(type(issuance) is ColdIssuance and issuance.native_row_proof is None)
        return replace(issuance, native_row_proof=_raw_proof(raw_row, issuance, cold_key))
    except Exception:
        raise hi.HistoryHeld("cold terminal proof unavailable; hold") from None


def issue_retained_fields(raw_row, issuance, cold_key):
    """Validate the already pinned synthetic old proof; no state changes."""
    try:
        hi._need(type(issuance) is ColdIssuance and hi._hex(issuance.native_row_proof, hi._HEX64))
        proof = _raw_proof(raw_row, issuance, cold_key)
        hi._need(hmac.compare_digest(proof, issuance.native_row_proof))
        return {"native_presence": "RETAINED", "native_row_proof": proof,
                "projected_fingerprint": issuance.projected_fingerprint,
                "manager_config": issuance.manager_config, "policy": issuance.policy}
    except Exception:
        raise hi.HistoryHeld("cold terminal proof unavailable; hold") from None


def no_start_terminal(raw_row, binding):
    """C-only native result classifier. Native synthetic timestamps are not
    worker/child start evidence. Caller must additionally prove exact absent
    invocation/entry/claim/wait/outcome and all existing authority.
    """
    from datetime import datetime
    hi._need(type(raw_row) is dict and type(raw_row.get("status")) is dict
             and set(raw_row["status"])=={"Done"})
    done=raw_row["status"]["Done"];hi._need(hi._shape(done,("enqueued_at","start","end","result")))
    for name in ("enqueued_at","start","end"):hi._stamp(done[name])
    times=[datetime.fromisoformat(x).timestamp() for x in (binding["created_at"],done["enqueued_at"],done["start"],done["end"])]
    hi._need(all(hi._finite_time(x) for x in times) and times==sorted(times))
    result=done["result"]
    if result=="DependencyFailed":wrapper="DependencyFailed"
    else:
        hi._need(hi._shape(result,("FailedToSpawn",)) and type(result["FailedToSpawn"]) is str
                 and 0<len(result["FailedToSpawn"])<=_STRING_LIMIT)
        wrapper="FailedToSpawn"
    terminal={"epoch":"protected","task_id":binding["task_id"],"native_state":"Done",
              "wrapper_result":wrapper,"wrapper_code":None,"payload_state":"UNKNOWN",
              "payload_exit_code":None,"cleanup_fence":"NO_FENCE_OBSERVED"}
    hi._terminal(terminal,binding)
    return terminal


def _no_start_raw_proof(raw_row,w,facts,cold_key):
    from datetime import datetime
    hi._need(type(cold_key) is bytes and len(cold_key)==32)
    scope,identity,key_ref,binding=_common_issuance(w)
    snapshot,raw=_bounded_json(raw_row);done=_native_base(snapshot,w)
    terminal=no_start_terminal(snapshot,binding)
    hi._need(hi._canonical(terminal)==hi._canonical(w.terminal)
             and facts["proof_kind"]=="VERIFIED_NO_START")
    hi._terminal_facts(facts,binding,terminal,"ARCHIVED")
    fact=facts["telemetry"]
    hi._need(facts["group"]==snapshot["group"]
             and all(fact[field]==datetime.fromisoformat(done[native]).timestamp()
                     for field,native in (("enqueued","enqueued_at"),("reported_start","start"),("ended","end"))))
    context=hi._canonical([scope,identity,w.epoch,binding,w.alias,w.contract,key_ref,w.key_proof,
                           w.manager_config,w.policy,w.projected_fingerprint,w.terminal,w.archive,facts])
    return hmac.new(cold_key,_NO_START_DOMAIN+len(context).to_bytes(4,"big")+context+raw,hashlib.sha256).hexdigest()


def pin_no_start_source(raw_row,issuance,facts,cold_key,*,no_execution_verified):
    """Separate C issuance; real caller establishes full no-execution proof."""
    try:
        hi._need(no_execution_verified is True and type(issuance) is ColdIssuance and issuance.native_row_proof is None)
        return replace(issuance,native_row_proof=_no_start_raw_proof(raw_row,issuance,facts,cold_key))
    except Exception:raise hi.HistoryHeld("cold no-start proof unavailable; hold") from None


def issue_no_start_fields(raw_row,issuance,facts,cold_key):
    """Reconfirm complete immutable C no-start proof, never infer launch."""
    try:
        hi._need(type(issuance) is ColdIssuance and hi._hex(issuance.native_row_proof,hi._HEX64))
        proof=_no_start_raw_proof(raw_row,issuance,facts,cold_key)
        hi._need(hmac.compare_digest(proof,issuance.native_row_proof))
        return {"native_presence":"RETAINED","native_row_proof":proof,
                "projected_fingerprint":issuance.projected_fingerprint,
                "manager_config":issuance.manager_config,"policy":issuance.policy}
    except Exception:raise hi.HistoryHeld("cold no-start proof unavailable; hold") from None


def _authority(expected):
    hi._need(type(expected) is ColdAuthority
             and hi._hex(expected.policy_sha256, hi._HEX64) and hi._hex(expected.endpoint_config_sha256, hi._HEX64))
    scope, identity, generation = hl._authority(expected.history)
    hi._need(expected.history.mode is hl.HistoryMode.EXPECTED_ACTIVE)
    return scope, identity, generation


def _reconfirm(expected, observe_authority):
    actual = observe_authority()
    _authority(actual)
    hi._need(actual == expected)


def _same_issuance(source, record, expected, token, cold_key):
    hi._need(type(source) is ColdSourceWitness)
    _authority(source.authority)
    hi._need(source.authority == expected and type(source.binding) is hl.Binding
             and source.binding.token == token and source.binding.fields() == record["binding"]
             and all(flag is True for flag in (source.protected_binding_verified, source.issuance_verified,
                                              source.lineage_verified, source.no_active_lease, source.no_recovery,
                                              source.no_emergency, source.no_unknown_or_foreign, source.no_inbound_dependents))
             and source.cleanup_fence == "NO_FENCE_OBSERVED")
    w = source.issuance
    facts=record.get("terminal_facts")
    no_start=type(facts) is dict and facts.get("proof_kind")=="VERIFIED_NO_START"
    scope, identity, key_ref, binding = _common_issuance(w) if no_start else _issuance(w)
    hi._need(w.scope == expected.history.scope and w.identity_ref == expected.history.identity_ref
             and w.epoch == expected.history.root.epoch and w.alias == record["alias"] and w.contract == record["contract"]
             and w.binding == source.binding and binding["config_digest"] == expected.endpoint_config_sha256
             and w.manager_config == record["manager_config"] == expected.history.configuration_sha256
             and w.policy == record["policy"] == expected.policy_sha256
             and key_ref == record["key_ref"] and w.key_proof == record["key_proof"]
             and w.projected_fingerprint == record["projected_fingerprint"]
             and hi._hex(w.native_row_proof, hi._HEX64)
             and hmac.compare_digest(w.native_row_proof, record["native_row_proof"])
             and w.terminal == record["terminal"] and w.archive == record["archive"])
    fields = issue_no_start_fields(source.raw_row,w,facts,cold_key) if no_start else issue_retained_fields(source.raw_row,w,cold_key)
    hi._need(all(fields[k] == record[k] for k in ("native_presence", "projected_fingerprint", "manager_config", "policy"))
             and hmac.compare_digest(fields["native_row_proof"], record["native_row_proof"]))


def verify_cold_terminal(token, expected, observe_authority, index, read_source, cold_key, *, record_source=False):
    """Return only a typed historical outcome/fingerprint, or no shortcut."""
    try:
        hi._need(hi._hex(token, hi._HEX32) and type(cold_key) is bytes and len(cold_key) == 32)
        scope, identity, generation = _authority(expected)
        _reconfirm(expected, observe_authority)
        prior = hl._index_witness(index, expected.history, scope, identity, generation)
        hi._need(not hmac.compare_digest(cold_key, index._index_key) and not hmac.compare_digest(cold_key, index._anchor_key))
        with index._resolve_token_scope(token) as (resolved, observed_root):
            hi._need(type(resolved) is hi.AliasResolution and observed_root == prior)
            record = resolved.record
            if resolved.state == "HOT":
                # Known HOT is descriptive: caller still requires ordinary
                # full authentication, not permission to release or launch.
                result = ColdDecision(ColdKind.FULL_AUTH_REQUIRED)
            else:
                hi._need(resolved.state == "ARCHIVED" and type(record) is dict
                         and record["native_presence"] == "RETAINED" and record["binding"]["token"] == token
                         and ((record["terminal"]["payload_state"]=="EXIT_OBSERVED"
                               and record["terminal"]["wrapper_result"] in ("Success","Killed","Errored","Failed"))
                              or (record.get("terminal_facts",{}).get("proof_kind")=="VERIFIED_NO_START"
                                  and record["terminal"]["payload_state"]=="UNKNOWN"
                                  and record["terminal"]["wrapper_result"] in ("DependencyFailed","FailedToSpawn"))))
                if record_source:
                    import copy
                    source = read_source(token, record["alias"], record["contract"], expected, copy.deepcopy(record))
                else:
                    source = read_source(token, record["alias"], record["contract"], expected)
                _same_issuance(source, record, expected, token, cold_key)
                t = record["terminal"]
                result = ColdDecision(ColdKind.RETAINED_TERMINAL, hl.HistoricalSummary(
                    t["wrapper_result"], t["wrapper_code"], t["payload_state"], t["payload_exit_code"], t["cleanup_fence"]),
                    record["projected_fingerprint"])
            hi._need(index.current() == prior)
            _reconfirm(expected, observe_authority)
            if result.kind is ColdKind.RETAINED_TERMINAL:
                # The source contains nested mutable JSON. Keep its exact
                # pinned issuance/raw proof valid through the last callback.
                _same_issuance(source, record, expected, token, cold_key)
            return result
    except Exception:
        raise hi.HistoryHeld("cold terminal proof unavailable; hold") from None
