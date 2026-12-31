"""Phase B1 synthetic read-only keyed-history decision seam.

This module is deliberately not a runtime dependency. Its callbacks stand
for verified existing authority/receipt checks which B2 must implement.
No native client, package, payload decrypt, or write authority.
"""
from dataclasses import dataclass
from enum import Enum

import resource_history_index as hi


class HistoryMode(Enum):
    LEGACY_DISABLED = "LEGACY_DISABLED"
    EXPECTED_ACTIVE = "EXPECTED_ACTIVE"
    UNKNOWN = "UNKNOWN"


class Evidence(Enum):
    ABSENT = "ABSENT"
    CURRENT = "CURRENT"
    MISSING = "MISSING"
    CORRUPT = "CORRUPT"
    PARTIAL = "PARTIAL"
    RESIDUE = "RESIDUE"
    UNKNOWN = "UNKNOWN"


class HotState(Enum):
    ABSENT = "ABSENT"
    EXACT = "EXACT"
    UNBOUND = "UNBOUND"
    CONFLICT = "CONFLICT"
    UNAVAILABLE = "UNAVAILABLE"


class DecisionKind(Enum):
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    LEGACY_PATH = "LEGACY_PATH"
    VERIFIED_MISS = "VERIFIED_MISS"
    HOT_EXISTING = "HOT_EXISTING"
    ARCHIVED = "ARCHIVED"
    ABORTED = "ABORTED"


@dataclass(frozen=True)
class Authority:
    mode: HistoryMode
    evidence: Evidence
    scope: tuple
    identity_ref: tuple
    generation: tuple
    selector_sha256: str
    configuration_sha256: str
    gate_sha256: str
    gate_held: bool
    provider_verified: bool
    root: hi.RootWitness | None


@dataclass(frozen=True)
class Binding:
    queue: str
    token: str
    task_id: str
    created_at: str
    config_digest: str

    def fields(self):
        return {"queue": self.queue, "token": self.token, "task_id": self.task_id,
                "created_at": self.created_at, "config_digest": self.config_digest}


@dataclass(frozen=True)
class RegistryWitness:
    alias: str
    contract: str
    token: str
    task_id: str
    created_at: str
    fingerprint: str
    phase: str
    version: int
    authorized: bool


@dataclass(frozen=True)
class NativeWitness:
    alias: str
    contract: str
    binding: Binding
    fingerprint: str
    state: str


@dataclass(frozen=True)
class HotWitness:
    state: HotState
    authority: Authority
    alias: str
    contract: str
    registry: RegistryWitness | None
    native: NativeWitness | None


@dataclass(frozen=True)
class ExistingReceipt:
    binding: Binding
    phase: str
    native_state: str


@dataclass(frozen=True)
class HistoricalSummary:
    wrapper_result: str
    wrapper_code: int | None
    payload_state: str
    payload_exit_code: int | None
    cleanup_fence: str


@dataclass(frozen=True)
class Decision:
    kind: DecisionKind
    existing: ExistingReceipt | None = None
    historical: HistoricalSummary | None = None


def _authority(value):
    hi._need(type(value) is Authority and type(value.mode) is HistoryMode and type(value.evidence) is Evidence
             and value.gate_held is True and value.provider_verified is True
             and type(value.scope) is tuple and len(value.scope) == 3
             and type(value.identity_ref) is tuple and len(value.identity_ref) == 2
             and type(value.generation) is tuple and len(value.generation) == 3
             and all(hi._hex(x, hi._HEX64) for x in (value.selector_sha256, value.configuration_sha256, value.gate_sha256)))
    scope = dict(zip(("owner", "application", "deployment"), value.scope))
    identity = dict(zip(("key_id", "version"), value.identity_ref))
    generation = {"key_ref": dict(zip(("key_id", "version"), value.generation[:2])), "key_proof": value.generation[2]}
    hi._scope(scope); hi._keyref(identity); hi._generation(generation)
    hi._need(identity["key_id"] != generation["key_ref"]["key_id"])
    if value.mode is HistoryMode.LEGACY_DISABLED:
        hi._need(value.evidence is Evidence.ABSENT and value.root is None)
    else:
        hi._need(value.mode is HistoryMode.EXPECTED_ACTIVE and value.evidence is Evidence.CURRENT
                 and type(value.root) is hi.RootWitness
                 and hi._hex(value.root.epoch, hi._HEX32) and hi._integer(value.root.seq)
                 and hi._hex(value.root.root_sha256, hi._HEX64))
    return scope, identity, generation


def _reconfirm(expected, observe_authority):
    observed = observe_authority()
    _authority(observed)
    hi._need(observed == expected)


def _index_witness(index, expected, scope, identity, generation):
    hi._need(type(index) is hi.HistoryIndex and index.scope == scope and index.identity_ref == identity)
    prior = index.current()
    hi._need(prior == expected.root)
    # The current RootWitness binds the authenticated root digest, but does
    # not expose the generation/config fields. Inspect only that root and
    # anchor (no shards) with the same existing Phase A verified read path.
    with index._dirs() as (fd, afd):
        snap = index._load(fd, afd)
        root = snap[0]
        hi._need(index._witness(root, snap[1]) == prior and root["scope"] == scope
                 and root["identity_ref"] == identity and root["generation"] == generation
                 and root["config_digest"] == expected.configuration_sha256)
    return prior


def _hot_witness(hot, expected, alias, contract, scope):
    hi._need(type(hot) is HotWitness and type(hot.state) is HotState)
    _authority(hot.authority)
    hi._need(hot.authority == expected and hi._hex(hot.alias, hi._HEX64) and hi._hex(hot.contract, hi._HEX64)
             and hot.alias == alias and hot.contract == contract)
    if hot.state is HotState.ABSENT:
        hi._need(hot.registry is None and hot.native is None)
        return
    hi._need(hot.state is HotState.EXACT and type(hot.registry) is RegistryWitness and type(hot.native) is NativeWitness)
    r, n = hot.registry, hot.native
    hi._need(type(n.binding) is Binding and hi._hex(r.alias, hi._HEX64) and hi._hex(n.alias, hi._HEX64)
             and hi._hex(r.contract, hi._HEX64) and hi._hex(n.contract, hi._HEX64)
             and r.alias == n.alias == alias and r.contract == n.contract == contract
             and hi._hex(r.token, hi._HEX32) and hi._hex(r.task_id, hi._NATIVE_ID)
             and hi._hex(r.fingerprint, hi._HEX64) and hi._hex(n.fingerprint, hi._HEX64) and n.fingerprint == r.fingerprint
             and type(r.version) is int and r.version == 2 and type(r.authorized) is bool
             and type(r.phase) is str and r.phase in ("parked", "dispatching", "dispatched", "held", "revoked")
             and type(n.state) is str and n.state in ("Stashed", "Queued", "Running", "Paused", "Done"))
    hi._stamp(r.created_at)
    hi._binding(n.binding.fields(), r.token, scope["deployment"])
    hi._need(n.binding.task_id == r.task_id and n.binding.created_at == r.created_at)


def resolve_keyed_history(route, alias, contract, expected, observe_authority, index, read_hot, *, contract_for_record=None):
    """Typed observation only. None of these outcomes grants add or launch."""
    try:
        if route != "park":
            hi._need(type(route) is str and route in ("direct", "parallel", "deploy", "readonly", "cloud-run", "legacy-raw"))
            return Decision(DecisionKind.OUT_OF_SCOPE)
        hi._need(type(route) is str and hi._hex(alias, hi._HEX64) and hi._hex(contract, hi._HEX64))
        scope, identity, generation = _authority(expected)
        _reconfirm(expected, observe_authority)
        if expected.mode is HistoryMode.LEGACY_DISABLED:
            hi._need(index is None)
            _reconfirm(expected, observe_authority)
            return Decision(DecisionKind.LEGACY_PATH)

        prior = _index_witness(index, expected, scope, identity, generation)
        with index._resolve_alias_scope(alias, contract, contract_for_record=contract_for_record) as (resolved, observed_root):
            hi._need(type(resolved) is hi.AliasResolution and observed_root == prior)
            if contract_for_record is not None and resolved.record is not None:
                contract = resolved.record["contract"]
            hot = read_hot(alias, contract, expected)
            _hot_witness(hot, expected, alias, contract, scope)
            if resolved.state == "ABSENT":
                hi._need(resolved.record is None and hot.state is HotState.ABSENT)
                decision = Decision(DecisionKind.VERIFIED_MISS)
            else:
                record = resolved.record
                hi._need(type(record) is dict and record["alias"] == alias and record["contract"] == contract
                         and record["state"] == resolved.state)
                if resolved.state == "HOT":
                    hi._need(hot.state is HotState.EXACT and record["binding"] is not None
                             and record["binding"] == hot.native.binding.fields())
                    decision = Decision(DecisionKind.HOT_EXISTING,
                                        existing=ExistingReceipt(hot.native.binding, hot.registry.phase, hot.native.state))
                elif resolved.state == "ARCHIVED":
                    hi._need(hot.state is HotState.ABSENT)
                    t = record["terminal"]
                    # Never return the historical numeric task ID as a current ID.
                    decision = Decision(DecisionKind.ARCHIVED, historical=HistoricalSummary(
                        t["wrapper_result"], t["wrapper_code"], t["payload_state"], t["payload_exit_code"], t["cleanup_fence"]))
                else:
                    hi._need(resolved.state == "ABORTED" and hot.state is HotState.ABSENT)
                    decision = Decision(DecisionKind.ABORTED)

            hi._need(index.current() == prior)
            _reconfirm(expected, observe_authority)
            return decision
    except Exception:
        # An unverified callback/read or unexpected proof shape never yields
        # a legacy result or a miss. No mutation or retry on HOLD.
        raise hi.HistoryHeld("history index unavailable; hold") from None
