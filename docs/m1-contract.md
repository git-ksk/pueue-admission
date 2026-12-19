# M1 implementation contract (review candidate)

Status: pending independent approval. No production activation. Supplements
admission-design.md; stricter rules here take precedence for the new opt-in path.

## Evidence and trust boundary

Isolated Pueue 4.0.5: queued-to-stashed works, running-to-stashed fails.
Stashed and terminal identities survive ordinary daemon restart without replay.
Stashed kill fails; remove succeeds, but a removed numeric ID was reused after
restart and stale enqueue affected the new task. In 20 concurrent enqueue/remove
trials no payload ran; both commands succeeded in three. In five already-started
trials remove failed and kill succeeded after one payload launch. A Unix socket
proxy dropped 58 response bytes after registration; client exited 1, exactly one
token match remained stashed and survived restart. These are observations, not
proof of atomic compare-and-act or all crash interleavings.

Pueue CLI has no established identity-conditional mutation contract. A fresh
snapshot alone cannot prevent ID reuse between check and mutation. New managed
intake requires an isolated/cooperatively controlled daemon namespace with no
out-of-band mutation or restart during mutations, enforced operationally; if this
cannot be established, hold automation. Never claim protection from arbitrary
same-user processes. Legacy/manual tasks are not adopted. Native out-of-band
cancellation is not a reliable logical cancellation protocol. Automatic
replacement remains disabled until cancellation provenance and namespace
serialization are demonstrated; initially hold never-launched attempts for
reconciliation, preserving the logical request.

## Interface and compatibility

Explicit new interface: resource-submit request --request-id UUID --class CLASS
[validated options] -- ARGV; resource-submit request-status --request-id UUID;
resource-submit request-cancel --request-id UUID. UUID is caller-generated
canonical lowercase UUIDv4; no implicit generation on retry. All non-deploy
classes including approved review profile are eligible; deploy is rejected on
this interface and retains its existing authorization path. Existing positional
class invocations, numeric stdout, exit codes and existing keyed pilot behavior
remain unchanged until separately migrated. No implicit fallback between paths.

Each new-interface response is one JSON object on stdout, schema_version=1,
request_id (null if invalid), outcome, attempt_id (nullable native numeric ID
encoded as string), reason (stable enum), and operation. Diagnostics stderr.
Status also includes cancellation, attempt history, launch evidence, payload
result, cleanup and reservation. Exit 0: durable accepted request, successful
lookup, or durable cancellation intent (not proof of stopped payload).
Exit 2: invalid input, unsupported class, conflicting fingerprint or expired ID.
Exit 3: unknown ID on lookup/cancel only, after a verified healthy registry lookup; never authorizes retry with a new ID.
Exit 75: uncertain durable acceptance or unavailable authoritative state; caller
must query/retry same ID only. A known accepted request in reconciliation hold
returns 0 with outcome held, not 75. Transport loss or malformed response is
uncertain regardless of exit code. Payload exit status never becomes submission
exit status. Cancellation of a terminal request reports already_terminal and
does not rewrite its result. No new-ID retry of ambiguous work.

Fingerprint canonical UTF-8 JSON array of resolved cwd, class, argv array,
label, profile, disk/floor, validated execution options and authorization
context; reject unknown options and nonfinite numbers, normalize defaults.
No secrets in arguments or registry; retain existing credential checks.
Same ID and fingerprint returns existing identity; mismatch rejects without
mutation. Retain request identity and tombstones indefinitely in M1; no GC or
ID reuse. Capacity exhaustion rejects new requests before commit, never evicts
accepted identities. Set capacity from measured storage before rollout.

## Persistence and transitions

Single private owner-only registry directory, no symlinks, regular single-link
files; schema validation, generation and immutable request fingerprint.
One atomic request record contains cancellation flag, attempts and reservation
ownership; write temp in same directory, fsync file, atomic replace, fsync
directory before acknowledgment or external action. Uncertain writes fence
mutations until verified; corrupt/missing known state never authorizes replay.
A missing registry or namespace manifest after initialization is a global hold,
not an empty registry. Persist a namespace identity and initialization marker;
backup/restore must preserve identity history and reject rollback to stale state.
Specify external rollback detection or require operator reconciliation before
restored state can accept or launch work.
Keep launch evidence monotonic. No secrets in records or diagnostic output.

Request states: accepted, deferred, registration_uncertain, queued_starting,
running, held, terminal, cancelled. Attempt phases: registration_intent,
stashed, dispatch_intent, queued_starting, never_launched, launch_boundary,
running, terminal. Cleanup independently pending/resolved/unresolved; payload
result independently absent/known/unknown. Cancellation is monotonic and
independent of phase. Record token, native ID, creation identity, command
fingerprint, owner PID/birth, generation and expected terminal evidence.

Commit registration intent before add --stashed. After invocation uncertainty
adopt exactly one verified token/argv/cwd/group/creation match from complete
snapshot; zero/multiple/incomplete matches hold. Never retry add on exit code.
Commit dispatch intent and reservation before enqueue; uncertain enqueue holds
reservation until verified state. Never enqueue again on uncertain result.
Worker verifies exact identity, generation, cancellation and fresh admission.
Prelaunch refusal commits never_launched before exit; no payload spawn.
Commit irreversible launch_boundary before spawn; any uncertainty thereafter
prohibits replacement. Commit running ownership before releasing launch gate.
Payload exit 75 is terminal. Terminal cleanup must reconcile ownership before
reservation release. Missing native history holds, not replay.

Cancel under shared gate: persist flag first; prevent further registration,
dispatch and launch. If no attempt has begun, mark cancelled without native mutation. If registration
is uncertain, retain the cancellation flag and reconcile without another add.
If verified stashed and namespace mutation authority
holds, remove and reconcile; if queued/starting, prevent worker launch and
reconcile native state; if already launched, request verified owned termination
only, preserve launch evidence and actual payload/cleanup outcome. Never signal
by numeric PID alone. Unknown identity or ownership holds. Acknowledgment
means cancellation intent durable, not that side effects were prevented.

## Locks and reservations

Worker holds attempt lock then bounded shared gate; dispatcher/reconciler holds
shared gate and only tries attempt lock nonblocking, skips busy attempts.
Never wait for payload or backoff under gate. Initial gate acquisition budget
10s worker, 30s intake, 15s dispatcher tick; native CLI mutation timeout 3s
within remaining budget. Timeout means uncertainty, not permission to retry.
No blocking output under gate. Preserve current final launch serialization.
Reconciliation runs independently during dispatch freeze without clearing
operator fences. Unknown cleanup blocks launch but accepted work stays durable.

One reservation per attempt, before enqueue, converted to active lease under
gate without double count; account class, disk, conflict scope, exclusivity and
profile. Legacy/direct/unknown active or queued workloads conservatively
counted. Expiry triggers reconciliation, never release. Generation prevents
stale release. Preserve existing resource thresholds and group caps.
Fairness policy remains #6: isolated trial eight bypasses or five eligible
minutes, one oldest drain owner per overlapping domain, deterministic age/ID
order, bounded drain timeout/cooldown to be validated before approval. No
production fairness defaults selected here. No automatic replacement yet. Hold-only is an intermediate implementation
stage, not completion of #4/#5 or acceptance of automatic deferred execution.
Do not migrate existing callers to this stage.

## Acceptance gates

Before implementation approval: independent review of #4/#5 interface,
persistence, cancellation, lock order and native mutation trust boundary.
Inventory legacy callers before migration (including keyed/profile callers).
Before enabling replacement: prove native cancellation provenance or retain
hold-only behavior. Before rollout: #6 reservation/fairness acceptance, #7/#8
fault injection at every intent/action/commit boundary, stale ID reuse,
concurrent cancellation, missing receipts, storage failure, detached cleanup,
payload exit 75, restart and no duplicate launch; #9 drain/rollback acceptance.
No host reboot, exhaustive race coverage or production safety claim from
current probes.

## Normative review resolutions (override conflicting earlier wording)

### H1/H2: authoritative ledger and restore
Use a single SQLite database on local storage, with transactions, rollback
journal, synchronous=EXTRA, foreign keys and integrity checks. This replaces
the per-request atomic-file proposal above. Keep immutable accepted-ID rows
and append-only transition events in the same transaction as projections;
verify inventory/event/projection consistency before authoritative absence
or new intake. Never delete accepted IDs. Missing rows, broken event sequence,
schema mismatch, missing database or failed integrity checks globally fence
intake and launch. Commit acceptance before output. An uncertain commit is
resolved by reopening and checking the same ID, never by issuing native add.
Initialize database and separate namespace manifest only by explicit offline
operator action; fsync parent directories on creation. Existing runtime
lease files require file and directory fsync for new-path transitions.

A consistent stale backup cannot be detected from its own contents. M1 does
not support restoring an active namespace from backup. Keep a separately
managed, non-restored namespace manifest with a durable dirty/restore fence;
all supported restore operations must first stop intake and launch, drain or
reconcile ownership and set that fence. Restored databases are inspection-only;
no automatic reactivation or replay. Recovery requires operator reconciliation
of every accepted identity against retained evidence, or permanent retirement
of the namespace. Do not accept old IDs in a new namespace; require explicit
caller migration and proof that the requested work is genuinely new.
Undetectable simultaneous rollback of all evidence is outside the cooperative
trust model; no claim of protection against arbitrary filesystem rollback.
Test missing individual rows, truncated events, interrupted commits, missing
manifest and supported restore procedure. Uncertain storage errors prevent
external actions until successful authoritative verification.

### H3/H4: native authority and cancellation proof
Use a dedicated daemon/config/socket/data directory and namespace UUID.
Only the controller and its supervised worker protocol may mutate managed
tasks. Operator maintenance must use the same controller fence; no direct
native mutation, reset or restart during active mutation. Verify daemon PID,
birth, socket identity and namespace manifest before and after mutation.
Persist one namespace-wide mutation intent with operation, exact target
identity, generation and daemon incarnation before invoking CLI. Timeout,
controller death, daemon identity change or incomplete response retains
the fence across restart. No further native mutation or maintenance until
authoritative reconciliation; a timed-out CLI exiting does not prove the
daemon has stopped processing. If quiescence cannot be proven, hold for
operator reconciliation. Same-user bypass is unsupported, not prevented by
a filesystem permission claim. Validate this dedicated namespace in isolation
before enabling native automation; do not retrofit the live shared daemon.

Initial implementation never removes a cancelled native stash. Retain it
permanently unauthorized, with cancellation flag and verified stashed identity;
worker must refuse launch even if externally enqueued. A request may be
terminal cancelled only if no registration began, or a verified never-launched
attempt is permanently unauthorized and no mutation is outstanding, or
launched ownership is terminal and cleanup resolved. Otherwise expose
cancel_requested plus held/reconciliation reason. Native absence is not
cancellation proof. Destructive removal is out of scope until a separately
reviewed removal-intent/evidence protocol exists. Never replace cancelled work.

### H5: cancellation delivery
Cancel updates the monotonic flag transactionally under the shared gate,
without taking the attempt lock. The worker owns termination; poll the
authoritative flag at most every 1s while supervising, and check under gate
immediately before the irreversible launch boundary. Use a bounded 1s gate
attempt for polling; failure or unavailable state triggers safe owned shutdown
and reconciliation, not continued unbounded execution. Re-read generation
and merge monotonic cancellation on every terminal update; stale writes fail.
Cancellation after boundary cannot promise prevention of effects. Supervisor
uses verified owned signaling only; ambiguous detached descendants remain
fenced. No controller PID-only kill. Test cancellation before registration,
during uncertain add, dispatch, boundary, supervision and terminal commit.

### H6: ownership transfer
Stable ownership key = (namespace UUID, request UUID, attempt token, generation).
Persist reservation before enqueue; never clear it before durable running
lease. Both records with matching key count once, conservatively using the
larger resource estimate and union of conflict scopes. A mismatch or unknown
lease globally fences launch. Worker excludes exactly its own reservation
during final admission, never other reservations.

| Durable state | Recovery/accounting |
| --- | --- |
| Reservation only | Count reservation; reconcile dispatch; no replay |
| Reservation + launch boundary, no lease | Count reservation; hold uncertain launch |
| Reservation + matching lease | Count once; lease ownership takes precedence |
| Lease + converted registry ownership | Count once; verify generation |
| Terminal result + lease | Count until cleanup proof committed |
| Cleanup proof + lease | Count until verified lease archive/removal |
| Cleanup proof + no lease | Release reservation transactionally |
| Missing/mismatched evidence | Hold; no capacity release |

Commit raw payload result (if observed), supervisor result and cleanup proof
before lease removal. Archive lease durably, then commit reservation release;
crash after archive reconciles from retained proof and archive identity.
Do not infer cleanup from native Done or absence alone. Existing supervisor
must be adapted to this ordering before new-path execution.

### M1: operation-specific response matrix
All new-interface parser failures emit one JSON response (including invalid
UUID with null request_id). Help/version are explicitly non-operation output.
Reason enums below are normative; no retry with a different ID after uncertainty.

| Operation | Condition | Exit | Outcome / reason |
| --- | --- | --- | --- |
| request | committed or matching existing | 0 | current state / accepted or existing |
| request | invalid input/class/auth/fingerprint/namespace | 2 | rejected / invalid_input, unsupported_class, unauthorized, fingerprint_conflict, namespace_conflict |
| request | disabled intake or capacity exhausted, proven no commit | 2 | rejected / intake_disabled, capacity_exhausted |
| status/cancel | healthy authoritative absence | 3 | unknown / unknown_id |
| status | known identity | 0 | current state / existing |
| cancel | flag committed | 0 | current state / cancel_requested |
| cancel | already terminal | 0 | terminal or cancelled / already_terminal |
| any | busy gate, unavailable authority, uncertain commit | 75 | uncertain / busy, unavailable, commit_uncertain |
| any | invalid input or expired identity | 2 | rejected / invalid_input, expired_identity |

Known held requests return 0 with held and a stable reason (registration_uncertain,
dispatch_uncertain, cleanup_unresolved, blocked_by_cleanup, never_launched,
identity_mismatch, namespace_fenced, storage_fenced). Transport loss remains
uncertain regardless of exit. Retry rejected capacity/disabled only with the
same ID after condition changes; invalid input must be corrected without
changing any already accepted fingerprint.

### M2: compatibility and canonicalization
New interface identity is namespaced by explicit protocol version and daemon
namespace, but identical textual IDs in legacy keyed registry are rejected
on new intake; do not treat namespace separation as permission to duplicate
work. Migration requires frozen legacy intake, inventory and durable mapping
of old identities and terminal history; never submit both paths for one job.
Unknown legacy inventory blocks migration. Canonical JSON UTF-8, compact
separators, fixed ordered array, no NaN/Infinity; argv and label preserve exact
Unicode code points, cwd resolved, integers for disk MiB, floor represented
as integer MiB (reject nonrepresentable input), normalized defaults, explicit
profile and versioned authorization context. SHA-256 digest; no secret fields.

### M3: launch/result precedence
Once launch_boundary is committed, even failure before Popen is permanently
non-replayable uncertainty. Record raw child exit/signal only when observed,
supervisor exit separately, and cleanup state independently. Unknown child
result stays unknown; supervisor exit 75 never implies child exit 75.
Never-launched receipt is permitted only before boundary and with proven
absence of spawn. Hold-only remains incomplete for #4/#5.

### M4: lock hierarchy and deadlines
Controller singleton -> shared gate -> nonblocking attempt lock only.
Worker attempt lock -> shared gate -> launch serialization -> health lock.
No health-to-launch/gate acquisition; no blocking attempt acquisition under
gate; cancellation takes gate only; terminal worker takes gate while retaining
attempt lock, without health/launch locks held. Release inner locks first.
Intake total deadline 30s, worker transition 10s, dispatcher/reconciliation
tick 15s, native mutation <=3s within remaining deadline. Use monotonic
remaining budget, no new external action when exhausted; persist uncertainty
and release locks on timeout. Storage stalls are not guaranteed interruptible;
watchdog fences namespace, never assumes rollback or forcibly releases live
ownership. Reconciliation has its own periodic entrypoint independent of
dispatch freeze and parked-record count; never clears operator fences.
Validate actual existing lock acquisition paths before integration.

These resolutions are review candidates, not implementation or rollout
approval. #6 fairness parameters, legacy inventory, namespace enforcement
and isolated fault acceptance remain gates. Automatic replacement remains off.
