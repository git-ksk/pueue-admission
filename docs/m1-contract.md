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
