# M1 admission design proposal

Status: proposed; independent review required before runtime implementation.

## Native feasibility

Pueue 4.0.5 isolated probe: queued tasks can be stashed; running tasks cannot (exit 1, unchanged Running). A stashed task does not consume the sole execution slot and can be enqueued under its original ID. Cancellation of an owned running blocker succeeded. Prior isolated restart evidence is not a substitute for full integration acceptance.

## Contract

Accept eligible non-deploy requests into a durable registry with a logical request ID and immutable payload fingerprint. Register a native stashed task once; reconcile uncertain registration before any further add. A repeated request ID with a different fingerprint is rejected. A repeated matching request returns its existing logical identity and known native attempt ID. Preserve manual stashes and legacy tasks. Deployment remains on its existing authorization path until a separate lifecycle is approved.

The dispatcher holds the shared gate, reconciles durable records, accounts for queued/starting reservations across all classes and checks current resources before enqueue. Persist dispatch intent before enqueue. Uncertain acknowledgments are fenced, not blindly retried. Recheck identity and admission at the worker launch boundary.

## Prelaunch race

Running cannot be re-stashed. A worker denied admission before payload launch must persist a typed never-launched receipt and terminate, releasing its slot. Exit status alone is not evidence. A replacement native attempt is permitted only after the original attempt is terminal, its exact identity and durable receipt agree, ownership/cleanup is reconciled, and no launch-boundary receipt exists. Preserve logical ID and immutable payload; use a new attempt token. Persist replacement intent before add; fence uncertain acknowledgment. Do not restart the original native task.

Cancellation, ambiguous ownership, missing/corrupt receipts, launch-boundary or terminal payload outcomes prohibit automatic replacement. Serialize cancellation and replacement intent under the shared gate; define an explicit logical cancellation interface before enabling automatic replacement. Native out-of-band cancellation races must fail closed. A payload exit 75 is a terminal payload result, not a retry signal.

## Reservations and fairness

Count queued/starting reservations and active leases without double counting. Reserve class capacity, disk and conflict scope before enqueue; release only on reconciled state transitions. Expiry triggers reconciliation, never unconditional release. Select oldest eligible request, permit bounded bypass, and test sustained arrivals. No unconditional starvation-freedom promise under permanent resource shortage.

## Acceptance and rollout

Jointly approve the #4/#5 contract (identity, outcomes, cancellation and compatibility), complete native feasibility evidence, and approve the reservation and recovery protocol before runtime implementation. Implement typed outcomes, unified intake/profile support, then cross-class reservation and fairness (#6). Test crashes around every persistent intent and external action, cancellation races, native daemon restart, payload exit 75, missing receipts and no duplicate launch in isolated environments (#7/#8). Preserve existing safety thresholds and deploy authorization. No live activation before migration/rollback acceptance (#9).

## Self-review refinements and open architecture gates

- Define durable request outcomes separately from attempt outcomes: rejected, accepted/deferred, registration uncertain, queued/starting, running, terminal payload result, cancelled, and reconciliation required. Acknowledge acceptance only after durable request identity is committed. A lost response must be recoverable by the same caller-supplied ID; callers without a stable ID cannot safely retry ambiguous submissions. Preserve existing numeric-ID callers through an explicit compatibility contract, not silent output changes.
- Persist the launch boundary before any payload spawn, under the shared gate. A never-launched receipt is mutually exclusive with that boundary, bound to request/attempt identity and owner, and committed before worker exit. Require matching expected terminal result and verified ownership cleanup; absence of a boundary alone proves nothing. Storage failures fence the attempt. Specify atomic writes, file and directory fsync, and crash recovery tests.
- Native cancellation can race with worker exit and replacement outside the shared gate. Do not enable automatic replacement until isolated tests establish an unambiguous cancellation/terminal contract. If native cancellation cannot be distinguished reliably, hold the request for reconciliation rather than resurrect it. Logical cancellation is durable and checked before registration, dispatch and launch.
- Reservations carry request/attempt identity, resource estimates, conflict scope and generation. Convert to active ownership atomically under the gate; uncertain dispatch or expired reservations remain accounted for until reconciliation. Recheck actual resources immediately before launch.
- Bound repeated prelaunch deferrals with backoff and an explicit reconciliation threshold; never spin or silently discard accepted work. Define bounded bypass and retry policy before implementation.
- Status must expose logical ID, current native attempt ID, previous attempts, deferral reason and reconciliation state. Native task history remains authoritative for execution; the registry tracks admission intent and identity, not a duplicate execution queue.
- Complete isolated cancellation and restart transition evidence required by the roadmap before architecture approval. Existing probes do not establish all race guarantees. Treat automatic replacement and compatibility behavior as unresolved gates, not proven capabilities.

## Independent review follow-up: proposed protocol and acceptance gates

### Cleanup and independent reconciliation

Separate payload result, cleanup state and admission outcome. An already-launched attempt with unresolved cleanup is cleanup_unresolved and never replayable. Other accepted requests blocked by that fence remain blocked_by_cleanup, durably stashed; do not report payload failure. A periodic reconciliation tick runs even when dispatch is frozen or no worker can launch, under the shared gate with nonblocking per-attempt locks. It may archive only verified resolved leases; it must not launch payloads, clear unknown ownership, or bypass an emergency fence. Reevaluate admission after reconciliation. Known detached descendants require independently verified signaling authority; numeric PID/PGID alone is insufficient. Unknown descendants remain fenced. Reproduce a detached log collector, unrelated accepted units, daemon restart, verified helper exit and subsequent admission, with zero unauthorized signals, lost requests or replay.

### Versioned caller contract

Proposed v2 opt-in: caller supplies a stable request ID; stdout is one JSON object containing schema_version, request_id, outcome and nullable attempt_id. Exit 0 means durable acceptance (including deferred), not payload success; nonzero distinguishes rejected from uncertain acknowledgment through the typed outcome when available. Transport loss requires lookup or resubmission with the same ID. Existing numeric-ID callers retain existing semantics and cannot opt into automatic replacement implicitly. Define exact exit-code mapping and migration inventory before approval. Fingerprint canonical argv, resolved cwd, class, profile, resource estimates, execution options and authorization context; never store secrets in argv. Missing native history requires reconciliation, never replay.

### Durable attempt protocol

Under the gate: durable request -> registration intent -> verified stashed identity -> reservation/dispatch intent -> queued/starting -> either durable never-launched receipt OR irreversible launch boundary -> payload result (if known) -> cleanup outcome. Cancellation is an independent monotonic flag. Replacement is a new attempt, not a reset of these states. Preserve launch evidence after terminal transitions. Bind records to request, attempt token, native ID/creation identity, generation, owner PID/birth and fingerprint. Reject stale owners. Atomic replace plus file/directory fsync precedes external actions; uncertain writes, spawn or acknowledgments fence the attempt. Never-launched receipts alone are insufficient: verify terminal result, cleanup and cancellation contract. Native cancellation races before/after receipt, during exit, registration and before launch require isolated evidence; automatic replacement remains disabled until proven safe.

### Reservation accounting and fairness

One reservation per attempt, created before enqueue; queued/starting and active lease are mutually exclusive accounting representations of the same ownership, converted under the gate. Include disk, class capacity, conflict scope and exclusive/profile rules. Unknown dispatch, unresolved cleanup and legacy/direct workloads remain conservatively accounted for. Release only after verified terminal/cancellation and cleanup; expiry initiates reconciliation. Generation checks prevent stale release.

Proposed initial policy for isolated evaluation, not production defaults: after eight bypasses or five minutes of eligible-resource waiting, stop admitting younger conflicting work until the older request can run or is explicitly held for reconciliation. Permanent resource shortage must not block unrelated compatible work indefinitely. Preserve original age across attempts. Prelaunch retry backoff 30s doubling to 300s, hold for reconciliation after five consecutive failed attempts. Validate sustained arrivals, resource oscillation and exclusive drain; tune thresholds from evidence before approval.

### Status, retention and native evidence

Expose logical outcome, cancellation, current/prior native attempts, launch evidence, payload result, cleanup and blocking reason separately. Retain identity tombstones for the supported idempotency lifetime; define retention and explicit expiry semantics before release. Missing native history is not permission to recreate work. Publish reproducible isolated probes and traces for cancellation races, restart during registration/dispatch/replacement and unresolved cleanup. The initial transition probe is preliminary; these gates remain open.

### Final self-review safeguards

- Reconciliation never lifts an operator freeze or emergency fence. Reevaluate admission only when independently authorized dispatch is enabled; recovery during freeze is read-only with respect to dispatch authorization.
- Drain priority belongs to at most one oldest eligible conflicting request per conflict domain; resolve overlapping domains with a deterministic global age/ID ordering. A drain owner that becomes resource-ineligible must not indefinitely block other work. Test competing exclusive requests, overlapping scopes and oscillation before selecting the final policy.
- Expiring detailed history must not silently make a previously accepted ID reusable. Preserve a durable tombstone or reject expired ID namespaces; define the supported identity lifetime and explicit new-request mechanism before enabling garbage collection. Missing history never authorizes replay.

### Re-review refinements

- Distinguish drain eligibility (static validity and sufficient resources after conflicting managed work drains) from immediate launch eligibility (fresh full admission check). Active conflicting work alone does not disqualify drain ownership. Relinquish on cancellation, invalid identity, independent hard resource shortage or bounded drain timeout; retain original age and apply cooldown before reacquisition. Test sustained arrivals and oscillation; timeout and cooldown remain proposed parameters to validate.
- Registration uses a durable intent and a unique attempt token before invoking native add. Only a fresh intent whose external action has provably not begun may initiate registration. After any uncertain invocation, reconcile against a complete authoritative native snapshot using token, immutable payload and creation identity; exactly one verified match may be adopted. Zero or multiple matches, incomplete history or ambiguous evidence require a hold, not another add. A crash between intent and invocation is conservatively ambiguous unless durable evidence proves otherwise.
- Matching repeated requests return existing identity only within the supported identity lifetime. Expired namespaces return a typed expired_identity rejection, never acceptance or a new attempt. A genuinely new request requires an explicitly new identity. Exact CLI exit mapping remains an approval gate.
- The shared gate protects individual state transitions, not the entire payload lifetime. Persist intent before external actions, reconcile under the gate, and release before admission waiting or backoff. At launch, retain the existing pre-spawn durable launch boundary, final-admission and launch-serialization checks; after spawning, release the gate once durable running ownership is established, before waiting for payload completion. Reacquire for terminal reconciliation and reservation release. Specify and test lock ordering and bounded acquisition before implementation; no blocking per-attempt lock acquisition while holding the shared gate.

## Operator markers in the existing pilot

The read-only overlap and keyed-intake opt-ins use the presence of an
operator-owned marker; the build-route and parked-dispatch freeze markers use
the same file contract. Contents are not authorization data and are never
read. Keep each marker a single-linked regular file owned by the invoking
account, with mode 0600 (or 0400 for an existing marker) in its owned state
directory, which must not be writable by other accounts. Update policy under
the start gate. A clean missing entry is different from unreadable, unsafe or
changing metadata: an invalid opt-in never grants permission and an invalid
freeze never authorizes resuming. An already recorded matching keyed request
can still be looked up; it is not a new authorization.

Freeze actions create a new marker only when it is absent, and do not overwrite
or silently accept questionable state. If inspection is required, keep
existing jobs untouched and check the state directory, the intended operator
setting and any in-progress migration before restoring a private marker under
the gate. This is cooperative local state, not an operating-system access
control boundary for processes running as the same account.

## Read-only recovery visibility

Use resource-status (or resource-status --json) to check for recovery
evidence even when the native queue no longer shows an active job. A HOLD is
an observed emergency entry or a lease entry not correlated with an exact
native Running job and a stable private running lease with structurally
complete supervisor and payload-leader identities. This includes terminal,
missing, legacy, malformed or unreadable lease records. OBSERVATION_UNAVAILABLE means the queue
or state could not be observed; unavailable counts are unknown, not zero.
A known emergency entry still reports HOLD if the queue lookup fails. A
lookup failure exits nonzero and retains the partial text/JSON evidence.

NO_FENCE_OBSERVED is not proof of healthy supervisors or admission
permission. The observation is non-atomic, reports aggregate counts only
for recovery records, and does not modify files, recover leases or start
work. For a hold, keep the existing evidence and reconcile the native
task identity and supervisor/observed process state with the operator; do
not delete a lease or replay a payload based on this display.
