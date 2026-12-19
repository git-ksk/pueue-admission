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

First implement and test typed outcomes and durable attempt transitions (#4), then unified intake/profile support (#5), then cross-class reservation and fairness (#6). Test crashes around every persistent intent and external action, cancellation races, native daemon restart, payload exit 75, missing receipts and no duplicate launch in isolated environments (#7/#8). Preserve existing safety thresholds and deploy authorization. No live activation before migration/rollback acceptance (#9).

## Self-review refinements and open architecture gates

- Define durable request outcomes separately from attempt outcomes: rejected, accepted/deferred, registration uncertain, queued/starting, running, terminal payload result, cancelled, and reconciliation required. Acknowledge acceptance only after durable request identity is committed. A lost response must be recoverable by the same caller-supplied ID; callers without a stable ID cannot safely retry ambiguous submissions. Preserve existing numeric-ID callers through an explicit compatibility contract, not silent output changes.
- Persist the launch boundary before any payload spawn, under the shared gate. A never-launched receipt is mutually exclusive with that boundary, bound to request/attempt identity and owner, and committed before worker exit. Require matching expected terminal result and verified ownership cleanup; absence of a boundary alone proves nothing. Storage failures fence the attempt. Specify atomic writes, file and directory fsync, and crash recovery tests.
- Native cancellation can race with worker exit and replacement outside the shared gate. Do not enable automatic replacement until isolated tests establish an unambiguous cancellation/terminal contract. If native cancellation cannot be distinguished reliably, hold the request for reconciliation rather than resurrect it. Logical cancellation is durable and checked before registration, dispatch and launch.
- Reservations carry request/attempt identity, resource estimates, conflict scope and generation. Convert to active ownership atomically under the gate; uncertain dispatch or expired reservations remain accounted for until reconciliation. Recheck actual resources immediately before launch.
- Bound repeated prelaunch deferrals with backoff and an explicit reconciliation threshold; never spin or silently discard accepted work. Define bounded bypass and retry policy before implementation.
- Status must expose logical ID, current native attempt ID, previous attempts, deferral reason and reconciliation state. Native task history remains authoritative for execution; the registry tracks admission intent and identity, not a duplicate execution queue.
- Complete isolated cancellation and restart transition evidence required by the roadmap before architecture approval. Existing probes do not establish all race guarantees. Treat automatic replacement and compatibility behavior as unresolved gates, not proven capabilities.
