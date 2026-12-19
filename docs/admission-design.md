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
