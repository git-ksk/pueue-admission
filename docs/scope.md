# Scope and release constraints

See the [tracked roadmap](roadmap.md) for phase ordering and issue dependencies. The constraints below remain applicable throughout development.

## Keep the upstream boundary

- Pueue: queue, IDs, groups, parallel ceilings, stash/enqueue, scheduling, logs and completion state.
- Extension: host pressure and swap history, disk reserve, Git/workspace conflicts, class compatibility, launch gate, request identity and authorization journals, lease/health checks, waiting reason overlay and conservative recovery.

CI covers the inherited regression suite and isolated native Pueue 4.0.5 checks. It is not evidence that the public snapshot has passed live Simulator, emulator or production recovery acceptance. For v0.1.0, native dependency/priority pass-through and callback integration are intentionally unsupported; existing operator callbacks are unchanged, and periodic reconciliation is authoritative. See the [native test evidence and scope decision](native-pueue-testing.md#native-dependencies-priority-and-callbacks-12).

## Before an installable release

- Use [validated configuration and the macOS observation boundary](configuration.md) for paths, thresholds, class caps and the review profile. Remove obsolete compatibility branches only after caller coverage and migration evidence.
- Isolated Pueue integration tests and a reproducible installer/uninstaller; never touch an existing daemon implicitly.
- Harden marker identity, request capacity/fairness, rollback/drain, compound I/O and detached-process failure cases; test host/daemon restart separately.
- Document the cooperative trust model, native command boundaries and recovery procedures. No guarantee of a sandbox, starvation freedom, or exactly-once external effects.
- Add release checks and a stable public interface only after independent review.

The experimental review profile has a placeholder default; selecting a model does not authorize overlap, a deployment, or use of the snapshot in production.
