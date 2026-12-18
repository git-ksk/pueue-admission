# Scope and release constraints

See the [tracked roadmap](roadmap.md) for milestone ordering and issue dependencies. The constraints below remain applicable throughout development.

## Keep the upstream boundary

- Pueue: queue, IDs, groups, parallel ceilings, stash/enqueue, scheduling, logs and completion state.
- Extension: host pressure and swap history, disk reserve, Git/workspace conflicts, class compatibility, launch gate, request identity and authorization journals, lease/health checks, waiting reason overlay and conservative recovery.

Current CI covers the inherited regression suite. It is not evidence that the public snapshot has passed live Simulator, emulator or production recovery acceptance. Native dependency/priority pass-through and callback integration are not implemented.

## Before an installable release

1. Extract validated configuration and platform adapters (paths, thresholds, class caps, review profiles); remove private migration assumptions and obsolete compatibility branches after coverage review.
2. Isolated Pueue integration tests and a reproducible installer/uninstaller; never touch an existing daemon implicitly.
3. Harden marker identity, request capacity/fairness, rollback/drain, compound I/O and detached-process failure cases; test host/daemon restart separately.
4. Document the cooperative trust model, native command boundaries and recovery procedures. No guarantee of a sandbox, starvation freedom, or exactly-once external effects.
5. Add release checks and a stable public interface only after independent review.

The experimental review profile is intentionally a placeholder pending a public configurable profile contract. The snapshot is not intended for deployment.
