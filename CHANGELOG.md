# Changelog

Notable user-facing changes will be recorded here. The project follows [Semantic Versioning](https://semver.org/) for published releases; the 0.x series is initial development.

## [0.1.0]

- Initial research implementation of Pueue resource admission and cooperative supervision.
- Opt-in stashed intake across six non-deploy classes with stable request IDs, bounded backfill and verified orphan reconciliation.
- Validated settings, reference-only Cloud Run bindings and consolidated native status handling.
- Offline private installation, version switching, rollback and command removal. See the [operator guide](docs/operator.md).
- Requires macOS arm64, Python 3.14 and Pueue 4.0.5. No shared-daemon rollout or automatic migration. Legacy unkeyed work can occupy slots while waiting.
- Regression CI, security reporting policy and release roadmap.

No installable release has been published yet. See the roadmap for outstanding acceptance gates.
