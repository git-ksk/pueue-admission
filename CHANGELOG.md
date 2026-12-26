# Changelog

Notable user-facing changes will be recorded here. The project follows [Semantic Versioning](https://semver.org/) for published releases; the 0.x series is initial development.

## [0.1.1] — Unreleased candidate

- #40: Observe the actual child launch and exit independently of native wrapper and cleanup outcome; never replay an ambiguous attempt.
- #41: Explicit isolated protected delivery using existing Python AES-GCM, a dedicated locally signed file-based Keychain helper, and opaque native command/label/request identities. Preserve supported effective argument/environment bytes, remove credential-shape admission blocking on the protected route, and bound encrypted diagnostics. Missing/locked/changed keys HOLD; no plaintext fallback or historical plaintext rewrite.
- #42: Conservative owned orphan recovery remains independently fenced by native evidence, locks and repeated observations. Dispatch inspection uses a short-lived in-memory custody view under the start gate; fresh provider verification precedes release/enqueue, and recovery/worker claim are uncached.
- Verified deterministic macOS arm64 CPython 3.14 dependency package, exact reviewed source and locally compiled helper. Owner setup and activation are explicit; no automatic migration, key recreation, ACL change, rotation or protected-state downgrade.
- Disposable Keychain and actual isolated installed Pueue integration passed; see the [verification boundary](docs/direct-keychain-candidate.md). Release CI, maintainer approval and actual deployment remain distinct gates.

## [0.1.0]

- Initial research implementation of Pueue resource admission and cooperative supervision.
- Opt-in stashed intake across six non-deploy classes with stable request IDs, bounded backfill and verified orphan reconciliation.
- Validated settings, reference-only Cloud Run bindings and consolidated native status handling.
- Offline private installation, version switching, rollback and command removal. See the [operator guide](docs/operator.md).
- Requires macOS arm64, Python 3.14 and Pueue 4.0.5. No shared-daemon rollout or automatic migration. Legacy unkeyed work can occupy slots while waiting.
- Regression CI, security reporting policy and release roadmap.

v0.1.0 was published for isolated installations. See the roadmap for outstanding v0.1.1 publication and deployment gates.
