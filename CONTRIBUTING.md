# Contributing

This is an early research project, not a production-ready installer. Read the [roadmap](docs/roadmap.md) and [scope](docs/scope.md) before proposing changes.

## Issues and pull requests

Search existing issues first. Report reproducible behavior, expected results, platform and Pueue/Python versions, and sanitized evidence. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

Use a focused branch from current main and link the relevant issue in your PR. Keep changes atomic; avoid unrelated refactors. Explain the design, safety impact, tests and remaining limitations. Contributors should review their own diff and disclose material AI assistance; authors remain responsible for correctness.

Run `./run-tests.sh` for isolated regression tests. Never use a live daemon or unrelated jobs for integration testing. Changes to admission, process ownership, recovery or authorization require isolated fault tests and independent review before acceptance. CI passing alone is not release approval.

Maintainers assign release milestones and priorities. M1–M4 are roadmap phases, not versions. Merge through protected PRs with passing required checks and resolved review threads. Use squash merges and delete merged branches.

Follow the [code of conduct](CODE_OF_CONDUCT.md).
