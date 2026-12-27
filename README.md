# Pueue Admission

Resource-aware admission control for local development and coding agents, built on [Pueue](https://github.com/Nukesor/pueue).

**v0.1.1 release candidate · isolated installations only.** The published release is v0.1.0. See the [operator guide](docs/operator.md) and [protected setup](docs/protected-setup.md) for prerequisites, explicit owner activation, recovery and removal. Never install over a shared queue.

## Architecture

Pueue owns the queue, groups, worker pools, logs and task lifecycle. This extension adds host resource checks, Git/workspace conflict detection, workload-class policies, pre-launch waiting, request identity, cooperative process supervision and conservative recovery. It uses Pueue's existing stashed tasks rather than building another job queue.

The protected lane seals new managed payloads with AES-GCM, uses opaque task/request identities and keeps bounded diagnostics encrypted in private storage. A dedicated, locally signed file-based Keychain helper supplies keys to the existing Python manager through private pipes. No Apple Developer membership is required; the owner must explicitly prepare the endpoint and custody. Missing, locked or ambiguous custody holds before execution without a plaintext fallback. Historical raw queue/history is not re-encrypted. See the [security boundary](docs/direct-keychain-candidate.md).

The verified native CI target is macOS on Apple Silicon with Pueue 4.0.5 and Python 3.14. See [validated local configuration](docs/configuration.md) for optional settings and the macOS observation boundary. Defaults preserve the repository baseline; configuration is not an installer or authorization to change a running queue. The experimental review profile uses a placeholder model; overlap requires separate opt-in and the existing resource checks.

## Project status and roadmap

Use positional submission with `--request-id` for durable non-deploy work. A periodic dispatcher releases eligible stashes after conflict and recovery checks. Unkeyed compatibility submissions and separately authorized deploys use direct registration. Post-enqueue resource changes can still cause worker-slot waiting. Uncertain execution requires reconciliation.

See the [release roadmap](docs/roadmap.md), [v0.1.0 release](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.0), and [upcoming milestones](https://github.com/git-ksk/pueue-admission/milestones).

## Development and CI

Run the regression suite in an isolated temporary home. It uses mocks and small owned process fixtures; it must not operate on your real Pueue queue.

```sh
./run-tests.sh
```

The script creates a temporary HOME and removes it when tests exit. The separate `./run-custody-tests.sh` requires the exact hash-pinned binary dependencies in an isolated Python environment, runs the custody/delivery source tests and compiles the direct helper without accessing Keychain. GitHub Actions runs the same suite on hosted macOS runners. No live credentials, production state, or external AI service is required for the regression tests. Historical native custody/DPK research is retained for source evidence and regression only; it is not a shipping alternate runtime. The superseded hosted ACL experiment and its dedicated CI job have been removed from the current tree; its history is retained in Git.

The separate [native Pueue restart check](docs/native-pueue-testing.md) uses a disposable daemon and verified Pueue 4.0.5 binaries. It checks the queue transitions that the admission design relies on; it is not full release acceptance.

## Safety contract

Cooperative foreground workloads only. This is not a security sandbox, cgroup, or guarantee of exactly-once external side effects. Unknown ownership or ambiguous registration must fail closed; no automatic replay after launch. Native queue operations must not bypass admission. Do not run this candidate against an active production queue. At-rest protection is for data persisted by the manager; it is not a sandbox against same-owner process inspection, shell history, arbitrary child-created files or coordinated state rollback. See [scope and roadmap](docs/scope.md) and the opt-in [Cloud Run reference-only deploy mode](docs/cloud-run-secret-references.md).

## License

MIT. Pueue is a separate upstream project; no upstream code is bundled. This project is not affiliated with Pueue.

### Owner-only file custody feasibility (unreleased)

This development candidate replaces the required Keychain runtime with an explicitly initialized owner-only key directory (0700) and key file (0600). The key file contains random identity/encryption keys; encryption protects the queue and diagnostics, not the key file from a process running as the same owner or root. Do not put the key file in Git, backups accessible to others, command arguments, environment variables, or logs. Caller/child process arguments, caller environment, and logs produced independently by the child are outside the protected queue's confidentiality boundary. No automatic key generation, reuse of an old provider activation, plaintext fallback, key rotation or migration is enabled. Key loss means encrypted history cannot be recovered. Full owner-facing initialization and packaging cleanup are pending the isolated native feasibility gate; this is not a release instruction.
