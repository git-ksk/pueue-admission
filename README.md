# Pueue Admission

Resource-aware admission control for local development and coding agents, built on [Pueue](https://github.com/Nukesor/pueue).

**v0.1.3 · isolated installations only.** Check [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases) for publication status, verified artifacts and checksums. See the [operator guide](docs/operator.md) and [protected setup](docs/protected-setup.md) for prerequisites, explicit owner activation, recovery and removal. Never install over a shared queue.

The v0.1.3 release notes follow the published v0.1.2 acceptance: opt-in cooperative helper lifecycle (#61), bounded two-sample orphan recovery (#67), protected task observation (#68), bounded registration index (#69), atomic state publication (#70), bounded cooperative startup phases (#71), and bounded protected dispatch with exact pre-release intent recovery (#73). Unverified third-party detached processes still HOLD. Inactive package publication now re-seals and verifies a generation before activation, including on Darwin where renaming a read-only directory can fail. These source notes do not establish publication or a live update; the exact published tag and verified assets are recorded in GitHub Releases.

## Architecture

Pueue owns the queue, groups, worker pools, logs and task lifecycle. This extension adds host resource checks, Git/workspace conflict detection, workload-class policies, pre-launch waiting, request identity, cooperative process supervision and conservative recovery. It uses Pueue's existing stashed tasks rather than building another job queue.

The protected lane seals new managed payloads with AES-GCM, uses opaque task/request identities and keeps bounded diagnostics encrypted in private storage. Explicit owner activation creates a separate random identity key and encryption key in an owner-only directory (0700) and file (0600), never in native arguments, environment or logs. No Keychain helper or Apple Developer membership is required. Missing, changed or ambiguous custody is HOLD, never a plaintext fallback or implicit regeneration. Historical raw queue/history is not re-encrypted. See the [protected setup and security boundary](docs/protected-setup.md).

The verified native CI target is macOS on Apple Silicon with Pueue 4.0.5 and Python 3.14. See [validated local configuration](docs/configuration.md) for optional settings and the macOS observation boundary. Defaults preserve the repository baseline; configuration is not an installer or authorization to change a running queue. The experimental review profile uses a placeholder model; overlap requires separate opt-in and the existing resource checks.

## Project status and roadmap

Use positional submission with `--request-id` for durable non-deploy work. A periodic dispatcher releases eligible stashes after conflict and recovery checks. Unkeyed compatibility submissions and separately authorized deploys use direct registration. Post-enqueue resource changes can still cause worker-slot waiting. Uncertain execution requires reconciliation. Actual payload exit is observed separately from native wrapper and cleanup results. A protected v2 request can explicitly opt into a directly owned sidecar using the [owned helper contract](docs/supervision-recovery.md#explicit-owned-helper); only its directly owned child is automatically terminated and reaped. Arbitrary detached grandchildren remain HOLD.

See the [release roadmap](docs/roadmap.md), [v0.1.1 verification and publication gates](docs/releasing.md#v011-acceptance-and-publication-boundary), [releases](https://github.com/git-ksk/pueue-admission/releases), and [milestones](https://github.com/git-ksk/pueue-admission/milestones).

## Development and CI

Run the regression suite in an isolated temporary home. It uses mocks and small owned process fixtures; it must not operate on your real Pueue queue.

```sh
./run-tests.sh
```

The script creates a temporary HOME and removes it when tests exit. The separate `./run-custody-tests.sh` uses the exact hash-pinned binary dependencies in an isolated Python environment and tests file custody and protected delivery. GitHub Actions runs the same suite on hosted macOS runners. No live credentials, production state or external AI service is required. The superseded Keychain runtime, native helpers and their provider-specific tests are retained in Git history only; generic custody/continuity contract fixtures remain.

The separate [native Pueue restart check](docs/native-pueue-testing.md) uses a disposable daemon and verified Pueue 4.0.5 binaries. It checks the queue transitions that the admission design relies on; it is not full release acceptance.

## Safety contract

Cooperative foreground workloads only. This is not a security sandbox, cgroup, or guarantee of exactly-once external side effects. Unknown ownership or ambiguous registration must fail closed; no automatic replay after launch. Native queue operations must not bypass admission. Do not use it against an active shared production queue. Existing shared-queue migration remains outside this release. At-rest protection is for data persisted by the manager; it is not a sandbox against same-owner/root process inspection (including a process with both the key file and ciphertext), shell history, caller arguments/env, child-created files/logs or coordinated state rollback. The key file is not itself encrypted; use FileVault and secure owner-only backups, never Git or a shared backup. Key loss means loss of protected history. See [scope and roadmap](docs/scope.md) and the opt-in [Cloud Run reference-only deploy mode](docs/cloud-run-secret-references.md).

## License

MIT. Pueue is a separate upstream project; no upstream code is bundled. This project is not affiliated with Pueue.
