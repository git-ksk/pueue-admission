# Pueue Admission

Resource-aware admission control for local development and coding agents, built on [Pueue](https://github.com/Nukesor/pueue).

**Development snapshot — not yet an installable release.** The initial repository contains a sanitized implementation and regression suite. Do not install these scripts over an existing Pueue environment. The public version is not a deployed replacement for any private installation.

## Architecture

Pueue owns the queue, groups, worker pools, logs and task lifecycle. This extension adds host resource checks, Git/workspace conflict detection, workload-class policies, pre-launch waiting, request identity, cooperative process supervision and conservative recovery. It uses Pueue's existing stashed tasks rather than building another job queue.

The verified native CI target is macOS on Apple Silicon with Pueue 4.0.5 and Python 3.14. See [validated local configuration](docs/configuration.md) for optional settings and the macOS observation boundary. Defaults preserve the repository baseline; configuration is not an installer or authorization to change a running queue. The experimental review profile uses a placeholder model; overlap requires separate opt-in and the existing resource checks.

## Project status and roadmap

The snapshot contains resource admission, workload policies, cooperative supervision, experimental keyed intake and a regression suite. Experimental durable keyed intake is limited to eligible review and unit requests. Ordinary unkeyed submissions use direct registration; pre-launch waiting can occupy a Pueue worker slot. Durable deferred intake is not yet unified across workload classes. Cancellation can leave an unresolved lease that causes a subsequent submission to fail with exit 75; see [#4](https://github.com/git-ksk/pueue-admission/issues/4). Automatic resumption is not guaranteed for every admission path.

The next roadmap phase focuses on admission correctness, followed by recovery and real-daemon integration tests, portable configuration, and an installable v0.1.0. See the [roadmap](docs/roadmap.md), [v0.1.0 milestone](https://github.com/git-ksk/pueue-admission/milestone/4), and [open issues](https://github.com/git-ksk/pueue-admission/issues). There is no committed release date.

## Development and CI

Run the regression suite in an isolated temporary home. It uses mocks and small owned process fixtures; it must not operate on your real Pueue queue.

```sh
./run-tests.sh
```

The script creates a temporary HOME and removes it when tests exit. GitHub Actions runs the same suite on hosted macOS runners. No live credentials, production state, or external AI service is required for the regression tests.

The separate [native Pueue restart check](docs/native-pueue-testing.md) uses a disposable daemon and verified Pueue 4.0.5 binaries. It checks the queue transitions that the admission design relies on; it is not full release acceptance.

## Safety contract

Cooperative foreground workloads only. This is not a security sandbox, cgroup, or guarantee of exactly-once external side effects. Unknown ownership or ambiguous registration must fail closed; no automatic replay after launch. Native queue operations must not bypass admission. Do not run the development snapshot against an active production queue. See [scope and roadmap](docs/scope.md) and the opt-in [Cloud Run reference-only deploy mode](docs/cloud-run-secret-references.md).

## License

MIT. Pueue is a separate upstream project; no upstream code is bundled. This project is not affiliated with Pueue.
