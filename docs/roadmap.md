# Release roadmap

This is a development plan, not a release schedule. GitHub milestones track the current release targets; no production rollout or target date is implied.

## Released

[v0.1.0](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.0) was published on 2026-12-19 UTC (2026-12-20 JST). Its supported installation boundary remains isolated installations only.

## v0.1.1 — correctness and recovery

The [v0.1.1 milestone](https://github.com/git-ksk/pueue-admission/milestone/5) targets #40, #41 and #42. The isolated implementation and acceptance boundary is recorded in the [release verification notes](releasing.md#v011-acceptance-and-publication-boundary): independent actual payload outcomes, explicitly activated protected delivery and recovery of an explicitly owned direct helper. The limited verified-package prerequisite of #38 does not close the full packaging/migration scope. Arbitrary detached processes and migration of the existing shared Mac queue remain outside v0.1.1. Publication and milestone state are tracked in [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases) and GitHub milestones, not inferred from documentation.

## Upcoming milestones

| Milestone | Issues | Exit criteria |
| --- | --- | --- |
| [Admission and operational improvements](https://github.com/git-ksk/pueue-admission/milestone/6) | #37, #38, #39, #43, #44 | Durable pre-launch deferral across workload classes, verifiable installation and upgrades, structured outcomes, measured fairness, and dispatcher health diagnostics. |
| [Registry scalability](https://github.com/git-ksk/pueue-admission/milestone/7) | #45 | Measure and bound registry growth while preserving request identity and recovery evidence. |

Coordinate #40/#42 with #37/#39 and #41 with #38/#39. Keep deploy authorization and resource exclusivity intact; credential patterns must not determine execution eligibility. Each milestone requires its issue acceptance criteria, regression evidence, review and controlled rollout where applicable. Never automatically replay a started or ambiguous payload.

## Historical v0.1.0 plan

The following records the original release plan, not outstanding work.

This is a development plan, not a release schedule. Roadmap phases are sequential acceptance gates; implementation and isolated testing may overlap. No production rollout is implied.

| Phase | Issues | Exit criteria |
| --- | --- | --- |
| M1 - Admission correctness | #4, #5, #6 | Accepted requests survive transient blockers; deferred work does not occupy execution slots; safe identity, reservations and fairness across classes. |
| M2 - Recovery and integration | #7, #8, #9 | Isolated real-daemon tests, conservative recovery, independent review and documented migration/rollback evidence. |
| M3 - Portable configuration | #10, #11, #12 | Validated configuration, platform boundary and audited compatibility cleanup; native integration capabilities or explicit limitations. |
| M4 - v0.1.0 release | #13, #14 | Reproducible installation and removal, operator documentation, release acceptance and independent review. |

All listed issues target the [v0.1.0 release milestone](https://github.com/git-ksk/pueue-admission/milestone/4). M1–M4 are roadmap phases, not separate releases. Move an issue to another release milestone only when its target changes.

### M1 architecture prerequisites

Before architecture approval, verify native queue transitions using an isolated Pueue daemon: task identity, slot release, cancellation and restart. Do not assume Running-to-Stashed is supported. If it is not, prefer deferral before worker execution; any task replacement requires proof that the payload never launched and preservation of logical request identity.

Define durable outcomes for rejected intake, accepted deferral, uncertain registration, proven pre-launch failure, launched execution and unresolved cleanup. Exit code 75 alone never authorizes retry. Missing or ambiguous launch evidence remains fenced.

Account for queued and starting reservations across classes as well as active leases; define ownership, expiry, reconciliation, bounded bypass and sustained-arrival tests. Deployment remains non-deferred until an explicit authorization lifecycle is approved, including expiry, cancellation, payload changes and restart.

### Design constraints

- Pueue remains the authoritative task queue; admission journals are not a second scheduler.
- Validate native state transitions before committing to same-task-ID deferral. If unsupported, document the alternative and preserve logical request identity.
- Distinguish accepted deferred work from rejected intake, ambiguous registration and terminal execution failure.
- Never replay a payload after launch; uncertain ownership requires conservative reconciliation.
- Preserve deployment authorization, manual stashes and unrelated jobs.
- Fairness guarantees must be supported by evidence; no promise of starvation freedom or exactly-once external effects.

### Dependencies and priority

P0: #4 and #5 define the admission contract together; #6 builds on that contract. #7 and #8 validate and harden it, with [staged migration acceptance](migration-acceptance.md) gating migration (#9). Integration tests should begin alongside M1. P1: #10 and #11 establish the portable interface; #12 evaluates optional native features and may explicitly defer unsupported features. P2: #13 and #14 gate the initial release. Priority labels describe release work order, not vulnerability severity.

GitHub issues track acceptance evidence. Phase completion requires review of the exit criteria, not just closing issues. No target date has been committed.
