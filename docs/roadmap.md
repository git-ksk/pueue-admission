# Release roadmap

This is a development plan, not a release schedule. GitHub milestones track the current release targets; no production rollout or target date is implied.

## Released

[v0.1.0](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.0) was published on 2026-12-19 UTC (2026-12-20 JST). Its supported installation boundary remains isolated installations only.

[v0.1.1](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.1) — correctness and recovery — was published on 2026-12-28 UTC (2026-12-28 JST). The [v0.1.1 milestone](https://github.com/git-ksk/pueue-admission/milestone/5) is closed with #40, #41 and #42 completed (3/3). The [release verification notes](releasing.md#v011-acceptance-and-publication-boundary) record the isolated acceptance boundary: independent actual payload outcomes, explicitly activated protected delivery and recovery of an explicitly owned direct helper. Arbitrary third-party detached processes remain outside that ownership boundary and must remain held when ownership is uncertain; further work is tracked in #61.

The public v0.1.1 tag and assets do not contain or claim a general migration of a pre-existing shared Mac queue. After release, #58–#60 added explicit login HOME separation, protected host routing and fixed maintenance, supporting a completed controlled transition of one existing Mac installation. This post-release local transition did not replace the v0.1.1 tag or assets and does not establish a general installation, migration or upgrade guarantee. The broader verifiable package and migration scope remains in #38.

[v0.1.2](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.2) — protected registration reliability — and [v0.1.3](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.3) — cooperative lifecycle, recovery and operational reliability — are publicly released. Their separate acceptance records document exact package and source evidence; neither public release establishes that a particular existing installation is updated.

[v0.1.4](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.4) — bounded observations and registration reliability — and [v0.1.5](https://github.com/git-ksk/pueue-admission/releases/tag/v0.1.5) — protected intake reliability — are publicly released. Their acceptance and compatibility scopes remain separate from v0.1.6.

## v0.1.6 release scope

[v0.1.6 — Authenticated history scalability](https://github.com/git-ksk/pueue-admission/milestone/12) (#45, #53) covers bounded authenticated reads, eligible terminal archival and safe native pruning, and fresh isolated history initialization with replay protection. Old v0.1.5 history is not migrated. See the [release evidence](releasing.md#v016-clean-install-release-evidence) and [GitHub Releases](https://github.com/git-ksk/pueue-admission/releases) for publication status. Stricter latency headroom, N200 coverage and broader operational acceptance remain follow-up work; the 128-row result does not establish those outcomes.

## Upcoming milestones

| Milestone | Issues | Exit criteria |
| --- | --- | --- |
| [v0.2.0 — Admission and operational improvements](https://github.com/git-ksk/pueue-admission/milestone/6) | #37, #38, #39, #43, #44 | Durable pre-launch deferral across workload classes, verifiable installation and upgrades, structured outcomes, measured fairness, dispatcher health diagnostics, and broader operational acceptance. Arbitrary third-party detached helpers remain unsupported without verified lifecycle integration. |

Build on the completed #40/#42 and #41 acceptance boundaries while continuing #37/#39 and #38. Keep #61 separate from the explicitly owned direct helper already accepted in #42; never terminate an arbitrary detached process without positive ownership evidence. Keep deploy authorization and resource exclusivity intact; credential patterns must not determine execution eligibility. Each milestone requires its issue acceptance criteria, regression evidence, review and controlled rollout where applicable. Select additional native upgrade scenarios using the [risk-based release testing policy](risk-based-release-testing.md); it does not waive current v0.1.6 gates. Never automatically replay a started or ambiguous payload.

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
