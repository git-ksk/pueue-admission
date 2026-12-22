# Release roadmap

v0.1.0 has been released. The following milestones are planned acceptance gates, not committed dates.

| Release | Issues | Acceptance gate |
| --- | --- | --- |
| [v0.1.1](https://github.com/git-ksk/pueue-admission/milestone/5) — Operational stabilization | #42, #41, #40 | Safe orphan recovery, no credential-based execution blocking, and preservation of successful payload outcomes. |
| [v0.2.0](https://github.com/git-ksk/pueue-admission/milestone/6) — Scheduling and operations | #39, #37, #43, #44, #38 | Structured outcomes, durable deferral and automatic resumption, bounded fairness, health diagnostics, and verifiable installation/upgrade. |
| [v0.3.0](https://github.com/git-ksk/pueue-admission/milestone/7) — Long-term operation (provisional) | #45 | Bounded registry growth without weakening request identity or replay prevention. |

## Dependencies and release gates

- Prioritize #42, #41 and #40 for immediate stabilization. If #40 requires incompatible outcome changes from #39, move it to v0.2.0 and update the milestone explicitly.
- Design #37 and #43 together; coordinate #39 with #40. Implement diagnostics (#44) early enough to verify scheduling behavior, and packaging (#38) before rollout acceptance.
- Evaluate the existing experimental ledger before implementing #45. Do not remove identity or recovery evidence without a safe retention contract.
- Require isolated regression and native integration evidence, independent review, and documented migration/rollback before release. Production rollout remains a separate decision.

---

## Historical roadmap to v0.1.0

This is a development plan, not a release schedule. Roadmap phases are sequential acceptance gates; implementation and isolated testing may overlap. No production rollout is implied.

| Phase | Issues | Exit criteria |
| --- | --- | --- |
| M1 - Admission correctness | #4, #5, #6 | Accepted requests survive transient blockers; deferred work does not occupy execution slots; safe identity, reservations and fairness across classes. |
| M2 - Recovery and integration | #7, #8, #9 | Isolated real-daemon tests, conservative recovery, independent review and documented migration/rollback evidence. |
| M3 - Portable configuration | #10, #11, #12 | Validated configuration, platform boundary and audited compatibility cleanup; native integration capabilities or explicit limitations. |
| M4 - v0.1.0 release | #13, #14 | Reproducible installation and removal, operator documentation, release acceptance and independent review. |

All listed issues target the [v0.1.0 release milestone](https://github.com/git-ksk/pueue-admission/milestone/4). M1–M4 are roadmap phases, not separate releases. Move an issue to another release milestone only when its target changes.

## M1 architecture prerequisites

Before architecture approval, verify native queue transitions using an isolated Pueue daemon: task identity, slot release, cancellation and restart. Do not assume Running-to-Stashed is supported. If it is not, prefer deferral before worker execution; any task replacement requires proof that the payload never launched and preservation of logical request identity.

Define durable outcomes for rejected intake, accepted deferral, uncertain registration, proven pre-launch failure, launched execution and unresolved cleanup. Exit code 75 alone never authorizes retry. Missing or ambiguous launch evidence remains fenced.

Account for queued and starting reservations across classes as well as active leases; define ownership, expiry, reconciliation, bounded bypass and sustained-arrival tests. Deployment remains non-deferred until an explicit authorization lifecycle is approved, including expiry, cancellation, payload changes and restart.

## Design constraints

- Pueue remains the authoritative task queue; admission journals are not a second scheduler.
- Validate native state transitions before committing to same-task-ID deferral. If unsupported, document the alternative and preserve logical request identity.
- Distinguish accepted deferred work from rejected intake, ambiguous registration and terminal execution failure.
- Never replay a payload after launch; uncertain ownership requires conservative reconciliation.
- Preserve deployment authorization, manual stashes and unrelated jobs.
- Fairness guarantees must be supported by evidence; no promise of starvation freedom or exactly-once external effects.

## Dependencies and priority

P0: #4 and #5 define the admission contract together; #6 builds on that contract. #7 and #8 validate and harden it, with [staged migration acceptance](migration-acceptance.md) gating migration (#9). Integration tests should begin alongside M1. P1: #10 and #11 establish the portable interface; #12 evaluates optional native features and may explicitly defer unsupported features. P2: #13 and #14 gate the initial release. Priority labels describe release work order, not vulnerability severity.

GitHub issues track acceptance evidence. Phase completion requires review of the exit criteria, not just closing issues. No target date has been committed.
