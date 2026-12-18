# Roadmap to v0.1.0

This is a development plan, not a release schedule. Milestones are sequential acceptance gates; implementation and isolated testing may overlap. No production rollout is implied.

| Milestone | Issues | Exit criteria |
| --- | --- | --- |
| [M1 - Admission correctness](https://github.com/git-ksk/pueue-admission/milestone/1) | #4, #5, #6 | Accepted requests survive transient blockers; deferred work does not occupy execution slots; safe identity, reservations and fairness across classes. |
| [M2 - Recovery and integration](https://github.com/git-ksk/pueue-admission/milestone/2) | #7, #8, #9 | Isolated real-daemon tests, conservative recovery, independent review and documented migration/rollback evidence. |
| [M3 - Portable configuration](https://github.com/git-ksk/pueue-admission/milestone/3) | #10, #11, #12 | Validated configuration, platform boundary and audited compatibility cleanup; native integration capabilities or explicit limitations. |
| [M4 - v0.1.0 release](https://github.com/git-ksk/pueue-admission/milestone/4) | #13, #14 | Reproducible installation and removal, operator documentation, release acceptance and independent review. |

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

P0: #4 and #5 define the admission contract together; #6 builds on that contract. #7 and #8 validate and harden it, with #9 gating migration. Integration tests should begin alongside M1. P1: #10 and #11 establish the portable interface; #12 evaluates optional native features and may explicitly defer unsupported features. P2: #13 and #14 gate the initial release. Priority labels describe release work order, not vulnerability severity.

GitHub issues track acceptance evidence. Milestone completion requires review of the exit criteria, not just closing issues. No target date has been committed.
